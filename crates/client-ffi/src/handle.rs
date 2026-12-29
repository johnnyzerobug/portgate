//! Opaque [`PgCoreHandle`] lifecycle, Tokio runtime isolation, and thread-safe command dispatch.

use std::ffi::c_void;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::Duration;

use parking_lot::RwLock;
use portgate_client_core::{ClientCore, ClientCoreOptions, LogCallback, StateCallback};
use portgate_protocol::{
    ClientStateSnapshot, ErrorCode, IpcExportLogsData, IpcProbeTarget, LogLevel, MappingRuleInput,
};
use tokio::runtime::{Builder as RuntimeBuilder, Handle as RuntimeHandle, Runtime};

use crate::callback::{CallbackDispatcher, PgLogCallback, PgStateCallback};
use crate::convert::{FfiCallError, FfiCommandAcceptedData, FfiImportBootstrapData};

/// Graceful-close timeout configured on the inner `ClientCore` (`2.8s`) so normal
/// disconnect/shutdown completes cleanly inside the `3.0s` `pg_core_destroy` bound.
const CORE_GRACEFUL_CLOSE_TIMEOUT: Duration = Duration::from_millis(2800);

/// Maximum wall-clock duration `pg_core_destroy` waits for `core.shutdown()` (`3s`, LLD §6.2.2).
const DESTROY_SHUTDOWN_WAIT_TIMEOUT: Duration = Duration::from_secs(3);

/// Maximum duration to wait when stopping background Tokio worker threads during destroy.
const RUNTIME_SHUTDOWN_TIMEOUT: Duration = Duration::from_millis(500);

/// Maximum duration for synchronous `pg_core_import_bootstrap` (includes optional 2.8s graceful disconnect).
const IMPORT_BOOTSTRAP_WAIT_TIMEOUT: Duration = Duration::from_secs(10);

struct CoreInner {
    runtime: Runtime,
    core: ClientCore,
    dispatcher: Arc<CallbackDispatcher>,
}

/// Opaque FFI handle owning a dedicated Tokio runtime, [`ClientCore`], and callback thread.
///
/// Thread-safe for concurrent reads and command submissions from multiple host threads while
/// alive. Destruction via `pg_core_destroy` consumes ownership and waits for graceful shutdown
/// and callback thread exit before freeing the handle.
pub struct PgCoreHandle {
    closing: AtomicBool,
    inner: RwLock<Option<CoreInner>>,
}

impl PgCoreHandle {
    /// Initializes an isolated multi-threaded Tokio runtime, callback dispatcher thread,
    /// and [`ClientCore`], then immediately enqueues the initial [`ClientStateSnapshot`].
    pub(crate) fn create(
        config_dir: Option<PathBuf>,
        bootstrap_hint_dir: Option<PathBuf>,
        state_cb: Option<PgStateCallback>,
        log_cb: Option<PgLogCallback>,
        user_data: *mut c_void,
    ) -> Result<Self, FfiCallError> {
        let worker_threads = thread::available_parallelism()
            .map(|n| n.get().clamp(2, 4))
            .unwrap_or(2);

        let runtime = RuntimeBuilder::new_multi_thread()
            .worker_threads(worker_threads)
            .thread_name("portgate-ffi-rt")
            .enable_all()
            .build()
            .map_err(|e| {
                FfiCallError::internal(format!("failed to create Tokio runtime: {e}"))
            })?;

        let dispatcher = match CallbackDispatcher::new(state_cb, log_cb, user_data) {
            Ok(d) => d,
            Err(err) => {
                shutdown_runtime_safely(runtime);
                return Err(FfiCallError::internal(format!(
                    "failed to spawn callback dispatcher thread: {err}"
                )));
            }
        };

        let state_callback: Option<StateCallback> = state_cb.map(|_| {
            let disp = Arc::clone(&dispatcher);
            Arc::new(move |snap: ClientStateSnapshot| {
                disp.enqueue_state(snap);
            }) as StateCallback
        });

        let log_callback: Option<LogCallback> = log_cb.map(|_| {
            let disp = Arc::clone(&dispatcher);
            Arc::new(move |ev| {
                disp.enqueue_log(ev);
            }) as LogCallback
        });

        let options = ClientCoreOptions {
            config_dir,
            bootstrap_hint_dir,
            state_callback,
            log_callback,
            graceful_close_timeout: Some(CORE_GRACEFUL_CLOSE_TIMEOUT),
            ..Default::default()
        };

        let core = match ClientCore::with_handle(runtime.handle().clone(), options) {
            Ok(core) => core,
            Err(err) => {
                dispatcher.close_and_join();
                shutdown_runtime_safely(runtime);
                return Err(FfiCallError::from(err));
            }
        };

        // Push the initial state snapshot immediately so native UIs render pre-loaded
        // bootstrap identity and saved mapping drafts right after handle creation.
        dispatcher.enqueue_state(core.get_snapshot());

        Ok(Self {
            closing: AtomicBool::new(false),
            inner: RwLock::new(Some(CoreInner {
                runtime,
                core,
                dispatcher,
            })),
        })
    }

    fn acquire_active(
        &self,
    ) -> Result<(ClientCore, RuntimeHandle, Arc<CallbackDispatcher>), FfiCallError> {
        if self.closing.load(Ordering::Acquire) {
            return Err(FfiCallError::new(
                ErrorCode::SessionNotActive,
                "client core handle is shutting down",
            ));
        }
        let guard = self.inner.read();
        let Some(inner) = guard.as_ref() else {
            return Err(FfiCallError::new(
                ErrorCode::SessionNotActive,
                "client core handle is closed",
            ));
        };
        Ok((
            inner.core.clone(),
            inner.runtime.handle().clone(),
            Arc::clone(&inner.dispatcher),
        ))
    }

    /// Synchronously retrieves a fresh clone of the authoritative [`ClientStateSnapshot`].
    pub(crate) fn get_snapshot(&self) -> Result<ClientStateSnapshot, FfiCallError> {
        let (core, _, _) = self.acquire_active()?;
        Ok(core.get_snapshot())
    }

    /// Synchronously validates and imports `portgate-bootstrap.json`, returning redacted
    /// identity metadata and the refreshed [`ClientStateSnapshot`].
    pub(crate) fn import_bootstrap(
        &self,
        file_path: PathBuf,
    ) -> Result<FfiImportBootstrapData, FfiCallError> {
        let (core, rt_handle, _) = self.acquire_active()?;
        let (tx, rx) = mpsc::sync_channel(1);
        let core_task = core.clone();
        rt_handle.spawn(async move {
            let res = core_task.import_bootstrap(&file_path).await;
            let _ = tx.send(res);
        });

        let imported = match rx.recv_timeout(IMPORT_BOOTSTRAP_WAIT_TIMEOUT) {
            Ok(Ok(cfg)) => cfg,
            Ok(Err(err)) => return Err(FfiCallError::from(err)),
            Err(mpsc::RecvTimeoutError::Timeout) => {
                return Err(FfiCallError::internal(
                    "timed out waiting for import_bootstrap to complete",
                ));
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                return Err(FfiCallError::new(
                    ErrorCode::SessionNotActive,
                    "client core runtime closed before import_bootstrap finished",
                ));
            }
        };

        Ok(FfiImportBootstrapData {
            identity_id: imported.identity_id.clone(),
            identity_name: imported.identity_name.clone(),
            server_addr: imported.server_addr(),
            enable_quic: imported.enable_quic,
            snapshot: core.get_snapshot(),
        })
    }

    /// Non-blocking submission of a connect command (after caller already validated arguments).
    pub(crate) fn connect(
        &self,
        session_remark: Option<String>,
        duration_sec: u64,
        mappings: Vec<MappingRuleInput>,
    ) -> Result<FfiCommandAcceptedData, FfiCallError> {
        let (core, rt_handle, dispatcher) = self.acquire_active()?;
        if !core.get_snapshot().identity.loaded {
            return Err(FfiCallError::validation(
                "bootstrap configuration is not loaded; import portgate-bootstrap.json first",
            ));
        }

        let count = mappings.len();
        rt_handle.spawn(async move {
            if let Err(err) = core.connect(session_remark, duration_sec, mappings).await {
                dispatcher.emit_ffi_log(
                    LogLevel::Error,
                    "ffi",
                    format!("connect failed ({}): {err}", err.error_code()),
                );
            }
        });

        Ok(FfiCommandAcceptedData {
            accepted: true,
            command: "connect".to_owned(),
            count: Some(count),
        })
    }

    /// Non-blocking submission of an incremental mapping sync command.
    pub(crate) fn sync_mappings(
        &self,
        session_remark: Option<String>,
        mappings: Vec<MappingRuleInput>,
    ) -> Result<FfiCommandAcceptedData, FfiCallError> {
        let (core, rt_handle, dispatcher) = self.acquire_active()?;
        let count = mappings.len();

        rt_handle.spawn(async move {
            if let Err(err) = core.sync_mappings(session_remark, mappings).await {
                dispatcher.emit_ffi_log(
                    LogLevel::Warn,
                    "ffi",
                    format!("sync_mappings failed ({}): {err}", err.error_code()),
                );
            }
        });

        Ok(FfiCommandAcceptedData {
            accepted: true,
            command: "sync_mappings".to_owned(),
            count: Some(count),
        })
    }

    /// Non-blocking submission of a session renewal command.
    pub(crate) fn renew(
        &self,
        extend_sec: u64,
        reason: Option<String>,
    ) -> Result<FfiCommandAcceptedData, FfiCallError> {
        let (core, rt_handle, dispatcher) = self.acquire_active()?;

        rt_handle.spawn(async move {
            if let Err(err) = core.renew(extend_sec, reason).await {
                dispatcher.emit_ffi_log(
                    LogLevel::Warn,
                    "ffi",
                    format!("renew failed ({}): {err}", err.error_code()),
                );
            }
        });

        Ok(FfiCommandAcceptedData {
            accepted: true,
            command: "renew".to_owned(),
            count: None,
        })
    }

    /// Non-blocking submission of concurrent local LAN target probing.
    pub(crate) fn probe_targets(
        &self,
        targets: Option<Vec<IpcProbeTarget>>,
    ) -> Result<FfiCommandAcceptedData, FfiCallError> {
        let (core, rt_handle, dispatcher) = self.acquire_active()?;
        let expected_count = match &targets {
            Some(list) => list.len(),
            None => {
                let snap_len = core.get_snapshot().mappings.len();
                if snap_len > 0 {
                    snap_len
                } else {
                    core.saved_mappings().len()
                }
            }
        };

        rt_handle.spawn(async move {
            match core.probe_targets(targets).await {
                Ok(results) => {
                    let reachable = results.iter().filter(|r| r.reachable).count();
                    let unreachable = results.len().saturating_sub(reachable);
                    dispatcher.emit_ffi_log(
                        LogLevel::Info,
                        "probe",
                        format!(
                            "probed {} target(s): {} reachable, {} unreachable",
                            results.len(),
                            reachable,
                            unreachable
                        ),
                    );
                }
                Err(err) => {
                    dispatcher.emit_ffi_log(
                        LogLevel::Error,
                        "ffi",
                        format!("probe_targets failed ({}): {err}", err.error_code()),
                    );
                }
            }
        });

        Ok(FfiCommandAcceptedData {
            accepted: true,
            command: "probe_targets".to_owned(),
            count: Some(expected_count),
        })
    }

    /// Non-blocking submission of a graceful disconnect command.
    pub(crate) fn disconnect(&self) -> Result<FfiCommandAcceptedData, FfiCallError> {
        let (core, rt_handle, dispatcher) = self.acquire_active()?;

        rt_handle.spawn(async move {
            if let Err(err) = core.disconnect().await {
                dispatcher.emit_ffi_log(
                    LogLevel::Warn,
                    "ffi",
                    format!("disconnect failed ({}): {err}", err.error_code()),
                );
            }
        });

        Ok(FfiCommandAcceptedData {
            accepted: true,
            command: "disconnect".to_owned(),
            count: None,
        })
    }

    /// Synchronously exports sanitized diagnostic logs and state snapshot into a ZIP archive.
    pub(crate) fn export_logs(
        &self,
        output_zip_path: PathBuf,
    ) -> Result<IpcExportLogsData, FfiCallError> {
        let (core, _, _) = self.acquire_active()?;
        core.export_logs(&output_zip_path)
            .map_err(FfiCallError::from)
    }

    /// Executes the strict ordered shutdown sequence:
    /// 1. Atomically marks the handle closing so no new operations can enter.
    /// 2. Triggers `core.shutdown()` and waits up to 3 seconds for graceful server disconnect.
    /// 3. Stops and joins the dedicated callback dispatcher thread (strictly 0 callbacks after return).
    /// 4. Shuts down the dedicated Tokio runtime cleanly.
    pub(crate) fn shutdown_in_place(&self) {
        self.closing.store(true, Ordering::SeqCst);
        let Some(CoreInner {
            runtime,
            core,
            dispatcher,
        }) = self.inner.write().take()
        else {
            return;
        };

        let (tx, rx) = mpsc::sync_channel(1);
        runtime.handle().spawn(async move {
            let _ = core.shutdown().await;
            let _ = tx.send(());
        });
        let _ = rx.recv_timeout(DESTROY_SHUTDOWN_WAIT_TIMEOUT);

        // Stop callback worker thread and join BEFORE runtime drop and BEFORE pg_core_destroy returns.
        dispatcher.close_and_join();

        shutdown_runtime_safely(runtime);
    }
}

impl Drop for PgCoreHandle {
    fn drop(&mut self) {
        self.shutdown_in_place();
    }
}

fn shutdown_runtime_safely(runtime: Runtime) {
    if tokio::runtime::Handle::try_current().is_ok() {
        // Avoid Tokio's "Cannot drop a runtime in a context where blocking is not allowed" panic
        // when invoked from inside an existing async runtime (e.g., `#[tokio::test]`).
        let _ = thread::Builder::new()
            .name("portgate-ffi-drop".to_owned())
            .spawn(move || {
                runtime.shutdown_timeout(RUNTIME_SHUTDOWN_TIMEOUT);
            })
            .and_then(|h| h.join().map_err(|_| std::io::Error::other("join failed")));
    } else {
        runtime.shutdown_timeout(RUNTIME_SHUTDOWN_TIMEOUT);
    }
}
