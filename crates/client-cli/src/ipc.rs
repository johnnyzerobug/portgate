//! Local Unix domain socket NDJSON IPC server & client (`docs/api-and-protocol.md` §4).
//!
//! Default path: `$XDG_RUNTIME_DIR/portgate.sock` (fallback `/tmp/portgate-<uid>.sock`),
//! strictly enforced to `0600` permissions on Unix with dead-socket cleanup on bind.

use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use portgate_client_core::ClientCore;
use portgate_protocol::{
    ErrorCode, IpcProbeData, IpcReloadData, IpcRenewData, IpcRequest, IpcResponse,
    SyncMappingsResult,
};
use serde::de::DeserializeOwned;
use thiserror::Error;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

use crate::config_file::CliConfigFile;

/// Hard line size limit for single NDJSON IPC messages (`1 MiB`).
const MAX_IPC_LINE_BYTES: usize = 1024 * 1024;

/// Default IPC client round-trip timeout (`20s`).
pub const DEFAULT_IPC_TIMEOUT: Duration = Duration::from_secs(20);

/// Errors returned by the local Unix domain socket IPC client or server.
#[derive(Debug, Error)]
pub enum IpcError {
    #[error("local IPC is only supported on Unix platforms")]
    UnsupportedPlatform,

    #[error("another PortGate process is already listening on '{0}'")]
    AlreadyRunning(PathBuf),

    #[error("could not connect to PortGate daemon socket '{path}': {source}")]
    Connect {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("IPC I/O error on '{path}': {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("IPC request timed out after {0:?}")]
    Timeout(Duration),

    #[error("failed to encode/decode IPC JSON: {0}")]
    Json(#[from] serde_json::Error),
}

/// Resolves the default local Unix domain socket path:
/// `$XDG_RUNTIME_DIR/portgate.sock`, falling back to `/tmp/portgate-<uid>.sock`.
pub fn default_socket_path() -> PathBuf {
    if let Ok(runtime_dir) = std::env::var("XDG_RUNTIME_DIR") {
        let trimmed = runtime_dir.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed).join("portgate.sock");
        }
    }
    PathBuf::from(format!("/tmp/portgate-{}.sock", current_uid_label()))
}

fn current_uid_label() -> String {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let Ok(meta) = std::fs::metadata("/proc/self") {
            return meta.uid().to_string();
        }
        if let Some(home) = dirs::home_dir() {
            if let Ok(meta) = std::fs::metadata(home) {
                return meta.uid().to_string();
            }
        }
    }
    if let Ok(uid) = std::env::var("UID") {
        if !uid.trim().is_empty() {
            return uid.trim().to_owned();
        }
    }
    if let Ok(user) = std::env::var("USER") {
        if !user.trim().is_empty() {
            return user.trim().to_owned();
        }
    }
    "0".to_owned()
}

/// Object-safe async handler trait for the 5 canonical NDJSON IPC commands.
pub trait IpcHandler: Send + Sync {
    fn handle(
        &self,
        request: IpcRequest,
    ) -> Pin<Box<dyn Future<Output = IpcResponse<serde_json::Value>> + Send + '_>>;
}

/// Production [`IpcHandler`] backed by a live [`ClientCore`] and active `config.toml` path.
pub struct CoreIpcHandler {
    core: Arc<ClientCore>,
    config_path: RwLock<Option<PathBuf>>,
}

impl CoreIpcHandler {
    pub fn new(core: Arc<ClientCore>, config_path: Option<PathBuf>) -> Self {
        Self {
            core,
            config_path: RwLock::new(config_path),
        }
    }

    async fn dispatch(&self, request: IpcRequest) -> IpcResponse<serde_json::Value> {
        match request {
            IpcRequest::Status(_) => to_value_response(IpcResponse::ok(self.core.get_snapshot())),
            IpcRequest::Reload(params) => {
                let target_path = match params.config_path {
                    Some(p) if !p.trim().is_empty() => PathBuf::from(p),
                    _ => match self.config_path.read().ok().and_then(|g| g.clone()) {
                        Some(p) => p,
                        None => {
                            return IpcResponse::err(
                                ErrorCode::ValidationFailed,
                                "no config.toml path configured; pass --config <path> to reload",
                            );
                        }
                    },
                };

                let resolved = match CliConfigFile::load(&target_path) {
                    Ok(cfg) => cfg,
                    Err(err) => {
                        return IpcResponse::err(ErrorCode::ValidationFailed, err.to_string());
                    }
                };

                match self
                    .core
                    .sync_mappings(resolved.session_remark, resolved.mappings)
                    .await
                {
                    Ok(outcome) => {
                        if outcome.result == SyncMappingsResult::Rejected {
                            let code = outcome.error_code.unwrap_or(ErrorCode::ValidationFailed);
                            let msg = outcome
                                .error_msg
                                .unwrap_or_else(|| code.default_message().to_owned());
                            return IpcResponse::err(code, msg);
                        }
                        if let Ok(mut guard) = self.config_path.write() {
                            *guard = Some(target_path);
                        }
                        let data = IpcReloadData {
                            added: outcome.added,
                            updated: outcome.updated,
                            removed: outcome.removed,
                            sync_result: outcome.result,
                            snapshot: outcome.snapshot,
                        };
                        to_value_response(IpcResponse::ok(data))
                    }
                    Err(err) => IpcResponse::err(err.error_code(), err.to_string()),
                }
            }
            IpcRequest::Renew(params) => {
                match self
                    .core
                    .renew(params.extend_duration_sec, params.reason)
                    .await
                {
                    Ok(outcome) => {
                        let data = IpcRenewData {
                            result: outcome.result,
                            new_expires_at_ms: outcome.new_expires_at_ms,
                            message: outcome.message,
                        };
                        to_value_response(IpcResponse::ok(data))
                    }
                    Err(err) => IpcResponse::err(err.error_code(), err.to_string()),
                }
            }
            IpcRequest::Probe(params) => {
                let targets = match params.targets {
                    Some(explicit) => Some(explicit),
                    None => {
                        let snap = self.core.get_snapshot();
                        if !snap.mappings.is_empty() {
                            None
                        } else if let Some(path) =
                            self.config_path.read().ok().and_then(|g| g.clone())
                        {
                            CliConfigFile::load(&path)
                                .ok()
                                .map(|cfg| cfg.to_probe_targets())
                        } else {
                            None
                        }
                    }
                };

                match self.core.probe_targets(targets).await {
                    Ok(results) => to_value_response(IpcResponse::ok(IpcProbeData { results })),
                    Err(err) => IpcResponse::err(err.error_code(), err.to_string()),
                }
            }
            IpcRequest::ExportLogs(params) => {
                if params.output_path.trim().is_empty() {
                    return IpcResponse::err(
                        ErrorCode::ValidationFailed,
                        "output_path must not be empty",
                    );
                }
                match self.core.export_logs(&params.output_path) {
                    Ok(data) => to_value_response(IpcResponse::ok(data)),
                    Err(err) => IpcResponse::err(err.error_code(), err.to_string()),
                }
            }
        }
    }
}

impl IpcHandler for CoreIpcHandler {
    fn handle(
        &self,
        request: IpcRequest,
    ) -> Pin<Box<dyn Future<Output = IpcResponse<serde_json::Value>> + Send + '_>> {
        Box::pin(self.dispatch(request))
    }
}

fn to_value_response<T: serde::Serialize>(resp: IpcResponse<T>) -> IpcResponse<serde_json::Value> {
    match resp.data {
        Some(data) => match serde_json::to_value(data) {
            Ok(val) => IpcResponse {
                ok: resp.ok,
                code: resp.code,
                message: resp.message,
                data: Some(val),
            },
            Err(err) => IpcResponse::err(ErrorCode::InternalError, err.to_string()),
        },
        None => IpcResponse {
            ok: resp.ok,
            code: resp.code,
            message: resp.message,
            data: None,
        },
    }
}

/// Running local Unix domain socket IPC server handle.
pub struct IpcServer {
    socket_path: PathBuf,
    shutdown_tx: Option<oneshot::Sender<()>>,
    join_handle: Option<JoinHandle<()>>,
}

impl IpcServer {
    /// Binds a Unix domain socket at `socket_path` (cleaning up any stale dead socket and
    /// enforcing `0600` permissions) and spawns the NDJSON accept loop.
    #[cfg(unix)]
    pub async fn start(
        socket_path: PathBuf,
        handler: Arc<dyn IpcHandler>,
    ) -> Result<Self, IpcError> {
        use std::os::unix::fs::PermissionsExt;
        use tokio::net::{UnixListener, UnixStream};

        if let Some(parent) = socket_path.parent() {
            if !parent.as_os_str().is_empty() && !parent.exists() {
                std::fs::create_dir_all(parent).map_err(|source| IpcError::Io {
                    path: parent.to_path_buf(),
                    source,
                })?;
                let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
            }
        }

        if socket_path.exists() {
            // Check whether a live PortGate daemon is already serving on this socket.
            match tokio::time::timeout(
                Duration::from_millis(250),
                UnixStream::connect(&socket_path),
            )
            .await
            {
                Ok(Ok(_live_stream)) => {
                    return Err(IpcError::AlreadyRunning(socket_path));
                }
                _ => {
                    std::fs::remove_file(&socket_path).map_err(|source| IpcError::Io {
                        path: socket_path.clone(),
                        source,
                    })?;
                }
            }
        }

        let listener = UnixListener::bind(&socket_path).map_err(|source| IpcError::Io {
            path: socket_path.clone(),
            source,
        })?;
        std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600)).map_err(
            |source| IpcError::Io {
                path: socket_path.clone(),
                source,
            },
        )?;

        let (shutdown_tx, mut shutdown_rx) = oneshot::channel();
        let cleanup_path = socket_path.clone();

        let join_handle = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = &mut shutdown_rx => break,
                    accept_res = listener.accept() => {
                        match accept_res {
                            Ok((stream, _addr)) => {
                                let h = Arc::clone(&handler);
                                tokio::spawn(async move {
                                    handle_unix_connection(stream, h).await;
                                });
                            }
                            Err(_) => break,
                        }
                    }
                }
            }
            let _ = std::fs::remove_file(&cleanup_path);
        });

        Ok(Self {
            socket_path,
            shutdown_tx: Some(shutdown_tx),
            join_handle: Some(join_handle),
        })
    }

    #[cfg(not(unix))]
    pub async fn start(
        _socket_path: PathBuf,
        _handler: Arc<dyn IpcHandler>,
    ) -> Result<Self, IpcError> {
        Err(IpcError::UnsupportedPlatform)
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Gracefully stops the IPC accept loop and unlinks the Unix socket file.
    pub async fn stop(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.join_handle.take() {
            let _ = handle.await;
        }
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

impl Drop for IpcServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

#[cfg(unix)]
async fn handle_unix_connection(
    stream: tokio::net::UnixStream,
    handler: Arc<dyn IpcHandler>,
) {
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);
    let mut raw_line = Vec::with_capacity(512);

    let read_res = tokio::time::timeout(Duration::from_secs(5), async {
        let mut total = 0usize;
        loop {
            let available = reader.fill_buf().await?;
            if available.is_empty() {
                break;
            }
            if let Some(pos) = available.iter().position(|&b| b == b'\n') {
                total += pos + 1;
                if total > MAX_IPC_LINE_BYTES {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "IPC request line exceeds 1 MiB limit",
                    ));
                }
                raw_line.extend_from_slice(&available[..pos]);
                reader.consume(pos + 1);
                break;
            }
            total += available.len();
            if total > MAX_IPC_LINE_BYTES {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "IPC request line exceeds 1 MiB limit",
                ));
            }
            let len = available.len();
            raw_line.extend_from_slice(available);
            reader.consume(len);
        }
        Ok::<(), std::io::Error>(())
    })
    .await;

    let response: IpcResponse<serde_json::Value> = match read_res {
        Ok(Ok(())) => {
            let trimmed = String::from_utf8_lossy(&raw_line).trim().to_owned();
            if trimmed.is_empty() {
                IpcResponse::err(ErrorCode::ValidationFailed, "empty IPC request")
            } else {
                match serde_json::from_str::<IpcRequest>(&trimmed) {
                    Ok(req) => handler.handle(req).await,
                    Err(err) => IpcResponse::err(
                        ErrorCode::ValidationFailed,
                        format!("invalid IPC request JSON: {err}"),
                    ),
                }
            }
        }
        Ok(Err(err)) => IpcResponse::err(ErrorCode::ValidationFailed, err.to_string()),
        Err(_) => IpcResponse::err(ErrorCode::InternalError, "timed out reading IPC request"),
    };

    if let Ok(mut encoded) = serde_json::to_vec(&response) {
        encoded.push(b'\n');
        let _ = write_half.write_all(&encoded).await;
        let _ = write_half.flush().await;
        let _ = write_half.shutdown().await;
    }
}

/// Sends a single NDJSON [`IpcRequest`] to a running daemon Unix socket and decodes [`IpcResponse<T>`].
#[cfg(unix)]
pub async fn send_ipc_request<T: DeserializeOwned>(
    socket_path: &Path,
    request: &IpcRequest,
) -> Result<IpcResponse<T>, IpcError> {
    use tokio::net::UnixStream;

    let mut payload = serde_json::to_vec(request)?;
    payload.push(b'\n');

    let stream = tokio::time::timeout(DEFAULT_IPC_TIMEOUT, UnixStream::connect(socket_path))
        .await
        .map_err(|_| IpcError::Timeout(DEFAULT_IPC_TIMEOUT))?
        .map_err(|source| IpcError::Connect {
            path: socket_path.to_path_buf(),
            source,
        })?;

    let (read_half, mut write_half) = stream.into_split();

    tokio::time::timeout(DEFAULT_IPC_TIMEOUT, async {
        write_half.write_all(&payload).await?;
        write_half.flush().await?;
        write_half.shutdown().await?;
        Ok::<(), std::io::Error>(())
    })
    .await
    .map_err(|_| IpcError::Timeout(DEFAULT_IPC_TIMEOUT))?
    .map_err(|source| IpcError::Io {
        path: socket_path.to_path_buf(),
        source,
    })?;

    let mut reader = BufReader::new(read_half);
    let mut line = String::new();
    tokio::time::timeout(DEFAULT_IPC_TIMEOUT, reader.read_line(&mut line))
        .await
        .map_err(|_| IpcError::Timeout(DEFAULT_IPC_TIMEOUT))?
        .map_err(|source| IpcError::Io {
            path: socket_path.to_path_buf(),
            source,
        })?;

    let raw: IpcResponse<serde_json::Value> = serde_json::from_str(line.trim())?;
    let data = match raw.data {
        Some(v) => Some(serde_json::from_value(v)?),
        None => None,
    };
    Ok(IpcResponse {
        ok: raw.ok,
        code: raw.code,
        message: raw.message,
        data,
    })
}

#[cfg(not(unix))]
pub async fn send_ipc_request<T: DeserializeOwned>(
    _socket_path: &Path,
    _request: &IpcRequest,
) -> Result<IpcResponse<T>, IpcError> {
    Err(IpcError::UnsupportedPlatform)
}
