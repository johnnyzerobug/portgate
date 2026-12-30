//! Core PortGate client runtime state machine, exponential-backoff reconnect engine,
//! server-clock calibrated countdown, and command dispatcher (`ClientCore`).

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::RwLock;
use portgate_protocol::{
    validate_mapping_rule_input, validate_remark, validate_session_remark, BootstrapConfig,
    ClientConnectionSnapshot, ClientIdentitySnapshot, ClientMappingSnapshot,
    ClientSessionSnapshot, ClientStateSnapshot, ConnectionPhase, ControlFrame, ControlMessage,
    ErrorCode, GracefulCloseReq, HelloReq, HelloResp, IpcExportLogsData, IpcProbeResult,
    IpcProbeTarget, LogEvent, MappingProtocol, MappingRuleInput, MappingStatus, Ping,
    RenewSessionReq, RenewSessionResp, RenewSessionResult, SessionStatus, SessionTerminatePush,
    StateSnapshot, SyncMappingsReq, SyncMappingsResp, SyncMappingsResult, TargetHealth,
    TerminateReason, TransportKind, EXPIRING_SOON_THRESHOLD_SEC,
};
use portgate_transport::{
    connect_with_fallback_cancel, ConnectOptions, ControlChannel, ControlReceiver, ControlSender,
    TunnelSession, DEFAULT_TARGET_DIAL_TIMEOUT, DEFAULT_TCP_CONNECT_TIMEOUT, QUIC_FALLBACK_TIMEOUT,
};
use rand::Rng;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::config::{BootstrapLoadOutcome, ConfigStore};
use crate::error::ClientError;
use crate::forwarder::{DataForwarder, DEFAULT_HEALTH_REPORT_THROTTLE};
use crate::logging::{LogCallback, RingLogBuffer, DEFAULT_LOG_BUFFER_CAPACITY};
use crate::probe::{probe_targets_concurrent, DEFAULT_PROBE_TIMEOUT};
use crate::{current_arch, current_platform, unix_now_ms, CLIENT_VERSION};

/// Default heartbeat `Ping` interval (`10s`, Spec & LLD §3.2).
pub const DEFAULT_PING_INTERVAL: Duration = Duration::from_secs(10);

/// Heartbeat liveness timeout (`35s`, matching server idle disconnect threshold in LLD §3.2).
pub const DEFAULT_HEARTBEAT_TIMEOUT: Duration = Duration::from_secs(35);

/// Default wait duration for `GracefulCloseAck` on disconnect/shutdown (`3s`, LLD §6.2.2).
pub const DEFAULT_GRACEFUL_CLOSE_TIMEOUT: Duration = Duration::from_secs(3);

/// Default timeout for synchronous control requests (`SyncMappingsReq`, `RenewSessionReq`, `HelloReq`).
pub const DEFAULT_CONTROL_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

/// Canonical exponential backoff schedule in seconds: `1 -> 2 -> 4 -> 8 -> 15 -> 30` (cap 30s).
pub const RECONNECT_BACKOFF_SECS: [u64; 6] = [1, 2, 4, 8, 15, 30];

/// Callback invoked whenever [`ClientStateSnapshot`] changes.
pub type StateCallback = Arc<dyn Fn(ClientStateSnapshot) + Send + Sync>;

/// Reconnect backoff configuration (defaults to `1s -> 2s -> 4s -> 8s -> 15s -> 30s` ±20% jitter).
#[derive(Debug, Clone)]
pub struct ReconnectBackoffConfig {
    pub steps: Vec<Duration>,
    /// Fractional jitter ratio (`0.20` = ±20%).
    pub jitter_ratio: f64,
}

impl Default for ReconnectBackoffConfig {
    fn default() -> Self {
        Self {
            steps: RECONNECT_BACKOFF_SECS
                .iter()
                .map(|&s| Duration::from_secs(s))
                .collect(),
            jitter_ratio: 0.20,
        }
    }
}

impl ReconnectBackoffConfig {
    /// Computes the next backoff delay for zero-based `attempt` with `±jitter_ratio` randomization.
    pub fn delay_for_attempt(&self, attempt: u32, rng: &mut impl Rng) -> Duration {
        let base = self
            .steps
            .get(attempt as usize)
            .or_else(|| self.steps.last())
            .copied()
            .unwrap_or(Duration::from_secs(1));
        if self.jitter_ratio <= 0.0 {
            return base;
        }
        let ratio = self.jitter_ratio.clamp(0.0, 0.9);
        let factor = rng.gen_range((1.0 - ratio)..=(1.0 + ratio));
        Duration::from_secs_f64((base.as_secs_f64() * factor).max(0.001))
    }
}

/// Configuration options passed when constructing [`ClientCore`].
#[derive(Clone, Default)]
pub struct ClientCoreOptions {
    pub config_dir: Option<PathBuf>,
    pub bootstrap_hint_dir: Option<PathBuf>,
    pub state_callback: Option<StateCallback>,
    pub log_callback: Option<LogCallback>,
    pub quic_timeout: Option<Duration>,
    pub tcp_timeout: Option<Duration>,
    pub ping_interval: Option<Duration>,
    pub heartbeat_timeout: Option<Duration>,
    pub target_dial_timeout: Option<Duration>,
    pub probe_timeout: Option<Duration>,
    pub health_report_throttle: Option<Duration>,
    pub reconnect_backoff: Option<ReconnectBackoffConfig>,
    pub graceful_close_timeout: Option<Duration>,
    pub control_request_timeout: Option<Duration>,
}

/// Result returned by [`ClientCore::sync_mappings`].
#[derive(Debug, Clone)]
pub struct SyncMappingsOutcome {
    pub added: usize,
    pub updated: usize,
    pub removed: usize,
    pub result: SyncMappingsResult,
    pub approval_id: Option<String>,
    pub error_code: Option<ErrorCode>,
    pub error_msg: Option<String>,
    pub snapshot: ClientStateSnapshot,
}

/// Result returned by [`ClientCore::renew`].
#[derive(Debug, Clone)]
pub struct RenewOutcome {
    pub result: RenewSessionResult,
    pub approval_id: Option<String>,
    pub new_expires_at_ms: Option<u64>,
    pub error_code: Option<ErrorCode>,
    pub error_msg: Option<String>,
    pub message: String,
    pub snapshot: ClientStateSnapshot,
}

/// Computes `(added, updated, removed)` counts between two mapping rule lists keyed by `local_rule_id`.
pub fn diff_mapping_rules(
    previous: &[MappingRuleInput],
    next: &[MappingRuleInput],
) -> (usize, usize, usize) {
    let prev_map: HashMap<&str, &MappingRuleInput> = previous
        .iter()
        .map(|m| (m.local_rule_id.as_str(), m))
        .collect();
    let next_map: HashMap<&str, &MappingRuleInput> = next
        .iter()
        .map(|m| (m.local_rule_id.as_str(), m))
        .collect();

    let mut added = 0usize;
    let mut updated = 0usize;
    let mut removed = 0usize;

    for (id, rule) in &next_map {
        match prev_map.get(id) {
            None => added += 1,
            Some(old) if *old != *rule => updated += 1,
            Some(_) => {}
        }
    }
    for id in prev_map.keys() {
        if !next_map.contains_key(id) {
            removed += 1;
        }
    }
    (added, updated, removed)
}

/// Validates a slice of [`MappingRuleInput`] entries including duplicate `local_rule_id` checks.
pub fn validate_mapping_list(mappings: &[MappingRuleInput]) -> Result<(), ClientError> {
    let mut seen = HashSet::with_capacity(mappings.len());
    for rule in mappings {
        validate_mapping_rule_input(rule)?;
        if !seen.insert(rule.local_rule_id.as_str()) {
            return Err(ClientError::InvalidArgument(format!(
                "duplicate local_rule_id '{}'",
                rule.local_rule_id
            )));
        }
    }
    Ok(())
}

/// Monotonic server clock anchor immune to local wall-clock tampering.
#[derive(Debug, Clone, Copy)]
struct ServerClockAnchor {
    server_ms: u64,
    captured_at: Instant,
}

impl ServerClockAnchor {
    fn new(server_ms: u64) -> Self {
        Self {
            server_ms,
            captured_at: Instant::now(),
        }
    }

    fn estimated_server_now_ms(&self) -> u64 {
        self.server_ms
            .saturating_add(self.captured_at.elapsed().as_millis() as u64)
    }

    fn clock_offset_ms(&self) -> i64 {
        (self.estimated_server_now_ms() as i128 - unix_now_ms() as i128) as i64
    }
}

#[derive(Debug, Clone)]
struct ProbeCacheEntry {
    protocol: MappingProtocol,
    target_ip: String,
    target_port: u16,
    reachable: bool,
    rtt_ms: Option<u64>,
    error_msg: Option<String>,
}

/// Shared pure-Rust PortGate client runtime reusable by Linux CLI, C-ABI FFI, and Windows UI.
#[derive(Clone)]
pub struct ClientCore {
    cmd_tx: mpsc::Sender<CoreCommand>,
    state_rx: watch::Receiver<ClientStateSnapshot>,
    logs: Arc<RingLogBuffer>,
    config_dir: PathBuf,
    instance_id: String,
    probe_timeout: Duration,
    clock_offset_ms: Arc<RwLock<Option<i64>>>,
    config_summary: Arc<RwLock<serde_json::Value>>,
    draft_mappings: Arc<RwLock<Vec<MappingRuleInput>>>,
}

impl ClientCore {
    /// Creates a new [`ClientCore`] attached to the current Tokio runtime.
    pub fn new(options: ClientCoreOptions) -> Result<Self, ClientError> {
        let handle = tokio::runtime::Handle::try_current().map_err(|_| {
            ClientError::InvalidArgument(
                "ClientCore::new must be called inside an active Tokio runtime (use with_handle otherwise)"
                    .to_owned(),
            )
        })?;
        Self::with_handle(handle, options)
    }

    /// Creates a new [`ClientCore`] spawning its actor on the provided Tokio [`tokio::runtime::Handle`].
    pub fn with_handle(
        handle: tokio::runtime::Handle,
        options: ClientCoreOptions,
    ) -> Result<Self, ClientError> {
        let (store, load_outcome) =
            ConfigStore::load_or_init(options.config_dir, options.bootstrap_hint_dir)?;

        let config_dir = store.config_dir().to_path_buf();
        let instance_id = store.instance_id().to_owned();
        let logs = Arc::new(RingLogBuffer::new(
            DEFAULT_LOG_BUFFER_CAPACITY,
            Some(store.logs_dir()),
            options.log_callback,
        ));

        if let Some(cfg) = store.bootstrap() {
            logs.register_secret(&cfg.identity_secret);
        }

        for warning in store.load_warnings() {
            logs.warn("config", warning);
        }

        match &load_outcome {
            BootstrapLoadOutcome::ImportedFromHint { source, updated } => {
                logs.info(
                    "config",
                    format!(
                        "{} bootstrap configuration from '{}'",
                        if *updated { "updated" } else { "imported" },
                        source.display()
                    ),
                );
            }
            BootstrapLoadOutcome::LoadedExisting => {
                logs.info("config", "loaded existing bootstrap configuration");
            }
            BootstrapLoadOutcome::NotConfigured => {
                logs.info(
                    "config",
                    "no bootstrap configuration found yet; waiting for import",
                );
            }
        }

        let initial_snapshot = build_initial_snapshot(&store);
        let config_summary = Arc::new(RwLock::new(store.redacted_summary()));
        let draft_mappings = Arc::new(RwLock::new(store.draft_mappings().to_vec()));
        let clock_offset_ms = Arc::new(RwLock::new(None));

        let (state_tx, state_rx) = watch::channel(initial_snapshot.clone());
        let (cmd_tx, cmd_rx) = mpsc::channel(64);

        let probe_timeout = options.probe_timeout.unwrap_or(DEFAULT_PROBE_TIMEOUT);
        let timing = ActorTiming {
            quic_timeout: options.quic_timeout.unwrap_or(QUIC_FALLBACK_TIMEOUT),
            tcp_timeout: options.tcp_timeout.unwrap_or(DEFAULT_TCP_CONNECT_TIMEOUT),
            ping_interval: options.ping_interval.unwrap_or(DEFAULT_PING_INTERVAL),
            heartbeat_timeout: options
                .heartbeat_timeout
                .unwrap_or(DEFAULT_HEARTBEAT_TIMEOUT),
            target_dial_timeout: options
                .target_dial_timeout
                .unwrap_or(DEFAULT_TARGET_DIAL_TIMEOUT),
            health_report_throttle: options
                .health_report_throttle
                .unwrap_or(DEFAULT_HEALTH_REPORT_THROTTLE),
            reconnect_backoff: options.reconnect_backoff.unwrap_or_default(),
            graceful_close_timeout: options
                .graceful_close_timeout
                .unwrap_or(DEFAULT_GRACEFUL_CLOSE_TIMEOUT),
            control_request_timeout: options
                .control_request_timeout
                .unwrap_or(DEFAULT_CONTROL_REQUEST_TIMEOUT),
        };

        let actor = ClientActor::new(
            store,
            initial_snapshot,
            state_tx,
            options.state_callback,
            Arc::clone(&logs),
            Arc::clone(&clock_offset_ms),
            Arc::clone(&config_summary),
            Arc::clone(&draft_mappings),
            timing,
        );

        handle.spawn(actor.run(cmd_rx));

        Ok(Self {
            cmd_tx,
            state_rx,
            logs,
            config_dir,
            instance_id,
            probe_timeout,
            clock_offset_ms,
            config_summary,
            draft_mappings,
        })
    }

    /// Manually imports a `portgate-bootstrap.json` file (gracefully disconnecting any active session first).
    pub async fn import_bootstrap(
        &self,
        file_path: impl AsRef<Path>,
    ) -> Result<BootstrapConfig, ClientError> {
        let path = file_path.as_ref().to_path_buf();
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(CoreCommand::ImportBootstrap {
                file_path: path,
                reply: reply_tx,
            })
            .await
            .map_err(|_| ClientError::Shutdown)?;
        reply_rx.await.map_err(|_| ClientError::Shutdown)?
    }

    /// Starts connecting to the tunnel server and declares initial session parameters & mappings.
    ///
    /// Validates arguments and persists mapping drafts immediately, then drives the connection
    /// and automatic reconnect state machine asynchronously in the background actor.
    pub async fn connect(
        &self,
        session_remark: Option<String>,
        duration_sec: u64,
        mappings: Vec<MappingRuleInput>,
    ) -> Result<(), ClientError> {
        if duration_sec == 0 {
            return Err(ClientError::InvalidArgument(
                "duration_sec must be greater than 0".to_owned(),
            ));
        }
        if let Some(ref remark) = session_remark {
            validate_session_remark(remark)?;
        }
        validate_mapping_list(&mappings)?;

        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(CoreCommand::Connect {
                session_remark,
                duration_sec,
                mappings,
                reply: reply_tx,
            })
            .await
            .map_err(|_| ClientError::Shutdown)?;
        reply_rx.await.map_err(|_| ClientError::Shutdown)?
    }

    /// Performs zero-downtime incremental mapping synchronization over the active control channel.
    pub async fn sync_mappings(
        &self,
        session_remark: Option<String>,
        mappings: Vec<MappingRuleInput>,
    ) -> Result<SyncMappingsOutcome, ClientError> {
        if let Some(ref remark) = session_remark {
            validate_session_remark(remark)?;
        }
        validate_mapping_list(&mappings)?;

        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(CoreCommand::SyncMappings {
                session_remark,
                mappings,
                reply: reply_tx,
            })
            .await
            .map_err(|_| ClientError::Shutdown)?;
        reply_rx.await.map_err(|_| ClientError::Shutdown)?
    }

    /// Requests unified session renewal over the active control channel.
    pub async fn renew(
        &self,
        extend_duration_sec: u64,
        reason: Option<String>,
    ) -> Result<RenewOutcome, ClientError> {
        if extend_duration_sec == 0 {
            return Err(ClientError::InvalidArgument(
                "extend_duration_sec must be greater than 0".to_owned(),
            ));
        }
        if let Some(ref r) = reason {
            validate_remark(r)?;
        }

        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(CoreCommand::Renew {
                extend_duration_sec,
                reason,
                reply: reply_tx,
            })
            .await
            .map_err(|_| ClientError::Shutdown)?;
        reply_rx.await.map_err(|_| ClientError::Shutdown)?
    }

    /// Concurrently probes LAN targets independently of tunnel connectivity and writes the
    /// results back into matching mappings in [`ClientStateSnapshot`].
    pub async fn probe_targets(
        &self,
        targets: Option<Vec<IpcProbeTarget>>,
    ) -> Result<Vec<IpcProbeResult>, ClientError> {
        let resolved_targets = match targets {
            Some(list) => list,
            None => {
                let snap = self.get_snapshot();
                if !snap.mappings.is_empty() {
                    snap.mappings
                        .into_iter()
                        .map(|m| IpcProbeTarget {
                            local_rule_id: m.local_rule_id,
                            protocol: m.protocol,
                            target_ip: m.target_ip,
                            target_port: m.target_port,
                        })
                        .collect()
                } else {
                    self.saved_mappings()
                        .into_iter()
                        .map(|m| IpcProbeTarget {
                            local_rule_id: m.local_rule_id,
                            protocol: m.protocol,
                            target_ip: m.target_ip,
                            target_port: m.target_port,
                        })
                        .collect()
                }
            }
        };

        let results = probe_targets_concurrent(resolved_targets, self.probe_timeout).await;
        let _ = self
            .cmd_tx
            .send(CoreCommand::ApplyProbeResults {
                results: results.clone(),
            })
            .await;
        Ok(results)
    }

    /// Gracefully disconnects the active tunnel session (sending `GracefulCloseReq` and awaiting
    /// `GracefulCloseAck` up to 3 seconds) and stops automatic reconnection.
    pub async fn disconnect(&self) -> Result<u32, ClientError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(CoreCommand::Disconnect { reply: reply_tx })
            .await
            .map_err(|_| ClientError::Shutdown)?;
        reply_rx.await.map_err(|_| ClientError::Shutdown)?
    }

    /// Gracefully disconnects and terminates the internal background actor task.
    pub async fn shutdown(&self) -> Result<(), ClientError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        if self
            .cmd_tx
            .send(CoreCommand::Shutdown { reply: reply_tx })
            .await
            .is_err()
        {
            return Ok(());
        }
        let _ = reply_rx.await;
        Ok(())
    }

    /// Returns a point-in-time clone of the latest authoritative [`ClientStateSnapshot`].
    pub fn get_snapshot(&self) -> ClientStateSnapshot {
        self.state_rx.borrow().clone()
    }

    /// Subscribes to asynchronous [`ClientStateSnapshot`] updates via `tokio::sync::watch`.
    pub fn subscribe_state(&self) -> watch::Receiver<ClientStateSnapshot> {
        self.state_rx.clone()
    }

    /// Waits until `predicate(&snapshot)` evaluates to `true` or `timeout` elapses.
    pub async fn wait_until<F>(
        &self,
        predicate: F,
        timeout: Duration,
    ) -> Result<ClientStateSnapshot, ClientError>
    where
        F: Fn(&ClientStateSnapshot) -> bool,
    {
        let mut rx = self.subscribe_state();
        let current = rx.borrow().clone();
        if predicate(&current) {
            return Ok(current);
        }
        let wait_fut = async move {
            while rx.changed().await.is_ok() {
                let snap = rx.borrow().clone();
                if predicate(&snap) {
                    return Ok(snap);
                }
            }
            Err(ClientError::Shutdown)
        };
        tokio::time::timeout(timeout, wait_fut)
            .await
            .map_err(|_| ClientError::Timeout("timed out waiting for client state condition".to_owned()))?
    }

    /// Exports the sanitized ring log buffer and redacted diagnostic summary to a ZIP archive.
    pub fn export_logs(
        &self,
        output_path: impl AsRef<Path>,
    ) -> Result<IpcExportLogsData, ClientError> {
        let snapshot = self.get_snapshot();
        let summary = self.config_summary.read().clone();
        self.logs
            .export_logs_zip(output_path, &snapshot, &summary)
    }

    /// Returns the resolved user configuration directory.
    pub fn config_dir(&self) -> &Path {
        &self.config_dir
    }

    /// Returns the persistent unique device `instance_id`.
    pub fn instance_id(&self) -> &str {
        &self.instance_id
    }

    /// Returns the latest estimated `(server_now_ms - local_unix_now_ms)` clock offset, if calibrated.
    pub fn clock_offset_ms(&self) -> Option<i64> {
        *self.clock_offset_ms.read()
    }

    /// Returns the locally persisted draft mappings.
    pub fn saved_mappings(&self) -> Vec<MappingRuleInput> {
        self.draft_mappings.read().clone()
    }

    /// Returns a snapshot of recent sanitized [`LogEvent`] records.
    pub fn recent_logs(&self) -> Vec<LogEvent> {
        self.logs.snapshot()
    }
}

enum CoreCommand {
    ImportBootstrap {
        file_path: PathBuf,
        reply: oneshot::Sender<Result<BootstrapConfig, ClientError>>,
    },
    Connect {
        session_remark: Option<String>,
        duration_sec: u64,
        mappings: Vec<MappingRuleInput>,
        reply: oneshot::Sender<Result<(), ClientError>>,
    },
    SyncMappings {
        session_remark: Option<String>,
        mappings: Vec<MappingRuleInput>,
        reply: oneshot::Sender<Result<SyncMappingsOutcome, ClientError>>,
    },
    Renew {
        extend_duration_sec: u64,
        reason: Option<String>,
        reply: oneshot::Sender<Result<RenewOutcome, ClientError>>,
    },
    ApplyProbeResults {
        results: Vec<IpcProbeResult>,
    },
    Disconnect {
        reply: oneshot::Sender<Result<u32, ClientError>>,
    },
    Shutdown {
        reply: oneshot::Sender<()>,
    },
}

struct ActorTiming {
    quic_timeout: Duration,
    tcp_timeout: Duration,
    ping_interval: Duration,
    heartbeat_timeout: Duration,
    target_dial_timeout: Duration,
    health_report_throttle: Duration,
    reconnect_backoff: ReconnectBackoffConfig,
    graceful_close_timeout: Duration,
    control_request_timeout: Duration,
}

#[derive(Debug, Clone)]
struct DesiredSession {
    session_remark: Option<String>,
    duration_sec: u64,
    mappings: Vec<MappingRuleInput>,
}

enum PendingControlOp {
    InitialSync,
    UserSync {
        added: usize,
        updated: usize,
        removed: usize,
        reply: oneshot::Sender<Result<SyncMappingsOutcome, ClientError>>,
    },
    UserRenew {
        reply: oneshot::Sender<Result<RenewOutcome, ClientError>>,
    },
}

struct PendingRequestEntry {
    op: PendingControlOp,
    deadline: Instant,
}

struct ActiveConnection {
    session: TunnelSession,
    control_tx: ControlSender,
    control_rx: ControlReceiver,
    session_cancel: CancellationToken,
    next_req_id: u32,
    pending_requests: HashMap<u32, PendingRequestEntry>,
    pending_pings: HashMap<u32, Instant>,
    last_rx_at: Instant,
    next_ping_at: Instant,
}

impl ActiveConnection {
    fn alloc_req_id(&mut self) -> u32 {
        let id = self.next_req_id;
        self.next_req_id = self.next_req_id.wrapping_add(1);
        if self.next_req_id == 0 {
            self.next_req_id = 1;
        }
        id
    }
}

struct DialSuccess {
    session: TunnelSession,
    transport: TransportKind,
    control: ControlChannel,
    hello: HelloResp,
}

enum DialOutcome {
    Connected(Box<DialSuccess>),
    StopReconnect {
        code: ErrorCode,
        message: String,
    },
    Retryable {
        code: Option<ErrorCode>,
        message: String,
    },
    Cancelled,
}

struct InFlightDial {
    cancel: CancellationToken,
    rx: oneshot::Receiver<DialOutcome>,
    handle: JoinHandle<()>,
}

struct ClientActor {
    store: ConfigStore,
    snapshot: ClientStateSnapshot,
    state_tx: watch::Sender<ClientStateSnapshot>,
    state_callback: Option<StateCallback>,
    logs: Arc<RingLogBuffer>,
    clock_offset_shared: Arc<RwLock<Option<i64>>>,
    config_summary_shared: Arc<RwLock<serde_json::Value>>,
    draft_mappings_shared: Arc<RwLock<Vec<MappingRuleInput>>>,
    timing: ActorTiming,
    forwarder: Arc<DataForwarder>,

    desired: Option<DesiredSession>,
    last_server_snapshot: Option<StateSnapshot>,
    clock_anchor: Option<ServerClockAnchor>,
    probe_cache: HashMap<String, ProbeCacheEntry>,

    active: Option<ActiveConnection>,
    dialing: Option<InFlightDial>,
    reconnect_attempt: u32,
    reconnect_at: Option<Instant>,
}

impl ClientActor {
    #[allow(clippy::too_many_arguments)]
    fn new(
        store: ConfigStore,
        initial_snapshot: ClientStateSnapshot,
        state_tx: watch::Sender<ClientStateSnapshot>,
        state_callback: Option<StateCallback>,
        logs: Arc<RingLogBuffer>,
        clock_offset_shared: Arc<RwLock<Option<i64>>>,
        config_summary_shared: Arc<RwLock<serde_json::Value>>,
        draft_mappings_shared: Arc<RwLock<Vec<MappingRuleInput>>>,
        timing: ActorTiming,
    ) -> Self {
        let forwarder = Arc::new(DataForwarder::new(timing.health_report_throttle));
        Self {
            store,
            snapshot: initial_snapshot,
            state_tx,
            state_callback,
            logs,
            clock_offset_shared,
            config_summary_shared,
            draft_mappings_shared,
            timing,
            forwarder,
            desired: None,
            last_server_snapshot: None,
            clock_anchor: None,
            probe_cache: HashMap::new(),
            active: None,
            dialing: None,
            reconnect_attempt: 0,
            reconnect_at: None,
        }
    }

    async fn run(mut self, mut cmd_rx: mpsc::Receiver<CoreCommand>) {
        let mut second_tick = tokio::time::interval(Duration::from_secs(1));
        second_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            let reconnect_sleep = async {
                match self.reconnect_at {
                    Some(deadline) => tokio::time::sleep_until(deadline.into()).await,
                    None => std::future::pending::<()>().await,
                }
            };

            let next_ping_at = self.active.as_ref().map(|c| c.next_ping_at);
            let ping_sleep = async {
                match next_ping_at {
                    Some(deadline) => tokio::time::sleep_until(deadline.into()).await,
                    None => std::future::pending::<()>().await,
                }
            };

            let dial_fut = async {
                match self.dialing.as_mut() {
                    Some(dial) => match (&mut dial.rx).await {
                        Ok(outcome) => outcome,
                        Err(_) => DialOutcome::Cancelled,
                    },
                    None => std::future::pending::<DialOutcome>().await,
                }
            };

            let recv_frame_fut = async {
                match self.active.as_mut() {
                    Some(conn) => Some(conn.control_rx.recv_frame().await),
                    None => std::future::pending().await,
                }
            };

            tokio::select! {
                biased;

                maybe_cmd = cmd_rx.recv() => {
                    let Some(cmd) = maybe_cmd else {
                        self.graceful_disconnect_inner("core_dropped").await;
                        break;
                    };
                    if self.handle_command(cmd).await {
                        break;
                    }
                }

                outcome = dial_fut => {
                    self.dialing = None;
                    self.handle_dial_outcome(outcome).await;
                }

                Some(frame_res) = recv_frame_fut => {
                    self.handle_inbound_control(frame_res).await;
                }

                _ = ping_sleep => {
                    self.send_heartbeat_ping().await;
                }

                _ = reconnect_sleep => {
                    self.reconnect_at = None;
                    self.start_dial_if_desired();
                }

                _ = second_tick.tick() => {
                    self.on_second_tick().await;
                }
            }
        }
    }

    /// Returns `true` when the actor loop should terminate (on `Shutdown`).
    async fn handle_command(&mut self, cmd: CoreCommand) -> bool {
        match cmd {
            CoreCommand::ImportBootstrap { file_path, reply } => {
                // Validate first before disconnecting any active session.
                if let Err(err) = ConfigStore::validate_bootstrap_file(&file_path) {
                    let _ = reply.send(Err(err));
                    return false;
                }
                self.graceful_disconnect_inner("import_bootstrap").await;
                match self.store.import_bootstrap(&file_path) {
                    Ok(cfg) => {
                        self.logs.register_secret(&cfg.identity_secret);
                        self.logs.info(
                            "config",
                            format!(
                                "imported bootstrap for identity '{}' ({})",
                                cfg.identity_name, cfg.identity_id
                            ),
                        );
                        *self.config_summary_shared.write() = self.store.redacted_summary();
                        self.desired = None;
                        self.last_server_snapshot = None;
                        self.clock_anchor = None;
                        *self.clock_offset_shared.write() = None;
                        self.snapshot = build_initial_snapshot(&self.store);
                        self.apply_probe_cache_to_snapshot();
                        self.publish_snapshot();
                        let _ = reply.send(Ok(cfg));
                    }
                    Err(err) => {
                        let _ = reply.send(Err(err));
                    }
                }
                false
            }
            CoreCommand::Connect {
                session_remark,
                duration_sec,
                mappings,
                reply,
            } => {
                if self.store.bootstrap().is_none() {
                    let _ = reply.send(Err(ClientError::BootstrapNotLoaded));
                    return false;
                }
                if let Err(err) = self.store.save_mappings(&mappings) {
                    self.logs
                        .warn("config", format!("failed to persist mapping draft: {err}"));
                } else {
                    *self.draft_mappings_shared.write() = mappings.clone();
                    *self.config_summary_shared.write() = self.store.redacted_summary();
                }

                // Cleanly close any previous active session before establishing a new one.
                if self.active.is_some() || self.dialing.is_some() || self.reconnect_at.is_some() {
                    self.graceful_disconnect_inner("reconnect_requested").await;
                }

                self.desired = Some(DesiredSession {
                    session_remark: session_remark.clone(),
                    duration_sec,
                    mappings: mappings.clone(),
                });
                self.last_server_snapshot = None;
                self.reconnect_attempt = 0;
                self.reconnect_at = None;

                self.snapshot.session = ClientSessionSnapshot {
                    session_remark: session_remark.unwrap_or_default(),
                    ..Default::default()
                };
                self.snapshot.mappings = mappings_to_local_snapshots(&mappings, &self.probe_cache);
                self.snapshot.connection = ClientConnectionSnapshot {
                    phase: ConnectionPhase::Connecting,
                    transport: TransportKind::None,
                    ..Default::default()
                };
                self.publish_snapshot();

                self.start_dial_if_desired();
                let _ = reply.send(Ok(()));
                false
            }
            CoreCommand::SyncMappings {
                session_remark,
                mappings,
                reply,
            } => {
                let prev_mappings = self
                    .desired
                    .as_ref()
                    .map(|d| d.mappings.clone())
                    .unwrap_or_else(|| self.store.draft_mappings().to_vec());
                let (added, updated, removed) = diff_mapping_rules(&prev_mappings, &mappings);

                if let Err(err) = self.store.save_mappings(&mappings) {
                    self.logs
                        .warn("config", format!("failed to persist mapping draft: {err}"));
                } else {
                    *self.draft_mappings_shared.write() = mappings.clone();
                    *self.config_summary_shared.write() = self.store.redacted_summary();
                }

                if let Some(ref mut desired) = self.desired {
                    if session_remark.is_some() {
                        desired.session_remark = session_remark.clone();
                    }
                    desired.mappings = mappings.clone();
                }

                let Some(conn) = self.active.as_mut() else {
                    let _ = reply.send(Err(ClientError::NotConnected));
                    return false;
                };

                let req_id = conn.alloc_req_id();
                let req = SyncMappingsReq {
                    session_remark: session_remark.clone(),
                    requested_duration_sec: None,
                    mappings,
                };
                let frame = ControlFrame::new(req_id, ControlMessage::SyncMappingsReq(req));
                if let Err(err) = conn.control_tx.send_frame(frame).await {
                    let _ = reply.send(Err(ClientError::ConnectionLost(err.to_string())));
                    self.handle_connection_dropped(err.to_string()).await;
                    return false;
                }

                if let Some(remark) = session_remark {
                    self.snapshot.session.session_remark = remark;
                }

                conn.pending_requests.insert(
                    req_id,
                    PendingRequestEntry {
                        op: PendingControlOp::UserSync {
                            added,
                            updated,
                            removed,
                            reply,
                        },
                        deadline: Instant::now() + self.timing.control_request_timeout,
                    },
                );
                false
            }
            CoreCommand::Renew {
                extend_duration_sec,
                reason,
                reply,
            } => {
                let Some(conn) = self.active.as_mut() else {
                    let _ = reply.send(Err(ClientError::NotConnected));
                    return false;
                };

                let req_id = conn.alloc_req_id();
                let req = RenewSessionReq {
                    extend_duration_sec,
                    reason,
                };
                let frame = ControlFrame::new(req_id, ControlMessage::RenewSessionReq(req));
                if let Err(err) = conn.control_tx.send_frame(frame).await {
                    let _ = reply.send(Err(ClientError::ConnectionLost(err.to_string())));
                    self.handle_connection_dropped(err.to_string()).await;
                    return false;
                }

                conn.pending_requests.insert(
                    req_id,
                    PendingRequestEntry {
                        op: PendingControlOp::UserRenew { reply },
                        deadline: Instant::now() + self.timing.control_request_timeout,
                    },
                );
                false
            }
            CoreCommand::ApplyProbeResults { results } => {
                for res in results {
                    self.probe_cache.insert(
                        res.local_rule_id.clone(),
                        ProbeCacheEntry {
                            protocol: res.protocol,
                            target_ip: res.target_ip,
                            target_port: res.target_port,
                            reachable: res.reachable,
                            rtt_ms: res.rtt_ms,
                            error_msg: res.error_msg,
                        },
                    );
                }
                self.apply_probe_cache_to_snapshot();
                self.publish_snapshot();
                false
            }
            CoreCommand::Disconnect { reply } => {
                let released = self.graceful_disconnect_inner("client_closed").await;
                self.desired = None;
                let _ = reply.send(Ok(released));
                false
            }
            CoreCommand::Shutdown { reply } => {
                self.graceful_disconnect_inner("client_shutdown").await;
                self.desired = None;
                let _ = reply.send(());
                true
            }
        }
    }

    fn start_dial_if_desired(&mut self) {
        let Some(cfg) = self.store.bootstrap().cloned() else {
            return;
        };
        let Some(desired) = self.desired.clone() else {
            return;
        };

        // Never reconnect if authoritative clock says the session already expired.
        if self.is_session_expired_by_server_clock() {
            self.enter_expired_terminated("会话已到达统一到期时间");
            return;
        }

        self.cancel_in_flight_dial();
        self.snapshot.connection.phase = if self.reconnect_attempt == 0 {
            ConnectionPhase::Connecting
        } else {
            ConnectionPhase::Reconnecting
        };
        self.snapshot.connection.reconnect_in_sec = None;
        self.publish_snapshot();

        let mut connect_opts = ConnectOptions::from_bootstrap(&cfg);
        connect_opts.quic_timeout = self.timing.quic_timeout;
        connect_opts.tcp_timeout = self.timing.tcp_timeout;

        let instance_id = self.store.instance_id().to_owned();
        let req_timeout = self.timing.control_request_timeout;
        let cancel = CancellationToken::new();
        let dial_cancel = cancel.clone();
        let logs = Arc::clone(&self.logs);
        let (tx, rx) = oneshot::channel();

        logs.info(
            "engine",
            format!(
                "connecting to {} (quic={}, attempt={})",
                cfg.server_addr(),
                cfg.enable_quic,
                self.reconnect_attempt + 1
            ),
        );

        let handle = tokio::spawn(async move {
            let outcome = perform_dial_and_hello(
                &cfg,
                &connect_opts,
                &instance_id,
                desired.session_remark.clone(),
                req_timeout,
                &dial_cancel,
            )
            .await;
            let _ = tx.send(outcome);
        });

        self.dialing = Some(InFlightDial { cancel, rx, handle });
    }

    async fn handle_dial_outcome(&mut self, outcome: DialOutcome) {
        match outcome {
            DialOutcome::Cancelled => {}
            DialOutcome::StopReconnect { code, message } => {
                self.logs.error(
                    "engine",
                    format!("server rejected handshake permanently ({code}): {message}"),
                );
                self.desired = None;
                self.reconnect_at = None;
                self.snapshot.connection.phase = ConnectionPhase::Terminated;
                self.snapshot.connection.transport = TransportKind::None;
                self.snapshot.connection.reconnect_in_sec = None;
                self.snapshot.connection.last_error_code = Some(code);
                self.snapshot.connection.last_error_msg = Some(message.clone());
                self.snapshot.session.expiring_soon = false;
                self.snapshot.session.terminate_reason = map_error_to_terminate_reason(code);
                self.snapshot.session.terminate_msg = Some(message);
                if let Some(reason) = self.snapshot.session.terminate_reason {
                    self.snapshot.session.status = Some(status_for_terminate_reason(reason));
                }
                self.publish_snapshot();
            }
            DialOutcome::Retryable { code, message } => {
                self.logs
                    .warn("engine", format!("connect attempt failed: {message}"));
                self.snapshot.connection.last_error_code = code;
                self.snapshot.connection.last_error_msg = Some(message);
                self.schedule_reconnect();
            }
            DialOutcome::Connected(ok) => {
                let DialSuccess {
                    session,
                    transport,
                    control,
                    hello,
                } = *ok;

                self.reconnect_attempt = 0;
                self.reconnect_at = None;
                self.update_server_clock(hello.server_now_ms);

                self.snapshot.identity.approval_mode = hello.approval_mode;
                self.snapshot.identity.quota = hello.quota.clone();
                self.snapshot.connection.phase = ConnectionPhase::Connected;
                self.snapshot.connection.transport = transport;
                self.snapshot.connection.reconnect_in_sec = None;
                self.snapshot.connection.last_error_code = None;
                self.snapshot.connection.last_error_msg = None;
                self.snapshot.session.session_id = hello.session_id.clone();
                self.snapshot.session.terminate_reason = None;
                self.snapshot.session.terminate_msg = None;

                let (control_tx, control_rx) = control.split();
                let session_cancel = CancellationToken::new();

                self.forwarder.spawn_session_loops(
                    session.clone(),
                    control_tx.clone(),
                    self.timing.target_dial_timeout,
                    Arc::clone(&self.logs),
                    session_cancel.clone(),
                );

                let now = Instant::now();
                let mut active = ActiveConnection {
                    session,
                    control_tx,
                    control_rx,
                    session_cancel: session_cancel.clone(),
                    next_req_id: 2, // 1 was used by HelloReq
                    pending_requests: HashMap::new(),
                    pending_pings: HashMap::new(),
                    last_rx_at: now,
                    next_ping_at: now + self.timing.ping_interval,
                };

                let mut need_sync = true;
                let mut sync_duration = self.desired.as_ref().map(|d| d.duration_sec);

                if hello.resumed {
                    self.logs.info(
                        "engine",
                        format!(
                            "resumed existing session '{}' over {}",
                            hello.session_id.as_deref().unwrap_or("-"),
                            transport
                        ),
                    );
                    sync_duration = None;
                    if let Some(ref server_snap) = hello.snapshot {
                        self.apply_authoritative_snapshot(server_snap.clone(), &session_cancel);
                        if let Some(ref desired) = self.desired {
                            if !resumed_snapshot_differs(&desired.mappings, server_snap) {
                                need_sync = false;
                            }
                        } else {
                            need_sync = false;
                        }
                    }
                } else {
                    self.logs.info(
                        "engine",
                        format!(
                            "connected session '{}' over {}",
                            hello.session_id.as_deref().unwrap_or("-"),
                            transport
                        ),
                    );
                    if let Some(ref server_snap) = hello.snapshot {
                        self.apply_authoritative_snapshot(server_snap.clone(), &session_cancel);
                    }
                }

                if need_sync {
                    if let Some(ref desired) = self.desired {
                        let req_id = active.alloc_req_id();
                        let req = SyncMappingsReq {
                            session_remark: desired.session_remark.clone(),
                            requested_duration_sec: sync_duration,
                            mappings: desired.mappings.clone(),
                        };
                        let frame =
                            ControlFrame::new(req_id, ControlMessage::SyncMappingsReq(req));
                        if let Err(err) = active.control_tx.send_frame(frame).await {
                            self.logs.warn(
                                "engine",
                                format!("failed to send initial SyncMappingsReq: {err}"),
                            );
                            self.active = Some(active);
                            self.handle_connection_dropped(err.to_string()).await;
                            return;
                        }
                        active.pending_requests.insert(
                            req_id,
                            PendingRequestEntry {
                                op: PendingControlOp::InitialSync,
                                deadline: Instant::now() + self.timing.control_request_timeout,
                            },
                        );
                    }
                }

                self.active = Some(active);
                self.publish_snapshot();
            }
        }
    }

    async fn handle_inbound_control(
        &mut self,
        res: Result<Option<ControlFrame>, portgate_transport::TransportError>,
    ) {
        let frame = match res {
            Ok(Some(frame)) => frame,
            Ok(None) => {
                self.handle_connection_dropped("control stream closed by peer".to_owned())
                    .await;
                return;
            }
            Err(err) => {
                self.handle_connection_dropped(err.to_string()).await;
                return;
            }
        };

        if let Some(conn) = self.active.as_mut() {
            conn.last_rx_at = Instant::now();
        }

        match frame.message {
            ControlMessage::StateSnapshotPush(snap) => {
                if let Some(cancel) = self.active.as_ref().map(|c| c.session_cancel.clone()) {
                    self.apply_authoritative_snapshot(snap, &cancel);
                    self.publish_snapshot();
                }
            }
            ControlMessage::Pong(pong) => {
                let rtt_ms = self
                    .active
                    .as_mut()
                    .and_then(|conn| conn.pending_pings.remove(&frame.request_id))
                    .map(|sent_at| sent_at.elapsed().as_millis() as u64)
                    .unwrap_or_else(|| unix_now_ms().saturating_sub(pong.echo_client_ts_ms));

                let adjusted_server_ms = pong.server_now_ms.saturating_add(rtt_ms / 2);
                self.update_server_clock(adjusted_server_ms);
                self.snapshot.connection.rtt_ms = Some(rtt_ms);
                self.refresh_countdown_fields();
                self.publish_snapshot();
            }
            ControlMessage::SyncMappingsResp(resp) => {
                self.handle_sync_mappings_resp(frame.request_id, resp).await;
            }
            ControlMessage::RenewSessionResp(resp) => {
                self.handle_renew_session_resp(frame.request_id, resp);
            }
            ControlMessage::SessionTerminatePush(push) => {
                self.handle_session_terminate_push(push).await;
            }
            ControlMessage::ProtocolError(perr) => {
                self.logs.error(
                    "engine",
                    format!("server protocol error ({}): {}", perr.error_code, perr.message),
                );
                let pending = self
                    .active
                    .as_mut()
                    .and_then(|conn| conn.pending_requests.remove(&frame.request_id));
                if let Some(entry) = pending {
                    fail_pending_op(
                        entry.op,
                        ClientError::Remote {
                            code: perr.error_code,
                            message: perr.message.clone(),
                        },
                    );
                }
                self.snapshot.connection.last_error_code = Some(perr.error_code);
                self.snapshot.connection.last_error_msg = Some(perr.message.clone());
                if perr.error_code.stops_client_reconnect() {
                    self.teardown_active_session().await;
                    self.desired = None;
                    self.reconnect_at = None;
                    self.snapshot.connection.phase = ConnectionPhase::Terminated;
                    self.snapshot.connection.transport = TransportKind::None;
                    self.snapshot.session.expiring_soon = false;
                    self.snapshot.session.terminate_reason =
                        map_error_to_terminate_reason(perr.error_code);
                    self.snapshot.session.terminate_msg = Some(perr.message);
                }
                self.publish_snapshot();
            }
            ControlMessage::Ping(ping) => {
                // Respond defensively if peer ever initiates Ping.
                if let Some(conn) = self.active.as_ref() {
                    let pong = ControlFrame::new(
                        frame.request_id,
                        ControlMessage::Pong(portgate_protocol::Pong {
                            echo_client_ts_ms: ping.client_ts_ms,
                            server_now_ms: unix_now_ms(),
                        }),
                    );
                    let _ = conn.control_tx.enqueue_frame(pong).await;
                }
            }
            other => {
                self.logs.warn(
                    "engine",
                    format!("ignoring unexpected control message {:?}", other.message_type()),
                );
            }
        }
    }

    async fn handle_sync_mappings_resp(&mut self, request_id: u32, resp: SyncMappingsResp) {
        if let Some(ref server_snap) = resp.snapshot {
            if let Some(cancel) = self.active.as_ref().map(|c| c.session_cancel.clone()) {
                self.apply_authoritative_snapshot(server_snap.clone(), &cancel);
            }
        }

        if resp.result == SyncMappingsResult::Rejected {
            let code = resp.error_code.unwrap_or(ErrorCode::ValidationFailed);
            let msg = resp
                .error_msg
                .clone()
                .unwrap_or_else(|| code.default_message().to_owned());
            self.snapshot.connection.last_error_code = Some(code);
            self.snapshot.connection.last_error_msg = Some(msg.clone());
            self.logs
                .warn("engine", format!("SyncMappings rejected ({code}): {msg}"));
        } else {
            self.snapshot.connection.last_error_code = None;
            self.snapshot.connection.last_error_msg = None;
            self.logs.info(
                "engine",
                format!("SyncMappings completed with result '{}'", resp.result),
            );
        }

        self.publish_snapshot();

        let pending = self
            .active
            .as_mut()
            .and_then(|conn| conn.pending_requests.remove(&request_id));

        match pending.map(|p| p.op) {
            Some(PendingControlOp::UserSync {
                added,
                updated,
                removed,
                reply,
            }) => {
                let outcome = SyncMappingsOutcome {
                    added,
                    updated,
                    removed,
                    result: resp.result,
                    approval_id: resp.approval_id,
                    error_code: resp.error_code,
                    error_msg: resp.error_msg,
                    snapshot: self.snapshot.clone(),
                };
                let _ = reply.send(Ok(outcome));
            }
            Some(PendingControlOp::InitialSync) => {
                if resp.result == SyncMappingsResult::Rejected
                    && resp
                        .error_code
                        .is_some_and(ErrorCode::stops_client_reconnect)
                {
                    let code = resp.error_code.unwrap_or(ErrorCode::SessionExpired);
                    let msg = resp
                        .error_msg
                        .unwrap_or_else(|| code.default_message().to_owned());
                    self.teardown_active_session().await;
                    self.desired = None;
                    self.reconnect_at = None;
                    self.snapshot.connection.phase = ConnectionPhase::Terminated;
                    self.snapshot.connection.transport = TransportKind::None;
                    self.snapshot.session.expiring_soon = false;
                    self.snapshot.session.terminate_reason = map_error_to_terminate_reason(code);
                    self.snapshot.session.terminate_msg = Some(msg);
                    self.publish_snapshot();
                }
            }
            Some(PendingControlOp::UserRenew { reply }) => {
                let _ = reply.send(Err(ClientError::ConnectionLost(
                    "received mismatched SyncMappingsResp for renew request".to_owned(),
                )));
            }
            None => {}
        }
    }

    fn handle_renew_session_resp(&mut self, request_id: u32, resp: RenewSessionResp) {
        if let Some(ref server_snap) = resp.snapshot {
            if let Some(cancel) = self.active.as_ref().map(|c| c.session_cancel.clone()) {
                self.apply_authoritative_snapshot(server_snap.clone(), &cancel);
            }
        } else if let Some(new_exp) = resp.new_expires_at_ms {
            self.snapshot.session.expires_at_ms = Some(new_exp);
            self.refresh_countdown_fields();
        }

        let message = match resp.result {
            RenewSessionResult::Approved => "会话续期已生效".to_owned(),
            RenewSessionResult::PendingApproval => "续期申请已提交，等待管理员审批".to_owned(),
            RenewSessionResult::Rejected => resp
                .error_msg
                .clone()
                .or_else(|| resp.error_code.map(|c| c.default_message().to_owned()))
                .unwrap_or_else(|| "会话续期申请被拒绝".to_owned()),
        };

        self.logs.info(
            "engine",
            format!("RenewSession response '{}': {message}", resp.result),
        );
        self.publish_snapshot();

        let pending = self
            .active
            .as_mut()
            .and_then(|conn| conn.pending_requests.remove(&request_id));
        if let Some(PendingControlOp::UserRenew { reply }) = pending.map(|p| p.op) {
            let outcome = RenewOutcome {
                result: resp.result,
                approval_id: resp.approval_id,
                new_expires_at_ms: resp.new_expires_at_ms,
                error_code: resp.error_code,
                error_msg: resp.error_msg,
                message,
                snapshot: self.snapshot.clone(),
            };
            let _ = reply.send(Ok(outcome));
        }
    }

    async fn handle_session_terminate_push(&mut self, push: SessionTerminatePush) {
        self.logs.warn(
            "engine",
            format!(
                "received SessionTerminatePush (reason={}, allow_reconnect={}): {}",
                push.reason_code, push.allow_reconnect, push.message
            ),
        );

        self.teardown_active_session().await;

        self.snapshot.session.terminate_reason = Some(push.reason_code);
        self.snapshot.session.terminate_msg = Some(push.message.clone());
        self.snapshot.connection.transport = TransportKind::None;
        self.snapshot.connection.rtt_ms = None;

        if !push.allow_reconnect {
            self.desired = None;
            self.reconnect_at = None;
            self.snapshot.connection.phase = ConnectionPhase::Terminated;
            self.snapshot.connection.reconnect_in_sec = None;
            self.snapshot.session.status = Some(status_for_terminate_reason(push.reason_code));
            self.snapshot.session.expiring_soon = false;
            if push.reason_code == TerminateReason::Expired {
                self.snapshot.session.remaining_sec = Some(0);
            }
            self.publish_snapshot();
        } else {
            self.snapshot.session.status = Some(SessionStatus::Reconnecting);
            self.schedule_reconnect();
        }
    }

    async fn handle_connection_dropped(&mut self, reason: String) {
        self.logs
            .warn("engine", format!("tunnel connection dropped: {reason}"));
        self.teardown_active_session().await;
        self.snapshot.connection.transport = TransportKind::None;
        self.snapshot.connection.rtt_ms = None;
        self.snapshot.connection.last_error_msg = Some(reason);

        if self.desired.is_none() {
            self.snapshot.connection.phase = ConnectionPhase::Disconnected;
            self.publish_snapshot();
            return;
        }

        if self.is_session_expired_by_server_clock() {
            self.enter_expired_terminated("会话已到达统一到期时间");
            return;
        }

        if self.snapshot.session.session_id.is_some() {
            self.snapshot.session.status = Some(SessionStatus::Reconnecting);
        }
        self.schedule_reconnect();
    }

    fn schedule_reconnect(&mut self) {
        if self.desired.is_none() {
            self.snapshot.connection.phase = ConnectionPhase::Disconnected;
            self.snapshot.connection.reconnect_in_sec = None;
            self.publish_snapshot();
            return;
        }

        if self.is_session_expired_by_server_clock() {
            self.enter_expired_terminated("会话已到达统一到期时间");
            return;
        }

        let mut rng = rand::thread_rng();
        let delay = self
            .timing
            .reconnect_backoff
            .delay_for_attempt(self.reconnect_attempt, &mut rng);
        self.reconnect_attempt = self.reconnect_attempt.saturating_add(1);
        let deadline = Instant::now() + delay;
        self.reconnect_at = Some(deadline);

        self.snapshot.connection.phase = ConnectionPhase::Reconnecting;
        self.snapshot.connection.transport = TransportKind::None;
        self.snapshot.connection.reconnect_in_sec = Some(delay.as_secs().max(1));
        self.logs.info(
            "engine",
            format!(
                "scheduled reconnect attempt {} in {:.2}s",
                self.reconnect_attempt,
                delay.as_secs_f64()
            ),
        );
        self.publish_snapshot();
    }

    async fn send_heartbeat_ping(&mut self) {
        let Some(conn) = self.active.as_mut() else {
            return;
        };

        let now = Instant::now();
        if now.saturating_duration_since(conn.last_rx_at) >= self.timing.heartbeat_timeout {
            self.handle_connection_dropped("heartbeat timeout waiting for server Pong".to_owned())
                .await;
            return;
        }

        let req_id = conn.alloc_req_id();
        conn.pending_pings.insert(req_id, now);
        conn.next_ping_at = now + self.timing.ping_interval;

        // Bound pending ping history to prevent unbounded growth.
        if conn.pending_pings.len() > 16 {
            conn.pending_pings
                .retain(|_, t| now.saturating_duration_since(*t) < self.timing.heartbeat_timeout);
        }

        let frame = ControlFrame::new(
            req_id,
            ControlMessage::Ping(Ping {
                client_ts_ms: unix_now_ms(),
            }),
        );
        if let Err(err) = conn.control_tx.send_priority_frame(frame).await {
            self.handle_connection_dropped(format!("failed to send heartbeat Ping: {err}"))
                .await;
        }
    }

    async fn on_second_tick(&mut self) {
        let now = Instant::now();

        // Expire any timed-out pending control requests.
        if let Some(conn) = self.active.as_mut() {
            let timed_out: Vec<u32> = conn
                .pending_requests
                .iter()
                .filter_map(|(&id, entry)| (now >= entry.deadline).then_some(id))
                .collect();
            for id in timed_out {
                if let Some(entry) = conn.pending_requests.remove(&id) {
                    fail_pending_op(
                        entry.op,
                        ClientError::Timeout("control request timed out".to_owned()),
                    );
                }
            }
        }

        let mut changed = self.refresh_countdown_fields();

        // Update reconnect_in_sec countdown while waiting to reconnect.
        if let Some(deadline) = self.reconnect_at {
            if self.is_session_expired_by_server_clock() {
                self.enter_expired_terminated("会话已到达统一到期时间");
                return;
            }
            let remaining = deadline.saturating_duration_since(now).as_secs();
            let next_val = Some(remaining);
            if self.snapshot.connection.reconnect_in_sec != next_val {
                self.snapshot.connection.reconnect_in_sec = next_val;
                changed = true;
            }
        }

        if changed {
            self.publish_snapshot();
        }
    }

    async fn graceful_disconnect_inner(&mut self, reason: &str) -> u32 {
        self.cancel_in_flight_dial();
        self.reconnect_at = None;
        self.reconnect_attempt = 0;

        let mut released_ports = 0u32;

        if let Some(mut conn) = self.active.take() {
            self.logs
                .info("engine", format!("sending GracefulCloseReq ({reason})"));
            let req_id = conn.alloc_req_id();
            let frame = ControlFrame::new(
                req_id,
                ControlMessage::GracefulCloseReq(GracefulCloseReq {
                    reason: Some(reason.to_owned()),
                }),
            );
            if conn.control_tx.send_priority_frame(frame).await.is_ok() {
                let wait_ack = async {
                    while let Ok(Some(resp_frame)) = conn.control_rx.recv_frame().await {
                        if let ControlMessage::GracefulCloseAck(ack) = resp_frame.message {
                            return Some(ack.released_ports_count);
                        }
                    }
                    None
                };
                if let Ok(Some(count)) =
                    tokio::time::timeout(self.timing.graceful_close_timeout, wait_ack).await
                {
                    released_ports = count;
                    self.logs.info(
                        "engine",
                        format!("received GracefulCloseAck (released_ports={count})"),
                    );
                }
            }

            conn.session_cancel.cancel();
            self.forwarder.clear();
            let _ = conn.session.close().await;

            for (_, entry) in conn.pending_requests.drain() {
                fail_pending_op(
                    entry.op,
                    ClientError::ConnectionLost("client disconnected".to_owned()),
                );
            }
        } else {
            self.forwarder.clear();
        }

        self.snapshot.connection.phase = ConnectionPhase::Disconnected;
        self.snapshot.connection.transport = TransportKind::None;
        self.snapshot.connection.rtt_ms = None;
        self.snapshot.connection.reconnect_in_sec = None;
        if self.snapshot.session.session_id.is_some()
            && !self
                .snapshot
                .session
                .status
                .is_some_and(SessionStatus::is_terminal)
        {
            self.snapshot.session.status = Some(SessionStatus::Closed);
            self.snapshot.session.terminate_reason = Some(TerminateReason::ClientClosed);
        }
        self.snapshot.session.expiring_soon = false;
        self.publish_snapshot();

        released_ports
    }

    async fn teardown_active_session(&mut self) {
        self.cancel_in_flight_dial();
        if let Some(mut conn) = self.active.take() {
            conn.session_cancel.cancel();
            self.forwarder.clear();
            let _ = conn.session.close().await;
            for (_, entry) in conn.pending_requests.drain() {
                fail_pending_op(
                    entry.op,
                    ClientError::ConnectionLost("tunnel session closed".to_owned()),
                );
            }
        } else {
            self.forwarder.clear();
        }
    }

    fn cancel_in_flight_dial(&mut self) {
        if let Some(dial) = self.dialing.take() {
            dial.cancel.cancel();
            dial.handle.abort();
        }
    }

    fn enter_expired_terminated(&mut self, msg: &str) {
        self.cancel_in_flight_dial();
        self.desired = None;
        self.reconnect_at = None;
        self.forwarder.clear();
        self.snapshot.connection.phase = ConnectionPhase::Terminated;
        self.snapshot.connection.transport = TransportKind::None;
        self.snapshot.connection.reconnect_in_sec = None;
        self.snapshot.session.status = Some(SessionStatus::Expired);
        self.snapshot.session.remaining_sec = Some(0);
        self.snapshot.session.expiring_soon = false;
        self.snapshot.session.terminate_reason = Some(TerminateReason::Expired);
        self.snapshot.session.terminate_msg = Some(msg.to_owned());
        self.logs.warn("engine", msg);
        self.publish_snapshot();
    }

    fn update_server_clock(&mut self, server_now_ms: u64) {
        let anchor = ServerClockAnchor::new(server_now_ms);
        *self.clock_offset_shared.write() = Some(anchor.clock_offset_ms());
        self.clock_anchor = Some(anchor);
    }

    fn is_session_expired_by_server_clock(&self) -> bool {
        let Some(exp) = self.snapshot.session.expires_at_ms else {
            return false;
        };
        let Some(anchor) = self.clock_anchor else {
            return false;
        };
        anchor.estimated_server_now_ms() >= exp
    }

    fn apply_authoritative_snapshot(
        &mut self,
        server_snap: StateSnapshot,
        session_cancel: &CancellationToken,
    ) {
        self.update_server_clock(server_snap.server_now_ms);
        self.forwarder.apply_snapshot(&server_snap, session_cancel);

        let public_host = server_snap.public_host.clone();
        self.snapshot.session.session_id = Some(server_snap.session_id.clone());
        self.snapshot.session.status = Some(server_snap.session_status);
        self.snapshot.session.expires_at_ms = server_snap.expires_at_ms;
        self.snapshot.session.pending_approval = server_snap.pending_approval.clone();

        self.snapshot.mappings = server_snap
            .mappings
            .iter()
            .map(|m| {
                let public_addr = m.public_port.map(|p| format_host_port(&public_host, p));
                let cached_probe = self.probe_cache.get(&m.local_rule_id).filter(|p| {
                    p.protocol == m.protocol
                        && p.target_ip == m.target_ip
                        && p.target_port == m.target_port
                });
                let target_health = if m.target_health != TargetHealth::Unknown {
                    m.target_health
                } else if let Some(p) = cached_probe {
                    if p.reachable {
                        TargetHealth::Ok
                    } else {
                        TargetHealth::Unreachable
                    }
                } else {
                    TargetHealth::Unknown
                };

                ClientMappingSnapshot {
                    local_rule_id: m.local_rule_id.clone(),
                    mapping_id: Some(m.mapping_id.clone()),
                    protocol: m.protocol,
                    target_ip: m.target_ip.clone(),
                    target_port: m.target_port,
                    remark: m.remark.clone(),
                    public_addr,
                    status: m.status,
                    target_health,
                    probe_rtt_ms: cached_probe.and_then(|p| p.rtt_ms),
                    probe_error: cached_probe.and_then(|p| p.error_msg.clone()),
                    active_conns: m.active_conns,
                    bytes_in: m.bytes_in,
                    bytes_out: m.bytes_out,
                    decision_note: m.decision_note.clone(),
                }
            })
            .collect();

        self.last_server_snapshot = Some(server_snap);
        self.refresh_countdown_fields();
    }

    fn apply_probe_cache_to_snapshot(&mut self) {
        for m in &mut self.snapshot.mappings {
            if let Some(p) = self.probe_cache.get(&m.local_rule_id) {
                if p.protocol == m.protocol
                    && p.target_ip == m.target_ip
                    && p.target_port == m.target_port
                {
                    m.probe_rtt_ms = p.rtt_ms;
                    m.probe_error = p.error_msg.clone();
                    m.target_health = if p.reachable {
                        TargetHealth::Ok
                    } else {
                        TargetHealth::Unreachable
                    };
                }
            }
        }
    }

    fn refresh_countdown_fields(&mut self) -> bool {
        let Some(exp) = self.snapshot.session.expires_at_ms else {
            let changed =
                self.snapshot.session.remaining_sec.is_some() || self.snapshot.session.expiring_soon;
            self.snapshot.session.remaining_sec = None;
            self.snapshot.session.expiring_soon = false;
            return changed;
        };

        let Some(anchor) = self.clock_anchor else {
            return false;
        };

        let est_now = anchor.estimated_server_now_ms();
        let remaining = exp.saturating_sub(est_now) / 1000;
        let is_live = matches!(
            self.snapshot.session.status,
            Some(
                SessionStatus::Active
                    | SessionStatus::PendingRenewal
                    | SessionStatus::Reconnecting
            )
        ) && matches!(
            self.snapshot.connection.phase,
            ConnectionPhase::Connected | ConnectionPhase::Reconnecting
        );
        let expiring_soon = is_live && remaining <= EXPIRING_SOON_THRESHOLD_SEC;

        let changed = self.snapshot.session.remaining_sec != Some(remaining)
            || self.snapshot.session.expiring_soon != expiring_soon;
        self.snapshot.session.remaining_sec = Some(remaining);
        self.snapshot.session.expiring_soon = expiring_soon;
        changed
    }

    fn publish_snapshot(&self) {
        let snap = self.snapshot.clone();
        let _ = self.state_tx.send(snap.clone());
        if let Some(ref cb) = self.state_callback {
            cb(snap);
        }
    }
}

async fn perform_dial_and_hello(
    cfg: &BootstrapConfig,
    connect_opts: &ConnectOptions,
    instance_id: &str,
    session_remark: Option<String>,
    req_timeout: Duration,
    cancel: &CancellationToken,
) -> DialOutcome {
    let (session, transport) = match connect_with_fallback_cancel(connect_opts, cancel).await {
        Ok(pair) => pair,
        Err(portgate_transport::TransportError::Cancelled) => return DialOutcome::Cancelled,
        Err(err) => {
            return DialOutcome::Retryable {
                code: None,
                message: err.to_string(),
            };
        }
    };

    let mut control = match tokio::select! {
        biased;
        _ = cancel.cancelled() => return DialOutcome::Cancelled,
        res = tokio::time::timeout(req_timeout, session.open_control_channel()) => res,
    } {
        Ok(Ok(ch)) => ch,
        Ok(Err(err)) => {
            let _ = session.close().await;
            return DialOutcome::Retryable {
                code: None,
                message: format!("failed to open control channel: {err}"),
            };
        }
        Err(_) => {
            let _ = session.close().await;
            return DialOutcome::Retryable {
                code: None,
                message: "timed out opening control channel".to_owned(),
            };
        }
    };

    let host_name = hostname::get()
        .ok()
        .and_then(|s| s.into_string().ok())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "unknown-host".to_owned());

    let hello_req = HelloReq {
        identity_id: cfg.identity_id.clone(),
        secret: cfg.identity_secret.clone(),
        instance_id: instance_id.to_owned(),
        session_remark,
        hostname: host_name,
        platform: current_platform(),
        arch: current_arch(),
        client_version: CLIENT_VERSION.to_owned(),
    };

    let hello_frame = ControlFrame::new(1, ControlMessage::HelloReq(hello_req));
    if let Err(err) = control.send_frame(hello_frame).await {
        let _ = session.close().await;
        return DialOutcome::Retryable {
            code: None,
            message: format!("failed to send HelloReq: {err}"),
        };
    }

    let recv_res = tokio::select! {
        biased;
        _ = cancel.cancelled() => {
            let _ = session.close().await;
            return DialOutcome::Cancelled;
        }
        res = tokio::time::timeout(req_timeout, control.recv_frame()) => res,
    };

    let resp_frame = match recv_res {
        Ok(Ok(Some(f))) => f,
        Ok(Ok(None)) => {
            let _ = session.close().await;
            return DialOutcome::Retryable {
                code: None,
                message: "server closed control stream before HelloResp".to_owned(),
            };
        }
        Ok(Err(err)) => {
            let _ = session.close().await;
            return DialOutcome::Retryable {
                code: None,
                message: format!("failed to read HelloResp: {err}"),
            };
        }
        Err(_) => {
            let _ = session.close().await;
            return DialOutcome::Retryable {
                code: None,
                message: "timed out waiting for HelloResp".to_owned(),
            };
        }
    };

    match resp_frame.message {
        ControlMessage::HelloResp(hello) => {
            if hello.accepted {
                DialOutcome::Connected(Box::new(DialSuccess {
                    session,
                    transport,
                    control,
                    hello,
                }))
            } else {
                let _ = session.close().await;
                let code = hello.error_code.unwrap_or(ErrorCode::AuthInvalidCredentials);
                let message = hello
                    .error_msg
                    .unwrap_or_else(|| code.default_message().to_owned());
                if code.stops_client_reconnect() {
                    DialOutcome::StopReconnect { code, message }
                } else {
                    DialOutcome::Retryable {
                        code: Some(code),
                        message,
                    }
                }
            }
        }
        ControlMessage::ProtocolError(perr) => {
            let _ = session.close().await;
            if perr.error_code.stops_client_reconnect() {
                DialOutcome::StopReconnect {
                    code: perr.error_code,
                    message: perr.message,
                }
            } else {
                DialOutcome::Retryable {
                    code: Some(perr.error_code),
                    message: perr.message,
                }
            }
        }
        ControlMessage::SessionTerminatePush(push) => {
            let _ = session.close().await;
            if !push.allow_reconnect {
                let code = match push.reason_code {
                    TerminateReason::Expired => ErrorCode::SessionExpired,
                    TerminateReason::IdentityDisabled => ErrorCode::IdentityDisabled,
                    TerminateReason::SecretRotated => ErrorCode::IdentitySecretRotated,
                    _ => ErrorCode::SessionNotActive,
                };
                DialOutcome::StopReconnect {
                    code,
                    message: push.message,
                }
            } else {
                DialOutcome::Retryable {
                    code: None,
                    message: push.message,
                }
            }
        }
        other => {
            let _ = session.close().await;
            DialOutcome::Retryable {
                code: None,
                message: format!(
                    "unexpected control message {:?} during Hello handshake",
                    other.message_type()
                ),
            }
        }
    }
}

fn build_initial_snapshot(store: &ConfigStore) -> ClientStateSnapshot {
    let identity = match store.bootstrap() {
        Some(cfg) => ClientIdentitySnapshot {
            loaded: true,
            identity_id: Some(cfg.identity_id.clone()),
            identity_name: Some(cfg.identity_name.clone()),
            server_addr: Some(cfg.server_addr()),
            approval_mode: None,
            quota: None,
        },
        None => ClientIdentitySnapshot::default(),
    };
    let mappings = mappings_to_local_snapshots(store.draft_mappings(), &HashMap::new());
    ClientStateSnapshot {
        identity,
        connection: ClientConnectionSnapshot::default(),
        session: ClientSessionSnapshot::default(),
        mappings,
    }
}

fn mappings_to_local_snapshots(
    rules: &[MappingRuleInput],
    probe_cache: &HashMap<String, ProbeCacheEntry>,
) -> Vec<ClientMappingSnapshot> {
    rules
        .iter()
        .map(|r| {
            let cached = probe_cache.get(&r.local_rule_id).filter(|p| {
                p.protocol == r.protocol
                    && p.target_ip == r.target_ip
                    && p.target_port == r.target_port
            });
            ClientMappingSnapshot {
                local_rule_id: r.local_rule_id.clone(),
                mapping_id: None,
                protocol: r.protocol,
                target_ip: r.target_ip.clone(),
                target_port: r.target_port,
                remark: r.remark.clone().unwrap_or_default(),
                public_addr: None,
                status: MappingStatus::PendingApproval,
                target_health: match cached {
                    Some(p) if p.reachable => TargetHealth::Ok,
                    Some(_) => TargetHealth::Unreachable,
                    None => TargetHealth::Unknown,
                },
                probe_rtt_ms: cached.and_then(|p| p.rtt_ms),
                probe_error: cached.and_then(|p| p.error_msg.clone()),
                active_conns: 0,
                bytes_in: 0,
                bytes_out: 0,
                decision_note: None,
            }
        })
        .collect()
}

fn resumed_snapshot_differs(desired: &[MappingRuleInput], snapshot: &StateSnapshot) -> bool {
    let active_server: HashMap<&str, (MappingProtocol, &str, u16, &str)> = snapshot
        .mappings
        .iter()
        .filter(|m| m.status.is_active_rule())
        .map(|m| {
            (
                m.local_rule_id.as_str(),
                (
                    m.protocol,
                    m.target_ip.as_str(),
                    m.target_port,
                    m.remark.as_str(),
                ),
            )
        })
        .collect();

    if active_server.len() != desired.len() {
        return true;
    }
    for rule in desired {
        let Some(&(proto, ip, port, remark)) = active_server.get(rule.local_rule_id.as_str())
        else {
            return true;
        };
        if proto != rule.protocol
            || ip != rule.target_ip
            || port != rule.target_port
            || remark != rule.remark.as_deref().unwrap_or("")
        {
            return true;
        }
    }
    false
}

fn fail_pending_op(op: PendingControlOp, err: ClientError) {
    match op {
        PendingControlOp::InitialSync => {}
        PendingControlOp::UserSync { reply, .. } => {
            let _ = reply.send(Err(err));
        }
        PendingControlOp::UserRenew { reply } => {
            let _ = reply.send(Err(err));
        }
    }
}

fn format_host_port(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn map_error_to_terminate_reason(code: ErrorCode) -> Option<TerminateReason> {
    match code {
        ErrorCode::SessionExpired => Some(TerminateReason::Expired),
        ErrorCode::IdentityDisabled => Some(TerminateReason::IdentityDisabled),
        ErrorCode::IdentitySecretRotated => Some(TerminateReason::SecretRotated),
        _ => None,
    }
}

fn status_for_terminate_reason(reason: TerminateReason) -> SessionStatus {
    match reason {
        TerminateReason::Expired => SessionStatus::Expired,
        TerminateReason::AdminForceClose
        | TerminateReason::IdentityDisabled
        | TerminateReason::SecretRotated => SessionStatus::ForceClosed,
        TerminateReason::ClientClosed => SessionStatus::Closed,
        TerminateReason::ServerShutdown => SessionStatus::Reconnecting,
    }
}

#[cfg(test)]
mod tests {
    use rand::rngs::StdRng;
    use rand::SeedableRng;

    use super::*;

    #[test]
    fn reconnect_backoff_schedule_matches_spec_bounds() {
        let cfg = ReconnectBackoffConfig::default();
        let mut rng = StdRng::seed_from_u64(42);
        let expected_bases = [1.0_f64, 2.0, 4.0, 8.0, 15.0, 30.0, 30.0, 30.0];

        for (attempt, &base) in expected_bases.iter().enumerate() {
            for _ in 0..50 {
                let d = cfg.delay_for_attempt(attempt as u32, &mut rng).as_secs_f64();
                assert!(
                    d >= base * 0.8 - 1e-6 && d <= base * 1.2 + 1e-6,
                    "attempt {attempt}: delay {d} out of [{}, {}]",
                    base * 0.8,
                    base * 1.2
                );
            }
        }
    }

    #[test]
    fn diff_mapping_rules_counts_added_updated_removed() {
        let prev = vec![
            MappingRuleInput {
                local_rule_id: "r1".to_owned(),
                protocol: MappingProtocol::Tcp,
                target_ip: "127.0.0.1".to_owned(),
                target_port: 22,
                remark: Some("ssh".to_owned()),
            },
            MappingRuleInput {
                local_rule_id: "r2".to_owned(),
                protocol: MappingProtocol::Udp,
                target_ip: "127.0.0.1".to_owned(),
                target_port: 53,
                remark: None,
            },
        ];
        let next = vec![
            MappingRuleInput {
                local_rule_id: "r1".to_owned(),
                protocol: MappingProtocol::Tcp,
                target_ip: "127.0.0.1".to_owned(),
                target_port: 2222,
                remark: Some("ssh".to_owned()),
            },
            MappingRuleInput {
                local_rule_id: "r3".to_owned(),
                protocol: MappingProtocol::Tcp,
                target_ip: "10.0.0.5".to_owned(),
                target_port: 80,
                remark: None,
            },
        ];
        assert_eq!(diff_mapping_rules(&prev, &next), (1, 1, 1));
    }
}
