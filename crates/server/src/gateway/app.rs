//! Embeddable PortGate server runtime assembler (`ServerRuntime`) managing full startup,
//! 60-second restart grace recovery, TLS/QUIC ingress binding, second-level expiration fuser,
//! 2-second `traffic.tick` broadcaster, and deterministic graceful shutdown.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use portgate_protocol::{SessionTerminatePush, TerminateReason};
use portgate_transport::{
    build_server_tls_config, build_tls_acceptor, cert_sha256_fingerprint,
    generate_self_signed_cert, init_crypto_provider, load_cert_chain_and_key_from_files,
    QuicServerEndpoint,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tracing::{info, warn};

use crate::api::{build_router, LoginRateLimiter};
use crate::db::{now_unix_ms, repo, Database};
use crate::domain::{
    AuthService, EventBus, ExpirationFuser, IdentityService, MasterKey, PortPool, RuntimeRegistry,
    ServerEventKind, StartupRecoveryReport, TunnelOrchestrator, WhitelistEngine,
    SERVER_RESTART_GRACE_MS,
};
use crate::gateway::ingress::{run_plain_http_ingress, run_tls_alpn_ingress, TlsIngressContext};
use crate::gateway::listener::{DataPlaneHub, DataPlaneListenerSpawner};
use crate::gateway::quic::{run_quic_ingress, QuicIngressContext};
use crate::gateway::tunnel::DEFAULT_CONTROL_IDLE_TIMEOUT;
use crate::services::{AuditLogger, GeoIpService, PackageService};

/// Default interval between aggregated `traffic.tick` SSE broadcasts (Spec §3.9).
pub const DEFAULT_TRAFFIC_TICK_INTERVAL: Duration = Duration::from_secs(2);

/// Default IP-level login rate limit (20 attempts per 60 seconds).
pub const DEFAULT_LOGIN_RATE_LIMIT_MAX: usize = 20;
pub const DEFAULT_LOGIN_RATE_LIMIT_WINDOW: Duration = Duration::from_secs(60);

/// Complete startup configuration for [`ServerRuntime`].
#[derive(Debug, Clone)]
pub struct ServerConfig {
    /// Unified TCP TLS 1.3 ALPN listen address (default `0.0.0.0:443`).
    pub listen_addr: SocketAddr,
    /// Optional explicit QUIC UDP listen address.
    /// When `None` and `enable_quic == true`, binds UDP on the same address/port as TCP.
    pub quic_listen_addr: Option<SocketAddr>,
    /// Optional plain-HTTP listen address (disabled by default; for dev/testing only).
    pub plain_http_listen_addr: Option<SocketAddr>,
    /// Persistent data directory (`portgate.db`, `master.key`, `tls/`, `geoip/`, `artifacts/`).
    pub data_dir: PathBuf,
    /// Optional PEM certificate chain path (auto-generates self-signed cert in `data_dir/tls/` if omitted).
    pub tls_cert_path: Option<PathBuf>,
    /// Optional PEM private key path (required when `tls_cert_path` is provided).
    pub tls_key_path: Option<PathBuf>,
    /// Optional public host/IP advertised in `system_settings` and bootstrap packages.
    pub public_host: Option<String>,
    /// Enables optional UDP QUIC ingress (`ALPN = portgate-tunnel/1`).
    pub enable_quic: bool,
    /// Bind IP used by `PortPool` when allocating public TCP/UDP listeners (default `0.0.0.0`).
    pub port_pool_bind_ip: IpAddr,
    /// Control-channel idle timeout before marking a session `reconnecting` (default `35s`).
    pub control_idle_timeout: Duration,
    /// Interval for `traffic.tick` SSE aggregation and live DB stats flush (default `2s`).
    pub traffic_tick_interval: Duration,
    /// IP-scoped login rate-limit maximum attempts per sliding window (default `20`).
    pub login_rate_limit_max: usize,
    /// IP-scoped login rate-limit sliding window duration (default `60s`).
    pub login_rate_limit_window: Duration,
    /// Controls whether `server_cert_sha256` is injected into generated `portgate-bootstrap.json`.
    /// `None` auto-pins when using a self-signed certificate and omits for user-supplied CA certs.
    pub pin_cert_in_bootstrap: Option<bool>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            listen_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 443),
            quic_listen_addr: None,
            plain_http_listen_addr: None,
            data_dir: PathBuf::from("./data"),
            tls_cert_path: None,
            tls_key_path: None,
            public_host: None,
            enable_quic: true,
            port_pool_bind_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            control_idle_timeout: DEFAULT_CONTROL_IDLE_TIMEOUT,
            traffic_tick_interval: DEFAULT_TRAFFIC_TICK_INTERVAL,
            login_rate_limit_max: DEFAULT_LOGIN_RATE_LIMIT_MAX,
            login_rate_limit_window: DEFAULT_LOGIN_RATE_LIMIT_WINDOW,
            pin_cert_in_bootstrap: None,
        }
    }
}

/// Shared application state accessible to all Axum API handlers and gateway subsystems.
pub struct ServerState {
    pub db: Database,
    pub master_key: MasterKey,
    pub audit: AuditLogger,
    pub geoip: GeoIpService,
    pub whitelist: WhitelistEngine,
    pub port_pool: PortPool,
    pub runtime: RuntimeRegistry,
    pub events: EventBus,
    pub packages: PackageService,
    pub auth: AuthService,
    pub identities: IdentityService,
    pub orchestrator: TunnelOrchestrator,
    pub fuser: Arc<ExpirationFuser>,
    pub data_plane: Arc<DataPlaneHub>,
    pub login_limiter: LoginRateLimiter,
    pub tls_cert_sha256: String,
    pub pin_cert_in_bootstrap: bool,
    pub quic_endpoint_bound: bool,
    pub quic_enabled: Arc<AtomicBool>,
    pub shutdown_cancel: CancellationToken,
}

impl std::fmt::Debug for ServerState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerState")
            .field("tls_cert_sha256", &self.tls_cert_sha256)
            .field("pin_cert_in_bootstrap", &self.pin_cert_in_bootstrap)
            .field("quic_endpoint_bound", &self.quic_endpoint_bound)
            .finish_non_exhaustive()
    }
}

impl ServerState {
    /// Returns the optional SHA-256 certificate pin to embed in generated `portgate-bootstrap.json`.
    pub fn bootstrap_cert_sha256(&self) -> Option<String> {
        self.pin_cert_in_bootstrap
            .then(|| self.tls_cert_sha256.clone())
    }

    /// Returns whether QUIC is effectively enabled (`quic_endpoint.is_some() && quic_enabled`).
    pub fn is_quic_effectively_enabled(&self) -> bool {
        self.quic_endpoint_bound && self.quic_enabled.load(Ordering::Acquire)
    }
}

/// Running PortGate server instance (used both by the CLI binary and integration tests).
pub struct ServerRuntime {
    state: Arc<ServerState>,
    tls_addr: SocketAddr,
    quic_addr: Option<SocketAddr>,
    plain_http_addr: Option<SocketAddr>,
    recovery_report: StartupRecoveryReport,
    accept_cancel: CancellationToken,
    shutdown_cancel: CancellationToken,
    background_cancel: CancellationToken,
    tunnel_tasks: TaskTracker,
    http_tasks: TaskTracker,
    quic_endpoint: Option<QuicServerEndpoint>,
    ingress_handles: Vec<JoinHandle<()>>,
    background_handles: Vec<JoinHandle<()>>,
    audit_worker_handle: Option<JoinHandle<()>>,
    stopped: bool,
}

impl ServerRuntime {
    /// Assembles all PortGate subsystems, performs 60-second restart grace recovery,
    /// starts background tasks, and binds the unified TLS ALPN + optional QUIC listeners.
    pub async fn start(config: ServerConfig) -> Result<Self> {
        init_crypto_provider();

        std::fs::create_dir_all(&config.data_dir).with_context(|| {
            format!(
                "failed to create server data directory '{}'",
                config.data_dir.display()
            )
        })?;

        // 1. Open SQLite WAL database & load/create 0600 MasterKey.
        let db_path = config.data_dir.join("portgate.db");
        let db = Database::open(&db_path)
            .with_context(|| format!("failed to open SQLite database '{}'", db_path.display()))?;

        let key_path = config.data_dir.join("master.key");
        let master_key = MasterKey::load_or_create(&key_path)
            .with_context(|| format!("failed to load/create master key '{}'", key_path.display()))?;

        // 2. Spawn asynchronous batched audit logger.
        let (audit, audit_worker_handle) = AuditLogger::spawn(db.clone());

        // 3. Hydrate offline GeoIP, lock-free CIDR whitelist, port pool, runtime registry & event bus.
        let geoip_dir = config.data_dir.join("geoip");
        let geoip = GeoIpService::new_with_persistence(db.clone(), &geoip_dir)
            .context("failed to initialize offline GeoIP service")?;

        let whitelist =
            WhitelistEngine::new(db.clone()).context("failed to hydrate CIDR whitelist engine")?;
        let port_pool = PortPool::with_bind_ip(db.clone(), config.port_pool_bind_ip);
        let runtime = RuntimeRegistry::new();
        let events = EventBus::default();

        // Wire real TCP/UDP data-plane ListenerSpawner into RuntimeRegistry.
        let rt_handle = tokio::runtime::Handle::current();
        let data_plane = DataPlaneHub::new(whitelist.clone(), rt_handle);
        runtime.set_listener_spawner(Arc::new(DataPlaneListenerSpawner::new(Arc::clone(
            &data_plane,
        ))));

        let artifacts_dir = config.data_dir.join("artifacts");
        let packages = PackageService::new(db.clone(), master_key.clone(), &artifacts_dir);
        let auth = AuthService::new(db.clone(), master_key.clone(), audit.clone());
        let identities = IdentityService::new(
            db.clone(),
            master_key.clone(),
            runtime.clone(),
            events.clone(),
            audit.clone(),
        );
        let orchestrator = TunnelOrchestrator::new(
            db.clone(),
            master_key.clone(),
            port_pool.clone(),
            runtime.clone(),
            events.clone(),
            geoip.clone(),
        );
        let fuser = Arc::new(ExpirationFuser::new(
            db.clone(),
            runtime.clone(),
            events.clone(),
        ));

        // 4. Execute LLD §2.2 Transaction Boundary 6: 60-second restart grace recovery!
        let now_ms = now_unix_ms();
        let recovery_report = orchestrator
            .startup_recovery(now_ms)
            .context("startup 60-second restart grace recovery failed")?;
        if recovery_report.expired_sessions > 0 || recovery_report.reconnecting_sessions > 0 {
            info!(
                expired = recovery_report.expired_sessions,
                reconnecting = recovery_report.reconnecting_sessions,
                cancelled_approvals = recovery_report.cancelled_approvals,
                cleaned_cooling_leases = recovery_report.cleaned_cooling_leases,
                "completed startup 60s grace recovery"
            );
        }

        // 5. Bind unified TCP listener first so ephemeral test ports (`:0`) are resolved cleanly.
        let tcp_listener = TcpListener::bind(config.listen_addr)
            .await
            .with_context(|| format!("failed to bind TCP listener on {}", config.listen_addr))?;
        let tls_addr = tcp_listener
            .local_addr()
            .context("failed to read bound TCP local address")?;

        // Synchronize initial `system_settings` (`public_host`, `server_port`, `enable_quic`).
        let effective_settings = db.tx(|tx| {
            let mut settings = repo::get_system_settings(tx)?;
            let mut changed = false;
            if let Some(ref host) = config.public_host {
                let trimmed = host.trim();
                if !trimmed.is_empty() && settings.public_host != trimmed {
                    settings.public_host = trimmed.to_owned();
                    changed = true;
                }
            }
            if settings.server_port != tls_addr.port() {
                settings.server_port = tls_addr.port();
                changed = true;
            }
            if settings.enable_quic != config.enable_quic {
                settings.enable_quic = config.enable_quic;
                changed = true;
            }
            if changed {
                repo::set_system_settings(tx, &settings, now_ms)?;
            }
            Ok(settings)
        })?;

        // 6. Load or auto-generate persistent TLS certificate & private key.
        let (cert_chain, private_key, is_self_signed) =
            load_or_generate_tls_identity(&config, &effective_settings.public_host)?;
        let tls_cert_sha256 = cert_sha256_fingerprint(&cert_chain[0]);
        let pin_cert_in_bootstrap = config.pin_cert_in_bootstrap.unwrap_or(is_self_signed);

        let tls_server_cfg = build_server_tls_config(cert_chain.clone(), private_key.clone_key())
            .context("failed to build server TLS 1.3 ALPN configuration")?;
        let tls_acceptor = build_tls_acceptor(tls_server_cfg);

        // 7. Optionally bind UDP QUIC endpoint (ALPN = portgate-tunnel/1).
        let (quic_endpoint, quic_addr) = if config.enable_quic {
            let desired_quic_addr = config.quic_listen_addr.unwrap_or(tls_addr);
            match QuicServerEndpoint::bind(
                desired_quic_addr,
                cert_chain.clone(),
                private_key.clone_key(),
            ) {
                Ok(ep) => {
                    let addr = ep.local_addr()?;
                    (Some(ep), Some(addr))
                }
                Err(first_err) if config.quic_listen_addr.is_none() && config.listen_addr.port() == 0 => {
                    // In ephemeral `:0` test runs, if the exact UDP port matching TCP was taken,
                    // fall back to an ephemeral UDP port on the same interface.
                    let fallback_addr = SocketAddr::new(tls_addr.ip(), 0);
                    let ep = QuicServerEndpoint::bind(fallback_addr, cert_chain, private_key)
                        .with_context(|| {
                            format!(
                                "failed to bind QUIC endpoint on {desired_quic_addr} ({first_err}) or fallback {fallback_addr}"
                            )
                        })?;
                    let addr = ep.local_addr()?;
                    (Some(ep), Some(addr))
                }
                Err(err) => {
                    return Err(anyhow::anyhow!(
                        "failed to bind QUIC UDP endpoint on {desired_quic_addr}: {err}"
                    ));
                }
            }
        } else {
            (None, None)
        };
        let quic_endpoint_bound = quic_endpoint.is_some();
        let quic_enabled_flag = quic_endpoint_bound && effective_settings.enable_quic;
        let quic_enabled = Arc::new(AtomicBool::new(quic_enabled_flag));

        // 8. Optional plain-HTTP listener (off by default).
        let (plain_http_listener, plain_http_addr) = match config.plain_http_listen_addr {
            Some(addr) => {
                let listener = TcpListener::bind(addr)
                    .await
                    .with_context(|| format!("failed to bind plain HTTP listener on {addr}"))?;
                let local = listener.local_addr()?;
                (Some(listener), Some(local))
            }
            None => (None, None),
        };

        let accept_cancel = CancellationToken::new();
        let shutdown_cancel = CancellationToken::new();
        let background_cancel = CancellationToken::new();
        let tunnel_tasks = TaskTracker::new();
        let http_tasks = TaskTracker::new();

        let login_limiter =
            LoginRateLimiter::new(config.login_rate_limit_max, config.login_rate_limit_window);

        let state = Arc::new(ServerState {
            db: db.clone(),
            master_key,
            audit,
            geoip,
            whitelist,
            port_pool,
            runtime: runtime.clone(),
            events: events.clone(),
            packages,
            auth,
            identities,
            orchestrator: orchestrator.clone(),
            fuser: Arc::clone(&fuser),
            data_plane: Arc::clone(&data_plane),
            login_limiter,
            tls_cert_sha256: tls_cert_sha256.clone(),
            pin_cert_in_bootstrap,
            quic_endpoint_bound,
            quic_enabled: Arc::clone(&quic_enabled),
            shutdown_cancel: shutdown_cancel.clone(),
        });

        let router = build_router(Arc::clone(&state));

        // 9. Spawn background tasks: 1s ExpirationFuser + 2s traffic.tick aggregator.
        let background_handles = vec![
            fuser.spawn_background(background_cancel.clone()),
            spawn_traffic_tick_task(
                db,
                runtime,
                events,
                config.traffic_tick_interval,
                background_cancel.clone(),
            ),
        ];

        // 10. Spawn ingress accept loops (TLS ALPN TCP, optional QUIC UDP, optional plain HTTP).
        let mut ingress_handles = Vec::new();

        let tls_ctx = TlsIngressContext {
            tls_acceptor,
            router: router.clone(),
            orchestrator: orchestrator.clone(),
            data_plane: Arc::clone(&data_plane),
            idle_timeout: config.control_idle_timeout,
            tunnel_tasks: tunnel_tasks.clone(),
            http_tasks: http_tasks.clone(),
        };
        ingress_handles.push(tokio::spawn(run_tls_alpn_ingress(
            tcp_listener,
            tls_ctx,
            accept_cancel.clone(),
            shutdown_cancel.clone(),
        )));

        if let Some(ep) = quic_endpoint.clone() {
            let quic_ctx = QuicIngressContext {
                quic_enabled,
                orchestrator,
                data_plane,
                idle_timeout: config.control_idle_timeout,
                tunnel_tasks: tunnel_tasks.clone(),
            };
            ingress_handles.push(tokio::spawn(run_quic_ingress(
                ep,
                quic_ctx,
                accept_cancel.clone(),
                shutdown_cancel.clone(),
            )));
        }

        if let Some(http_listener) = plain_http_listener {
            ingress_handles.push(tokio::spawn(run_plain_http_ingress(
                http_listener,
                router,
                http_tasks.clone(),
                accept_cancel.clone(),
                shutdown_cancel.clone(),
            )));
        }

        info!(
            tls_addr = %tls_addr,
            quic_addr = ?quic_addr,
            plain_http_addr = ?plain_http_addr,
            cert_sha256 = %tls_cert_sha256,
            self_signed = is_self_signed,
            "PortGate server started"
        );

        Ok(Self {
            state,
            tls_addr,
            quic_addr,
            plain_http_addr,
            recovery_report,
            accept_cancel,
            shutdown_cancel,
            background_cancel,
            tunnel_tasks,
            http_tasks,
            quic_endpoint,
            ingress_handles,
            background_handles,
            audit_worker_handle: Some(audit_worker_handle),
            stopped: false,
        })
    }

    pub fn state(&self) -> &Arc<ServerState> {
        &self.state
    }

    pub fn tls_addr(&self) -> SocketAddr {
        self.tls_addr
    }

    pub fn quic_addr(&self) -> Option<SocketAddr> {
        self.quic_addr
    }

    pub fn plain_http_addr(&self) -> Option<SocketAddr> {
        self.plain_http_addr
    }

    pub fn cert_sha256(&self) -> &str {
        &self.state.tls_cert_sha256
    }

    pub fn recovery_report(&self) -> StartupRecoveryReport {
        self.recovery_report
    }

    /// Executes full graceful shutdown:
    /// 1. Stops accepting new TCP TLS / UDP QUIC / plain-HTTP connections.
    /// 2. Pushes `SessionTerminatePush(ServerShutdown, allow_reconnect=true)` to every
    ///    connected tunnel session and cancels all public TCP/UDP listeners & streams.
    /// 3. Transitions residual non-terminal sessions to `reconnecting` with 60s grace window
    ///    while preserving sticky port leases for reconnect after restart.
    /// 4. Stops background tasks (`ExpirationFuser`, `traffic.tick`) and flushes `AuditLogger`.
    pub async fn shutdown(mut self) -> Result<()> {
        self.shutdown_inner().await
    }

    async fn shutdown_inner(&mut self) -> Result<()> {
        if self.stopped {
            return Ok(());
        }
        self.stopped = true;
        info!("initiating PortGate server graceful shutdown");

        // 1. Stop accepting new ingress connections.
        self.accept_cancel.cancel();

        // 2. Push `SessionTerminatePush(ServerShutdown, allow_reconnect=true)` to all online sessions,
        //    stop all public listeners & forwarding streams, and persist their final byte counters.
        let now_ms = now_unix_ms();
        let grace_until_ms = now_ms + SERVER_RESTART_GRACE_MS;
        let online_ids = self.state.data_plane.connected_session_ids();
        let mut flushed_stats = Vec::new();
        for sid in &online_ids {
            let stats = self.state.runtime.terminate_session(
                sid,
                Some(SessionTerminatePush {
                    reason_code: TerminateReason::ServerShutdown,
                    message: "服务端正在维护重启，请在重启完成后自动重连".to_owned(),
                    allow_reconnect: true,
                }),
            );
            flushed_stats.extend(stats);
        }

        // Wait briefly for tunnel control loops to flush `SessionTerminatePush` frames to clients.
        self.tunnel_tasks.close();
        let _ = tokio::time::timeout(Duration::from_secs(2), self.tunnel_tasks.wait()).await;

        // Signal HTTP / SSE tasks and wait briefly for drain.
        self.shutdown_cancel.cancel();
        self.http_tasks.close();
        let _ = tokio::time::timeout(Duration::from_secs(2), self.http_tasks.wait()).await;

        // Close any lingering transports & QUIC endpoint.
        self.state.data_plane.close_all_sessions().await;
        if let Some(ep) = &self.quic_endpoint {
            ep.close();
        }

        // Persist flushed counters and mark surviving sessions as `reconnecting` (60s grace).
        let _ = self.state.db.tx(|tx| {
            for (mid, _conns, bin, bout) in &flushed_stats {
                repo::update_mapping_stats(tx, mid, 0, *bin, *bout, now_ms)?;
            }
            for sid in &online_ids {
                if let Some(sess) = repo::get_session(tx, sid)? {
                    if sess.status.is_non_terminal() {
                        repo::update_session_reconnecting(tx, sid, Some(grace_until_ms))?;
                    }
                }
            }
            Ok(())
        });

        // 3. Stop background tasks (fuser & traffic tick) and ingress accept loops.
        self.background_cancel.cancel();
        for h in self.ingress_handles.drain(..) {
            let _ = tokio::time::timeout(Duration::from_secs(1), h).await;
        }
        for h in self.background_handles.drain(..) {
            let _ = tokio::time::timeout(Duration::from_secs(1), h).await;
        }

        // 4. Flush buffered audit logs to SQLite.
        if let Err(err) = self.state.audit.flush().await {
            warn!(error = %err, "failed to flush audit logs during shutdown");
        }
        if let Some(handle) = self.audit_worker_handle.take() {
            handle.abort();
        }

        info!("PortGate server graceful shutdown complete");
        Ok(())
    }
}

impl Drop for ServerRuntime {
    fn drop(&mut self) {
        if !self.stopped {
            self.accept_cancel.cancel();
            self.shutdown_cancel.cancel();
            self.background_cancel.cancel();
            if let Some(ep) = &self.quic_endpoint {
                ep.close();
            }
        }
    }
}

fn spawn_traffic_tick_task(
    db: Database,
    runtime: RuntimeRegistry,
    events: EventBus,
    interval: Duration,
    cancel: CancellationToken,
) -> JoinHandle<()> {
    let interval = interval.max(Duration::from_millis(100));
    let interval_ms = interval.as_millis() as u64;

    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                _ = ticker.tick() => {
                    let now_ms = now_unix_ms();
                    if let Some(tick_event) = runtime.collect_traffic_tick(now_ms.max(0) as u64, interval_ms) {
                        // Persist active mapping counters in a single batch so `GET /overview`
                        // and `GET /sessions` remain consistent with live SSE `traffic.tick`.
                        if let ServerEventKind::TrafficTick { ref sessions, .. } = tick_event {
                            let db_clone = db.clone();
                            let updates: Vec<(String, u64, u64, u64)> = sessions
                                .iter()
                                .flat_map(|s| s.mappings.iter())
                                .map(|m| (m.mapping_id.clone(), m.active_conns, m.bytes_in, m.bytes_out))
                                .collect();
                            if !updates.is_empty() {
                                let _ = tokio::task::spawn_blocking(move || {
                                    let _ = db_clone.tx(|tx| {
                                        for (mid, conns, bin, bout) in updates {
                                            repo::update_mapping_stats(tx, &mid, conns, bin, bout, now_ms)?;
                                        }
                                        Ok(())
                                    });
                                })
                                .await;
                            }
                        }
                        events.publish(tick_event);
                    }
                }
            }
        }
    })
}

fn load_or_generate_tls_identity(
    config: &ServerConfig,
    public_host: &str,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>, bool)> {
    match (&config.tls_cert_path, &config.tls_key_path) {
        (Some(cert), Some(key)) => {
            let (chain, priv_key) = load_cert_chain_and_key_from_files(cert, key)
                .context("failed to load configured TLS certificate/key PEM files")?;
            Ok((chain, priv_key, false))
        }
        (Some(_), None) | (None, Some(_)) => {
            anyhow::bail!("both --tls-cert and --tls-key must be specified together");
        }
        (None, None) => {
            let tls_dir = config.data_dir.join("tls");
            let cert_file = tls_dir.join("server.crt");
            let key_file = tls_dir.join("server.key");

            if cert_file.exists() && key_file.exists() {
                let (chain, priv_key) = load_cert_chain_and_key_from_files(&cert_file, &key_file)
                    .context("failed to load persisted self-signed TLS certificate")?;
                return Ok((chain, priv_key, true));
            }

            let mut sans = vec![
                "localhost".to_owned(),
                "127.0.0.1".to_owned(),
                "::1".to_owned(),
            ];
            let trimmed_host = public_host.trim();
            if !trimmed_host.is_empty() && !sans.iter().any(|s| s == trimmed_host) {
                sans.push(trimmed_host.to_owned());
            }

            let generated = generate_self_signed_cert(sans)
                .context("failed to generate self-signed TLS certificate")?;

            std::fs::create_dir_all(&tls_dir).with_context(|| {
                format!("failed to create TLS directory '{}'", tls_dir.display())
            })?;
            write_file_with_mode(&cert_file, generated.cert_pem.as_bytes(), 0o644)?;
            write_file_with_mode(&key_file, generated.key_pem.as_bytes(), 0o600)?;

            Ok((vec![generated.cert_der], generated.key_der, true))
        }
    }
}

fn write_file_with_mode(path: &Path, content: &[u8], mode: u32) -> Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(mode)
            .open(path)
            .with_context(|| format!("failed to write '{}'", path.display()))?;
        file.write_all(content)?;
        file.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        let _ = mode;
        std::fs::write(path, content)
            .with_context(|| format!("failed to write '{}'", path.display()))?;
    }
    Ok(())
}
