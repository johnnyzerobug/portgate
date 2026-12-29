//! CLI command executors and terminal table/JSON renderers (`comfy-table`).

use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{bail, Context, Result};
use chrono::{DateTime, Utc};
use comfy_table::{presets::UTF8_FULL_CONDENSED, ContentArrangement, Table};
use portgate_client_core::{
    default_config_dir, export_offline_logs_zip, probe_targets_concurrent, ClientCore,
    ClientCoreOptions, DEFAULT_PROBE_TIMEOUT,
};
use portgate_protocol::{
    ClientStateSnapshot, IpcExportLogsData, IpcExportLogsParams, IpcProbeData, IpcProbeParams,
    IpcProbeResult, IpcReloadData, IpcReloadParams, IpcRenewData, IpcRenewParams, IpcRequest,
    RenewSessionResult,
};

use crate::config_file::{
    default_config_file_path, format_duration_human, parse_human_duration, CliConfigFile,
    ResolvedCliConfig,
};
use crate::ipc::{default_socket_path, send_ipc_request, CoreIpcHandler, IpcServer};
use crate::service::{
    absolutize_path, install_service, start_service, stop_service, uninstall_service,
    SystemdUnitSpec,
};

/// Formats a byte count into a concise human-readable representation.
pub fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;

    let b = bytes as f64;
    if b >= GIB {
        format!("{:.2} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.2} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

/// Renders [`ClientStateSnapshot`] as aligned UTF-8 CLI tables using `comfy-table`.
pub fn render_status_table(snapshot: &ClientStateSnapshot) -> String {
    let mut summary = Table::new();
    summary
        .load_preset(UTF8_FULL_CONDENSED)
        .set_content_arrangement(ContentArrangement::Disabled)
        .set_header(vec!["Field", "Value"]);

    let identity_str = if snapshot.identity.loaded {
        format!(
            "{} ({})",
            snapshot.identity.identity_name.as_deref().unwrap_or("-"),
            snapshot.identity.identity_id.as_deref().unwrap_or("-")
        )
    } else {
        "Not loaded".to_owned()
    };
    summary.add_row(vec!["Identity".to_owned(), identity_str]);
    summary.add_row(vec![
        "Server".to_owned(),
        snapshot
            .identity
            .server_addr
            .clone()
            .unwrap_or_else(|| "-".to_owned()),
    ]);
    if let Some(mode) = snapshot.identity.approval_mode {
        summary.add_row(vec!["Approval Mode".to_owned(), mode.as_str().to_owned()]);
    }

    let conn_detail = match snapshot.connection.reconnect_in_sec {
        Some(sec) => format!(
            "{} (retry in {}s)",
            snapshot.connection.phase.as_str(),
            sec
        ),
        None => snapshot.connection.phase.as_str().to_owned(),
    };
    summary.add_row(vec!["Connection".to_owned(), conn_detail]);
    summary.add_row(vec![
        "Transport".to_owned(),
        snapshot.connection.transport.as_str().to_uppercase(),
    ]);
    summary.add_row(vec![
        "RTT".to_owned(),
        snapshot
            .connection
            .rtt_ms
            .map(|ms| format!("{ms} ms"))
            .unwrap_or_else(|| "-".to_owned()),
    ]);
    summary.add_row(vec![
        "Session ID".to_owned(),
        snapshot
            .session
            .session_id
            .clone()
            .unwrap_or_else(|| "-".to_owned()),
    ]);
    if !snapshot.session.session_remark.is_empty() {
        summary.add_row(vec![
            "Session Remark".to_owned(),
            snapshot.session.session_remark.clone(),
        ]);
    }
    summary.add_row(vec![
        "Session Status".to_owned(),
        snapshot
            .session
            .status
            .map(|s| s.as_str().to_owned())
            .unwrap_or_else(|| "-".to_owned()),
    ]);

    let remaining_str = match snapshot.session.remaining_sec {
        Some(sec) => {
            let mut s = format_duration_human(sec);
            if snapshot.session.expiring_soon {
                s.push_str(" [EXPIRING SOON]");
            }
            s
        }
        None => "-".to_owned(),
    };
    summary.add_row(vec!["Remaining TTL".to_owned(), remaining_str]);

    if let Some(ref pa) = snapshot.session.pending_approval {
        summary.add_row(vec![
            "Pending Approval".to_owned(),
            format!("{} ({})", pa.approval_id, pa.request_type.as_str()),
        ]);
    }
    if let Some(reason) = snapshot.session.terminate_reason {
        let msg = snapshot.session.terminate_msg.as_deref().unwrap_or("");
        summary.add_row(vec![
            "Terminated".to_owned(),
            if msg.is_empty() {
                reason.as_str().to_owned()
            } else {
                format!("{} - {msg}", reason.as_str())
            },
        ]);
    }
    if let Some(ref err_msg) = snapshot.connection.last_error_msg {
        let code_prefix = snapshot
            .connection
            .last_error_code
            .map(|c| format!("[{}] ", c.as_str()))
            .unwrap_or_default();
        summary.add_row(vec![
            "Last Error".to_owned(),
            format!("{code_prefix}{err_msg}"),
        ]);
    }

    let mut mappings = Table::new();
    mappings
        .load_preset(UTF8_FULL_CONDENSED)
        .set_content_arrangement(ContentArrangement::Disabled)
        .set_header(vec![
            "Rule ID",
            "Proto",
            "LAN Target",
            "Public Address",
            "Status",
            "Health",
            "Conns",
            "Traffic (In / Out)",
            "Remark",
        ]);

    for m in &snapshot.mappings {
        let target = if m.target_ip.contains(':') {
            format!("[{}]:{}", m.target_ip, m.target_port)
        } else {
            format!("{}:{}", m.target_ip, m.target_port)
        };
        let health = match (m.target_health, m.probe_rtt_ms) {
            (h, Some(rtt)) => format!("{} ({rtt}ms)", h.as_str()),
            (h, None) => h.as_str().to_owned(),
        };
        let remark = match (&m.remark[..], m.decision_note.as_deref()) {
            ("", Some(note)) => note.to_owned(),
            (r, Some(note)) => format!("{r} [{note}]"),
            (r, None) => r.to_owned(),
        };
        mappings.add_row(vec![
            m.local_rule_id.clone(),
            m.protocol.as_str().to_uppercase(),
            target,
            m.public_addr.clone().unwrap_or_else(|| "-".to_owned()),
            m.status.as_str().to_owned(),
            health,
            m.active_conns.to_string(),
            format!("{} / {}", format_bytes(m.bytes_in), format_bytes(m.bytes_out)),
            remark,
        ]);
    }

    if snapshot.mappings.is_empty() {
        format!("{summary}\n\n(No mappings configured)")
    } else {
        format!("{summary}\n\n{mappings}")
    }
}

/// Renders [`ClientStateSnapshot`] as pretty-printed machine-readable JSON.
pub fn render_status_json(snapshot: &ClientStateSnapshot) -> Result<String> {
    Ok(serde_json::to_string_pretty(snapshot)?)
}

/// Renders local target probe results as an aligned table.
pub fn render_probe_results(results: &[IpcProbeResult]) -> String {
    if results.is_empty() {
        return "No targets to probe.".to_owned();
    }

    let mut table = Table::new();
    table
        .load_preset(UTF8_FULL_CONDENSED)
        .set_content_arrangement(ContentArrangement::Disabled)
        .set_header(vec!["Rule ID", "Proto", "Target", "State", "RTT", "Detail"]);

    for r in results {
        let target = if r.target_ip.contains(':') {
            format!("[{}]:{}", r.target_ip, r.target_port)
        } else {
            format!("{}:{}", r.target_ip, r.target_port)
        };
        let state = if r.reachable { "REACHABLE" } else { "UNREACHABLE" };
        let rtt = r
            .rtt_ms
            .map(|ms| format!("{ms} ms"))
            .unwrap_or_else(|| "-".to_owned());
        let detail = r.error_msg.clone().unwrap_or_else(|| "ok".to_owned());
        table.add_row(vec![
            r.local_rule_id.clone(),
            r.protocol.as_str().to_uppercase(),
            target,
            state.to_owned(),
            rtt,
            detail,
        ]);
    }
    table.to_string()
}

/// Renders the summary of a hot-reload operation.
pub fn render_reload_summary(data: &IpcReloadData) -> String {
    format!(
        "Reload completed: added={}, updated={}, removed={}, sync_result={}\n\n{}",
        data.added,
        data.updated,
        data.removed,
        data.sync_result.as_str(),
        render_status_table(&data.snapshot)
    )
}

/// Renders the outcome of a session renewal operation.
pub fn render_renew_summary(data: &IpcRenewData) -> String {
    let mut lines = vec![format!("Renew result: {}", data.result.as_str())];
    if let Some(exp_ms) = data.new_expires_at_ms {
        let ts = DateTime::<Utc>::from_timestamp_millis(exp_ms as i64)
            .map(|dt| dt.to_rfc3339())
            .unwrap_or_else(|| exp_ms.to_string());
        lines.push(format!("New expires_at: {ts}"));
    }
    if !data.message.is_empty() {
        lines.push(format!("Message: {}", data.message));
    } else if data.result == RenewSessionResult::PendingApproval {
        lines.push("Message: Renewal request submitted and waiting for admin approval.".to_owned());
    }
    lines.join("\n")
}

/// Renders the summary of a diagnostic ZIP export operation.
pub fn render_export_logs_summary(data: &IpcExportLogsData) -> String {
    format!(
        "Exported diagnostic archive: {} ({} bytes, {} log entries)",
        data.output_path, data.file_size, data.log_entries_count
    )
}

/// Arguments for `portgate run`.
pub struct RunArgs {
    pub config: Option<PathBuf>,
    pub duration: Option<String>,
    pub config_dir: Option<PathBuf>,
    pub bootstrap_dir: Option<PathBuf>,
    pub socket: Option<PathBuf>,
}

/// Runs the foreground PortGate tunnel client + local Unix domain socket IPC server until
/// `SIGINT` or `SIGTERM` triggers a graceful close.
pub async fn cmd_run(args: RunArgs) -> Result<()> {
    let config_dir = args.config_dir.unwrap_or_else(default_config_dir);
    let socket_path = args.socket.unwrap_or_else(default_socket_path);

    let (resolved_cfg, active_config_path) = match args.config {
        Some(path) => {
            let cfg = CliConfigFile::load(&path)
                .with_context(|| format!("failed to load config file '{}'", path.display()))?;
            (cfg, Some(path))
        }
        None => {
            let default_path = default_config_file_path(&config_dir);
            if default_path.is_file() {
                let cfg = CliConfigFile::load(&default_path).with_context(|| {
                    format!(
                        "failed to load default config file '{}'",
                        default_path.display()
                    )
                })?;
                (cfg, Some(default_path))
            } else {
                tracing::info!(
                    path = %default_path.display(),
                    "no config.toml found; starting with empty mappings list"
                );
                (ResolvedCliConfig::default(), Some(default_path))
            }
        }
    };

    let duration_sec = match args.duration {
        Some(ref raw) => parse_human_duration(raw)
            .with_context(|| format!("invalid --duration value '{raw}'"))?,
        None => resolved_cfg.default_duration_sec,
    };

    let last_phase = Arc::new(std::sync::Mutex::new(String::new()));
    let state_phase = Arc::clone(&last_phase);
    let state_cb = Arc::new(move |snap: ClientStateSnapshot| {
        let key = format!(
            "{:?}/{:?}/{:?}/{}",
            snap.connection.phase,
            snap.connection.transport,
            snap.session.status,
            snap.mappings.len()
        );
        let mut guard = state_phase.lock().unwrap_or_else(|e| e.into_inner());
        if *guard != key {
            *guard = key;
            tracing::info!(
                phase = snap.connection.phase.as_str(),
                transport = snap.connection.transport.as_str(),
                session_status = snap.session.status.map(|s| s.as_str()).unwrap_or("-"),
                remaining_sec = ?snap.session.remaining_sec,
                mappings = snap.mappings.len(),
                "client state updated"
            );
        }
    });

    let log_cb = Arc::new(move |ev: portgate_protocol::LogEvent| match ev.level {
        portgate_protocol::LogLevel::Info => {
            tracing::info!(module = %ev.module, "{}", ev.message);
        }
        portgate_protocol::LogLevel::Warn => {
            tracing::warn!(module = %ev.module, "{}", ev.message);
        }
        portgate_protocol::LogLevel::Error => {
            tracing::error!(module = %ev.module, "{}", ev.message);
        }
    });

    let core = Arc::new(
        ClientCore::new(ClientCoreOptions {
            config_dir: Some(config_dir),
            bootstrap_hint_dir: args.bootstrap_dir,
            state_callback: Some(state_cb),
            log_callback: Some(log_cb),
            ..Default::default()
        })
        .context("failed to initialize ClientCore")?,
    );

    let handler = Arc::new(CoreIpcHandler::new(Arc::clone(&core), active_config_path));
    let ipc_server = IpcServer::start(socket_path.clone(), handler)
        .await
        .with_context(|| format!("failed to start local IPC socket '{}'", socket_path.display()))?;

    tracing::info!(socket = %ipc_server.socket_path().display(), "local IPC server listening");

    if let Err(err) = core
        .connect(
            resolved_cfg.session_remark,
            duration_sec,
            resolved_cfg.mappings,
        )
        .await
    {
        ipc_server.stop().await;
        let _ = core.shutdown().await;
        return Err(err).context("failed to initiate tunnel connection");
    }

    wait_for_shutdown_signal().await;
    tracing::info!("received termination signal; performing graceful disconnect");

    ipc_server.stop().await;
    let released = core.disconnect().await.unwrap_or(0);
    let _ = core.shutdown().await;
    tracing::info!(released_ports = released, "PortGate client exited cleanly");
    Ok(())
}

/// Queries status over IPC and returns formatted text (table or JSON).
pub async fn cmd_status(socket: Option<PathBuf>, json: bool) -> Result<String> {
    let socket_path = socket.unwrap_or_else(default_socket_path);
    let resp: portgate_protocol::IpcResponse<ClientStateSnapshot> =
        send_ipc_request(&socket_path, &IpcRequest::status()).await?;
    if !resp.ok {
        bail!(
            "status failed ({}): {}",
            resp.code.map(|c| c.as_str()).unwrap_or("ERROR"),
            resp.message
        );
    }
    let snapshot = resp
        .data
        .context("daemon returned empty status payload")?;
    if json {
        render_status_json(&snapshot)
    } else {
        Ok(render_status_table(&snapshot))
    }
}

/// Triggers zero-downtime hot reload over IPC and returns formatted summary.
pub async fn cmd_reload(config: Option<PathBuf>, socket: Option<PathBuf>) -> Result<String> {
    let socket_path = socket.unwrap_or_else(default_socket_path);
    let req = IpcRequest::Reload(IpcReloadParams {
        config_path: config.map(|p| p.display().to_string()),
    });
    let resp: portgate_protocol::IpcResponse<IpcReloadData> =
        send_ipc_request(&socket_path, &req).await?;
    if !resp.ok {
        bail!(
            "reload failed ({}): {}",
            resp.code.map(|c| c.as_str()).unwrap_or("ERROR"),
            resp.message
        );
    }
    let data = resp
        .data
        .context("daemon returned empty reload payload")?;
    Ok(render_reload_summary(&data))
}

/// Requests session renewal over IPC and returns formatted summary.
pub async fn cmd_renew(
    duration: &str,
    reason: Option<String>,
    socket: Option<PathBuf>,
) -> Result<String> {
    let extend_duration_sec =
        parse_human_duration(duration).with_context(|| format!("invalid duration '{duration}'"))?;
    let socket_path = socket.unwrap_or_else(default_socket_path);
    let req = IpcRequest::Renew(IpcRenewParams {
        extend_duration_sec,
        reason,
    });
    let resp: portgate_protocol::IpcResponse<IpcRenewData> =
        send_ipc_request(&socket_path, &req).await?;
    if !resp.ok {
        bail!(
            "renew failed ({}): {}",
            resp.code.map(|c| c.as_str()).unwrap_or("ERROR"),
            resp.message
        );
    }
    let data = resp.data.context("daemon returned empty renew payload")?;
    Ok(render_renew_summary(&data))
}

/// Probes configured LAN targets locally (independent of server availability).
///
/// If a running daemon is reachable on `socket`, forwards the local probe via IPC so the
/// daemon's live snapshot also reflects updated `probe_rtt_ms` / `probe_error`; otherwise
/// executes the local probe directly in-process.
pub async fn cmd_probe(
    config: Option<PathBuf>,
    socket: Option<PathBuf>,
    config_dir: Option<PathBuf>,
) -> Result<String> {
    let explicit_targets = match config {
        Some(ref path) => {
            let resolved = CliConfigFile::load(path)
                .with_context(|| format!("failed to load config file '{}'", path.display()))?;
            Some(resolved.to_probe_targets())
        }
        None => None,
    };

    let socket_path = socket.unwrap_or_else(default_socket_path);
    let ipc_req = IpcRequest::Probe(IpcProbeParams {
        targets: explicit_targets.clone(),
    });
    if let Ok(resp) = send_ipc_request::<IpcProbeData>(&socket_path, &ipc_req).await {
        if resp.ok {
            if let Some(data) = resp.data {
                return Ok(render_probe_results(&data.results));
            }
        }
    }

    // Offline / daemon-not-running path: directly probe locally without server dependency.
    let targets = match explicit_targets {
        Some(t) => t,
        None => {
            let dir = config_dir.unwrap_or_else(default_config_dir);
            let cfg_path = default_config_file_path(&dir);
            let resolved = CliConfigFile::load(&cfg_path).with_context(|| {
                format!(
                    "daemon is not running and failed to load '{}'",
                    cfg_path.display()
                )
            })?;
            resolved.to_probe_targets()
        }
    };

    let results = probe_targets_concurrent(targets, DEFAULT_PROBE_TIMEOUT).await;
    Ok(render_probe_results(&results))
}

/// Exports diagnostic logs ZIP, preferring the running daemon via IPC and falling back
/// to offline local log directory packaging when the daemon is not running.
pub async fn cmd_export_logs(
    output: &Path,
    socket: Option<PathBuf>,
    config_dir: Option<PathBuf>,
) -> Result<String> {
    let abs_out = absolutize_path(output).unwrap_or_else(|_| output.to_path_buf());
    let socket_path = socket.unwrap_or_else(default_socket_path);
    let req = IpcRequest::ExportLogs(IpcExportLogsParams {
        output_path: abs_out.display().to_string(),
    });

    if let Ok(resp) = send_ipc_request::<IpcExportLogsData>(&socket_path, &req).await {
        if resp.ok {
            if let Some(data) = resp.data {
                return Ok(render_export_logs_summary(&data));
            }
        } else {
            bail!(
                "export-logs failed ({}): {}",
                resp.code.map(|c| c.as_str()).unwrap_or("ERROR"),
                resp.message
            );
        }
    }

    let dir = config_dir.unwrap_or_else(default_config_dir);
    let data = export_offline_logs_zip(&dir, &abs_out)
        .with_context(|| format!("failed to export offline logs from '{}'", dir.display()))?;
    Ok(render_export_logs_summary(&data))
}

/// Executes `portgate service <install|uninstall|start|stop>`.
pub fn cmd_service_install(
    config: Option<PathBuf>,
    config_dir: Option<PathBuf>,
    socket: Option<PathBuf>,
    user_mode: bool,
) -> Result<String> {
    let exe = std::env::current_exe().context("failed to determine current executable path")?;
    let effective_dir = config_dir
        .clone()
        .unwrap_or_else(default_config_dir);
    let cfg_path = config.unwrap_or_else(|| default_config_file_path(&effective_dir));
    let spec = SystemdUnitSpec {
        binary_path: absolutize_path(&exe)?,
        config_path: absolutize_path(&cfg_path)?,
        config_dir: config_dir.as_deref().map(absolutize_path).transpose()?,
        socket_path: socket.as_deref().map(absolutize_path).transpose()?,
        user_mode,
    };
    let installed_path = install_service(&spec)?;
    Ok(format!(
        "Installed and enabled systemd unit at {}",
        installed_path.display()
    ))
}

pub fn cmd_service_uninstall(user_mode: bool) -> Result<String> {
    let path = uninstall_service(user_mode)?;
    Ok(format!("Removed systemd unit {}", path.display()))
}

pub fn cmd_service_start(user_mode: bool) -> Result<String> {
    start_service(user_mode)?;
    Ok("Started portgate.service".to_owned())
}

pub fn cmd_service_stop(user_mode: bool) -> Result<String> {
    stop_service(user_mode)?;
    Ok("Stopped portgate.service".to_owned())
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                match sigterm.as_mut() {
                    Some(s) => { s.recv().await; }
                    None => std::future::pending::<()>().await,
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
