//! Integration tests for Linux CLI local Unix domain socket IPC (all 5 NDJSON commands),
//! strict `0600` socket permissions, stale socket cleanup, offline probe/export fallback,
//! table/JSON rendering, and systemd unit generation.

use std::fs;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use portgate_client_cli::commands::{
    cmd_export_logs, cmd_probe, cmd_reload, cmd_renew, cmd_status, render_status_json,
    render_status_table,
};
use portgate_client_cli::ipc::{send_ipc_request, CoreIpcHandler, IpcError, IpcHandler, IpcServer};
use portgate_client_cli::service::{render_systemd_unit, SystemdUnitSpec};
use portgate_client_core::{ClientCore, ClientCoreOptions, BOOTSTRAP_HINT_FILENAME};
use portgate_protocol::{
    AllowedProtocols, ApprovalMode, BootstrapConfig, ClientConnectionSnapshot,
    ClientIdentitySnapshot, ClientMappingSnapshot, ClientSessionSnapshot, ClientStateSnapshot,
    ConnectionPhase, IdentityQuota, IpcExportLogsData, IpcProbeData, IpcProbeResult, IpcReloadData,
    IpcRenewData, IpcRequest, IpcResponse, MappingProtocol, MappingStatus, RenewSessionResult,
    SessionStatus, SyncMappingsResult, TargetHealth, TransportKind, BOOTSTRAP_SCHEMA_VERSION,
};
use tempfile::TempDir;
use tokio::net::{TcpListener, UdpSocket};

struct MockConnectedIpcHandler {
    snapshot: ClientStateSnapshot,
}

impl MockConnectedIpcHandler {
    fn sample() -> Self {
        let snapshot = ClientStateSnapshot {
            identity: ClientIdentitySnapshot {
                loaded: true,
                identity_id: Some("ident-cli-01".to_owned()),
                identity_name: Some("Factory-Line-B".to_owned()),
                server_addr: Some("gw.portgate.example:443".to_owned()),
                approval_mode: Some(ApprovalMode::Auto),
                quota: Some(IdentityQuota {
                    max_mappings_per_session: 10,
                    allowed_protocols: AllowedProtocols::Both,
                    max_single_duration_sec: 28_800,
                    max_total_duration_sec: 86_400,
                    bandwidth_limit_kbps: 0,
                }),
            },
            connection: ClientConnectionSnapshot {
                phase: ConnectionPhase::Connected,
                transport: TransportKind::Quic,
                rtt_ms: Some(18),
                reconnect_in_sec: None,
                last_error_code: None,
                last_error_msg: None,
            },
            session: ClientSessionSnapshot {
                session_id: Some("sess-cli-999".to_owned()),
                session_remark: "PLC Maintenance".to_owned(),
                status: Some(SessionStatus::Active),
                remaining_sec: Some(600),
                expires_at_ms: Some(1_900_000_000_000),
                pending_approval: None,
                terminate_reason: None,
                terminate_msg: None,
                expiring_soon: true,
            },
            mappings: vec![ClientMappingSnapshot {
                local_rule_id: "plc-ssh".to_owned(),
                mapping_id: Some("map-1".to_owned()),
                protocol: MappingProtocol::Tcp,
                target_ip: "192.168.10.20".to_owned(),
                target_port: 22,
                remark: "PLC SSH".to_owned(),
                public_addr: Some("gw.portgate.example:20105".to_owned()),
                status: MappingStatus::Listening,
                target_health: TargetHealth::Ok,
                probe_rtt_ms: Some(2),
                probe_error: None,
                active_conns: 3,
                bytes_in: 4096,
                bytes_out: 1_572_864,
                decision_note: None,
            }],
        };
        Self { snapshot }
    }
}

impl IpcHandler for MockConnectedIpcHandler {
    fn handle(
        &self,
        request: IpcRequest,
    ) -> Pin<Box<dyn Future<Output = IpcResponse<serde_json::Value>> + Send + '_>> {
        Box::pin(async move {
            match request {
                IpcRequest::Status(_) => {
                    IpcResponse::ok(serde_json::to_value(&self.snapshot).unwrap())
                }
                IpcRequest::Reload(_params) => {
                    let data = IpcReloadData {
                        added: 1,
                        updated: 1,
                        removed: 0,
                        sync_result: SyncMappingsResult::Applied,
                        snapshot: self.snapshot.clone(),
                    };
                    IpcResponse::ok(serde_json::to_value(data).unwrap())
                }
                IpcRequest::Renew(params) => {
                    let data = IpcRenewData {
                        result: RenewSessionResult::Approved,
                        new_expires_at_ms: Some(1_900_000_000_000 + params.extend_duration_sec * 1000),
                        message: format!(
                            "extended by {}s ({})",
                            params.extend_duration_sec,
                            params.reason.as_deref().unwrap_or("none")
                        ),
                    };
                    IpcResponse::ok(serde_json::to_value(data).unwrap())
                }
                IpcRequest::Probe(_params) => {
                    let data = IpcProbeData {
                        results: vec![IpcProbeResult {
                            local_rule_id: "plc-ssh".to_owned(),
                            protocol: MappingProtocol::Tcp,
                            target_ip: "192.168.10.20".to_owned(),
                            target_port: 22,
                            reachable: true,
                            rtt_ms: Some(3),
                            error_msg: None,
                        }],
                    };
                    IpcResponse::ok(serde_json::to_value(data).unwrap())
                }
                IpcRequest::ExportLogs(params) => {
                    fs::write(&params.output_path, b"PK\x03\x04mock-zip").unwrap();
                    let data = IpcExportLogsData {
                        output_path: params.output_path,
                        file_size: 12,
                        log_entries_count: 42,
                    };
                    IpcResponse::ok(serde_json::to_value(data).unwrap())
                }
            }
        })
    }
}

#[cfg(unix)]
#[tokio::test]
async fn ipc_socket_permissions_stale_cleanup_and_all_five_commands() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDir::new().unwrap();
    let sock_path = tmp.path().join("portgate-test.sock");

    // Pre-create a stale dead file at sock_path to verify stale cleanup on bind.
    fs::write(&sock_path, b"stale-socket-placeholder").unwrap();

    let handler = Arc::new(MockConnectedIpcHandler::sample());
    let server = IpcServer::start(sock_path.clone(), handler.clone())
        .await
        .unwrap();

    // Verify strict 0600 permissions on the Unix domain socket.
    let mode = fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "IPC socket permissions must be strictly 0600");

    // Starting a second server on the same active socket must fail with AlreadyRunning.
    let dup_err = IpcServer::start(sock_path.clone(), handler)
        .await
        .err()
        .expect("second bind on live socket must fail");
    assert!(matches!(dup_err, IpcError::AlreadyRunning(_)));

    // 1. status (table + JSON)
    let table_out = cmd_status(Some(sock_path.clone()), false).await.unwrap();
    assert!(table_out.contains("Factory-Line-B"));
    assert!(table_out.contains("QUIC"));
    assert!(table_out.contains("18 ms"));
    assert!(table_out.contains("EXPIRING SOON"));
    assert!(table_out.contains("gw.portgate.example:20105"));
    assert!(table_out.contains("1.50 MiB"));

    let json_out = cmd_status(Some(sock_path.clone()), true).await.unwrap();
    let decoded_snap: ClientStateSnapshot = serde_json::from_str(&json_out).unwrap();
    assert_eq!(decoded_snap.session.session_id.as_deref(), Some("sess-cli-999"));
    assert_eq!(render_status_table(&decoded_snap), table_out);
    assert_eq!(render_status_json(&decoded_snap).unwrap(), json_out);

    // 2. reload
    let reload_out = cmd_reload(None, Some(sock_path.clone())).await.unwrap();
    assert!(reload_out.contains("added=1, updated=1, removed=0, sync_result=applied"));

    // 3. renew
    let renew_out = cmd_renew("1h30m", Some("shift handover".to_owned()), Some(sock_path.clone()))
        .await
        .unwrap();
    assert!(renew_out.contains("Renew result: approved"));
    assert!(renew_out.contains("5400s"));

    // 4. probe
    let probe_out = cmd_probe(None, Some(sock_path.clone()), None).await.unwrap();
    assert!(probe_out.contains("plc-ssh"));
    assert!(probe_out.contains("REACHABLE"));
    assert!(probe_out.contains("3 ms"));

    // 5. export_logs
    let zip_out = tmp.path().join("cli-export.zip");
    let export_out = cmd_export_logs(&zip_out, Some(sock_path.clone()), None)
        .await
        .unwrap();
    assert!(export_out.contains("42 log entries"));
    assert!(zip_out.is_file());

    // Stop server and confirm socket file is removed cleanly.
    server.stop().await;
    assert!(!sock_path.exists());
}

#[cfg(unix)]
#[tokio::test]
async fn core_ipc_handler_real_probe_and_offline_export_logs() {
    let tmp = TempDir::new().unwrap();
    let config_dir = tmp.path().join("config");
    let hint_dir = tmp.path().join("hint");
    fs::create_dir_all(&hint_dir).unwrap();

    let cfg = BootstrapConfig {
        schema_version: BOOTSTRAP_SCHEMA_VERSION,
        server_host: "127.0.0.1".to_owned(),
        server_port: 443,
        enable_quic: false,
        server_cert_sha256: None,
        identity_id: "id-cli-real".to_owned(),
        identity_name: "CLI-Real-Node".to_owned(),
        identity_secret: "CLI_TEST_SECRET_DO_NOT_LEAK".to_owned(),
    };
    fs::write(
        hint_dir.join(BOOTSTRAP_HINT_FILENAME),
        serde_json::to_vec_pretty(&cfg).unwrap(),
    )
    .unwrap();

    // Start local TCP listener and local UDP echo server + dead TCP port.
    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_port = tcp_listener.local_addr().unwrap().port();
    let accept_task = tokio::spawn(async move {
        let _ = tcp_listener.accept().await;
        let _ = tcp_listener.accept().await;
    });

    let dead_port = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap().port()
    };

    let udp_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_port = udp_sock.local_addr().unwrap().port();
    let udp_task = tokio::spawn(async move {
        let mut buf = [0u8; 64];
        for _ in 0..2 {
            if let Ok((n, peer)) = udp_sock.recv_from(&mut buf).await {
                let _ = udp_sock.send_to(&buf[..n], peer).await;
            }
        }
    });

    let config_toml_path = tmp.path().join("config.toml");
    fs::write(
        &config_toml_path,
        format!(
            r#"
[session]
remark = "local-probe-node"
default_duration = "2h"

[[mappings]]
id = "tcp-live"
protocol = "tcp"
target = "127.0.0.1:{tcp_port}"
remark = "Live TCP"

[[mappings]]
id = "tcp-dead"
protocol = "tcp"
target = "127.0.0.1:{dead_port}"
remark = "Dead TCP"

[[mappings]]
protocol = "udp"
target = "127.0.0.1:{udp_port}"
remark = "Live UDP"
"#
        ),
    )
    .unwrap();

    let core = Arc::new(
        ClientCore::new(ClientCoreOptions {
            config_dir: Some(config_dir.clone()),
            bootstrap_hint_dir: Some(hint_dir),
            ..Default::default()
        })
        .unwrap(),
    );

    let sock_path = tmp.path().join("real-core.sock");
    let handler = Arc::new(CoreIpcHandler::new(
        Arc::clone(&core),
        Some(config_toml_path.clone()),
    ));
    let server = IpcServer::start(sock_path.clone(), handler).await.unwrap();

    // Live IPC probe against real local sockets (without needing any tunnel server online!).
    let probe_resp: IpcResponse<IpcProbeData> =
        send_ipc_request(&sock_path, &IpcRequest::Probe(Default::default()))
            .await
            .unwrap();
    assert!(probe_resp.ok);
    let results = probe_resp.data.unwrap().results;
    assert_eq!(results.len(), 3);
    assert!(results[0].reachable);
    assert!(!results[1].reachable);
    assert!(results[2].reachable);

    // Live IPC export_logs produces a real ZIP archive.
    let live_zip = tmp.path().join("live.zip");
    let export_msg = cmd_export_logs(&live_zip, Some(sock_path.clone()), Some(config_dir.clone()))
        .await
        .unwrap();
    assert!(export_msg.contains("Exported diagnostic archive"));
    assert!(fs::metadata(&live_zip).unwrap().len() > 0);

    // Shut down daemon and verify BOTH offline probe and offline export-logs succeed!
    server.stop().await;
    core.shutdown().await.unwrap();

    let offline_probe = cmd_probe(
        Some(config_toml_path),
        Some(sock_path.clone()),
        Some(config_dir.clone()),
    )
    .await
    .unwrap();
    assert!(offline_probe.contains("tcp-live"));
    assert!(offline_probe.contains("REACHABLE"));
    assert!(offline_probe.contains("UNREACHABLE"));

    let offline_zip = tmp.path().join("offline.zip");
    let offline_export =
        cmd_export_logs(&offline_zip, Some(sock_path), Some(config_dir))
            .await
            .unwrap();
    assert!(offline_export.contains("Exported diagnostic archive"));
    assert!(fs::metadata(&offline_zip).unwrap().len() > 0);

    // Verify systemd unit generation output as part of integration checks.
    let unit = render_systemd_unit(&SystemdUnitSpec {
        binary_path: "/usr/local/bin/portgate".into(),
        config_path: "/etc/portgate/config.toml".into(),
        config_dir: Some("/etc/portgate".into()),
        socket_path: None,
        user_mode: false,
    });
    assert!(unit.contains("[Unit]"));
    assert!(unit.contains("ExecStart=/usr/local/bin/portgate run --config /etc/portgate/config.toml --config-dir /etc/portgate"));
    assert!(unit.contains("WantedBy=multi-user.target"));

    accept_task.abort();
    udp_task.abort();
}
