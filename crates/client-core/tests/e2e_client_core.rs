//! End-to-end integration tests for `portgate-client-core` against real TLS 1.3 + Yamux
//! and QUIC mock tunnel servers, plus real local TCP/UDP servers.

use std::fs;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use parking_lot::Mutex;
use portgate_client_core::{
    unix_now_ms, ClientCore, ClientCoreOptions, ReconnectBackoffConfig, BOOTSTRAP_HINT_FILENAME,
};
use portgate_protocol::{
    AllowedProtocols, ApprovalMode, BootstrapConfig, ConnectionPhase, ControlFrame, ControlMessage,
    ErrorCode, GracefulCloseAck, HelloReq, HelloResp, IdentityQuota, IpcProbeTarget,
    MappingProtocol, MappingRuleInput, MappingSnapshot, MappingStatus, Pong, RenewSessionResp,
    RenewSessionResult, SessionStatus, SessionTerminatePush, StateSnapshot, SyncMappingsReq,
    SyncMappingsResp, SyncMappingsResult, TargetHealth, TargetHealthReport, TcpOpenAck,
    TcpOpenHeader, TerminateReason, TransportKind, UdpDatagramFrame, BOOTSTRAP_SCHEMA_VERSION,
};
use portgate_transport::{
    accept_tls_alpn, build_server_tls_config, build_tls_acceptor, generate_self_signed_cert,
    open_tcp_data_stream, QuicServerEndpoint, TransportError, TunnelRole, TunnelSession,
    YamuxOptions,
};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio_util::sync::CancellationToken;
use zip::ZipArchive;

async fn spawn_tcp_echo_server() -> (SocketAddr, CancellationToken) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let cancel = CancellationToken::new();
    let c = cancel.clone();
    tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                _ = c.cancelled() => break,
                res = listener.accept() => res,
            };
            let Ok((mut sock, _)) = accepted else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = sock.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if sock.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    (addr, cancel)
}

async fn spawn_udp_echo_server() -> (SocketAddr, CancellationToken) {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    let cancel = CancellationToken::new();
    let c = cancel.clone();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        loop {
            let recv = tokio::select! {
                _ = c.cancelled() => break,
                res = sock.recv_from(&mut buf) => res,
            };
            let Ok((n, peer)) = recv else {
                break;
            };
            let _ = sock.send_to(&buf[..n], peer).await;
        }
    });
    (addr, cancel)
}

async fn unused_tcp_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    l.local_addr().unwrap().port()
}

async fn unused_udp_port() -> u16 {
    let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    s.local_addr().unwrap().port()
}

fn write_hint_bootstrap(
    hint_dir: &TempDir,
    port: u16,
    enable_quic: bool,
    fingerprint: &str,
    secret: &str,
) {
    let cfg = BootstrapConfig {
        schema_version: BOOTSTRAP_SCHEMA_VERSION,
        server_host: "127.0.0.1".to_owned(),
        server_port: port,
        enable_quic,
        server_cert_sha256: Some(fingerprint.to_owned()),
        identity_id: "ident-e2e-001".to_owned(),
        identity_name: "E2E-Field-Node".to_owned(),
        identity_secret: secret.to_owned(),
    };
    fs::write(
        hint_dir.path().join(BOOTSTRAP_HINT_FILENAME),
        serde_json::to_vec_pretty(&cfg).unwrap(),
    )
    .unwrap();
}

fn sample_quota() -> IdentityQuota {
    IdentityQuota {
        max_mappings_per_session: 10,
        allowed_protocols: AllowedProtocols::Both,
        max_single_duration_sec: 28_800,
        max_total_duration_sec: 86_400,
        bandwidth_limit_kbps: 0,
    }
}

#[tokio::test]
async fn local_tcp_and_udp_probing_and_snapshot_writeback() {
    let (tcp_addr, tcp_cancel) = spawn_tcp_echo_server().await;
    let dead_tcp_port = unused_tcp_port().await;

    let (udp_echo_addr, udp_cancel) = spawn_udp_echo_server().await;
    let silent_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let silent_udp_addr = silent_udp.local_addr().unwrap();
    let dead_udp_port = unused_udp_port().await;

    let cfg_dir = TempDir::new().unwrap();
    let hint_dir = TempDir::new().unwrap();

    // Seed mappings.json draft so probe_targets writeback into ClientStateSnapshot is verified.
    let seeded_mappings = vec![
        MappingRuleInput {
            local_rule_id: "tcp-open".to_owned(),
            protocol: MappingProtocol::Tcp,
            target_ip: "127.0.0.1".to_owned(),
            target_port: tcp_addr.port(),
            remark: Some("open tcp".to_owned()),
        },
        MappingRuleInput {
            local_rule_id: "tcp-closed".to_owned(),
            protocol: MappingProtocol::Tcp,
            target_ip: "127.0.0.1".to_owned(),
            target_port: dead_tcp_port,
            remark: Some("closed tcp".to_owned()),
        },
    ];
    fs::write(
        cfg_dir.path().join(portgate_client_core::MAPPINGS_DRAFT_FILENAME),
        serde_json::to_vec_pretty(&seeded_mappings).unwrap(),
    )
    .unwrap();

    let core = ClientCore::new(ClientCoreOptions {
        config_dir: Some(cfg_dir.path().to_path_buf()),
        bootstrap_hint_dir: Some(hint_dir.path().to_path_buf()),
        probe_timeout: Some(Duration::from_secs(2)),
        ..Default::default()
    })
    .unwrap();

    let targets = vec![
        IpcProbeTarget {
            local_rule_id: "tcp-open".to_owned(),
            protocol: MappingProtocol::Tcp,
            target_ip: "127.0.0.1".to_owned(),
            target_port: tcp_addr.port(),
        },
        IpcProbeTarget {
            local_rule_id: "tcp-closed".to_owned(),
            protocol: MappingProtocol::Tcp,
            target_ip: "127.0.0.1".to_owned(),
            target_port: dead_tcp_port,
        },
        IpcProbeTarget {
            local_rule_id: "udp-echo".to_owned(),
            protocol: MappingProtocol::Udp,
            target_ip: "127.0.0.1".to_owned(),
            target_port: udp_echo_addr.port(),
        },
        IpcProbeTarget {
            local_rule_id: "udp-silent".to_owned(),
            protocol: MappingProtocol::Udp,
            target_ip: "127.0.0.1".to_owned(),
            target_port: silent_udp_addr.port(),
        },
        IpcProbeTarget {
            local_rule_id: "udp-closed".to_owned(),
            protocol: MappingProtocol::Udp,
            target_ip: "127.0.0.1".to_owned(),
            target_port: dead_udp_port,
        },
        IpcProbeTarget {
            local_rule_id: "bad-domain".to_owned(),
            protocol: MappingProtocol::Tcp,
            target_ip: "localhost".to_owned(),
            target_port: 80,
        },
    ];

    let results = core.probe_targets(Some(targets)).await.unwrap();
    assert_eq!(results.len(), 6);

    assert!(results[0].reachable);
    assert!(results[0].rtt_ms.is_some());
    assert!(results[0].error_msg.is_none());

    assert!(!results[1].reachable);
    assert!(results[1].error_msg.is_some());

    assert!(results[2].reachable);
    assert!(results[2].rtt_ms.is_some());

    assert!(results[3].reachable);
    assert!(results[3].rtt_ms.is_some());

    assert!(!results[4].reachable);
    assert!(results[4].error_msg.is_some());

    assert!(!results[5].reachable);
    assert!(results[5]
        .error_msg
        .as_deref()
        .unwrap_or("")
        .contains("hostnames are forbidden"));

    // Verify probe results were written back to matching mappings inside ClientStateSnapshot.
    let updated_snap = core
        .wait_until(
            |s| {
                s.mappings.len() == 2
                    && s.mappings[0].target_health == TargetHealth::Ok
                    && s.mappings[1].target_health == TargetHealth::Unreachable
            },
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    assert!(updated_snap.mappings[0].probe_rtt_ms.is_some());
    assert!(updated_snap.mappings[0].probe_error.is_none());
    assert!(updated_snap.mappings[1].probe_rtt_ms.is_none());
    assert!(updated_snap.mappings[1].probe_error.is_some());

    drop(silent_udp);
    tcp_cancel.cancel();
    udp_cancel.cancel();
    core.shutdown().await.unwrap();
}

#[tokio::test]
async fn tls_e2e_clock_skew_forwarding_security_hot_reload_renew_and_graceful_close() {
    let cert = generate_self_signed_cert(["127.0.0.1", "localhost"]).unwrap();
    let server_tls =
        build_server_tls_config(vec![cert.cert_der.clone()], cert.key_der.clone_key()).unwrap();
    let acceptor = build_tls_acceptor(server_tls);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = listener.local_addr().unwrap();

    let (tcp_echo_1, tcp1_cancel) = spawn_tcp_echo_server().await;
    let dead_tcp_port_2 = unused_tcp_port().await;
    let (tcp_echo_3, tcp3_cancel) = spawn_tcp_echo_server().await;
    let (udp_echo_4, udp4_cancel) = spawn_udp_echo_server().await;

    let secret = "SUPER_SECRET_E2E_KEY_XYZ_888";
    let cfg_dir = TempDir::new().unwrap();
    let hint_dir = TempDir::new().unwrap();
    write_hint_bootstrap(
        &hint_dir,
        server_addr.port(),
        false,
        &cert.fingerprint_sha256,
        secret,
    );

    // Intentionally skew server clock by +1 hour relative to client local clock.
    let clock_skew_ms: u64 = 3_600_000;
    let health_reports: Arc<Mutex<Vec<TargetHealthReport>>> = Arc::new(Mutex::new(Vec::new()));
    let health_reports_srv = Arc::clone(&health_reports);
    let graceful_close_received = Arc::new(AtomicUsize::new(0));
    let graceful_srv = Arc::clone(&graceful_close_received);
    let hello_seen: Arc<Mutex<Option<HelloReq>>> = Arc::new(Mutex::new(None));
    let hello_srv = Arc::clone(&hello_seen);

    let (session_ready_tx, session_ready_rx) = tokio::sync::oneshot::channel::<TunnelSession>();
    let (hot_reload_done_tx, hot_reload_done_rx) = tokio::sync::oneshot::channel::<()>();
    let hot_reload_tx_cell = Arc::new(Mutex::new(Some(hot_reload_done_tx)));

    let server_task = tokio::spawn(async move {
        let (tcp_stream, peer) = listener.accept().await.unwrap();
        let (tls_stream, alpn) = accept_tls_alpn(&acceptor, tcp_stream).await.unwrap();
        assert!(alpn.is_tunnel());

        let tunnel = TunnelSession::from_yamux(
            tls_stream,
            TunnelRole::Server,
            Some(peer),
            YamuxOptions::default(),
        );
        let mut ctrl = tunnel.accept_control_channel().await.unwrap();

        // 1. HelloReq -> HelloResp (with +1h skewed server clock)
        let hello_frame = ctrl.recv_frame().await.unwrap().unwrap();
        let ControlMessage::HelloReq(hello_req) = hello_frame.message else {
            panic!("expected HelloReq");
        };
        *hello_srv.lock() = Some(hello_req);

        let skewed_now = unix_now_ms() + clock_skew_ms;
        ctrl.send_frame(ControlFrame::new(
            hello_frame.request_id,
            ControlMessage::HelloResp(HelloResp {
                accepted: true,
                error_code: None,
                error_msg: None,
                session_id: Some("sess-e2e-tls".to_owned()),
                resumed: false,
                approval_mode: Some(ApprovalMode::Auto),
                quota: Some(sample_quota()),
                server_now_ms: skewed_now,
                snapshot: None,
            }),
        ))
        .await
        .unwrap();

        // Expose tunnel session handle to test assertions once initial sync finishes.
        let mut session_ready_tx = Some(session_ready_tx);
        let mut current_expires_ms = skewed_now + 600_000; // 600s <= 900s => expiring_soon = true

        while let Ok(Some(frame)) = ctrl.recv_frame().await {
            match frame.message {
                ControlMessage::SyncMappingsReq(req) => {
                    let now_srv = unix_now_ms() + clock_skew_ms;
                    let mut mappings = Vec::new();
                    for rule in &req.mappings {
                        let (slot, status, pub_port) = match rule.local_rule_id.as_str() {
                            "r1-tcp-echo" => (1, MappingStatus::Listening, Some(20001)),
                            "r2-tcp-dead" => (2, MappingStatus::Listening, Some(20002)),
                            "r3-tcp-new" => (3, MappingStatus::Listening, Some(20003)),
                            "r4-udp-echo" => (4, MappingStatus::Listening, Some(20004)),
                            "r5-tcp-paused" => (5, MappingStatus::PausedByAdmin, Some(20005)),
                            _ => (99, MappingStatus::Listening, Some(20099)),
                        };
                        mappings.push(MappingSnapshot {
                            mapping_id: format!("map-{slot}"),
                            local_rule_id: rule.local_rule_id.clone(),
                            mapping_slot: slot,
                            protocol: rule.protocol,
                            target_ip: rule.target_ip.clone(),
                            target_port: rule.target_port,
                            remark: rule.remark.clone().unwrap_or_default(),
                            public_port: pub_port,
                            status,
                            target_health: TargetHealth::Unknown,
                            active_conns: 0,
                            bytes_in: 0,
                            bytes_out: 0,
                            decision_note: None,
                        });
                    }
                    let snap = StateSnapshot {
                        server_now_ms: now_srv,
                        session_id: "sess-e2e-tls".to_owned(),
                        session_status: SessionStatus::Active,
                        expires_at_ms: Some(current_expires_ms),
                        public_host: "gw.example.com".to_owned(),
                        pending_approval: None,
                        mappings,
                    };
                    ctrl.send_frame(ControlFrame::new(
                        frame.request_id,
                        ControlMessage::SyncMappingsResp(SyncMappingsResp {
                            result: SyncMappingsResult::Applied,
                            approval_id: None,
                            error_code: None,
                            error_msg: None,
                            snapshot: Some(snap),
                        }),
                    ))
                    .await
                    .unwrap();

                    if let Some(tx) = session_ready_tx.take() {
                        let _ = tx.send(tunnel.clone());
                    } else if let Some(tx) = hot_reload_tx_cell.lock().take() {
                        let _ = tx.send(());
                    }
                }
                ControlMessage::Ping(ping) => {
                    let now_srv = unix_now_ms() + clock_skew_ms;
                    ctrl.send_frame(ControlFrame::new(
                        frame.request_id,
                        ControlMessage::Pong(Pong {
                            echo_client_ts_ms: ping.client_ts_ms,
                            server_now_ms: now_srv,
                        }),
                    ))
                    .await
                    .unwrap();
                }
                ControlMessage::TargetHealthReport(report) => {
                    health_reports_srv.lock().push(report);
                }
                ControlMessage::RenewSessionReq(req) => {
                    let now_srv = unix_now_ms() + clock_skew_ms;
                    current_expires_ms = now_srv + 600_000 + req.extend_duration_sec * 1000;
                    let snap = StateSnapshot {
                        server_now_ms: now_srv,
                        session_id: "sess-e2e-tls".to_owned(),
                        session_status: SessionStatus::Active,
                        expires_at_ms: Some(current_expires_ms),
                        public_host: "gw.example.com".to_owned(),
                        pending_approval: None,
                        mappings: vec![],
                    };
                    ctrl.send_frame(ControlFrame::new(
                        frame.request_id,
                        ControlMessage::RenewSessionResp(RenewSessionResp {
                            result: RenewSessionResult::Approved,
                            approval_id: None,
                            new_expires_at_ms: Some(current_expires_ms),
                            error_code: None,
                            error_msg: None,
                            snapshot: Some(snap),
                        }),
                    ))
                    .await
                    .unwrap();
                }
                ControlMessage::GracefulCloseReq(_) => {
                    graceful_srv.fetch_add(1, Ordering::SeqCst);
                    ctrl.send_frame(ControlFrame::new(
                        frame.request_id,
                        ControlMessage::GracefulCloseAck(GracefulCloseAck {
                            released_ports_count: 3,
                        }),
                    ))
                    .await
                    .unwrap();
                    break;
                }
                _ => {}
            }
        }
    });

    let core = ClientCore::new(ClientCoreOptions {
        config_dir: Some(cfg_dir.path().to_path_buf()),
        bootstrap_hint_dir: Some(hint_dir.path().to_path_buf()),
        ping_interval: Some(Duration::from_millis(120)),
        health_report_throttle: Some(Duration::from_secs(15)),
        ..Default::default()
    })
    .unwrap();

    let initial_mappings = vec![
        MappingRuleInput {
            local_rule_id: "r1-tcp-echo".to_owned(),
            protocol: MappingProtocol::Tcp,
            target_ip: "127.0.0.1".to_owned(),
            target_port: tcp_echo_1.port(),
            remark: Some("echo-1".to_owned()),
        },
        MappingRuleInput {
            local_rule_id: "r2-tcp-dead".to_owned(),
            protocol: MappingProtocol::Tcp,
            target_ip: "127.0.0.1".to_owned(),
            target_port: dead_tcp_port_2,
            remark: Some("dead-2".to_owned()),
        },
        MappingRuleInput {
            local_rule_id: "r4-udp-echo".to_owned(),
            protocol: MappingProtocol::Udp,
            target_ip: "127.0.0.1".to_owned(),
            target_port: udp_echo_4.port(),
            remark: Some("udp-4".to_owned()),
        },
        MappingRuleInput {
            local_rule_id: "r5-tcp-paused".to_owned(),
            protocol: MappingProtocol::Tcp,
            target_ip: "127.0.0.1".to_owned(),
            target_port: tcp_echo_1.port(),
            remark: Some("paused-5".to_owned()),
        },
    ];

    core.connect(Some("line-A-plc".to_owned()), 3600, initial_mappings)
        .await
        .unwrap();

    // Wait until connected, initial mappings applied, and at least one Ping/Pong RTT measured.
    let snap = core
        .wait_until(
            |s| {
                s.connection.phase == ConnectionPhase::Connected
                    && s.session.status == Some(SessionStatus::Active)
                    && s.connection.rtt_ms.is_some()
                    && s.mappings.len() == 4
            },
            Duration::from_secs(5),
        )
        .await
        .unwrap();

    // Verify HelloReq metadata.
    let hello = hello_seen.lock().clone().unwrap();
    assert_eq!(hello.identity_id, "ident-e2e-001");
    assert_eq!(hello.secret, secret);
    assert_eq!(hello.instance_id, core.instance_id());
    assert_eq!(hello.session_remark.as_deref(), Some("line-A-plc"));

    // Verify clock skew calibration neutralized the +1h server clock offset and triggered expiring_soon.
    assert_eq!(snap.connection.transport, TransportKind::Tls);
    let rem = snap.session.remaining_sec.unwrap();
    assert!(
        (590..=600).contains(&rem),
        "expected server-calibrated remaining_sec near 600s, got {rem}s"
    );
    assert!(
        snap.session.expiring_soon,
        "remaining <= 900s must set expiring_soon=true"
    );
    let offset = core.clock_offset_ms().unwrap();
    assert!(
        (offset - clock_skew_ms as i64).abs() < 5_000,
        "expected clock_offset_ms ~ +3600000ms, got {offset}ms"
    );

    let tunnel_srv = session_ready_rx.await.unwrap();
    let cancel = CancellationToken::new();

    // 1. Long-lived TCP stream on active slot 1 (kept open across hot reload).
    let mut persistent_tcp = open_tcp_data_stream(
        &tunnel_srv,
        TcpOpenHeader::new(1, IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)), 50001),
        Duration::from_secs(3),
        &cancel,
    )
    .await
    .unwrap();
    persistent_tcp.write_all(b"hello-before-reload").await.unwrap();
    let mut echo_buf = [0u8; 19];
    persistent_tcp.read_exact(&mut echo_buf).await.unwrap();
    assert_eq!(&echo_buf, b"hello-before-reload");

    // 2. UDP forwarding over TLS 0x20 fallback stream (slot 4).
    let udp_req = UdpDatagramFrame::new(4, 77, Bytes::from_static(b"udp-over-tls-ok")).unwrap();
    tunnel_srv.send_datagram(&udp_req).await.unwrap();
    let udp_resp = tokio::time::timeout(Duration::from_secs(3), tunnel_srv.recv_datagram())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(udp_resp.mapping_slot, 4);
    assert_eq!(udp_resp.virtual_flow_id, 77);
    assert_eq!(udp_resp.payload, Bytes::from_static(b"udp-over-tls-ok"));

    // 3. Zero-reverse-control: undeclared slot 999 AND paused slot 5 MUST be rejected with 0x02.
    for forbidden_slot in [999u16, 5u16] {
        let err = open_tcp_data_stream(
            &tunnel_srv,
            TcpOpenHeader::new(forbidden_slot, IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)), 40000),
            Duration::from_secs(3),
            &cancel,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err, TransportError::TcpOpenRejected(TcpOpenAck::InvalidMapping)),
            "expected InvalidMapping (0x02) for slot {forbidden_slot}, got {err:?}"
        );
    }

    // 4. Unreachable target (slot 2) returns 0x01 and throttles identical TargetHealthReport within 15s.
    for i in 0..3u16 {
        let err = open_tcp_data_stream(
            &tunnel_srv,
            TcpOpenHeader::new(2, IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2)), 41000 + i),
            Duration::from_secs(3),
            &cancel,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(
                err,
                TransportError::TcpOpenRejected(TcpOpenAck::TargetUnreachable)
            ),
            "expected TargetUnreachable (0x01), got {err:?}"
        );
    }
    tokio::time::sleep(Duration::from_millis(150)).await;
    {
        let reports = health_reports.lock();
        assert_eq!(
            reports.len(),
            1,
            "15s throttle must coalesce 3 identical unreachable failures into 1 TargetHealthReport"
        );
        assert_eq!(reports[0].mapping_id, "map-2");
        assert_eq!(reports[0].health, TargetHealth::Unreachable);
    }

    // 5. Zero-downtime hot reload: remove r2 & r5, add r3, keep r1 & r4 untouched.
    let updated_mappings = vec![
        MappingRuleInput {
            local_rule_id: "r1-tcp-echo".to_owned(),
            protocol: MappingProtocol::Tcp,
            target_ip: "127.0.0.1".to_owned(),
            target_port: tcp_echo_1.port(),
            remark: Some("echo-1".to_owned()),
        },
        MappingRuleInput {
            local_rule_id: "r3-tcp-new".to_owned(),
            protocol: MappingProtocol::Tcp,
            target_ip: "127.0.0.1".to_owned(),
            target_port: tcp_echo_3.port(),
            remark: Some("echo-3".to_owned()),
        },
        MappingRuleInput {
            local_rule_id: "r4-udp-echo".to_owned(),
            protocol: MappingProtocol::Udp,
            target_ip: "127.0.0.1".to_owned(),
            target_port: udp_echo_4.port(),
            remark: Some("udp-4".to_owned()),
        },
    ];
    let sync_out = core
        .sync_mappings(Some("line-A-reloaded".to_owned()), updated_mappings)
        .await
        .unwrap();
    hot_reload_done_rx.await.unwrap();
    assert_eq!(sync_out.added, 1);
    assert_eq!(sync_out.updated, 0);
    assert_eq!(sync_out.removed, 2);
    assert_eq!(sync_out.result, SyncMappingsResult::Applied);

    // Existing persistent TCP connection on slot 1 MUST continue forwarding without interruption!
    persistent_tcp.write_all(b"still-alive-after-reload").await.unwrap();
    let mut after_buf = [0u8; 24];
    persistent_tcp.read_exact(&mut after_buf).await.unwrap();
    assert_eq!(&after_buf, b"still-alive-after-reload");

    // Newly added slot 3 forwards TCP immediately.
    let mut tcp3 = open_tcp_data_stream(
        &tunnel_srv,
        TcpOpenHeader::new(3, IpAddr::V4(Ipv4Addr::new(203, 0, 113, 30)), 50003),
        Duration::from_secs(3),
        &cancel,
    )
    .await
    .unwrap();
    tcp3.write_all(b"new-slot-3").await.unwrap();
    let mut buf3 = [0u8; 10];
    tcp3.read_exact(&mut buf3).await.unwrap();
    assert_eq!(&buf3, b"new-slot-3");

    // Removed slot 2 is now rejected with InvalidMapping (0x02).
    let removed_err = open_tcp_data_stream(
        &tunnel_srv,
        TcpOpenHeader::new(2, IpAddr::V4(Ipv4Addr::new(203, 0, 113, 31)), 50004),
        Duration::from_secs(3),
        &cancel,
    )
    .await
    .unwrap_err();
    assert!(matches!(
        removed_err,
        TransportError::TcpOpenRejected(TcpOpenAck::InvalidMapping)
    ));

    // 6. Renew extends TTL past 900s -> expiring_soon flips back to false.
    let renew_out = core
        .renew(3600, Some("continue diagnostics".to_owned()))
        .await
        .unwrap();
    assert_eq!(renew_out.result, RenewSessionResult::Approved);
    assert!(renew_out.new_expires_at_ms.is_some());
    assert!(!renew_out.snapshot.session.expiring_soon);
    assert!(renew_out.snapshot.session.remaining_sec.unwrap() > 4000);

    // 7. Diagnostic ZIP export must contain sanitized logs and zero plaintext secret.
    let zip_path = cfg_dir.path().join("e2e-logs.zip");
    let exported = core.export_logs(&zip_path).unwrap();
    assert!(exported.file_size > 0);
    assert!(exported.log_entries_count > 0);
    let mut archive = ZipArchive::new(fs::File::open(&zip_path).unwrap()).unwrap();
    for entry_name in ["logs.jsonl", "logs.txt", "diagnostics.json"] {
        let mut f = archive.by_name(entry_name).unwrap();
        let mut text = String::new();
        f.read_to_string(&mut text).unwrap();
        assert!(
            !text.contains(secret),
            "ZIP entry {entry_name} leaked plaintext identity_secret"
        );
    }

    // 8. Graceful close sends GracefulCloseReq and awaits GracefulCloseAck.
    let released = core.disconnect().await.unwrap();
    assert_eq!(released, 3);
    assert_eq!(graceful_close_received.load(Ordering::SeqCst), 1);
    let final_snap = core.get_snapshot();
    assert_eq!(final_snap.connection.phase, ConnectionPhase::Disconnected);
    assert_eq!(final_snap.session.status, Some(SessionStatus::Closed));

    core.shutdown().await.unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(3), server_task).await;
    tcp1_cancel.cancel();
    tcp3_cancel.cancel();
    udp4_cancel.cancel();
}

#[tokio::test]
async fn quic_e2e_datagram_udp_and_quic_fallback_to_tls() {
    let cert = generate_self_signed_cert(["127.0.0.1", "localhost"]).unwrap();
    let (udp_echo_addr, udp_cancel) = spawn_udp_echo_server().await;

    // --- Part A: Live QUIC server -> client connects via QUIC and relays native UDP Datagrams ---
    let quic_ep = QuicServerEndpoint::bind(
        "127.0.0.1:0".parse().unwrap(),
        vec![cert.cert_der.clone()],
        cert.key_der.clone_key(),
    )
    .unwrap();
    let quic_port = quic_ep.local_addr().unwrap().port();

    let (quic_sess_tx, quic_sess_rx) = tokio::sync::oneshot::channel::<TunnelSession>();
    let quic_ep_clone = quic_ep.clone();
    let quic_server = tokio::spawn(async move {
        let tunnel = quic_ep_clone.accept_session().await.unwrap().unwrap();
        let mut ctrl = tunnel.accept_control_channel().await.unwrap();

        let hello_frame = ctrl.recv_frame().await.unwrap().unwrap();
        let now = unix_now_ms();
        ctrl.send_frame(ControlFrame::new(
            hello_frame.request_id,
            ControlMessage::HelloResp(HelloResp {
                accepted: true,
                error_code: None,
                error_msg: None,
                session_id: Some("sess-quic-1".to_owned()),
                resumed: false,
                approval_mode: Some(ApprovalMode::Auto),
                quota: Some(sample_quota()),
                server_now_ms: now,
                snapshot: None,
            }),
        ))
        .await
        .unwrap();

        let sync_frame = ctrl.recv_frame().await.unwrap().unwrap();
        let ControlMessage::SyncMappingsReq(req) = sync_frame.message else {
            panic!("expected SyncMappingsReq");
        };
        let rule = &req.mappings[0];
        let snap = StateSnapshot {
            server_now_ms: now,
            session_id: "sess-quic-1".to_owned(),
            session_status: SessionStatus::Active,
            expires_at_ms: Some(now + 3_600_000),
            public_host: "quic.example.com".to_owned(),
            pending_approval: None,
            mappings: vec![MappingSnapshot {
                mapping_id: "map-q1".to_owned(),
                local_rule_id: rule.local_rule_id.clone(),
                mapping_slot: 10,
                protocol: MappingProtocol::Udp,
                target_ip: rule.target_ip.clone(),
                target_port: rule.target_port,
                remark: String::new(),
                public_port: Some(21010),
                status: MappingStatus::Listening,
                target_health: TargetHealth::Unknown,
                active_conns: 0,
                bytes_in: 0,
                bytes_out: 0,
                decision_note: None,
            }],
        };
        ctrl.send_frame(ControlFrame::new(
            sync_frame.request_id,
            ControlMessage::SyncMappingsResp(SyncMappingsResp {
                result: SyncMappingsResult::Applied,
                approval_id: None,
                error_code: None,
                error_msg: None,
                snapshot: Some(snap),
            }),
        ))
        .await
        .unwrap();

        let _ = quic_sess_tx.send(tunnel);

        while let Ok(Some(f)) = ctrl.recv_frame().await {
            if let ControlMessage::GracefulCloseReq(_) = f.message {
                let _ = ctrl
                    .send_frame(ControlFrame::new(
                        f.request_id,
                        ControlMessage::GracefulCloseAck(GracefulCloseAck {
                            released_ports_count: 1,
                        }),
                    ))
                    .await;
                break;
            }
        }
    });

    let cfg_dir = TempDir::new().unwrap();
    let hint_dir = TempDir::new().unwrap();
    write_hint_bootstrap(
        &hint_dir,
        quic_port,
        true,
        &cert.fingerprint_sha256,
        "quic-secret-1",
    );

    let core_quic = ClientCore::new(ClientCoreOptions {
        config_dir: Some(cfg_dir.path().to_path_buf()),
        bootstrap_hint_dir: Some(hint_dir.path().to_path_buf()),
        ..Default::default()
    })
    .unwrap();
    core_quic
        .connect(
            None,
            3600,
            vec![MappingRuleInput {
                local_rule_id: "udp-q".to_owned(),
                protocol: MappingProtocol::Udp,
                target_ip: "127.0.0.1".to_owned(),
                target_port: udp_echo_addr.port(),
                remark: None,
            }],
        )
        .await
        .unwrap();

    let snap = core_quic
        .wait_until(
            |s| {
                s.connection.phase == ConnectionPhase::Connected
                    && s.session.status == Some(SessionStatus::Active)
            },
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    assert_eq!(snap.connection.transport, TransportKind::Quic);

    let srv_tunnel = quic_sess_rx.await.unwrap();
    let frame = UdpDatagramFrame::new(10, 555, Bytes::from_static(b"native-quic-dgram")).unwrap();
    srv_tunnel.send_datagram(&frame).await.unwrap();
    let reply = tokio::time::timeout(Duration::from_secs(3), srv_tunnel.recv_datagram())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reply.mapping_slot, 10);
    assert_eq!(reply.virtual_flow_id, 555);
    assert_eq!(reply.payload, Bytes::from_static(b"native-quic-dgram"));

    assert_eq!(core_quic.disconnect().await.unwrap(), 1);
    core_quic.shutdown().await.unwrap();
    quic_ep.close();
    let _ = tokio::time::timeout(Duration::from_secs(3), quic_server).await;

    // --- Part B: QUIC enabled, no UDP listener -> automatic fallback to TLS 1.3 + Yamux ---
    let server_tls =
        build_server_tls_config(vec![cert.cert_der.clone()], cert.key_der.clone_key()).unwrap();
    let acceptor = build_tls_acceptor(server_tls);
    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tls_port = tcp_listener.local_addr().unwrap().port();

    let fallback_server = tokio::spawn(async move {
        let (tcp, peer) = tcp_listener.accept().await.unwrap();
        let (tls, _) = accept_tls_alpn(&acceptor, tcp).await.unwrap();
        let tunnel =
            TunnelSession::from_yamux(tls, TunnelRole::Server, Some(peer), YamuxOptions::default());
        let mut ctrl = tunnel.accept_control_channel().await.unwrap();
        let hello_frame = ctrl.recv_frame().await.unwrap().unwrap();
        let now = unix_now_ms();
        ctrl.send_frame(ControlFrame::new(
            hello_frame.request_id,
            ControlMessage::HelloResp(HelloResp {
                accepted: true,
                error_code: None,
                error_msg: None,
                session_id: Some("sess-fallback".to_owned()),
                resumed: false,
                approval_mode: Some(ApprovalMode::Auto),
                quota: Some(sample_quota()),
                server_now_ms: now,
                snapshot: None,
            }),
        ))
        .await
        .unwrap();
        while let Ok(Some(f)) = ctrl.recv_frame().await {
            match f.message {
                ControlMessage::SyncMappingsReq(_) => {
                    let _ = ctrl
                        .send_frame(ControlFrame::new(
                            f.request_id,
                            ControlMessage::SyncMappingsResp(SyncMappingsResp {
                                result: SyncMappingsResult::Applied,
                                approval_id: None,
                                error_code: None,
                                error_msg: None,
                                snapshot: Some(StateSnapshot {
                                    server_now_ms: unix_now_ms(),
                                    session_id: "sess-fallback".to_owned(),
                                    session_status: SessionStatus::Active,
                                    expires_at_ms: Some(unix_now_ms() + 3_600_000),
                                    public_host: "gw.example.com".to_owned(),
                                    pending_approval: None,
                                    mappings: vec![],
                                }),
                            }),
                        ))
                        .await;
                }
                ControlMessage::GracefulCloseReq(_) => {
                    let _ = ctrl
                        .send_frame(ControlFrame::new(
                            f.request_id,
                            ControlMessage::GracefulCloseAck(GracefulCloseAck {
                                released_ports_count: 0,
                            }),
                        ))
                        .await;
                    break;
                }
                _ => {}
            }
        }
    });

    let cfg_dir_fb = TempDir::new().unwrap();
    let hint_dir_fb = TempDir::new().unwrap();
    write_hint_bootstrap(
        &hint_dir_fb,
        tls_port,
        true, // QUIC enabled, must fall back to TLS when UDP fails/times out
        &cert.fingerprint_sha256,
        "fallback-secret",
    );

    let core_fb = ClientCore::new(ClientCoreOptions {
        config_dir: Some(cfg_dir_fb.path().to_path_buf()),
        bootstrap_hint_dir: Some(hint_dir_fb.path().to_path_buf()),
        quic_timeout: Some(Duration::from_millis(250)),
        ..Default::default()
    })
    .unwrap();
    core_fb.connect(None, 3600, vec![]).await.unwrap();

    let fb_snap = core_fb
        .wait_until(
            |s| s.connection.phase == ConnectionPhase::Connected,
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    assert_eq!(fb_snap.connection.transport, TransportKind::Tls);

    core_fb.shutdown().await.unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(3), fallback_server).await;
    udp_cancel.cancel();
}

#[tokio::test]
async fn session_terminate_push_no_reconnect_and_fatal_hello_rejection() {
    let cert = generate_self_signed_cert(["127.0.0.1"]).unwrap();
    let server_tls =
        build_server_tls_config(vec![cert.cert_der.clone()], cert.key_der.clone_key()).unwrap();
    let acceptor = build_tls_acceptor(server_tls);

    // --- Part A: SessionTerminatePush(allow_reconnect = false) stops reconnect ---
    let listener_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port_a = listener_a.local_addr().unwrap().port();
    let conn_count_a = Arc::new(AtomicUsize::new(0));
    let conn_count_a_srv = Arc::clone(&conn_count_a);
    let acceptor_a = acceptor.clone();

    let srv_a = tokio::spawn(async move {
        while let Ok((tcp, peer)) = listener_a.accept().await {
            let n = conn_count_a_srv.fetch_add(1, Ordering::SeqCst);
            let acc = acceptor_a.clone();
            tokio::spawn(async move {
                let Ok((tls, _)) = accept_tls_alpn(&acc, tcp).await else {
                    return;
                };
                let tunnel = TunnelSession::from_yamux(
                    tls,
                    TunnelRole::Server,
                    Some(peer),
                    YamuxOptions::default(),
                );
                let mut ctrl = tunnel.accept_control_channel().await.unwrap();
                let hello = ctrl.recv_frame().await.unwrap().unwrap();
                let now = unix_now_ms();
                ctrl.send_frame(ControlFrame::new(
                    hello.request_id,
                    ControlMessage::HelloResp(HelloResp {
                        accepted: true,
                        error_code: None,
                        error_msg: None,
                        session_id: Some(format!("sess-term-{n}")),
                        resumed: false,
                        approval_mode: Some(ApprovalMode::Auto),
                        quota: Some(sample_quota()),
                        server_now_ms: now,
                        snapshot: None,
                    }),
                ))
                .await
                .unwrap();

                let _sync = ctrl.recv_frame().await.unwrap();
                ctrl.send_frame(ControlFrame::push(ControlMessage::SessionTerminatePush(
                    SessionTerminatePush {
                        reason_code: TerminateReason::AdminForceClose,
                        message: "管理员已强制断开该会话".to_owned(),
                        allow_reconnect: false,
                    },
                )))
                .await
                .unwrap();
                tokio::time::sleep(Duration::from_millis(100)).await;
                let _ = tunnel.close().await;
            });
        }
    });

    let cfg_dir_a = TempDir::new().unwrap();
    let hint_dir_a = TempDir::new().unwrap();
    write_hint_bootstrap(
        &hint_dir_a,
        port_a,
        false,
        &cert.fingerprint_sha256,
        "term-secret-a",
    );

    let fast_backoff = ReconnectBackoffConfig {
        steps: vec![Duration::from_millis(50), Duration::from_millis(50)],
        jitter_ratio: 0.0,
    };
    let core_a = ClientCore::new(ClientCoreOptions {
        config_dir: Some(cfg_dir_a.path().to_path_buf()),
        bootstrap_hint_dir: Some(hint_dir_a.path().to_path_buf()),
        reconnect_backoff: Some(fast_backoff.clone()),
        ..Default::default()
    })
    .unwrap();
    core_a.connect(None, 3600, vec![]).await.unwrap();

    let term_snap = core_a
        .wait_until(
            |s| s.connection.phase == ConnectionPhase::Terminated,
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    assert_eq!(term_snap.session.status, Some(SessionStatus::ForceClosed));
    assert_eq!(
        term_snap.session.terminate_reason,
        Some(TerminateReason::AdminForceClose)
    );
    assert_eq!(
        term_snap.session.terminate_msg.as_deref(),
        Some("管理员已强制断开该会话")
    );

    // Wait > 5x backoff interval and confirm zero reconnect attempts occurred.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(conn_count_a.load(Ordering::SeqCst), 1);
    core_a.shutdown().await.unwrap();
    srv_a.abort();

    // --- Part B: Non-retryable HelloResp rejection (IDENTITY_SECRET_ROTATED) stops reconnect ---
    let listener_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port_b = listener_b.local_addr().unwrap().port();
    let conn_count_b = Arc::new(AtomicUsize::new(0));
    let conn_count_b_srv = Arc::clone(&conn_count_b);

    let srv_b = tokio::spawn(async move {
        while let Ok((tcp, peer)) = listener_b.accept().await {
            conn_count_b_srv.fetch_add(1, Ordering::SeqCst);
            let acc = acceptor.clone();
            tokio::spawn(async move {
                let Ok((tls, _)) = accept_tls_alpn(&acc, tcp).await else {
                    return;
                };
                let tunnel = TunnelSession::from_yamux(
                    tls,
                    TunnelRole::Server,
                    Some(peer),
                    YamuxOptions::default(),
                );
                let mut ctrl = tunnel.accept_control_channel().await.unwrap();
                let hello = ctrl.recv_frame().await.unwrap().unwrap();
                ctrl.send_frame(ControlFrame::new(
                    hello.request_id,
                    ControlMessage::HelloResp(HelloResp {
                        accepted: false,
                        error_code: Some(ErrorCode::IdentitySecretRotated),
                        error_msg: Some("凭证已轮换，请导入新包".to_owned()),
                        session_id: None,
                        resumed: false,
                        approval_mode: None,
                        quota: None,
                        server_now_ms: unix_now_ms(),
                        snapshot: None,
                    }),
                ))
                .await
                .unwrap();
                let _ = tunnel.close().await;
            });
        }
    });

    let cfg_dir_b = TempDir::new().unwrap();
    let hint_dir_b = TempDir::new().unwrap();
    write_hint_bootstrap(
        &hint_dir_b,
        port_b,
        false,
        &cert.fingerprint_sha256,
        "rotated-old-secret",
    );

    let core_b = ClientCore::new(ClientCoreOptions {
        config_dir: Some(cfg_dir_b.path().to_path_buf()),
        bootstrap_hint_dir: Some(hint_dir_b.path().to_path_buf()),
        reconnect_backoff: Some(fast_backoff),
        ..Default::default()
    })
    .unwrap();
    core_b.connect(None, 3600, vec![]).await.unwrap();

    let rot_snap = core_b
        .wait_until(
            |s| s.connection.phase == ConnectionPhase::Terminated,
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    assert_eq!(
        rot_snap.connection.last_error_code,
        Some(ErrorCode::IdentitySecretRotated)
    );
    assert_eq!(
        rot_snap.session.terminate_reason,
        Some(TerminateReason::SecretRotated)
    );
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(conn_count_b.load(Ordering::SeqCst), 1);

    core_b.shutdown().await.unwrap();
    srv_b.abort();
}

#[tokio::test]
async fn network_drop_exponential_backoff_reconnect_and_instance_id_resume() {
    let cert = generate_self_signed_cert(["127.0.0.1"]).unwrap();
    let server_tls =
        build_server_tls_config(vec![cert.cert_der.clone()], cert.key_der.clone_key()).unwrap();
    let acceptor = build_tls_acceptor(server_tls);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    let seen_instance_ids: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_ids_srv = Arc::clone(&seen_instance_ids);
    let sync_requests_per_conn: Arc<Mutex<Vec<Vec<SyncMappingsReq>>>> =
        Arc::new(Mutex::new(vec![Vec::new(); 3]));
    let syncs_srv = Arc::clone(&sync_requests_per_conn);

    let (conn2_resumed_tx, conn2_resumed_rx) = tokio::sync::oneshot::channel::<()>();
    let (conn3_diff_synced_tx, conn3_diff_synced_rx) = tokio::sync::oneshot::channel::<()>();

    let server_task = tokio::spawn(async move {
        let mut conn2_tx = Some(conn2_resumed_tx);
        let mut conn3_tx = Some(conn3_diff_synced_tx);
        let expires_at_ms = unix_now_ms() + 3_600_000;

        for attempt in 0..3usize {
            let (tcp, peer) = listener.accept().await.unwrap();
            let (tls, _) = accept_tls_alpn(&acceptor, tcp).await.unwrap();
            let tunnel = TunnelSession::from_yamux(
                tls,
                TunnelRole::Server,
                Some(peer),
                YamuxOptions::default(),
            );
            let mut ctrl = tunnel.accept_control_channel().await.unwrap();

            let hello_frame = ctrl.recv_frame().await.unwrap().unwrap();
            let ControlMessage::HelloReq(hello_req) = hello_frame.message else {
                panic!("expected HelloReq");
            };
            seen_ids_srv.lock().push(hello_req.instance_id.clone());

            let matching_mapping = MappingSnapshot {
                mapping_id: "map-r1".to_owned(),
                local_rule_id: "r1".to_owned(),
                mapping_slot: 1,
                protocol: MappingProtocol::Tcp,
                target_ip: "127.0.0.1".to_owned(),
                target_port: 2222,
                remark: "ssh".to_owned(),
                public_port: Some(20022),
                status: MappingStatus::Listening,
                target_health: TargetHealth::Ok,
                active_conns: 0,
                bytes_in: 0,
                bytes_out: 0,
                decision_note: None,
            };

            let now = unix_now_ms();
            match attempt {
                0 => {
                    // Initial connection (not resumed): expects SyncMappingsReq with duration.
                    ctrl.send_frame(ControlFrame::new(
                        hello_frame.request_id,
                        ControlMessage::HelloResp(HelloResp {
                            accepted: true,
                            error_code: None,
                            error_msg: None,
                            session_id: Some("sess-resume-42".to_owned()),
                            resumed: false,
                            approval_mode: Some(ApprovalMode::Auto),
                            quota: Some(sample_quota()),
                            server_now_ms: now,
                            snapshot: None,
                        }),
                    ))
                    .await
                    .unwrap();

                    let sync_frame = ctrl.recv_frame().await.unwrap().unwrap();
                    let ControlMessage::SyncMappingsReq(req) = sync_frame.message else {
                        panic!("expected SyncMappingsReq on initial connect");
                    };
                    syncs_srv.lock()[0].push(req);

                    ctrl.send_frame(ControlFrame::new(
                        sync_frame.request_id,
                        ControlMessage::SyncMappingsResp(SyncMappingsResp {
                            result: SyncMappingsResult::Applied,
                            approval_id: None,
                            error_code: None,
                            error_msg: None,
                            snapshot: Some(StateSnapshot {
                                server_now_ms: now,
                                session_id: "sess-resume-42".to_owned(),
                                session_status: SessionStatus::Active,
                                expires_at_ms: Some(expires_at_ms),
                                public_host: "gw.example.com".to_owned(),
                                pending_approval: None,
                                mappings: vec![matching_mapping],
                            }),
                        }),
                    ))
                    .await
                    .unwrap();

                    // Simulate sudden network drop!
                    tokio::time::sleep(Duration::from_millis(80)).await;
                    let _ = tunnel.close().await;
                }
                1 => {
                    // 1st reconnect: resumed=true with IDENTICAL mappings -> client must NOT send redundant SyncMappingsReq.
                    ctrl.send_frame(ControlFrame::new(
                        hello_frame.request_id,
                        ControlMessage::HelloResp(HelloResp {
                            accepted: true,
                            error_code: None,
                            error_msg: None,
                            session_id: Some("sess-resume-42".to_owned()),
                            resumed: true,
                            approval_mode: Some(ApprovalMode::Auto),
                            quota: Some(sample_quota()),
                            server_now_ms: now,
                            snapshot: Some(StateSnapshot {
                                server_now_ms: now,
                                session_id: "sess-resume-42".to_owned(),
                                session_status: SessionStatus::Active,
                                expires_at_ms: Some(expires_at_ms),
                                public_host: "gw.example.com".to_owned(),
                                pending_approval: None,
                                mappings: vec![matching_mapping],
                            }),
                        }),
                    ))
                    .await
                    .unwrap();

                    // Confirm no SyncMappingsReq arrives within 180ms.
                    let unexpected =
                        tokio::time::timeout(Duration::from_millis(180), ctrl.recv_frame()).await;
                    if let Ok(Ok(Some(ControlFrame {
                        message: ControlMessage::SyncMappingsReq(req),
                        ..
                    }))) = unexpected
                    {
                        syncs_srv.lock()[1].push(req);
                    }
                    if let Some(tx) = conn2_tx.take() {
                        let _ = tx.send(());
                    }
                    // Drop again to verify diff-sync on next resume!
                    let _ = tunnel.close().await;
                }
                _ => {
                    // 2nd reconnect: resumed=true with EMPTY mappings snapshot -> differs from desired [r1],
                    // so client MUST send incremental SyncMappingsReq with requested_duration_sec=None!
                    ctrl.send_frame(ControlFrame::new(
                        hello_frame.request_id,
                        ControlMessage::HelloResp(HelloResp {
                            accepted: true,
                            error_code: None,
                            error_msg: None,
                            session_id: Some("sess-resume-42".to_owned()),
                            resumed: true,
                            approval_mode: Some(ApprovalMode::Auto),
                            quota: Some(sample_quota()),
                            server_now_ms: now,
                            snapshot: Some(StateSnapshot {
                                server_now_ms: now,
                                session_id: "sess-resume-42".to_owned(),
                                session_status: SessionStatus::Active,
                                expires_at_ms: Some(expires_at_ms),
                                public_host: "gw.example.com".to_owned(),
                                pending_approval: None,
                                mappings: vec![],
                            }),
                        }),
                    ))
                    .await
                    .unwrap();

                    let sync_frame = ctrl.recv_frame().await.unwrap().unwrap();
                    let ControlMessage::SyncMappingsReq(req) = sync_frame.message else {
                        panic!("expected incremental SyncMappingsReq when resumed snapshot differs");
                    };
                    syncs_srv.lock()[2].push(req);

                    ctrl.send_frame(ControlFrame::new(
                        sync_frame.request_id,
                        ControlMessage::SyncMappingsResp(SyncMappingsResp {
                            result: SyncMappingsResult::Applied,
                            approval_id: None,
                            error_code: None,
                            error_msg: None,
                            snapshot: Some(StateSnapshot {
                                server_now_ms: unix_now_ms(),
                                session_id: "sess-resume-42".to_owned(),
                                session_status: SessionStatus::Active,
                                expires_at_ms: Some(expires_at_ms),
                                public_host: "gw.example.com".to_owned(),
                                pending_approval: None,
                                mappings: vec![matching_mapping],
                            }),
                        }),
                    ))
                    .await
                    .unwrap();
                    if let Some(tx) = conn3_tx.take() {
                        let _ = tx.send(());
                    }

                    while let Ok(Some(f)) = ctrl.recv_frame().await {
                        if let ControlMessage::GracefulCloseReq(_) = f.message {
                            let _ = ctrl
                                .send_frame(ControlFrame::new(
                                    f.request_id,
                                    ControlMessage::GracefulCloseAck(GracefulCloseAck {
                                        released_ports_count: 1,
                                    }),
                                ))
                                .await;
                            break;
                        }
                    }
                }
            }
        }
    });

    let cfg_dir = TempDir::new().unwrap();
    let hint_dir = TempDir::new().unwrap();
    write_hint_bootstrap(
        &hint_dir,
        port,
        false,
        &cert.fingerprint_sha256,
        "resume-secret",
    );

    let core = ClientCore::new(ClientCoreOptions {
        config_dir: Some(cfg_dir.path().to_path_buf()),
        bootstrap_hint_dir: Some(hint_dir.path().to_path_buf()),
        reconnect_backoff: Some(ReconnectBackoffConfig {
            steps: vec![Duration::from_millis(80), Duration::from_millis(120)],
            jitter_ratio: 0.1,
        }),
        ..Default::default()
    })
    .unwrap();

    core.connect(
        None,
        3600,
        vec![MappingRuleInput {
            local_rule_id: "r1".to_owned(),
            protocol: MappingProtocol::Tcp,
            target_ip: "127.0.0.1".to_owned(),
            target_port: 2222,
            remark: Some("ssh".to_owned()),
        }],
    )
    .await
    .unwrap();

    tokio::time::timeout(Duration::from_secs(5), conn2_resumed_rx)
        .await
        .unwrap()
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), conn3_diff_synced_rx)
        .await
        .unwrap()
        .unwrap();

    let final_connected = core
        .wait_until(
            |s| s.connection.phase == ConnectionPhase::Connected && s.mappings.len() == 1,
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    assert_eq!(
        final_connected.session.session_id.as_deref(),
        Some("sess-resume-42")
    );

    let ids = seen_instance_ids.lock().clone();
    assert_eq!(ids.len(), 3);
    assert_eq!(ids[0], core.instance_id());
    assert_eq!(ids[1], core.instance_id());
    assert_eq!(ids[2], core.instance_id());

    let syncs = sync_requests_per_conn.lock().clone();
    assert_eq!(syncs[0].len(), 1);
    assert_eq!(syncs[0][0].requested_duration_sec, Some(3600));
    assert_eq!(
        syncs[1].len(),
        0,
        "identical resumed snapshot must not send redundant SyncMappingsReq"
    );
    assert_eq!(syncs[2].len(), 1);
    assert_eq!(
        syncs[2][0].requested_duration_sec, None,
        "resumed diff sync must omit requested_duration_sec"
    );

    core.shutdown().await.unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(3), server_task).await;
}

#[tokio::test]
async fn manual_import_bootstrap_gracefully_disconnects_and_switches_identity() {
    let cert = generate_self_signed_cert(["127.0.0.1"]).unwrap();
    let server_tls =
        build_server_tls_config(vec![cert.cert_der.clone()], cert.key_der.clone_key()).unwrap();
    let acceptor = build_tls_acceptor(server_tls);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    let closed_count = Arc::new(AtomicUsize::new(0));
    let closed_srv = Arc::clone(&closed_count);

    let srv = tokio::spawn(async move {
        let (tcp, peer) = listener.accept().await.unwrap();
        let (tls, _) = accept_tls_alpn(&acceptor, tcp).await.unwrap();
        let tunnel =
            TunnelSession::from_yamux(tls, TunnelRole::Server, Some(peer), YamuxOptions::default());
        let mut ctrl = tunnel.accept_control_channel().await.unwrap();

        let hello = ctrl.recv_frame().await.unwrap().unwrap();
        let now = unix_now_ms();
        ctrl.send_frame(ControlFrame::new(
            hello.request_id,
            ControlMessage::HelloResp(HelloResp {
                accepted: true,
                error_code: None,
                error_msg: None,
                session_id: Some("sess-before-import".to_owned()),
                resumed: false,
                approval_mode: Some(ApprovalMode::Auto),
                quota: Some(sample_quota()),
                server_now_ms: now,
                snapshot: None,
            }),
        ))
        .await
        .unwrap();

        while let Ok(Some(frame)) = ctrl.recv_frame().await {
            match frame.message {
                ControlMessage::SyncMappingsReq(_) => {
                    let _ = ctrl
                        .send_frame(ControlFrame::new(
                            frame.request_id,
                            ControlMessage::SyncMappingsResp(SyncMappingsResp {
                                result: SyncMappingsResult::Applied,
                                approval_id: None,
                                error_code: None,
                                error_msg: None,
                                snapshot: Some(StateSnapshot {
                                    server_now_ms: unix_now_ms(),
                                    session_id: "sess-before-import".to_owned(),
                                    session_status: SessionStatus::Active,
                                    expires_at_ms: Some(unix_now_ms() + 3_600_000),
                                    public_host: "gw.example.com".to_owned(),
                                    pending_approval: None,
                                    mappings: vec![],
                                }),
                            }),
                        ))
                        .await;
                }
                ControlMessage::GracefulCloseReq(_) => {
                    closed_srv.fetch_add(1, Ordering::SeqCst);
                    let _ = ctrl
                        .send_frame(ControlFrame::new(
                            frame.request_id,
                            ControlMessage::GracefulCloseAck(GracefulCloseAck {
                                released_ports_count: 0,
                            }),
                        ))
                        .await;
                    break;
                }
                _ => {}
            }
        }
    });

    let cfg_dir = TempDir::new().unwrap();
    let hint_dir = TempDir::new().unwrap();
    write_hint_bootstrap(
        &hint_dir,
        port,
        false,
        &cert.fingerprint_sha256,
        "old-secret-1",
    );

    let core = ClientCore::new(ClientCoreOptions {
        config_dir: Some(cfg_dir.path().to_path_buf()),
        bootstrap_hint_dir: Some(hint_dir.path().to_path_buf()),
        ..Default::default()
    })
    .unwrap();
    core.connect(None, 3600, vec![]).await.unwrap();
    core.wait_until(
        |s| s.connection.phase == ConnectionPhase::Connected,
        Duration::from_secs(5),
    )
    .await
    .unwrap();

    // Importing an invalid bootstrap file must fail WITHOUT disconnecting the active session.
    let bad_file = cfg_dir.path().join("bad-bootstrap.json");
    fs::write(&bad_file, b"{ \"schema_version\": 999 }").unwrap();
    assert!(core.import_bootstrap(&bad_file).await.is_err());
    assert_eq!(core.get_snapshot().connection.phase, ConnectionPhase::Connected);
    assert_eq!(closed_count.load(Ordering::SeqCst), 0);

    // Importing a valid new bootstrap gracefully closes the old session and updates identity.
    let new_file = cfg_dir.path().join("switched-bootstrap.json");
    let new_cfg = BootstrapConfig {
        schema_version: BOOTSTRAP_SCHEMA_VERSION,
        server_host: "gw2.example.com".to_owned(),
        server_port: 443,
        enable_quic: true,
        server_cert_sha256: None,
        identity_id: "ident-switched-002".to_owned(),
        identity_name: "Switched-Identity".to_owned(),
        identity_secret: "switched-secret-2".to_owned(),
    };
    fs::write(&new_file, serde_json::to_vec_pretty(&new_cfg).unwrap()).unwrap();

    let imported = core.import_bootstrap(&new_file).await.unwrap();
    assert_eq!(imported, new_cfg);
    assert_eq!(closed_count.load(Ordering::SeqCst), 1);

    let snap = core.get_snapshot();
    assert_eq!(snap.connection.phase, ConnectionPhase::Disconnected);
    assert_eq!(
        snap.identity.identity_id.as_deref(),
        Some("ident-switched-002")
    );
    assert_eq!(
        snap.identity.identity_name.as_deref(),
        Some("Switched-Identity")
    );

    core.shutdown().await.unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(3), srv).await;
}
