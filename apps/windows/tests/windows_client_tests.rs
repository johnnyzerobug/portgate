use std::fs;
use std::io::Read;
use std::sync::Arc;

use portgate_client_core::BOOTSTRAP_HINT_FILENAME;
use portgate_protocol::{
    AllowedProtocols, ApprovalMode, ApprovalType, BootstrapConfig, ClientConnectionSnapshot,
    ClientIdentitySnapshot, ClientMappingSnapshot, ClientSessionSnapshot, ClientStateSnapshot,
    ConnectionPhase, IdentityQuota, LogEvent, LogLevel, MappingProtocol, MappingRuleInput,
    MappingStatus, PendingApprovalSummary, SessionStatus, TargetHealth, TerminateReason,
    TransportKind, BOOTSTRAP_SCHEMA_VERSION,
};
use portgate_windows::clipboard::MemoryClipboard;
use portgate_windows::controller::{
    AppStateMachine, LiveController, TrayNotification, WindowCloseDecision,
};
use portgate_windows::state::{
    format_bytes, format_duration_hms, resolve_requested_duration_sec, validate_draft_list,
    validate_draft_row, DurationPreset, LogFilter, MappingDraftRow, UiTone,
};
use portgate_windows::tray::{copy_utf16_truncated, RecordingTrayBackend};
use tempfile::TempDir;
use tokio::net::{TcpListener, UdpSocket};
use zip::ZipArchive;

fn sample_quota() -> IdentityQuota {
    IdentityQuota {
        max_mappings_per_session: 5,
        allowed_protocols: AllowedProtocols::Both,
        max_single_duration_sec: 8 * 3600,
        max_total_duration_sec: 24 * 3600,
        bandwidth_limit_kbps: 0,
    }
}

fn sample_connected_snapshot() -> ClientStateSnapshot {
    ClientStateSnapshot {
        identity: ClientIdentitySnapshot {
            loaded: true,
            identity_id: Some("id-plant-a".to_owned()),
            identity_name: Some("A厂交付组".to_owned()),
            server_addr: Some("tunnel.example.com:443".to_owned()),
            approval_mode: Some(ApprovalMode::Auto),
            quota: Some(sample_quota()),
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
            session_id: Some("sess-001".to_owned()),
            session_remark: "产线工控机-01".to_owned(),
            status: Some(SessionStatus::Active),
            remaining_sec: Some(7200),
            expires_at_ms: Some(1_800_000_000_000),
            pending_approval: None,
            terminate_reason: None,
            terminate_msg: None,
            expiring_soon: false,
        },
        mappings: vec![
            ClientMappingSnapshot {
                local_rule_id: "rule-ssh".to_owned(),
                mapping_id: Some("map-1".to_owned()),
                protocol: MappingProtocol::Tcp,
                target_ip: "192.168.1.50".to_owned(),
                target_port: 22,
                remark: "SSH 管理".to_owned(),
                public_addr: Some("tunnel.example.com:20105".to_owned()),
                status: MappingStatus::Listening,
                target_health: TargetHealth::Ok,
                probe_rtt_ms: Some(2),
                probe_error: None,
                active_conns: 3,
                bytes_in: 1536,
                bytes_out: 2 * 1024 * 1024,
                decision_note: None,
            },
            ClientMappingSnapshot {
                local_rule_id: "rule-plc".to_owned(),
                mapping_id: Some("map-2".to_owned()),
                protocol: MappingProtocol::Udp,
                target_ip: "::1".to_owned(),
                target_port: 502,
                remark: "PLC 采集".to_owned(),
                public_addr: Some("tunnel.example.com:20106".to_owned()),
                status: MappingStatus::Listening,
                target_health: TargetHealth::Unknown,
                probe_rtt_ms: None,
                probe_error: None,
                active_conns: 1,
                bytes_in: 512,
                bytes_out: 1024,
                decision_note: Some("自动放行".to_owned()),
            },
        ],
    }
}

fn sample_bootstrap(id: &str, name: &str, secret: &str) -> BootstrapConfig {
    BootstrapConfig {
        schema_version: BOOTSTRAP_SCHEMA_VERSION,
        server_host: "127.0.0.1".to_owned(),
        server_port: 14443,
        enable_quic: true,
        server_cert_sha256: None,
        identity_id: id.to_owned(),
        identity_name: name.to_owned(),
        identity_secret: secret.to_owned(),
    }
}

#[test]
fn snapshot_to_view_model_maps_all_four_sections_accurately() {
    let mut snap = sample_connected_snapshot();
    let logs = vec![
        LogEvent {
            ts_ms: 1_700_000_001_000,
            level: LogLevel::Info,
            module: "engine".to_owned(),
            message: "connected over QUIC".to_owned(),
        },
        LogEvent {
            ts_ms: 1_700_000_002_000,
            level: LogLevel::Warn,
            module: "probe".to_owned(),
            message: "target slow".to_owned(),
        },
        LogEvent {
            ts_ms: 1_700_000_003_000,
            level: LogLevel::Error,
            module: "forwarder".to_owned(),
            message: "dial refused".to_owned(),
        },
    ];

    let mut sm = AppStateMachine::new("v0.6.0", ClientStateSnapshot::default(), vec![], logs);
    // Initially unloaded
    let initial_vm = sm.to_view_model();
    assert!(!initial_vm.identity_loaded);
    assert!(!initial_vm.can_primary_action);
    assert_eq!(initial_vm.identity_name, "未导入标识配置");

    // Apply connected snapshot
    let notifs = sm.apply_snapshot(snap.clone());
    assert!(notifs.is_empty());

    let vm = sm.to_view_model();
    // Section 1: Identity & Connection
    assert!(vm.identity_loaded);
    assert_eq!(vm.identity_name, "A厂交付组");
    assert_eq!(vm.server_addr, "tunnel.example.com:443");
    assert_eq!(vm.approval_mode_label, "自动通过");
    assert_eq!(vm.approval_mode_tone, UiTone::Success);
    assert_eq!(vm.connection_label, "已连接");
    assert_eq!(vm.connection_tone, 2);
    assert_eq!(vm.transport_label, "QUIC");
    assert_eq!(vm.rtt_label, "18 ms");
    assert!(vm.is_connected_or_active);
    assert_eq!(vm.primary_action_label, "断开");

    // Section 2: Session TTL
    assert!(vm.session_running);
    assert!(!vm.session_terminated);
    assert_eq!(vm.remaining_label, "02:00:00");
    assert!((vm.ttl_progress - 1.0).abs() < 0.001);
    assert!(!vm.expiring_soon);
    assert!(vm.can_renew);
    assert_eq!(vm.session_status_label, "运行中");

    // Tick down to 3600s -> progress = 0.5
    snap.session.remaining_sec = Some(3600);
    sm.apply_snapshot(snap.clone());
    let vm_half = sm.to_view_model();
    assert_eq!(vm_half.remaining_label, "01:00:00");
    assert!((vm_half.ttl_progress - 0.5).abs() < 0.001);

    // Section 3: Mappings
    assert_eq!(vm.mappings.len(), 2);
    assert_eq!(vm.quota_label, "已配置 2 / 5 条 · 允许 TCP / UDP");
    assert!(vm.has_public_addrs);
    assert!(!vm.has_unsaved_changes);
    assert_eq!(vm.mappings[0].protocol_label, "TCP");
    assert_eq!(
        vm.mappings[0].public_addr.as_deref(),
        Some("tunnel.example.com:20105")
    );
    assert_eq!(vm.mappings[0].status_label, "生效中");
    assert_eq!(vm.mappings[0].probe_label, "可达 2ms");
    assert_eq!(vm.mappings[0].probe_tone, 1);
    assert_eq!(vm.mappings[0].traffic_label, "3 连接 · ↓1.5 KB / ↑2.0 MB");
    assert_eq!(vm.mappings[1].note_text, "审批意见：自动放行");

    // Section 4: Logs & Filtering
    assert!(!vm.logs_expanded);
    assert_eq!(vm.log_warn_count, 1);
    assert_eq!(vm.log_error_count, 1);
    assert_eq!(vm.logs.len(), 3);

    sm.set_log_filter(LogFilter::Error);
    let vm_err_logs = sm.to_view_model();
    assert_eq!(vm_err_logs.logs.len(), 1);
    assert_eq!(vm_err_logs.logs[0].level_label, "ERROR");
    assert_eq!(vm_err_logs.logs_count_label, "1 / 3 条");

    // Formatting helpers sanity checks
    assert_eq!(format_duration_hms(3661), "01:01:01");
    assert_eq!(format_bytes(512), "512 B");
    assert_eq!(format_bytes(2 * 1024 * 1024 * 1024), "2.00 GB");
}

#[test]
fn terminated_states_surface_reasons_and_reactivation_rules() {
    let mut snap = sample_connected_snapshot();
    let mut sm = AppStateMachine::new("v0.6.0", snap.clone(), vec![], vec![]);

    // 1. Expired -> can reactivate directly
    snap.connection.phase = ConnectionPhase::Terminated;
    snap.session.status = Some(SessionStatus::Expired);
    snap.session.terminate_reason = Some(TerminateReason::Expired);
    snap.session.terminate_msg = Some("会话已到期，端口已释放".to_owned());
    let notifs = sm.apply_snapshot(snap.clone());
    assert_eq!(notifs.len(), 1);
    assert!(matches!(
        notifs[0],
        TrayNotification::SessionTerminated {
            reason: TerminateReason::Expired,
            ..
        }
    ));

    let vm = sm.to_view_model();
    assert!(vm.session_terminated);
    assert!(!vm.session_running);
    assert!(vm.can_reactivate);
    assert_eq!(vm.primary_action_label, "重新连接激活");
    assert!(vm.terminate_title.contains("有效期"));
    assert_eq!(vm.terminate_detail, "会话已到期，端口已释放");

    // Re-applying identical expired snapshot must not emit duplicate notification
    assert!(sm.apply_snapshot(snap.clone()).is_empty());

    // 2. Secret rotated -> cannot reactivate without importing new bootstrap
    snap.session.terminate_reason = Some(TerminateReason::SecretRotated);
    snap.session.terminate_msg = Some("请向管理员获取新包".to_owned());
    let notifs2 = sm.apply_snapshot(snap);
    assert_eq!(notifs2.len(), 1);
    let vm2 = sm.to_view_model();
    assert!(vm2.session_terminated);
    assert!(!vm2.can_reactivate);
    assert!(vm2.terminate_title.contains("轮换"));
}

#[test]
fn duration_presets_and_custom_minutes_enforce_bounds_and_quota() {
    let quota = sample_quota(); // max_single_duration_sec = 8h (28800s)

    assert_eq!(
        resolve_requested_duration_sec(DurationPreset::Min30, "", Some(&quota)).unwrap(),
        1800
    );
    assert_eq!(
        resolve_requested_duration_sec(DurationPreset::Hour1, "", Some(&quota)).unwrap(),
        3600
    );
    assert_eq!(
        resolve_requested_duration_sec(DurationPreset::Hour2, "", Some(&quota)).unwrap(),
        7200
    );
    assert_eq!(
        resolve_requested_duration_sec(DurationPreset::Hour4, "", Some(&quota)).unwrap(),
        14400
    );
    assert_eq!(
        resolve_requested_duration_sec(DurationPreset::Hour8, "", Some(&quota)).unwrap(),
        28800
    );
    assert_eq!(
        resolve_requested_duration_sec(DurationPreset::Custom, "90", Some(&quota)).unwrap(),
        5400
    );

    // Invalid inputs rejected
    assert!(resolve_requested_duration_sec(DurationPreset::Custom, "", Some(&quota)).is_err());
    assert!(resolve_requested_duration_sec(DurationPreset::Custom, "0", Some(&quota)).is_err());
    assert!(resolve_requested_duration_sec(DurationPreset::Custom, "abc", Some(&quota)).is_err());
    // Exceeds 8h quota (481 minutes)
    assert!(resolve_requested_duration_sec(DurationPreset::Custom, "481", Some(&quota)).is_err());
}

#[test]
fn strict_mapping_validation_and_hot_reload_draft_lifecycle() {
    let mut row = MappingDraftRow::new_blank();
    row.target_ip = "localhost".to_owned();
    row.target_port_text = "22".to_owned();
    assert!(validate_draft_row(&row, Some(AllowedProtocols::Both)).is_err());

    row.target_ip = " 192.168.1.50 ".to_owned();
    assert!(validate_draft_row(&row, Some(AllowedProtocols::Both)).is_err());

    row.target_ip = "192.168.1.50".to_owned();
    row.target_port_text = "0".to_owned();
    assert!(validate_draft_row(&row, Some(AllowedProtocols::Both)).is_err());

    row.target_port_text = "65536".to_owned();
    assert!(validate_draft_row(&row, Some(AllowedProtocols::Both)).is_err());

    row.target_port_text = "22".to_owned();
    row.protocol = MappingProtocol::Udp;
    assert!(validate_draft_row(&row, Some(AllowedProtocols::Tcp)).is_err());

    let ok = validate_draft_row(&row, Some(AllowedProtocols::Both)).unwrap();
    assert_eq!(ok.target_ip, "192.168.1.50");
    assert_eq!(ok.target_port, 22);

    // Duplicate canonical IPv6 target detection
    let mut v6_a = MappingDraftRow::new_blank();
    v6_a.target_ip = "::1".to_owned();
    v6_a.target_port_text = "8080".to_owned();
    let mut v6_b = MappingDraftRow::new_blank();
    v6_b.target_ip = "0:0:0:0:0:0:0:1".to_owned();
    v6_b.target_port_text = "8080".to_owned();
    assert!(validate_draft_list(&[v6_a, v6_b], Some(&sample_quota())).is_err());

    // Quota max_mappings_per_session enforcement
    let mut tight_quota = sample_quota();
    tight_quota.max_mappings_per_session = 1;
    let mut r1 = MappingDraftRow::new_blank();
    r1.target_port_text = "80".to_owned();
    let mut r2 = MappingDraftRow::new_blank();
    r2.target_port_text = "81".to_owned();
    assert!(validate_draft_list(&[r1, r2], Some(&tight_quota)).is_err());

    // Hot-reload dirty tracking & preservation of user edits during 1s server snapshot ticks
    let snap = sample_connected_snapshot();
    let mut sm = AppStateMachine::new("v0.6.0", ClientStateSnapshot::default(), vec![], vec![]);
    sm.apply_snapshot(snap.clone());
    assert!(!sm.to_view_model().has_unsaved_changes);

    // Edit target port on row 0: rule_id stays stable for port stickiness, row becomes dirty
    let orig_id = sm.drafts()[0].local_rule_id.clone();
    sm.update_row_port(0, "2222".to_owned());
    assert_eq!(sm.drafts()[0].local_rule_id, orig_id);
    let vm_dirty = sm.to_view_model();
    assert!(vm_dirty.has_unsaved_changes);
    assert!(vm_dirty.can_apply_changes);
    assert!(vm_dirty.mappings[0].is_dirty);

    // Incoming 1s countdown snapshot must NOT clobber the user's in-progress edit "2222"
    let mut tick_snap = snap.clone();
    tick_snap.session.remaining_sec = Some(7199);
    sm.apply_snapshot(tick_snap);
    assert_eq!(sm.drafts()[0].target_port_text, "2222");
    assert!(sm.to_view_model().has_unsaved_changes);

    // Applying hot-reload clears dirty state
    let validated = sm.validate_all_drafts().unwrap();
    sm.note_sync_applied(validated);
    assert!(!sm.to_view_model().has_unsaved_changes);

    // Deleting a synced row also marks unsaved changes
    sm.remove_mapping_row(1);
    assert!(sm.to_view_model().has_unsaved_changes);
}

#[test]
fn public_manifest_formats_allocated_endpoints_and_skips_unallocated() {
    let mut snap = sample_connected_snapshot();
    // Add a 3rd pending mapping without public_addr
    snap.mappings.push(ClientMappingSnapshot {
        local_rule_id: "rule-pending".to_owned(),
        mapping_id: None,
        protocol: MappingProtocol::Tcp,
        target_ip: "10.0.0.8".to_owned(),
        target_port: 3389,
        remark: "RDP".to_owned(),
        public_addr: None,
        status: MappingStatus::PendingApproval,
        target_health: TargetHealth::Unknown,
        probe_rtt_ms: None,
        probe_error: None,
        active_conns: 0,
        bytes_in: 0,
        bytes_out: 0,
        decision_note: None,
    });

    let mut sm = AppStateMachine::new("v0.6.0", ClientStateSnapshot::default(), vec![], vec![]);
    sm.set_session_remark("产线联调".to_owned());
    sm.apply_snapshot(snap);

    let manifest = sm.build_public_manifest().expect("manifest should exist");
    assert!(manifest.contains("# PortGate 公网访问清单 · A厂交付组 (产线联调)"));
    assert!(manifest.contains("[TCP] 192.168.1.50:22 -> tunnel.example.com:20105 | SSH 管理 (生效中)"));
    assert!(manifest.contains("[UDP] [::1]:502 -> tunnel.example.com:20106 | PLC 采集 (生效中)"));
    assert!(!manifest.contains("3389"));

    // Empty state produces None
    let sm_empty = AppStateMachine::new("v0.6.0", ClientStateSnapshot::default(), vec![], vec![]);
    assert!(sm_empty.build_public_manifest().is_none());
}

#[test]
fn expiring_soon_and_approval_notifications_are_strictly_edge_triggered() {
    let mut snap = sample_connected_snapshot();
    snap.identity.approval_mode = Some(ApprovalMode::Manual);
    snap.session.status = Some(SessionStatus::PendingApproval);
    snap.session.expires_at_ms = None;
    snap.session.remaining_sec = None;
    snap.session.pending_approval = Some(PendingApprovalSummary {
        approval_id: "appr-1".to_owned(),
        request_type: ApprovalType::NewSession,
        created_at_ms: 1_700_000_000_000,
    });
    snap.mappings[0].status = MappingStatus::PendingApproval;
    snap.mappings[0].public_addr = None;

    let mut sm = AppStateMachine::new("v0.6.0", snap.clone(), vec![], vec![]);

    // 1. Admin approves new session -> ApprovalResult(approved = true) fires ONCE
    snap.session.pending_approval = None;
    snap.session.status = Some(SessionStatus::Active);
    snap.session.expires_at_ms = Some(1_800_000_000_000);
    snap.session.remaining_sec = Some(1200); // 20m -> not expiring soon yet
    snap.session.expiring_soon = false;
    snap.mappings[0].status = MappingStatus::Listening;
    snap.mappings[0].public_addr = Some("tunnel.example.com:20105".to_owned());

    let n1 = sm.apply_snapshot(snap.clone());
    assert_eq!(n1.len(), 1);
    assert!(matches!(
        n1[0],
        TrayNotification::ApprovalResult { approved: true, .. }
    ));

    // 2. Countdown crosses <= 15 minutes -> ExpiringSoon fires ONCE
    snap.session.remaining_sec = Some(899);
    snap.session.expiring_soon = true;
    let n2 = sm.apply_snapshot(snap.clone());
    assert_eq!(n2.len(), 1);
    assert!(matches!(
        n2[0],
        TrayNotification::ExpiringSoon { remaining_sec: 899 }
    ));

    // Subsequent countdown ticks (898, 897) MUST NOT spam duplicate notifications
    snap.session.remaining_sec = Some(898);
    assert!(sm.apply_snapshot(snap.clone()).is_empty());
    snap.session.remaining_sec = Some(897);
    assert!(sm.apply_snapshot(snap.clone()).is_empty());

    // 3. Submit renewal pending approval, then admin approves renewal -> fires ApprovalResult
    //    and resets expiring_soon edge tracker
    snap.session.status = Some(SessionStatus::PendingRenewal);
    snap.session.pending_approval = Some(PendingApprovalSummary {
        approval_id: "appr-renew".to_owned(),
        request_type: ApprovalType::SessionRenew,
        created_at_ms: 1_700_001_000_000,
    });
    assert!(sm.apply_snapshot(snap.clone()).is_empty());

    snap.session.pending_approval = None;
    snap.session.status = Some(SessionStatus::Active);
    snap.session.expires_at_ms = Some(1_800_003_600_000);
    snap.session.remaining_sec = Some(4400);
    snap.session.expiring_soon = false;
    let n3 = sm.apply_snapshot(snap.clone());
    assert_eq!(n3.len(), 1);
    assert!(matches!(
        n3[0],
        TrayNotification::ApprovalResult { approved: true, .. }
    ));

    // Later crossing <= 15m again under the renewed expiry fires a fresh ExpiringSoon notice
    snap.session.remaining_sec = Some(600);
    snap.session.expiring_soon = true;
    let n4 = sm.apply_snapshot(snap.clone());
    assert_eq!(n4.len(), 1);
    assert!(matches!(
        n4[0],
        TrayNotification::ExpiringSoon { remaining_sec: 600 }
    ));

    // 4. Mapping delta rejected -> fires ApprovalResult(approved = false) with decision note
    snap.session.pending_approval = Some(PendingApprovalSummary {
        approval_id: "appr-delta".to_owned(),
        request_type: ApprovalType::MappingDelta,
        created_at_ms: 1_700_002_000_000,
    });
    snap.mappings[1].status = MappingStatus::PendingApproval;
    assert!(sm.apply_snapshot(snap.clone()).is_empty());

    snap.session.pending_approval = None;
    snap.mappings[1].status = MappingStatus::Rejected;
    snap.mappings[1].decision_note = Some("禁止暴露高危端口".to_owned());
    let n5 = sm.apply_snapshot(snap);
    assert_eq!(n5.len(), 1);
    match &n5[0] {
        TrayNotification::ApprovalResult {
            approved,
            title,
            body,
        } => {
            assert!(!approved);
            assert!(title.contains("拒绝"));
            assert!(body.contains("禁止暴露高危端口"));
        }
        other => panic!("unexpected notification: {other:?}"),
    }
}

#[test]
fn close_window_hides_to_tray_with_first_time_tip_and_quit_exits_gracefully() {
    let snap = sample_connected_snapshot();
    let mut sm = AppStateMachine::new("v0.6.0", snap, vec![], vec![]);

    assert!(sm.is_window_visible());
    assert!(!sm.is_quitting());

    // First close minimizes to tray and shows first-time tip
    assert_eq!(
        sm.handle_window_close_requested(),
        WindowCloseDecision::HideToTray {
            show_first_time_tip: true
        }
    );
    assert!(!sm.is_window_visible());

    // Restore from tray and close again -> hides silently without repeating first-time tip
    sm.mark_window_shown();
    assert!(sm.is_window_visible());
    assert_eq!(
        sm.handle_window_close_requested(),
        WindowCloseDecision::HideToTray {
            show_first_time_tip: false
        }
    );

    // Explicit tray quit while connected requests graceful tunnel disconnect
    assert!(sm.begin_quit_and_disconnect());
    assert!(sm.is_quitting());
    assert_eq!(
        sm.handle_window_close_requested(),
        WindowCloseDecision::ExitApplication
    );
}

#[test]
fn utf16_truncation_preserves_null_termination_and_surrogate_pairs() {
    let mut small = [0u16; 6];
    // Each emoji is 2 UTF-16 code units; buffer has capacity for 5 units + NUL -> fits 2 emojis (4 units)
    copy_utf16_truncated(&mut small, "🔒🔒🔒");
    assert_eq!(small[4], 0);
    assert_eq!(small[5], 0);
    let decoded = String::from_utf16(&small[..4]).expect("must not split surrogate pair");
    assert_eq!(decoded, "🔒🔒");

    let mut cjk = [0u16; 8];
    copy_utf16_truncated(&mut cjk, "PortGate系统托盘提示");
    assert_eq!(cjk[7], 0);
    let decoded_cjk = String::from_utf16(&cjk[..7]).unwrap();
    assert_eq!(decoded_cjk, "PortGat");
}

#[tokio::test]
async fn live_controller_auto_imports_bootstrap_probes_real_sockets_exports_redacted_zip_and_quits() {
    let config_tmp = TempDir::new().unwrap();
    let hint_tmp = TempDir::new().unwrap();
    let secret_v1 = "WIN_SUPER_SECRET_CREDENTIAL_ALPHA_999";
    let cfg_v1 = sample_bootstrap("id-win-001", "Windows现场笔记本", secret_v1);
    let hint_file = hint_tmp.path().join(BOOTSTRAP_HINT_FILENAME);
    fs::write(&hint_file, serde_json::to_vec_pretty(&cfg_v1).unwrap()).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // Prove sibling directory remains strictly read-only (zero binary/bundle tampering).
        fs::set_permissions(&hint_file, fs::Permissions::from_mode(0o444)).unwrap();
        fs::set_permissions(hint_tmp.path(), fs::Permissions::from_mode(0o555)).unwrap();
    }

    let tray = Arc::new(RecordingTrayBackend::new());
    let clipboard = Arc::new(MemoryClipboard::new());

    let controller = LiveController::new(
        tokio::runtime::Handle::current(),
        Some(config_tmp.path().to_path_buf()),
        Some(hint_tmp.path().to_path_buf()),
        tray.clone(),
        clipboard.clone(),
    )
    .expect("LiveController should initialize cleanly");

    // 1. Verify auto-imported identity & tray tooltip update
    let vm = controller.view_model();
    assert!(vm.identity_loaded);
    assert_eq!(vm.identity_name, "Windows现场笔记本");
    assert_eq!(vm.server_addr, "127.0.0.1:14443");
    assert!(tray.last_tooltip().contains("Windows现场笔记本"));
    assert!(config_tmp.path().join("bootstrap.json").is_file());
    assert!(config_tmp.path().join("instance_id").is_file());

    // 2. Manual bootstrap import switches identity cleanly
    let manual_tmp = TempDir::new().unwrap();
    let secret_v2 = "WIN_SUPER_SECRET_CREDENTIAL_BETA_777";
    let manual_path = manual_tmp.path().join("updated-bootstrap.json");
    let cfg_v2 = sample_bootstrap("id-win-002", "B厂交付工程师", secret_v2);
    fs::write(&manual_path, serde_json::to_vec_pretty(&cfg_v2).unwrap()).unwrap();

    let import_msg = controller.import_bootstrap_async(&manual_path).await.unwrap();
    assert!(import_msg.contains("B厂交付工程师"));
    let vm_after_import = controller.view_model();
    assert_eq!(vm_after_import.identity_name, "B厂交付工程师");

    // 3. Real local TCP & UDP connectivity probing through ClientCore (offline from server)
    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let open_tcp_port = tcp_listener.local_addr().unwrap().port();
    let accept_task = tokio::spawn(async move {
        let _ = tcp_listener.accept().await;
    });

    // Reserve and immediately drop a TCP listener to obtain a guaranteed closed port
    let closed_tcp_port = {
        let temp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        temp.local_addr().unwrap().port()
    };

    let udp_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let open_udp_port = udp_socket.local_addr().unwrap().port();
    let udp_task = tokio::spawn(async move {
        let mut buf = [0u8; 64];
        if let Ok((_, peer)) = udp_socket.recv_from(&mut buf).await {
            let _ = udp_socket.send_to(b"OK", peer).await;
        }
    });

    controller.with_state(|sm| {
        sm.add_mapping_row_with(MappingDraftRow::from_rule_input(&MappingRuleInput {
            local_rule_id: "probe-tcp-ok".to_owned(),
            protocol: MappingProtocol::Tcp,
            target_ip: "127.0.0.1".to_owned(),
            target_port: open_tcp_port,
            remark: Some("Open TCP".to_owned()),
        }));
        sm.add_mapping_row_with(MappingDraftRow::from_rule_input(&MappingRuleInput {
            local_rule_id: "probe-tcp-closed".to_owned(),
            protocol: MappingProtocol::Tcp,
            target_ip: "127.0.0.1".to_owned(),
            target_port: closed_tcp_port,
            remark: Some("Closed TCP".to_owned()),
        }));
        sm.add_mapping_row_with(MappingDraftRow::from_rule_input(&MappingRuleInput {
            local_rule_id: "probe-udp-ok".to_owned(),
            protocol: MappingProtocol::Udp,
            target_ip: "127.0.0.1".to_owned(),
            target_port: open_udp_port,
            remark: Some("Open UDP".to_owned()),
        }));
    });

    let results = controller.probe_all_async().await.unwrap();
    accept_task.abort();
    udp_task.abort();

    assert_eq!(results.len(), 3);
    assert!(
        results[0].reachable,
        "open TCP target must be reachable: {:?}",
        results[0]
    );
    assert!(
        !results[1].reachable,
        "closed TCP target must be unreachable: {:?}",
        results[1]
    );
    assert!(
        results[2].reachable,
        "open UDP target must be reachable: {:?}",
        results[2]
    );

    let vm_probed = controller.view_model();
    assert_eq!(vm_probed.mappings[0].probe_tone, 1);
    assert!(vm_probed.mappings[0].probe_label.contains("可达"));
    assert_eq!(vm_probed.mappings[1].probe_tone, 2);
    assert_eq!(vm_probed.mappings[1].probe_label, "不可达");
    assert!(vm_probed.mappings[1].note_is_error);
    assert_eq!(vm_probed.mappings[2].probe_tone, 1);

    // 4. Window close-to-tray emits first-time balloon once via LiveController
    assert_eq!(
        controller.handle_window_close_requested(),
        WindowCloseDecision::HideToTray {
            show_first_time_tip: true
        }
    );
    assert_eq!(tray.notifications().len(), 1);
    assert!(tray.notifications()[0].title.contains("托盘"));

    assert_eq!(
        controller.handle_window_close_requested(),
        WindowCloseDecision::HideToTray {
            show_first_time_tip: false
        }
    );
    assert_eq!(tray.notifications().len(), 1);

    // 5. Diagnostic log export ZIP must be valid and strictly redacted (zero plaintext secrets)
    let zip_path = config_tmp.path().join("windows-diag.zip");
    let exported = controller.export_logs(&zip_path).unwrap();
    assert!(exported.file_size > 0);

    let archive_file = fs::File::open(&zip_path).unwrap();
    let mut archive = ZipArchive::new(archive_file).unwrap();
    assert_eq!(archive.len(), 3);
    for entry_name in ["logs.jsonl", "logs.txt", "diagnostics.json"] {
        let mut entry = archive.by_name(entry_name).unwrap();
        let mut text = String::new();
        entry.read_to_string(&mut text).unwrap();
        assert!(!text.contains(secret_v1), "{entry_name} leaked secret_v1");
        assert!(!text.contains(secret_v2), "{entry_name} leaked secret_v2");
    }

    // 6. Single-row probe & invalid target rejection banner check
    controller.with_state(|sm| {
        let bad_idx = sm.add_mapping_row();
        sm.update_row_ip(bad_idx, "invalid.hostname.local".to_owned());
        sm.update_row_port(bad_idx, "8080".to_owned());
    });
    let bad_probe = controller.probe_row_async(3).await;
    assert!(bad_probe.is_err());
    let vm_err = controller.view_model();
    assert_eq!(vm_err.banner_kind, portgate_windows::state::BannerKind::Error);
    assert!(vm_err.banner_text.contains("预检失败"));

    // 7. Graceful quit shuts down ClientCore and removes tray cleanly
    controller.graceful_quit_async().await;
    assert!(tray.was_shutdown());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // Restore write permissions so TempDir cleans up cleanly.
        let _ = fs::set_permissions(hint_tmp.path(), fs::Permissions::from_mode(0o755));
        let _ = fs::set_permissions(&hint_file, fs::Permissions::from_mode(0o644));
    }
}

#[tokio::test]
async fn live_controller_tray_menu_state_and_clipboard_manifest_copy() {
    let config_tmp = TempDir::new().unwrap();
    let tray = Arc::new(RecordingTrayBackend::new());
    let clipboard = Arc::new(MemoryClipboard::new());

    let controller = LiveController::new(
        tokio::runtime::Handle::current(),
        Some(config_tmp.path().to_path_buf()),
        None,
        tray.clone(),
        clipboard.clone(),
    )
    .expect("LiveController initializes without bootstrap");

    // Disconnected: tray menu disables copy & quick renew
    assert!(!tray.menu_state().can_copy_manifest);
    assert!(!tray.menu_state().can_quick_renew);

    // Inject connected snapshot with allocated public ports into state machine
    controller.with_state(|sm| {
        sm.set_session_remark("机房维护".to_owned());
        sm.apply_snapshot(sample_connected_snapshot());
    });
    controller.notify_ui();

    assert!(tray.menu_state().can_copy_manifest);
    assert!(tray.menu_state().can_quick_renew);

    // Single-row copy
    let copied_addr = controller.copy_row_public_addr(0).unwrap();
    assert_eq!(copied_addr, "tunnel.example.com:20105");
    assert_eq!(
        clipboard.last_text().as_deref(),
        Some("tunnel.example.com:20105")
    );

    // Tray menu "Copy public manifest" action
    controller.handle_tray_non_window_action(portgate_windows::tray::TrayAction::CopyPublicManifest);
    let manifest = clipboard.last_text().expect("manifest copied");
    assert!(manifest.contains("tunnel.example.com:20105"));
    assert!(manifest.contains("tunnel.example.com:20106"));
    assert!(manifest.contains("机房维护"));
    assert!(tray
        .notifications()
        .iter()
        .any(|n| n.title.contains("复制成功")));

    controller.graceful_quit_async().await;
    // Repeated quit invocation must remain safely idempotent
    controller.graceful_quit_async().await;
    assert!(tray.was_shutdown());
}

#[tokio::test]
async fn live_controller_surfaces_validation_errors_in_banner_before_network_calls() {
    let config_tmp = TempDir::new().unwrap();
    let tray = Arc::new(RecordingTrayBackend::new());
    let clipboard = Arc::new(MemoryClipboard::new());

    let controller = LiveController::new(
        tokio::runtime::Handle::current(),
        Some(config_tmp.path().to_path_buf()),
        None,
        tray.clone(),
        clipboard,
    )
    .expect("LiveController initializes cleanly");

    // 1. Overlong session remark (> 128 chars) surfaces clear error banner on connect
    controller.with_state(|sm| {
        sm.set_session_remark("备".repeat(129));
    });
    let err = controller.connect_async().await.unwrap_err();
    assert!(err.contains("128"));
    let vm = controller.view_model();
    assert_eq!(vm.banner_kind, portgate_windows::state::BannerKind::Error);
    assert!(vm.banner_text.contains("128"));

    // 2. Invalid custom minutes surfaces clear error banner on connect
    controller.with_state(|sm| {
        sm.set_session_remark("合法备注".to_owned());
        sm.select_preset(DurationPreset::Custom);
        sm.set_custom_minutes("0".to_owned());
    });
    let err_dur = controller.connect_async().await.unwrap_err();
    assert!(err_dur.contains("大于 0"));
    assert_eq!(
        controller.view_model().banner_kind,
        portgate_windows::state::BannerKind::Error
    );

    // 3. Invalid mapping target surfaces clear error banner on hot-reload sync
    controller.with_state(|sm| {
        sm.select_preset(DurationPreset::Hour4);
        let idx = sm.add_mapping_row();
        sm.update_row_ip(idx, "example.com".to_owned());
        sm.update_row_port(idx, "22".to_owned());
    });
    let err_sync = controller.sync_mappings_async().await.unwrap_err();
    assert!(err_sync.contains("IP"));
    assert_eq!(
        controller.view_model().banner_kind,
        portgate_windows::state::BannerKind::Error
    );
    assert!(controller.view_model().banner_text.contains("无法应用映射变更"));

    controller.graceful_quit_async().await;
    assert!(tray.was_shutdown());
}

#[test]
fn detects_windows_temp_zip_preview_directories_accurately() {
    use portgate_windows::controller::is_likely_temp_zip_preview_dir;
    use std::path::Path;

    let temp_dir = Path::new(r"C:\Users\ops\AppData\Local\Temp");

    assert!(is_likely_temp_zip_preview_dir(
        Path::new(r"C:\Users\ops\AppData\Local\Temp\Temp1_portgate-node-windows-amd64.zip"),
        temp_dir,
    ));
    assert!(is_likely_temp_zip_preview_dir(
        Path::new(r"C:\Users\ops\AppData\Local\Temp\Rar$EXa1234.5678"),
        temp_dir,
    ));
    assert!(is_likely_temp_zip_preview_dir(
        Path::new(r"C:\Users\ops\AppData\Local\Temp\7zO12345678"),
        temp_dir,
    ));
    assert!(!is_likely_temp_zip_preview_dir(
        Path::new(r"C:\Users\ops\Downloads\portgate-node-windows-amd64"),
        temp_dir,
    ));
    assert!(!is_likely_temp_zip_preview_dir(
        Path::new(r"C:\Users\ops\AppData\Local\Temp\portgate-extracted"),
        temp_dir,
    ));
}
