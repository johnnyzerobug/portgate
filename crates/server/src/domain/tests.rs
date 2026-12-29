//! Comprehensive unit tests for all Wave 1B domain engines:
//! 1. Admin setup, Argon2id, login lockout, sessions, CSRF, password change revoking peers.
//! 2. Identity CRUD, HMAC-SHA256 secret derivation/hash verification, rotation -> `IDENTITY_SECRET_ROTATED` + cascade force-close.
//! 3. Dual approval matrix (`auto` & `manual`): initial activation, incremental sync (zero disruption to existing mappings), renew, quotas, admin controls.
//! 4. Multi-session concurrency under same identity, max concurrent sessions reject-new-preserve-old, same-`instance_id` reconnect preserving session/ports/countdown.
//! 5. Port pool real OS trial bind, host-occupied port skipping, sticky reuse, cooldown isolation & expiration reclamation.
//! 6. Lock-free 3-tier CIDR whitelist precedence (`mapping > session > global > allow`) & IPv4/IPv6/IPv4-mapped edge cases.
//! 7. Second-level expiration fuser (disconnect, cancel approvals, cool ports, terminate push, audit) & server restart 60s grace recovery.

use std::net::{IpAddr, Ipv4Addr, TcpListener};

use portgate_protocol::{
    AdjustTtlMode, AllowedProtocols, ApprovalMode, ApprovalStatus, ApprovalType, Arch,
    ControlMessage, ErrorCode, GracefulCloseReq, HelloReq, IdentityStatus, LeaseStatus,
    MappingProtocol, MappingRuleInput, MappingStatus, PaginationQuery, Platform, RenewSessionReq,
    RenewSessionResult, ScopeType, SessionStatus, SyncMappingsReq, SyncMappingsResult,
    TargetHealth, TargetHealthReport, TerminateReason,
};
use tokio::sync::mpsc;

use crate::db::models::{
    ApprovalFilter, AuditLogFilter, IdentityFilter, PortLeaseFilter, PortPoolConfig, PortRange,
    SessionFilter,
};
use crate::db::{repo, Database};
use crate::domain::auth::{
    AuthService, ACCOUNT_LOCKOUT_DURATION_MS, MAX_FAILED_LOGIN_ATTEMPTS,
};
use crate::domain::crypto::{sha256_hex, MasterKey, SecretVerifyResult};
use crate::domain::events::{EventBus, ServerEventKind};
use crate::domain::fuser::ExpirationFuser;
use crate::domain::identity::{IdentityService, IdentityUpsertInput};
use crate::domain::orchestrator::{TunnelOrchestrator, SERVER_RESTART_GRACE_MS};
use crate::domain::port_pool::PortPool;
use crate::domain::runtime::RuntimeRegistry;
use crate::domain::whitelist::{CreateAccessRuleInput, WhitelistEngine};
use crate::services::audit::AuditLogger;
use crate::services::geoip::GeoIpService;

const BASE_TIME_MS: i64 = 1_750_000_000_000;

struct TestHarness {
    db: Database,
    master_key: MasterKey,
    runtime: RuntimeRegistry,
    events: EventBus,
    audit: AuditLogger,
    auth: AuthService,
    identities: IdentityService,
    port_pool: PortPool,
    whitelist: WhitelistEngine,
    orchestrator: TunnelOrchestrator,
    fuser: ExpirationFuser,
}

impl TestHarness {
    fn new() -> Self {
        let db = Database::open_in_memory().expect("open memory db");
        let master_key = MasterKey::generate();
        let runtime = RuntimeRegistry::new();
        let events = EventBus::default();
        let audit = AuditLogger::sync_only(db.clone());
        let geoip = GeoIpService::new_embedded_only().expect("embedded geoip");
        let port_pool = PortPool::with_bind_ip(db.clone(), IpAddr::V4(Ipv4Addr::LOCALHOST));

        // Pick a high ephemeral-friendly port range for deterministic local OS trial binding.
        let base_port = pick_free_port_block(20);
        port_pool
            .update_config(
                PortPoolConfig {
                    ranges: vec![PortRange {
                        start: base_port,
                        end: base_port + 19,
                    }],
                    reserved_ports: vec![22, 80, 443],
                    cooldown_sec: 600,
                },
                BASE_TIME_MS,
            )
            .expect("configure test port pool");

        let auth = AuthService::new(db.clone(), master_key.clone(), audit.clone());
        let identities = IdentityService::new(
            db.clone(),
            master_key.clone(),
            runtime.clone(),
            events.clone(),
            audit.clone(),
        );
        let whitelist = WhitelistEngine::new(db.clone()).expect("init whitelist");
        let orchestrator = TunnelOrchestrator::new(
            db.clone(),
            master_key.clone(),
            port_pool.clone(),
            runtime.clone(),
            events.clone(),
            geoip,
        );
        let fuser = ExpirationFuser::new(db.clone(), runtime.clone(), events.clone());

        Self {
            db,
            master_key,
            runtime,
            events,
            audit,
            auth,
            identities,
            port_pool,
            whitelist,
            orchestrator,
            fuser,
        }
    }

    fn create_identity(&self, name: &str, mode: ApprovalMode) -> crate::db::IdentityRecord {
        self.identities
            .create(
                IdentityUpsertInput {
                    name: name.to_owned(),
                    group_tag: "factory-a".to_owned(),
                    remark: "test site".to_owned(),
                    approval_mode: mode,
                    max_concurrent_sessions: 3,
                    max_mappings_per_session: 5,
                    allowed_protocols: AllowedProtocols::Both,
                    max_single_duration_sec: 7200,
                    max_total_duration_sec: 14400,
                    bandwidth_limit_kbps: 0,
                    total_expires_at_ms: None,
                },
                "admin",
                "127.0.0.1",
                BASE_TIME_MS,
            )
            .expect("create identity")
    }

    fn hello_req(&self, identity_id: &str, secret_version: u32, instance_id: &str) -> HelloReq {
        HelloReq {
            identity_id: identity_id.to_owned(),
            secret: self
                .master_key
                .derive_identity_secret(identity_id, secret_version),
            instance_id: instance_id.to_owned(),
            session_remark: Some(format!("remark-{instance_id}")),
            hostname: format!("host-{instance_id}"),
            platform: Platform::Linux,
            arch: Arch::Amd64,
            client_version: "0.1.0".to_owned(),
        }
    }
}

/// Finds a contiguous range of `count` locally bindable TCP+UDP ports on `127.0.0.1`.
fn pick_free_port_block(count: u16) -> u16 {
    use rand::Rng;
    let mut rng = rand::thread_rng();
    for _ in 0..200 {
        let start = rng.gen_range(30000..55000);
        let mut ok = true;
        let mut guards_tcp = Vec::new();
        let mut guards_udp = Vec::new();
        for p in start..(start + count) {
            match (
                TcpListener::bind((Ipv4Addr::LOCALHOST, p)),
                std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, p)),
            ) {
                (Ok(t), Ok(u)) => {
                    guards_tcp.push(t);
                    guards_udp.push(u);
                }
                _ => {
                    ok = false;
                    break;
                }
            }
        }
        if ok {
            drop(guards_tcp);
            drop(guards_udp);
            return start;
        }
    }
    panic!("failed to locate {count} contiguous free localhost ports for test");
}

fn rule(id: &str, proto: MappingProtocol, ip: &str, port: u16, remark: &str) -> MappingRuleInput {
    MappingRuleInput {
        local_rule_id: id.to_owned(),
        protocol: proto,
        target_ip: ip.to_owned(),
        target_port: port,
        remark: Some(remark.to_owned()),
    }
}

// ============================================================================
// 1. Admin Auth, Lockout, Sessions, CSRF & Password Change Revoking Peers
// ============================================================================

#[test]
fn admin_auth_setup_lockout_csrf_and_password_change_revokes_other_sessions() {
    let h = TestHarness::new();

    let status0 = h.auth.status(None, BASE_TIME_MS).unwrap();
    assert!(!status0.initialized);
    assert!(!status0.authenticated);

    // Setup initial admin.
    let setup = h
        .auth
        .setup("admin", "StrongPass#2026", "203.0.113.5", "Mozilla/5.0", BASE_TIME_MS)
        .expect("initial admin setup");
    assert_eq!(setup.admin.username, "admin");

    // Verify password is Argon2id hashed & session token stored only as SHA-256 hash.
    let stored_admin = h
        .db
        .with_conn(|c| repo::get_admin_by_username(c, "admin"))
        .unwrap()
        .unwrap();
    assert!(stored_admin.password_hash.starts_with("$argon2id$"));
    assert!(!stored_admin.password_hash.contains("StrongPass#2026"));

    let stored_sess = h
        .db
        .with_conn(|c| {
            repo::get_admin_session_by_token_hash(c, &sha256_hex(setup.session_token.as_bytes()))
        })
        .unwrap()
        .unwrap();
    assert_eq!(stored_sess.id, setup.session_id);

    // Duplicate setup is rejected with AUTH_ALREADY_INITIALIZED.
    let dup_err = h
        .auth
        .setup("admin2", "AnotherPass#2026", "203.0.113.5", "ua", BASE_TIME_MS)
        .unwrap_err();
    assert_eq!(dup_err.code, ErrorCode::AuthAlreadyInitialized);

    // Session & CSRF checks.
    let authed = h
        .auth
        .verify_session(&setup.session_token, BASE_TIME_MS + 1000)
        .unwrap();
    assert_eq!(authed.username, "admin");
    h.auth.verify_csrf(&authed.session_id, &authed.csrf_token).unwrap();
    let csrf_err = h.auth.verify_csrf(&authed.session_id, "wrong-csrf").unwrap_err();
    assert_eq!(csrf_err.code, ErrorCode::AuthCsrfInvalid);

    // 4 consecutive bad passwords -> AuthInvalidCredentials; 5th -> AuthAccountLocked (15m).
    for attempt in 1..MAX_FAILED_LOGIN_ATTEMPTS {
        let err = h
            .auth
            .login("admin", "WrongPassword!", "203.0.113.9", "ua", BASE_TIME_MS + i64::from(attempt))
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::AuthInvalidCredentials);
    }
    let lock_t = BASE_TIME_MS + 100;
    let lock_err = h
        .auth
        .login("admin", "WrongPassword!", "203.0.113.9", "ua", lock_t)
        .unwrap_err();
    assert_eq!(lock_err.code, ErrorCode::AuthAccountLocked);

    // Even the CORRECT password is rejected while locked.
    let still_locked = h
        .auth
        .login("admin", "StrongPass#2026", "203.0.113.9", "ua", lock_t + 60_000)
        .unwrap_err();
    assert_eq!(still_locked.code, ErrorCode::AuthAccountLocked);

    // After 15 minutes, lockout lifts and valid login succeeds on Device B.
    let after_lock = lock_t + ACCOUNT_LOCKOUT_DURATION_MS + 1;
    let login_b = h
        .auth
        .login("admin", "StrongPass#2026", "203.0.113.10", "Safari", after_lock)
        .expect("login succeeds after lockout window");

    // Both Device A (setup) and Device B are valid before password change.
    h.auth.verify_session(&setup.session_token, after_lock + 10).unwrap();
    h.auth.verify_session(&login_b.session_token, after_lock + 10).unwrap();

    // Change password from Device B -> revokes Device A's session while keeping Device B valid.
    let wrong_old = h
        .auth
        .change_password(
            &login_b.admin.id,
            &login_b.session_id,
            "NotTheCurrentPwd",
            "NewStrongPass#2027",
            "203.0.113.10",
            after_lock + 20,
        )
        .unwrap_err();
    assert_eq!(wrong_old.code, ErrorCode::AuthInvalidCredentials);

    let revoked = h
        .auth
        .change_password(
            &login_b.admin.id,
            &login_b.session_id,
            "StrongPass#2026",
            "NewStrongPass#2027",
            "203.0.113.10",
            after_lock + 30,
        )
        .expect("password change succeeds");
    assert_eq!(revoked, 1);

    // Device A is revoked, Device B stays active.
    assert_eq!(
        h.auth.verify_session(&setup.session_token, after_lock + 40).unwrap_err().code,
        ErrorCode::AuthUnauthorized
    );
    h.auth.verify_session(&login_b.session_token, after_lock + 40).unwrap();

    // Logout Device B revokes it as well.
    h.auth.logout(&login_b.session_id, after_lock + 50).unwrap();
    assert_eq!(
        h.auth.verify_session(&login_b.session_token, after_lock + 60).unwrap_err().code,
        ErrorCode::AuthUnauthorized
    );

    // New password logs in cleanly.
    h.auth
        .login("admin", "NewStrongPass#2027", "203.0.113.10", "Safari", after_lock + 70)
        .expect("login with new password");
}

// ============================================================================
// 2. Identity CRUD, Secret Derivation/Verification, Rotation & Disable Cascade
// ============================================================================

#[test]
fn identity_crud_secret_derivation_rotation_and_cascade_disconnect() {
    let h = TestHarness::new();
    let dir = tempfile::tempdir().unwrap();
    let key_path = dir.path().join("master.key");
    let k1 = MasterKey::load_or_create(&key_path).unwrap();
    let k2 = MasterKey::load_or_create(&key_path).unwrap();
    assert_eq!(
        k1.derive_identity_secret("id-x", 1),
        k2.derive_identity_secret("id-x", 1)
    );
    assert_eq!(format!("{k1:?}"), "MasterKey([REDACTED])");

    let id = h.create_identity("site-alpha", ApprovalMode::Auto);
    let derived_v1 = h.master_key.derive_identity_secret(&id.id, 1);
    assert_eq!(id.secret_hash, sha256_hex(derived_v1.as_bytes()));
    assert_eq!(
        h.master_key.verify_identity_secret(&id, &derived_v1),
        SecretVerifyResult::Valid
    );
    assert_eq!(
        h.master_key.verify_identity_secret(&id, "totally-wrong"),
        SecretVerifyResult::Invalid
    );

    // Duplicate name rejected.
    let dup = h
        .identities
        .create(
            IdentityUpsertInput {
                name: "site-alpha".to_owned(),
                group_tag: "".to_owned(),
                remark: "".to_owned(),
                approval_mode: ApprovalMode::Auto,
                max_concurrent_sessions: 1,
                max_mappings_per_session: 1,
                allowed_protocols: AllowedProtocols::Tcp,
                max_single_duration_sec: 3600,
                max_total_duration_sec: 7200,
                bandwidth_limit_kbps: 0,
                total_expires_at_ms: None,
            },
            "admin",
            "127.0.0.1",
            BASE_TIME_MS,
        )
        .unwrap_err();
    assert_eq!(dup.code, ErrorCode::IdentityNameExists);

    // Connect a live session with v1 secret and activate a mapping.
    let (tx, mut rx) = mpsc::channel(16);
    let hello = h
        .orchestrator
        .handle_hello(
            h.hello_req(&id.id, 1, "inst-1"),
            IpAddr::V4(Ipv4Addr::new(114, 114, 114, 114)),
            BASE_TIME_MS,
            tx,
        )
        .unwrap();
    assert!(hello.accepted);
    let sid = hello.session_id.unwrap();

    let sync = h
        .orchestrator
        .handle_sync_mappings(
            &sid,
            SyncMappingsReq {
                session_remark: None,
                requested_duration_sec: Some(3600),
                mappings: vec![rule("ssh", MappingProtocol::Tcp, "192.168.1.10", 22, "SSH")],
            },
            BASE_TIME_MS + 100,
        )
        .unwrap();
    assert_eq!(sync.result, SyncMappingsResult::Applied);

    // Rotate secret -> force-closes old session, pushes SessionTerminatePush(SecretRotated).
    let rot = h
        .identities
        .rotate_secret(&id.id, "admin", "127.0.0.1", BASE_TIME_MS + 500)
        .unwrap();
    assert_eq!(rot.secret_version, 2);
    assert_eq!(rot.disconnected_sessions, 1);

    let pushed = rx.try_recv().expect("client must receive terminate push");
    match pushed {
        ControlMessage::SessionTerminatePush(p) => {
            assert_eq!(p.reason_code, TerminateReason::SecretRotated);
            assert!(!p.allow_reconnect);
        }
        other => panic!("unexpected push: {other:?}"),
    }

    let old_sess = h.db.with_conn(|c| repo::get_session(c, &sid)).unwrap().unwrap();
    assert_eq!(old_sess.status, SessionStatus::ForceClosed);

    // Re-handshake with old v1 secret -> precisely IDENTITY_SECRET_ROTATED!
    let (tx_old, _rx_old) = mpsc::channel(8);
    let resp_old = h
        .orchestrator
        .handle_hello(
            h.hello_req(&id.id, 1, "inst-1"),
            IpAddr::V4(Ipv4Addr::new(114, 114, 114, 114)),
            BASE_TIME_MS + 1000,
            tx_old,
        )
        .unwrap();
    assert!(!resp_old.accepted);
    assert_eq!(resp_old.error_code, Some(ErrorCode::IdentitySecretRotated));

    // Random wrong secret -> AuthInvalidCredentials.
    let (tx_bad, _rx_bad) = mpsc::channel(8);
    let mut bad_req = h.hello_req(&id.id, 2, "inst-1");
    bad_req.secret = "invalid-garbage".to_owned();
    let resp_bad = h
        .orchestrator
        .handle_hello(
            bad_req,
            IpAddr::V4(Ipv4Addr::new(114, 114, 114, 114)),
            BASE_TIME_MS + 1100,
            tx_bad,
        )
        .unwrap();
    assert!(!resp_bad.accepted);
    assert_eq!(resp_bad.error_code, Some(ErrorCode::AuthInvalidCredentials));

    // New v2 secret succeeds!
    let (tx_v2, mut rx_v2) = mpsc::channel(8);
    let resp_v2 = h
        .orchestrator
        .handle_hello(
            h.hello_req(&id.id, 2, "inst-1"),
            IpAddr::V4(Ipv4Addr::new(114, 114, 114, 114)),
            BASE_TIME_MS + 1200,
            tx_v2,
        )
        .unwrap();
    assert!(resp_v2.accepted);

    // Disable identity -> force-closes live v2 session & blocks subsequent handshakes.
    let toggle = h
        .identities
        .toggle(&id.id, IdentityStatus::Disabled, "admin", "127.0.0.1", BASE_TIME_MS + 2000)
        .unwrap();
    assert_eq!(toggle.disconnected_sessions, 1);
    assert!(matches!(
        rx_v2.try_recv().unwrap(),
        ControlMessage::SessionTerminatePush(p) if p.reason_code == TerminateReason::IdentityDisabled && !p.allow_reconnect
    ));

    let (tx_dis, _) = mpsc::channel(8);
    let resp_dis = h
        .orchestrator
        .handle_hello(
            h.hello_req(&id.id, 2, "inst-2"),
            IpAddr::V4(Ipv4Addr::new(114, 114, 114, 114)),
            BASE_TIME_MS + 2100,
            tx_dis,
        )
        .unwrap();
    assert!(!resp_dis.accepted);
    assert_eq!(resp_dis.error_code, Some(ErrorCode::IdentityDisabled));

    // List & filter identities works cleanly.
    let list = h
        .identities
        .list(
            &IdentityFilter {
                status: Some(IdentityStatus::Disabled),
                ..Default::default()
            },
            &PaginationQuery::default(),
        )
        .unwrap();
    assert_eq!(list.total, 1);
    assert_eq!(list.items[0].identity.id, id.id);
}

// ============================================================================
// 3. Dual Approval Matrix (Auto & Manual): New Session, Incremental Diff, Renew & Quotas
// ============================================================================

#[test]
fn dual_approval_matrix_auto_and_manual_incremental_without_disruption() {
    let h = TestHarness::new();

    // --- Part A: AUTO MODE ---
    let auto_id = h.create_identity("auto-site", ApprovalMode::Auto);
    let (tx_a, _rx_a) = mpsc::channel(16);
    let hello_a = h
        .orchestrator
        .handle_hello(
            h.hello_req(&auto_id.id, 1, "inst-auto"),
            IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
            BASE_TIME_MS,
            tx_a,
        )
        .unwrap();
    let sid_a = hello_a.session_id.unwrap();

    // Quota check: duration exceeding max_single_duration_sec (7200) -> QuotaDurationExceeded.
    let dur_err = h
        .orchestrator
        .handle_sync_mappings(
            &sid_a,
            SyncMappingsReq {
                session_remark: None,
                requested_duration_sec: Some(9999),
                mappings: vec![rule("r1", MappingProtocol::Tcp, "10.0.0.1", 22, "ssh")],
            },
            BASE_TIME_MS + 10,
        )
        .unwrap_err();
    assert_eq!(dur_err.code, ErrorCode::QuotaDurationExceeded);

    // Initial activation with 2 rules (TCP + UDP).
    let sync1 = h
        .orchestrator
        .handle_sync_mappings(
            &sid_a,
            SyncMappingsReq {
                session_remark: Some("initial".to_owned()),
                requested_duration_sec: Some(3600),
                mappings: vec![
                    rule("r1", MappingProtocol::Tcp, "10.0.0.1", 22, "ssh"),
                    rule("r2", MappingProtocol::Udp, "10.0.0.2", 53, "dns"),
                ],
            },
            BASE_TIME_MS + 100,
        )
        .unwrap();
    assert_eq!(sync1.result, SyncMappingsResult::Applied);
    let snap1 = sync1.snapshot.unwrap();
    assert_eq!(snap1.session_status, SessionStatus::Active);
    assert_eq!(snap1.expires_at_ms, Some((BASE_TIME_MS + 100 + 3_600_000) as u64));
    assert_eq!(snap1.mappings.len(), 2);
    let r1_orig = snap1.mappings.iter().find(|m| m.local_rule_id == "r1").unwrap().clone();
    let r2_orig = snap1.mappings.iter().find(|m| m.local_rule_id == "r2").unwrap().clone();
    assert!(r1_orig.public_port.is_some());
    assert!(r2_orig.public_port.is_some());

    // Grab r1's live conn_cancel token to verify hot-swap cancels old connections while keeping listener alive!
    let r1_live = h
        .runtime
        .get_session(&sid_a)
        .unwrap()
        .mappings
        .get(&r1_orig.mapping_id)
        .unwrap()
        .clone();
    let r1_old_conn_cancel = r1_live.current_conn_cancel();

    // Incremental sync in auto mode:
    // - r1: TargetChanged (10.0.0.1:22 -> 10.0.0.99:2222) -> MUST keep sticky public_port!
    // - r2: Removed -> listener stopped & lease cooled!
    // - r3: Added (TCP) -> new port allocated!
    let sync2 = h
        .orchestrator
        .handle_sync_mappings(
            &sid_a,
            SyncMappingsReq {
                session_remark: None,
                requested_duration_sec: None,
                mappings: vec![
                    rule("r1", MappingProtocol::Tcp, "10.0.0.99", 2222, "ssh-moved"),
                    rule("r3", MappingProtocol::Tcp, "10.0.0.3", 80, "http"),
                ],
            },
            BASE_TIME_MS + 200,
        )
        .unwrap();
    assert_eq!(sync2.result, SyncMappingsResult::Applied);
    let snap2 = sync2.snapshot.unwrap();
    let r1_after = snap2.mappings.iter().find(|m| m.local_rule_id == "r1").unwrap();
    assert_eq!(r1_after.public_port, r1_orig.public_port);
    assert_eq!(r1_after.target_ip, "10.0.0.99");
    assert_eq!(r1_after.target_port, 2222);
    assert!(!r1_live.listener_cancel.is_cancelled());
    assert!(r1_old_conn_cancel.is_cancelled());
    assert_eq!(r1_live.current_target(), ("10.0.0.99".to_owned(), 2222));

    // r2's lease is now cooling.
    let r2_lease = h
        .db
        .with_conn(|c| repo::get_lease(c, r2_orig.public_port.unwrap(), MappingProtocol::Udp))
        .unwrap()
        .unwrap();
    assert_eq!(r2_lease.status, LeaseStatus::Cooling);

    // Auto renew succeeds and enforces cumulative ceiling (max_total_duration_sec = 14400).
    let renew1 = h
        .orchestrator
        .handle_renew_session(
            &sid_a,
            RenewSessionReq {
                extend_duration_sec: 7200,
                reason: Some("more debugging".to_owned()),
            },
            BASE_TIME_MS + 300,
        )
        .unwrap();
    assert_eq!(renew1.result, RenewSessionResult::Approved);
    assert_eq!(
        renew1.new_expires_at_ms,
        Some((BASE_TIME_MS + 100 + 3_600_000 + 7_200_000) as u64)
    );
    // Total granted is now 3600 + 7200 = 10800; asking +4000 (14800 > 14400) -> QuotaDurationExceeded!
    let renew_exceed = h
        .orchestrator
        .handle_renew_session(
            &sid_a,
            RenewSessionReq {
                extend_duration_sec: 4000,
                reason: None,
            },
            BASE_TIME_MS + 400,
        )
        .unwrap_err();
    assert_eq!(renew_exceed.code, ErrorCode::QuotaDurationExceeded);

    // --- Part B: MANUAL MODE ---
    let mut sse_rx = h.events.subscribe();
    let manual_id = h.create_identity("manual-site", ApprovalMode::Manual);
    let (tx_m, mut rx_m) = mpsc::channel(32);
    let hello_m = h
        .orchestrator
        .handle_hello(
            h.hello_req(&manual_id.id, 1, "inst-manual"),
            IpAddr::V4(Ipv4Addr::new(114, 114, 114, 114)),
            BASE_TIME_MS + 1000,
            tx_m,
        )
        .unwrap();
    let sid_m = hello_m.session_id.unwrap();

    // Initial sync enters pending_approval and creates a `new_session` ticket.
    let m_sync1 = h
        .orchestrator
        .handle_sync_mappings(
            &sid_m,
            SyncMappingsReq {
                session_remark: Some("plc-maint".to_owned()),
                requested_duration_sec: Some(7200),
                mappings: vec![
                    rule("m1", MappingProtocol::Tcp, "192.168.10.1", 502, "modbus"),
                    rule("m2", MappingProtocol::Tcp, "192.168.10.2", 22, "ssh"),
                ],
            },
            BASE_TIME_MS + 1100,
        )
        .unwrap();
    assert_eq!(m_sync1.result, SyncMappingsResult::PendingApproval);
    let new_sess_aid = m_sync1.approval_id.clone().unwrap();
    assert!(m_sync1.snapshot.as_ref().unwrap().expires_at_ms.is_none());

    // Admin approves with adjusted shorter duration (3600s instead of 7200s).
    let approved = h
        .orchestrator
        .approve_request(
            &new_sess_aid,
            Some(3600),
            Some("approved for 1h"),
            "admin",
            "127.0.0.1",
            BASE_TIME_MS + 1200,
        )
        .unwrap();
    assert_eq!(approved.approval.status, ApprovalStatus::Approved);
    assert_eq!(approved.approval.granted_duration_sec, Some(3600));
    assert_eq!(approved.snapshot.session_status, SessionStatus::Active);
    assert_eq!(
        approved.snapshot.expires_at_ms,
        Some((BASE_TIME_MS + 1200 + 3_600_000) as u64)
    );
    assert!(matches!(
        rx_m.try_recv().unwrap(),
        ControlMessage::StateSnapshotPush(_)
    ));

    // Double-approve fails with ApprovalAlreadyDecided.
    let dup_approve = h
        .orchestrator
        .approve_request(&new_sess_aid, None, None, "admin", "127.0.0.1", BASE_TIME_MS + 1250)
        .unwrap_err();
    assert_eq!(dup_approve.code, ErrorCode::ApprovalAlreadyDecided);

    let m1_before = approved
        .snapshot
        .mappings
        .iter()
        .find(|m| m.local_rule_id == "m1")
        .unwrap()
        .clone();
    let m2_before = approved
        .snapshot
        .mappings
        .iter()
        .find(|m| m.local_rule_id == "m2")
        .unwrap()
        .clone();
    let m1_live = h
        .runtime
        .get_session(&sid_m)
        .unwrap()
        .mappings
        .get(&m1_before.mapping_id)
        .unwrap()
        .clone();

    // Running manual incremental change:
    // - m1: target changed (192.168.10.1:502 -> 192.168.10.9:502) -> MUST NOT disrupt old m1 yet!
    // - m2: removed -> takes effect IMMEDIATELY & cools port!
    // - m3: added -> pending_approval!
    let m_sync2 = h
        .orchestrator
        .handle_sync_mappings(
            &sid_m,
            SyncMappingsReq {
                session_remark: None,
                requested_duration_sec: None,
                mappings: vec![
                    rule("m1", MappingProtocol::Tcp, "192.168.10.9", 502, "modbus-v2"),
                    rule("m3", MappingProtocol::Udp, "192.168.10.3", 161, "snmp"),
                ],
            },
            BASE_TIME_MS + 1300,
        )
        .unwrap();
    assert_eq!(m_sync2.result, SyncMappingsResult::PendingApproval);
    let delta_aid = m_sync2.approval_id.clone().unwrap();

    // Verify m1 is STILL running completely uninterrupted on its OLD target & port!
    assert!(!m1_live.listener_cancel.is_cancelled());
    assert_eq!(m1_live.current_target(), ("192.168.10.1".to_owned(), 502));
    // Verify m2 is ALREADY released and cooling!
    let m2_lease = h
        .db
        .with_conn(|c| repo::get_lease(c, m2_before.public_port.unwrap(), MappingProtocol::Tcp))
        .unwrap()
        .unwrap();
    assert_eq!(m2_lease.status, LeaseStatus::Cooling);

    // Admin approves `mapping_delta` -> m1 hot-swaps keeping sticky port, m3 gets new port!
    let delta_ok = h
        .orchestrator
        .approve_request(&delta_aid, None, Some("ok"), "admin", "127.0.0.1", BASE_TIME_MS + 1400)
        .unwrap();
    let m1_after = delta_ok
        .snapshot
        .mappings
        .iter()
        .find(|m| m.local_rule_id == "m1")
        .unwrap();
    let m3_after = delta_ok
        .snapshot
        .mappings
        .iter()
        .find(|m| m.local_rule_id == "m3")
        .unwrap();
    assert_eq!(m1_after.public_port, m1_before.public_port);
    assert_eq!(m1_after.target_ip, "192.168.10.9");
    assert!(!m1_live.listener_cancel.is_cancelled());
    assert_eq!(m1_live.current_target(), ("192.168.10.9".to_owned(), 502));
    assert_eq!(m3_after.status, MappingStatus::Listening);
    assert!(m3_after.public_port.is_some());

    // Manual renewal keeps tunnel active in `pending_renewal`, admin approves -> extends TTL.
    let m_renew = h
        .orchestrator
        .handle_renew_session(
            &sid_m,
            RenewSessionReq {
                extend_duration_sec: 1800,
                reason: Some("finish test".to_owned()),
            },
            BASE_TIME_MS + 1500,
        )
        .unwrap();
    assert_eq!(m_renew.result, RenewSessionResult::PendingApproval);
    assert_eq!(
        m_renew.snapshot.as_ref().unwrap().session_status,
        SessionStatus::PendingRenewal
    );
    assert!(!m1_live.listener_cancel.is_cancelled());

    let renew_aid = m_renew.approval_id.unwrap();
    let renew_approved = h
        .orchestrator
        .approve_request(&renew_aid, Some(1200), Some("1200s granted"), "admin", "127.0.0.1", BASE_TIME_MS + 1600)
        .unwrap();
    assert_eq!(renew_approved.snapshot.session_status, SessionStatus::Active);
    assert_eq!(
        renew_approved.snapshot.expires_at_ms,
        Some((BASE_TIME_MS + 1200 + 3_600_000 + 1_200_000) as u64)
    );

    // Admin pause & resume single mapping preserves sticky port!
    let paused = h
        .orchestrator
        .toggle_mapping(&m1_after.mapping_id, true, "admin", "127.0.0.1", BASE_TIME_MS + 1700)
        .unwrap();
    assert_eq!(paused.status, MappingStatus::PausedByAdmin);
    assert_eq!(paused.public_port, m1_before.public_port);
    assert!(!h.runtime.has_live_mapping(&sid_m, &m1_after.mapping_id));

    let resumed = h
        .orchestrator
        .toggle_mapping(&m1_after.mapping_id, false, "admin", "127.0.0.1", BASE_TIME_MS + 1800)
        .unwrap();
    assert_eq!(resumed.status, MappingStatus::Listening);
    assert_eq!(resumed.public_port, m1_before.public_port);
    assert!(h.runtime.has_live_mapping(&sid_m, &m1_after.mapping_id));

    // Admin adjust TTL and target health report.
    let adjusted_exp = h
        .orchestrator
        .adjust_session_ttl(
            &sid_m,
            AdjustTtlMode::ExtendSec,
            600,
            Some("extra 10m"),
            "admin",
            "127.0.0.1",
            BASE_TIME_MS + 1900,
        )
        .unwrap();
    assert_eq!(adjusted_exp, BASE_TIME_MS + 1200 + 3_600_000 + 1_200_000 + 600_000);

    h.orchestrator
        .handle_target_health_report(
            &sid_m,
            TargetHealthReport {
                mapping_id: m1_after.mapping_id.clone(),
                health: TargetHealth::Ok,
                error_msg: None,
            },
            BASE_TIME_MS + 1950,
        )
        .unwrap();

    // Verify SSE bus received events with strictly monotonic IDs.
    let mut prev_id = 0;
    let mut saw_created = false;
    let mut saw_decided = false;
    while let Ok(evt) = sse_rx.try_recv() {
        assert!(evt.id > prev_id);
        prev_id = evt.id;
        match evt.event {
            ServerEventKind::ApprovalCreated { .. } => saw_created = true,
            ServerEventKind::ApprovalDecided { .. } => saw_decided = true,
            _ => {}
        }
    }
    assert!(saw_created && saw_decided);

    // Overview & detail queries execute cleanly.
    let overview = h.orchestrator.build_overview(BASE_TIME_MS + 2000).unwrap();
    assert_eq!(overview.summary.online_sessions, 2);
    let detail = h.orchestrator.get_session_detail(&sid_m).unwrap();
    assert_eq!(detail.session.id, sid_m);
    assert!(!detail.approvals.is_empty());
}

// ============================================================================
// 4. Multi-Session Concurrency, Quota Reject-New-Keep-Old & Same-Instance Resume
// ============================================================================

#[test]
fn multi_session_concurrency_quota_and_seamless_reconnect_resume() {
    let h = TestHarness::new();
    let id = h
        .identities
        .create(
            IdentityUpsertInput {
                name: "dual-slot-manual".to_owned(),
                group_tag: "g1".to_owned(),
                remark: "".to_owned(),
                approval_mode: ApprovalMode::Manual,
                max_concurrent_sessions: 2,
                max_mappings_per_session: 4,
                allowed_protocols: AllowedProtocols::Tcp,
                max_single_duration_sec: 3600,
                max_total_duration_sec: 7200,
                bandwidth_limit_kbps: 0,
                total_expires_at_ms: None,
            },
            "admin",
            "127.0.0.1",
            BASE_TIME_MS,
        )
        .unwrap();

    // Device A connects and gets approved.
    let (tx_a, _rx_a) = mpsc::channel(16);
    let hello_a = h
        .orchestrator
        .handle_hello(
            h.hello_req(&id.id, 1, "dev-a"),
            IpAddr::V4(Ipv4Addr::new(114, 114, 114, 114)),
            BASE_TIME_MS,
            tx_a,
        )
        .unwrap();
    assert!(hello_a.accepted && !hello_a.resumed);
    let sid_a = hello_a.session_id.unwrap();

    let sync_a = h
        .orchestrator
        .handle_sync_mappings(
            &sid_a,
            SyncMappingsReq {
                session_remark: None,
                requested_duration_sec: Some(3600),
                mappings: vec![rule("ssh-a", MappingProtocol::Tcp, "10.1.0.1", 22, "a")],
            },
            BASE_TIME_MS + 100,
        )
        .unwrap();
    let approved_a = h
        .orchestrator
        .approve_request(
            sync_a.approval_id.as_deref().unwrap(),
            None,
            None,
            "admin",
            "127.0.0.1",
            BASE_TIME_MS + 200,
        )
        .unwrap();
    let orig_port_a = approved_a.snapshot.mappings[0].public_port.unwrap();
    let orig_exp_a = approved_a.snapshot.expires_at_ms.unwrap();

    // Protocol quota enforced: UDP rejected on TCP-only identity.
    let proto_err = h
        .orchestrator
        .handle_sync_mappings(
            &sid_a,
            SyncMappingsReq {
                session_remark: None,
                requested_duration_sec: None,
                mappings: vec![
                    rule("ssh-a", MappingProtocol::Tcp, "10.1.0.1", 22, "a"),
                    rule("dns-a", MappingProtocol::Udp, "10.1.0.1", 53, "u"),
                ],
            },
            BASE_TIME_MS + 250,
        )
        .unwrap_err();
    assert_eq!(proto_err.code, ErrorCode::QuotaProtocolNotAllowed);

    // Device B connects concurrently -> does NOT kick Device A!
    let (tx_b, _rx_b) = mpsc::channel(16);
    let hello_b = h
        .orchestrator
        .handle_hello(
            h.hello_req(&id.id, 1, "dev-b"),
            IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
            BASE_TIME_MS + 300,
            tx_b,
        )
        .unwrap();
    assert!(hello_b.accepted && !hello_b.resumed);
    let sid_b = hello_b.session_id.unwrap();
    assert_ne!(sid_a, sid_b);

    // Device C exceeds max_concurrent_sessions=2 -> rejected WITHOUT kicking A or B!
    let (tx_c, _rx_c) = mpsc::channel(16);
    let hello_c = h
        .orchestrator
        .handle_hello(
            h.hello_req(&id.id, 1, "dev-c"),
            IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            BASE_TIME_MS + 400,
            tx_c,
        )
        .unwrap();
    assert!(!hello_c.accepted);
    assert_eq!(hello_c.error_code, Some(ErrorCode::QuotaMaxSessionsExceeded));
    assert!(h.runtime.get_session(&sid_a).is_some());
    assert!(h.runtime.get_session(&sid_b).is_some());

    // Device A drops network unexpectedly -> enters `reconnecting`, lease stays `allocated`.
    h.orchestrator
        .handle_transport_disconnected(&sid_a, None, BASE_TIME_MS + 500)
        .unwrap();
    let sess_a_drop = h.db.with_conn(|c| repo::get_session(c, &sid_a)).unwrap().unwrap();
    assert_eq!(sess_a_drop.status, SessionStatus::Reconnecting);

    // Device A reconnects with same `instance_id` within expiry -> seamlessly resumes original
    // session_id, original expires_at_ms, original sticky public port, NO re-approval needed!
    let (tx_a2, _rx_a2) = mpsc::channel(16);
    let resume_a = h
        .orchestrator
        .handle_hello(
            h.hello_req(&id.id, 1, "dev-a"),
            IpAddr::V4(Ipv4Addr::new(114, 114, 114, 114)),
            BASE_TIME_MS + 10_000,
            tx_a2,
        )
        .unwrap();
    assert!(resume_a.accepted);
    assert!(resume_a.resumed);
    assert_eq!(resume_a.session_id.as_deref(), Some(sid_a.as_str()));
    let snap_resumed = resume_a.snapshot.unwrap();
    assert_eq!(snap_resumed.session_status, SessionStatus::Active);
    assert_eq!(snap_resumed.expires_at_ms, Some(orig_exp_a));
    assert_eq!(snap_resumed.mappings.len(), 1);
    assert_eq!(snap_resumed.mappings[0].public_port, Some(orig_port_a));
    assert_eq!(snap_resumed.mappings[0].status, MappingStatus::Listening);
    assert!(h
        .runtime
        .has_live_mapping(&sid_a, &snap_resumed.mappings[0].mapping_id));
}

// ============================================================================
// 5. Port Pool Real OS Bind, External Occupation Skip, Cooldown Isolation & Reclaim
// ============================================================================

#[test]
fn port_pool_real_bind_external_skip_and_cooldown_isolation() {
    let h = TestHarness::new();
    let base = pick_free_port_block(3);
    // Range has 3 ports: `base`, `base+1` (reserved), `base+2`.
    h.port_pool
        .update_config(
            PortPoolConfig {
                ranges: vec![PortRange {
                    start: base,
                    end: base + 2,
                }],
                reserved_ports: vec![base + 1],
                cooldown_sec: 60,
            },
            BASE_TIME_MS,
        )
        .unwrap();

    // Occupy `base` externally via an independent OS TcpListener.
    let external_holder = TcpListener::bind((Ipv4Addr::LOCALHOST, base)).unwrap();

    let id1 = h.create_identity("pool-id-1", ApprovalMode::Auto);
    let id2 = h.create_identity("pool-id-2", ApprovalMode::Auto);

    let (tx1, _) = mpsc::channel(8);
    let sid1 = h
        .orchestrator
        .handle_hello(
            h.hello_req(&id1.id, 1, "inst-p1"),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            BASE_TIME_MS,
            tx1,
        )
        .unwrap()
        .session_id
        .unwrap();

    // First TCP allocation MUST skip `base` (external) and `base+1` (reserved) -> gets `base+2`!
    let sync1 = h
        .orchestrator
        .handle_sync_mappings(
            &sid1,
            SyncMappingsReq {
                session_remark: None,
                requested_duration_sec: Some(3600),
                mappings: vec![rule("t1", MappingProtocol::Tcp, "127.0.0.1", 8080, "web")],
            },
            BASE_TIME_MS + 10,
        )
        .unwrap();
    let allocated_port = sync1.snapshot.unwrap().mappings[0].public_port.unwrap();
    assert_eq!(allocated_port, base + 2);

    // Real OS socket is held bound by RuntimeRegistry -> binding again on localhost fails!
    assert!(TcpListener::bind((Ipv4Addr::LOCALHOST, base + 2)).is_err());

    // Second TCP allocation fails with PortPoolExhausted while `base` is still externally occupied.
    let (tx2, _) = mpsc::channel(8);
    let sid2 = h
        .orchestrator
        .handle_hello(
            h.hello_req(&id2.id, 1, "inst-p2"),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            BASE_TIME_MS + 20,
            tx2,
        )
        .unwrap()
        .session_id
        .unwrap();
    let exhausted = h
        .orchestrator
        .handle_sync_mappings(
            &sid2,
            SyncMappingsReq {
                session_remark: None,
                requested_duration_sec: Some(3600),
                mappings: vec![rule("t2", MappingProtocol::Tcp, "127.0.0.1", 8081, "web2")],
            },
            BASE_TIME_MS + 30,
        )
        .unwrap_err();
    assert_eq!(exhausted.code, ErrorCode::PortPoolExhausted);

    // Session 1 gracefully closes -> `base+2` released on OS & enters 60s cooldown!
    let ack = h
        .orchestrator
        .handle_graceful_close(&sid1, GracefulCloseReq::default(), BASE_TIME_MS + 100)
        .unwrap();
    assert_eq!(ack.released_ports_count, 1);

    // During cooldown (now + 30s): Identity 2 STILL CANNOT receive `base+2`!
    let still_cooling = h
        .orchestrator
        .handle_sync_mappings(
            &sid2,
            SyncMappingsReq {
                session_remark: None,
                requested_duration_sec: Some(3600),
                mappings: vec![rule("t2", MappingProtocol::Tcp, "127.0.0.1", 8081, "web2")],
            },
            BASE_TIME_MS + 30_100,
        )
        .unwrap_err();
    assert_eq!(still_cooling.code, ErrorCode::PortPoolExhausted);

    // After 60s cooldown expires -> cleanup reclaims lease, and Identity 2 allocates `base+2`!
    let cleaned = h.port_pool.cleanup_expired_cooling(BASE_TIME_MS + 60_200).unwrap();
    assert_eq!(cleaned, 1);

    let sync2 = h
        .orchestrator
        .handle_sync_mappings(
            &sid2,
            SyncMappingsReq {
                session_remark: None,
                requested_duration_sec: Some(3600),
                mappings: vec![rule("t2", MappingProtocol::Tcp, "127.0.0.1", 8081, "web2")],
            },
            BASE_TIME_MS + 60_300,
        )
        .unwrap();
    assert_eq!(sync2.snapshot.unwrap().mappings[0].public_port, Some(base + 2));

    // Check lease query API works.
    let leases = h
        .port_pool
        .list_leases(
            &PortLeaseFilter {
                status: Some(LeaseStatus::Allocated),
                ..Default::default()
            },
            &PaginationQuery::default(),
        )
        .unwrap();
    assert_eq!(leases.total, 1);

    drop(external_holder);
}

// ============================================================================
// 6. Lock-Free 3-Tier CIDR Whitelist Precedence & IPv4/IPv6/Mapped Boundaries
// ============================================================================

#[test]
fn whitelist_three_tier_precedence_and_ipv4_ipv6_mapped_boundaries() {
    let h = TestHarness::new();
    let id = h.create_identity("wl-site", ApprovalMode::Auto);
    let (tx1, _) = mpsc::channel(8);
    let (tx2, _) = mpsc::channel(8);
    let sid1 = h
        .orchestrator
        .handle_hello(h.hello_req(&id.id, 1, "wl-1"), IpAddr::V4(Ipv4Addr::LOCALHOST), BASE_TIME_MS, tx1)
        .unwrap()
        .session_id
        .unwrap();
    let sid2 = h
        .orchestrator
        .handle_hello(h.hello_req(&id.id, 1, "wl-2"), IpAddr::V4(Ipv4Addr::LOCALHOST), BASE_TIME_MS, tx2)
        .unwrap()
        .session_id
        .unwrap();
    let snap1 = h
        .orchestrator
        .handle_sync_mappings(
            &sid1,
            SyncMappingsReq {
                session_remark: None,
                requested_duration_sec: Some(3600),
                mappings: vec![
                    rule("m1", MappingProtocol::Tcp, "127.0.0.1", 22, "m1"),
                    rule("m2", MappingProtocol::Tcp, "127.0.0.1", 80, "m2"),
                ],
            },
            BASE_TIME_MS + 10,
        )
        .unwrap()
        .snapshot
        .unwrap();
    let mid1 = snap1.mappings.iter().find(|m| m.local_rule_id == "m1").unwrap().mapping_id.clone();
    let mid2 = snap1.mappings.iter().find(|m| m.local_rule_id == "m2").unwrap().mapping_id.clone();

    let ip_global: IpAddr = "203.0.113.42".parse().unwrap();
    let ip_global_mapped: IpAddr = "::ffff:203.0.113.42".parse().unwrap();
    let ip_v6_ok: IpAddr = "2001:db8:abcd::1".parse().unwrap();
    let ip_session: IpAddr = "198.51.100.7".parse().unwrap();
    let ip_mapping: IpAddr = "10.99.0.1".parse().unwrap();
    let ip_mapping_mapped: IpAddr = "::ffff:10.99.0.1".parse().unwrap();
    let ip_stranger: IpAddr = "192.0.2.99".parse().unwrap();

    // Tier 4: No rules -> default allow.
    assert!(h.whitelist.is_allowed(&mid1, &sid1, ip_stranger));

    // Tier 3: Global rules (IPv4 + IPv6).
    let g_v4 = h
        .whitelist
        .add_rule(CreateAccessRuleInput {
            scope_type: ScopeType::Global,
            scope_id: String::new(),
            cidr: "203.0.113.99/24".to_owned(), // normalized to 203.0.113.0/24
            remark: "HQ v4".to_owned(),
        })
        .unwrap();
    assert_eq!(g_v4.cidr, "203.0.113.0/24");

    let g_v6 = h
        .whitelist
        .add_rule(CreateAccessRuleInput {
            scope_type: ScopeType::Global,
            scope_id: String::new(),
            cidr: "2001:db8::/32".to_owned(),
            remark: "HQ v6".to_owned(),
        })
        .unwrap();

    assert!(h.whitelist.is_allowed(&mid1, &sid1, ip_global));
    assert!(h.whitelist.is_allowed(&mid1, &sid1, ip_global_mapped));
    assert!(h.whitelist.is_allowed(&mid1, &sid1, ip_v6_ok));
    assert!(!h.whitelist.is_allowed(&mid1, &sid1, ip_stranger));

    // Duplicate CIDR -> RuleAlreadyExists; bad CIDR -> CidrInvalid.
    assert_eq!(
        h.whitelist
            .add_rule(CreateAccessRuleInput {
                scope_type: ScopeType::Global,
                scope_id: String::new(),
                cidr: "203.0.113.1/24".to_owned(),
                remark: "dup".to_owned(),
            })
            .unwrap_err()
            .code,
        ErrorCode::RuleAlreadyExists
    );
    assert_eq!(
        h.whitelist
            .add_rule(CreateAccessRuleInput {
                scope_type: ScopeType::Global,
                scope_id: String::new(),
                cidr: "not-a-cidr".to_owned(),
                remark: "".to_owned(),
            })
            .unwrap_err()
            .code,
        ErrorCode::CidrInvalid
    );

    // Tier 2: Session rule on sid1 overrides global!
    let s_rule = h
        .whitelist
        .add_rule(CreateAccessRuleInput {
            scope_type: ScopeType::Session,
            scope_id: sid1.clone(),
            cidr: "198.51.100.0/24".to_owned(),
            remark: "vendor".to_owned(),
        })
        .unwrap();

    assert!(h.whitelist.is_allowed(&mid1, &sid1, ip_session));
    assert!(!h.whitelist.is_allowed(&mid1, &sid1, ip_global));
    // sid2 still falls back to global!
    assert!(h.whitelist.is_allowed("other-map", &sid2, ip_global));
    assert!(!h.whitelist.is_allowed("other-map", &sid2, ip_session));

    // Tier 1: Mapping rule on mid1 overrides session!
    let m_rule = h
        .whitelist
        .add_rule(CreateAccessRuleInput {
            scope_type: ScopeType::Mapping,
            scope_id: mid1.clone(),
            cidr: "10.99.0.1/32".to_owned(),
            remark: "bastion only".to_owned(),
        })
        .unwrap();

    assert!(h.whitelist.is_allowed(&mid1, &sid1, ip_mapping));
    assert!(h.whitelist.is_allowed(&mid1, &sid1, ip_mapping_mapped));
    assert!(!h.whitelist.is_allowed(&mid1, &sid1, ip_session));
    // Sibling mapping mid2 on sid1 still uses session tier!
    assert!(h.whitelist.is_allowed(&mid2, &sid1, ip_session));
    assert!(!h.whitelist.is_allowed(&mid2, &sid1, ip_mapping));

    // Deleting tier by tier falls back cleanly to next tier and finally default allow.
    h.whitelist.delete_rule(&m_rule.id).unwrap();
    assert!(h.whitelist.is_allowed(&mid1, &sid1, ip_session));
    h.whitelist.delete_rule(&s_rule.id).unwrap();
    assert!(h.whitelist.is_allowed(&mid1, &sid1, ip_global));
    h.whitelist.delete_rule(&g_v4.id).unwrap();
    h.whitelist.delete_rule(&g_v6.id).unwrap();
    assert!(h.whitelist.is_allowed(&mid1, &sid1, ip_stranger));
}

// ============================================================================
// 7. Second-Level Expiration Fuser & Server Restart 60s Grace Recovery
// ============================================================================

#[test]
fn expiration_fuser_and_server_restart_60s_grace_recovery() {
    let h = TestHarness::new();
    let id = h.create_identity("fuser-manual", ApprovalMode::Manual);

    // Session 1: expires at BASE + 10_000, with a pending renewal approval!
    let (tx1, mut rx1) = mpsc::channel(16);
    let sid1 = h
        .orchestrator
        .handle_hello(h.hello_req(&id.id, 1, "inst-exp"), IpAddr::V4(Ipv4Addr::LOCALHOST), BASE_TIME_MS, tx1)
        .unwrap()
        .session_id
        .unwrap();
    let s1_sync = h
        .orchestrator
        .handle_sync_mappings(
            &sid1,
            SyncMappingsReq {
                session_remark: None,
                requested_duration_sec: Some(10),
                mappings: vec![rule("ssh", MappingProtocol::Tcp, "10.0.0.1", 22, "ssh")],
            },
            BASE_TIME_MS,
        )
        .unwrap();
    let s1_approved = h
        .orchestrator
        .approve_request(s1_sync.approval_id.as_deref().unwrap(), Some(10), None, "admin", "127.0.0.1", BASE_TIME_MS)
        .unwrap();
    let s1_port = s1_approved.snapshot.mappings[0].public_port.unwrap();
    let _ = rx1.try_recv(); // drain snapshot push

    // Submit a renewal request that remains pending when session expires!
    let s1_renew = h
        .orchestrator
        .handle_renew_session(
            &sid1,
            RenewSessionReq {
                extend_duration_sec: 600,
                reason: None,
            },
            BASE_TIME_MS + 5_000,
        )
        .unwrap();
    let pending_renew_id = s1_renew.approval_id.unwrap();

    // Sweep 1ms before expiry -> nothing fused.
    let pre = h.fuser.sweep_once(BASE_TIME_MS + 9_999).unwrap();
    assert_eq!(pre.expired_sessions, 0);

    // Sweep at exact expiry -> session fused, pending approval cancelled, port cooled, terminate pushed!
    let fused = h.fuser.sweep_once(BASE_TIME_MS + 10_000).unwrap();
    assert_eq!(fused.expired_sessions, 1);
    assert_eq!(fused.cancelled_approvals, 1);
    assert_eq!(fused.released_ports, 1);

    let s1_row = h.db.with_conn(|c| repo::get_session(c, &sid1)).unwrap().unwrap();
    assert_eq!(s1_row.status, SessionStatus::Expired);
    let renew_row = h
        .db
        .with_conn(|c| repo::get_approval(c, &pending_renew_id))
        .unwrap()
        .unwrap();
    assert_eq!(renew_row.status, ApprovalStatus::Cancelled);
    let lease_row = h
        .db
        .with_conn(|c| repo::get_lease(c, s1_port, MappingProtocol::Tcp))
        .unwrap()
        .unwrap();
    assert_eq!(lease_row.status, LeaseStatus::Cooling);

    // Client received SessionTerminatePush(Expired, allow_reconnect=false).
    assert!(matches!(
        rx1.try_recv().unwrap(),
        ControlMessage::SessionTerminatePush(p) if p.reason_code == TerminateReason::Expired && !p.allow_reconnect
    ));

    // Audit log captured `session.expired`.
    let audits = h
        .audit
        .list(
            &AuditLogFilter {
                event_type: Some("session.expired".to_owned()),
                ..Default::default()
            },
            &PaginationQuery::default(),
        )
        .unwrap();
    assert_eq!(audits.total, 1);

    // --- Part B: Server Restart 60-Second Grace Recovery ---
    let auto_id = h.create_identity("restart-auto", ApprovalMode::Auto);
    let t0 = BASE_TIME_MS + 20_000;

    // Session A: expires at t0 + 10s (will be expired by boot time t0 + 20s).
    let (tx_a, _) = mpsc::channel(8);
    let sid_a = h
        .orchestrator
        .handle_hello(h.hello_req(&auto_id.id, 1, "boot-a"), IpAddr::V4(Ipv4Addr::LOCALHOST), t0, tx_a)
        .unwrap()
        .session_id
        .unwrap();
    h.orchestrator
        .handle_sync_mappings(
            &sid_a,
            SyncMappingsReq {
                session_remark: None,
                requested_duration_sec: Some(10),
                mappings: vec![rule("a1", MappingProtocol::Tcp, "10.0.0.1", 22, "a")],
            },
            t0,
        )
        .unwrap();

    // Session B: expires at t0 + 3600s (still valid at boot time t0 + 20s).
    let (tx_b, _) = mpsc::channel(8);
    let sid_b = h
        .orchestrator
        .handle_hello(h.hello_req(&auto_id.id, 1, "boot-b"), IpAddr::V4(Ipv4Addr::LOCALHOST), t0, tx_b)
        .unwrap()
        .session_id
        .unwrap();
    let b_sync = h
        .orchestrator
        .handle_sync_mappings(
            &sid_b,
            SyncMappingsReq {
                session_remark: None,
                requested_duration_sec: Some(3600),
                mappings: vec![rule("b1", MappingProtocol::Tcp, "10.0.0.2", 22, "b")],
            },
            t0,
        )
        .unwrap();
    let b_port = b_sync.snapshot.unwrap().mappings[0].public_port.unwrap();

    // Session C: also valid at boot time, will NOT reconnect before 60s grace ends.
    let (tx_c, _) = mpsc::channel(8);
    let sid_c = h
        .orchestrator
        .handle_hello(h.hello_req(&auto_id.id, 1, "boot-c"), IpAddr::V4(Ipv4Addr::LOCALHOST), t0, tx_c)
        .unwrap()
        .session_id
        .unwrap();
    h.orchestrator
        .handle_sync_mappings(
            &sid_c,
            SyncMappingsReq {
                session_remark: None,
                requested_duration_sec: Some(3600),
                mappings: vec![rule("c1", MappingProtocol::Tcp, "10.0.0.3", 22, "c")],
            },
            t0,
        )
        .unwrap();

    // Simulate process restart: clear in-memory runtime registry (dropping all OS sockets).
    h.runtime.terminate_session(&sid_a, None);
    h.runtime.terminate_session(&sid_b, None);
    h.runtime.terminate_session(&sid_c, None);

    let t_boot = t0 + 20_000;
    let recovery = h.orchestrator.startup_recovery(t_boot).unwrap();
    assert_eq!(recovery.expired_sessions, 1);
    assert_eq!(recovery.reconnecting_sessions, 2);

    assert_eq!(
        h.db.with_conn(|c| repo::get_session(c, &sid_a)).unwrap().unwrap().status,
        SessionStatus::Expired
    );
    let row_b = h.db.with_conn(|c| repo::get_session(c, &sid_b)).unwrap().unwrap();
    assert_eq!(row_b.status, SessionStatus::Reconnecting);
    assert_eq!(row_b.grace_until_ms, Some(t_boot + SERVER_RESTART_GRACE_MS));

    // Session B reconnects within 60s grace window -> resumes original session & sticky port!
    let (tx_b2, _) = mpsc::channel(8);
    let resumed_b = h
        .orchestrator
        .handle_hello(
            h.hello_req(&auto_id.id, 1, "boot-b"),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            t_boot + 25_000,
            tx_b2,
        )
        .unwrap();
    assert!(resumed_b.accepted && resumed_b.resumed);
    assert_eq!(resumed_b.session_id.as_deref(), Some(sid_b.as_str()));
    assert_eq!(resumed_b.snapshot.unwrap().mappings[0].public_port, Some(b_port));

    // Session C never reconnects -> after 60s grace window, fuser cleans it up & cools its port!
    let grace_sweep = h
        .fuser
        .sweep_once(t_boot + SERVER_RESTART_GRACE_MS + 1)
        .unwrap();
    assert_eq!(grace_sweep.grace_cleaned_sessions, 1);
    assert_eq!(grace_sweep.released_ports, 1);
    assert_eq!(
        h.db.with_conn(|c| repo::get_session(c, &sid_c)).unwrap().unwrap().status,
        SessionStatus::Closed
    );

    // Check list_sessions and list_approvals pagination work seamlessly.
    let sess_page = h
        .orchestrator
        .list_sessions(&SessionFilter::default(), &PaginationQuery::default())
        .unwrap();
    assert!(sess_page.total >= 4);
    let appr_page = h
        .orchestrator
        .list_approvals(
            &ApprovalFilter {
                request_type: Some(ApprovalType::SessionRenew),
                ..Default::default()
            },
            &PaginationQuery::default(),
        )
        .unwrap();
    assert_eq!(appr_page.total, 1);
}

// ============================================================================
// 8. Additional Edge Cases: Rejections, Reproto, Admin Disconnect/Delete,
//    Identity Expiry, Traffic Tick, File WAL Concurrency & Config Validation
// ============================================================================

#[test]
fn manual_rejections_reproto_admin_controls_and_identity_expiry() {
    let h = TestHarness::new();
    let id = h.create_identity("manual-edge", ApprovalMode::Manual);

    // 1. NewSession rejection marks session & mappings rejected and terminates runtime.
    let (tx0, mut rx0) = mpsc::channel(16);
    let sid0 = h
        .orchestrator
        .handle_hello(h.hello_req(&id.id, 1, "inst-rej-new"), IpAddr::V4(Ipv4Addr::LOCALHOST), BASE_TIME_MS, tx0)
        .unwrap()
        .session_id
        .unwrap();
    let sync0 = h
        .orchestrator
        .handle_sync_mappings(
            &sid0,
            SyncMappingsReq {
                session_remark: None,
                requested_duration_sec: Some(3600),
                mappings: vec![rule("r0", MappingProtocol::Tcp, "10.0.0.1", 22, "ssh")],
            },
            BASE_TIME_MS + 10,
        )
        .unwrap();
    let rej0 = h
        .orchestrator
        .reject_request(
            sync0.approval_id.as_deref().unwrap(),
            Some("not authorized window"),
            "admin",
            "127.0.0.1",
            BASE_TIME_MS + 20,
        )
        .unwrap();
    assert_eq!(rej0.status, ApprovalStatus::Rejected);
    assert_eq!(
        h.db.with_conn(|c| repo::get_session(c, &sid0)).unwrap().unwrap().status,
        SessionStatus::Rejected
    );
    assert!(h.runtime.get_session(&sid0).is_none());
    assert!(matches!(
        rx0.try_recv().unwrap(),
        ControlMessage::StateSnapshotPush(s) if s.session_status == SessionStatus::Rejected
    ));

    // 2. Approved manual session -> test MappingDelta (added + reproto) rejection preserves old mapping,
    //    then re-submit reproto & approve switches TCP -> UDP and cools old TCP port!
    let (tx1, _rx1) = mpsc::channel(16);
    let sid1 = h
        .orchestrator
        .handle_hello(h.hello_req(&id.id, 1, "inst-reproto"), IpAddr::V4(Ipv4Addr::LOCALHOST), BASE_TIME_MS + 100, tx1)
        .unwrap()
        .session_id
        .unwrap();
    let s1 = h
        .orchestrator
        .handle_sync_mappings(
            &sid1,
            SyncMappingsReq {
                session_remark: None,
                requested_duration_sec: Some(3600),
                mappings: vec![rule("svc", MappingProtocol::Tcp, "10.0.0.5", 5000, "svc-tcp")],
            },
            BASE_TIME_MS + 110,
        )
        .unwrap();
    let a1 = h
        .orchestrator
        .approve_request(s1.approval_id.as_deref().unwrap(), None, None, "admin", "127.0.0.1", BASE_TIME_MS + 120)
        .unwrap();
    let tcp_port = a1.snapshot.mappings[0].public_port.unwrap();
    let tcp_mid = a1.snapshot.mappings[0].mapping_id.clone();

    // Propose switching `svc` from TCP to UDP + adding `extra` -> then reject.
    let delta1 = h
        .orchestrator
        .handle_sync_mappings(
            &sid1,
            SyncMappingsReq {
                session_remark: None,
                requested_duration_sec: None,
                mappings: vec![
                    rule("svc", MappingProtocol::Udp, "10.0.0.5", 5000, "svc-udp"),
                    rule("extra", MappingProtocol::Tcp, "10.0.0.6", 80, "web"),
                ],
            },
            BASE_TIME_MS + 130,
        )
        .unwrap();
    assert_eq!(delta1.result, SyncMappingsResult::PendingApproval);
    assert!(h.runtime.has_live_mapping(&sid1, &tcp_mid));

    h.orchestrator
        .reject_request(
            delta1.approval_id.as_deref().unwrap(),
            Some("deny extra"),
            "admin",
            "127.0.0.1",
            BASE_TIME_MS + 140,
        )
        .unwrap();
    // Old TCP mapping MUST still be listening untouched!
    assert!(h.runtime.has_live_mapping(&sid1, &tcp_mid));

    // Re-submit reproto TCP -> UDP and approve -> old TCP port cools, new UDP port listens!
    let delta2 = h
        .orchestrator
        .handle_sync_mappings(
            &sid1,
            SyncMappingsReq {
                session_remark: None,
                requested_duration_sec: None,
                mappings: vec![rule("svc", MappingProtocol::Udp, "10.0.0.5", 5000, "svc-udp")],
            },
            BASE_TIME_MS + 150,
        )
        .unwrap();
    let approved_reproto = h
        .orchestrator
        .approve_request(
            delta2.approval_id.as_deref().unwrap(),
            None,
            Some("udp ok"),
            "admin",
            "127.0.0.1",
            BASE_TIME_MS + 160,
        )
        .unwrap();
    assert!(!h.runtime.has_live_mapping(&sid1, &tcp_mid));
    let old_tcp_lease = h
        .db
        .with_conn(|c| repo::get_lease(c, tcp_port, MappingProtocol::Tcp))
        .unwrap()
        .unwrap();
    assert_eq!(old_tcp_lease.status, LeaseStatus::Cooling);
    let new_udp = approved_reproto
        .snapshot
        .mappings
        .iter()
        .find(|m| m.local_rule_id == "svc" && m.status == MappingStatus::Listening)
        .unwrap();
    assert_eq!(new_udp.protocol, MappingProtocol::Udp);
    assert!(new_udp.public_port.is_some());

    // Reject renewal restores `Active` with original expiry.
    let orig_exp = approved_reproto.snapshot.expires_at_ms;
    let renew_req = h
        .orchestrator
        .handle_renew_session(
            &sid1,
            RenewSessionReq {
                extend_duration_sec: 1800,
                reason: None,
            },
            BASE_TIME_MS + 170,
        )
        .unwrap();
    h.orchestrator
        .reject_request(
            renew_req.approval_id.as_deref().unwrap(),
            Some("no extension"),
            "admin",
            "127.0.0.1",
            BASE_TIME_MS + 180,
        )
        .unwrap();
    let snap_after_rej = h.orchestrator.build_state_snapshot(&sid1, BASE_TIME_MS + 190).unwrap();
    assert_eq!(snap_after_rej.session_status, SessionStatus::Active);
    assert_eq!(snap_after_rej.expires_at_ms, orig_exp);

    // Admin delete_mapping cools port; admin disconnect_session rejects duplicate disconnect.
    h.orchestrator
        .delete_mapping(&new_udp.mapping_id, "admin", "127.0.0.1", BASE_TIME_MS + 200)
        .unwrap();
    let udp_lease = h
        .db
        .with_conn(|c| repo::get_lease(c, new_udp.public_port.unwrap(), MappingProtocol::Udp))
        .unwrap()
        .unwrap();
    assert_eq!(udp_lease.status, LeaseStatus::Cooling);

    let released = h
        .orchestrator
        .disconnect_session(&sid1, Some("maintenance"), "admin", "127.0.0.1", BASE_TIME_MS + 210)
        .unwrap();
    assert_eq!(released, 0);
    let dup_disc = h
        .orchestrator
        .disconnect_session(&sid1, None, "admin", "127.0.0.1", BASE_TIME_MS + 220)
        .unwrap_err();
    assert_eq!(dup_disc.code, ErrorCode::SessionAlreadyClosed);

    // Identity total_expires_at_ms expiry enforcement.
    let exp_id = h
        .identities
        .create(
            IdentityUpsertInput {
                name: "expiring-id".to_owned(),
                group_tag: "".to_owned(),
                remark: "".to_owned(),
                approval_mode: ApprovalMode::Auto,
                max_concurrent_sessions: 2,
                max_mappings_per_session: 5,
                allowed_protocols: AllowedProtocols::Both,
                max_single_duration_sec: 3600,
                max_total_duration_sec: 7200,
                bandwidth_limit_kbps: 0,
                total_expires_at_ms: Some(BASE_TIME_MS + 1000),
            },
            "admin",
            "127.0.0.1",
            BASE_TIME_MS,
        )
        .unwrap();
    let (tx_e, _) = mpsc::channel(8);
    let resp_exp = h
        .orchestrator
        .handle_hello(
            h.hello_req(&exp_id.id, 1, "inst-exp-id"),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            BASE_TIME_MS + 2000,
            tx_e,
        )
        .unwrap();
    assert!(!resp_exp.accepted);
    assert_eq!(resp_exp.error_code, Some(ErrorCode::IdentityExpired));

    // Delete identity succeeds and preserves audit_logs history!
    let deleted_cnt = h
        .identities
        .delete(&id.id, "admin", "127.0.0.1", BASE_TIME_MS + 3000)
        .unwrap();
    assert_eq!(deleted_cnt, 0);
    assert_eq!(
        h.identities.get(&id.id).unwrap_err().code,
        ErrorCode::IdentityNotFound
    );
    let audit_count = h
        .audit
        .list(
            &AuditLogFilter {
                identity_id: Some(id.id.clone()),
                ..Default::default()
            },
            &PaginationQuery::default(),
        )
        .unwrap()
        .total;
    assert!(audit_count >= 1);
}

#[test]
fn runtime_traffic_tick_idle_suppression_and_file_wal_concurrency() {
    let h = TestHarness::new();
    let id = h.create_identity("traffic-site", ApprovalMode::Auto);
    let (tx, _) = mpsc::channel(8);
    let sid = h
        .orchestrator
        .handle_hello(h.hello_req(&id.id, 1, "inst-tf"), IpAddr::V4(Ipv4Addr::LOCALHOST), BASE_TIME_MS, tx)
        .unwrap()
        .session_id
        .unwrap();
    let snap = h
        .orchestrator
        .handle_sync_mappings(
            &sid,
            SyncMappingsReq {
                session_remark: None,
                requested_duration_sec: Some(3600),
                mappings: vec![rule("tf1", MappingProtocol::Tcp, "10.0.0.1", 80, "http")],
            },
            BASE_TIME_MS + 10,
        )
        .unwrap()
        .snapshot
        .unwrap();
    let mid = snap.mappings[0].mapping_id.clone();

    // Idle -> no traffic.tick emitted (Spec §3.9).
    assert!(h.runtime.collect_traffic_tick(1000, 2000).is_none());

    // Simulate active connection & byte transfer -> traffic.tick emitted with accurate bps!
    let m_state = h
        .runtime
        .get_session(&sid)
        .unwrap()
        .mappings
        .get(&mid)
        .unwrap()
        .clone();
    m_state.inc_active_conns();
    m_state.add_bytes(2500, 1000);

    let tick = h.runtime.collect_traffic_tick(3000, 2000).expect("traffic tick");
    match tick {
        ServerEventKind::TrafficTick {
            global_rx_bps,
            global_tx_bps,
            sessions,
            ..
        } => {
            // 2500 bytes * 8 bits / 2s = 10_000 bps; 1000 bytes * 8 / 2s = 4_000 bps.
            assert_eq!(global_rx_bps, 10_000);
            assert_eq!(global_tx_bps, 4_000);
            assert_eq!(sessions.len(), 1);
            assert_eq!(sessions[0].active_conns, 1);
        }
        other => panic!("unexpected event: {other:?}"),
    }

    // Drop connection and send zero more bytes -> returns to idle (None).
    m_state.dec_active_conns();
    assert!(h.runtime.collect_traffic_tick(5000, 2000).is_none());

    // PortPool config validation & SystemSettings update validation.
    assert_eq!(
        h.port_pool
            .update_config(
                PortPoolConfig {
                    ranges: vec![PortRange { start: 20000, end: 20010 }],
                    reserved_ports: vec![],
                    cooldown_sec: 10, // below min 60s
                },
                BASE_TIME_MS,
            )
            .unwrap_err()
            .code,
        ErrorCode::ValidationFailed
    );

    let settings = h
        .orchestrator
        .update_system_settings(
            "tunnel.example.com".to_owned(),
            Some(443),
            vec!["X-Forwarded-For".to_owned()],
            true,
            BASE_TIME_MS,
        )
        .unwrap();
    assert_eq!(settings.public_host, "tunnel.example.com");
    assert_eq!(h.orchestrator.get_system_settings().unwrap().public_host, "tunnel.example.com");

    // File-backed SQLite WAL concurrent multi-thread transactions produce ZERO SQLITE_BUSY.
    let tmp = tempfile::tempdir().unwrap();
    let file_db = Database::open(tmp.path().join("portgate.db")).unwrap();
    let mut handles = Vec::new();
    for t in 0..8 {
        let db_clone = file_db.clone();
        handles.push(std::thread::spawn(move || {
            for i in 0..25 {
                let key = format!("k-{t}-{i}");
                db_clone
                    .tx(|tx| repo::set_setting_json(tx, &key, "{\"ok\":true}", BASE_TIME_MS + i))
                    .expect("zero SQLITE_BUSY under serialized WAL mutex");
            }
        }));
    }
    for handle in handles {
        handle.join().unwrap();
    }
}

#[test]
fn def004_cumulative_traffic_preserved_without_rate_spike_across_pause_and_reconnect() {
    let h = TestHarness::new();
    let id = h.create_identity("traffic-persist-site", ApprovalMode::Auto);
    let (tx1, _rx1) = mpsc::channel(16);

    let sid = h
        .orchestrator
        .handle_hello(
            h.hello_req(&id.id, 1, "inst-persist-tf"),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            BASE_TIME_MS,
            tx1,
        )
        .unwrap()
        .session_id
        .unwrap();

    let snap = h
        .orchestrator
        .handle_sync_mappings(
            &sid,
            SyncMappingsReq {
                session_remark: Some("traffic-test".to_owned()),
                requested_duration_sec: Some(3600),
                mappings: vec![rule("r1", MappingProtocol::Tcp, "10.0.0.10", 8080, "api")],
            },
            BASE_TIME_MS + 10,
        )
        .unwrap()
        .snapshot
        .unwrap();
    let mid = snap.mappings[0].mapping_id.clone();

    // 1. Accumulate initial traffic and persist via tick (mirroring gateway/app.rs 2s flush).
    let m1 = h
        .runtime
        .get_session(&sid)
        .unwrap()
        .mappings
        .get(&mid)
        .unwrap()
        .clone();
    m1.add_bytes(50_000, 25_000);
    let tick1 = h
        .runtime
        .collect_traffic_tick(2_000, 2_000)
        .expect("initial traffic tick");
    match tick1 {
        ServerEventKind::TrafficTick {
            global_rx_bps,
            global_tx_bps,
            sessions,
            ..
        } => {
            assert_eq!(global_rx_bps, 200_000);
            assert_eq!(global_tx_bps, 100_000);
            assert_eq!(sessions[0].mappings[0].bytes_in, 50_000);
            assert_eq!(sessions[0].mappings[0].bytes_out, 25_000);
            h.db.tx(|tx| {
                repo::update_mapping_stats(
                    tx,
                    &mid,
                    sessions[0].mappings[0].active_conns,
                    sessions[0].mappings[0].bytes_in,
                    sessions[0].mappings[0].bytes_out,
                    BASE_TIME_MS + 2_000,
                )
            })
            .unwrap();
        }
        other => panic!("unexpected event: {other:?}"),
    }

    // Add more bytes right before pausing (unflushed by periodic tick yet).
    m1.add_bytes(10_000, 5_000);

    // 2. Admin pauses single mapping -> flushes (60_000, 30_000) to SQLite; tick while paused is idle.
    let paused = h
        .orchestrator
        .toggle_mapping(&mid, true, "admin", "127.0.0.1", BASE_TIME_MS + 3_000)
        .unwrap();
    assert_eq!(paused.status, MappingStatus::PausedByAdmin);
    assert_eq!(paused.bytes_in, 60_000);
    assert_eq!(paused.bytes_out, 30_000);
    assert!(h.runtime.collect_traffic_tick(4_000, 2_000).is_none());
    assert_eq!(h.runtime.current_global_bps(), (0, 0));

    // 3. Admin resumes mapping -> historical cumulative bytes MUST be preserved with ZERO rate spike!
    let resumed = h
        .orchestrator
        .toggle_mapping(&mid, false, "admin", "127.0.0.1", BASE_TIME_MS + 5_000)
        .unwrap();
    assert_eq!(resumed.status, MappingStatus::Listening);
    assert_eq!(
        h.runtime.mapping_live_counters(&sid, &mid),
        Some((0, 60_000, 30_000))
    );

    // First tick right after resume (0 new bytes) must stay idle with 0 bps (no spike!).
    assert!(h.runtime.collect_traffic_tick(6_000, 2_000).is_none());
    assert_eq!(h.runtime.current_global_bps(), (0, 0));

    // Active connection opens with 0 new bytes -> emits tick with historical totals and 0 bps.
    let m2 = h
        .runtime
        .get_session(&sid)
        .unwrap()
        .mappings
        .get(&mid)
        .unwrap()
        .clone();
    m2.inc_active_conns();
    let tick_after_resume = h
        .runtime
        .collect_traffic_tick(8_000, 2_000)
        .expect("tick with active conn after resume");
    match tick_after_resume {
        ServerEventKind::TrafficTick {
            global_rx_bps,
            global_tx_bps,
            sessions,
            ..
        } => {
            assert_eq!(global_rx_bps, 0, "no rate spike on resume");
            assert_eq!(global_tx_bps, 0, "no rate spike on resume");
            assert_eq!(sessions[0].mappings[0].bytes_in, 60_000);
            assert_eq!(sessions[0].mappings[0].bytes_out, 30_000);
            // Simulate 2s periodic DB flush: must NOT overwrite DB down to 0!
            h.db.tx(|tx| {
                repo::update_mapping_stats(
                    tx,
                    &mid,
                    sessions[0].mappings[0].active_conns,
                    sessions[0].mappings[0].bytes_in,
                    sessions[0].mappings[0].bytes_out,
                    BASE_TIME_MS + 8_000,
                )
            })
            .unwrap();
        }
        other => panic!("unexpected event: {other:?}"),
    }

    // Incremental bytes after resume accumulate monotonically and compute exact delta-only bps.
    m2.add_bytes(4_000, 2_000);
    m2.dec_active_conns();
    let tick_delta = h
        .runtime
        .collect_traffic_tick(10_000, 2_000)
        .expect("delta tick after resume");
    match tick_delta {
        ServerEventKind::TrafficTick {
            global_rx_bps,
            global_tx_bps,
            sessions,
            ..
        } => {
            assert_eq!(global_rx_bps, 16_000);
            assert_eq!(global_tx_bps, 8_000);
            assert_eq!(sessions[0].mappings[0].bytes_in, 64_000);
            assert_eq!(sessions[0].mappings[0].bytes_out, 32_000);
        }
        other => panic!("unexpected event: {other:?}"),
    }

    // 4. Unexpected disconnect (`reconnecting`) -> flushes (70_000, 35_000) to SQLite.
    m2.add_bytes(6_000, 3_000);
    h.orchestrator
        .handle_transport_disconnected(&sid, None, BASE_TIME_MS + 11_000)
        .unwrap();
    let db_row = h
        .db
        .with_conn(|c| repo::get_mapping(c, &mid))
        .unwrap()
        .unwrap();
    assert_eq!(db_row.bytes_in, 70_000);
    assert_eq!(db_row.bytes_out, 35_000);
    assert!(h.runtime.collect_traffic_tick(12_000, 2_000).is_none());
    assert_eq!(h.runtime.current_global_bps(), (0, 0));

    // 5. Client reconnects & resumes session -> cumulative bytes preserved monotonically, ZERO spike!
    let (tx2, _rx2) = mpsc::channel(16);
    let hello_resumed = h
        .orchestrator
        .handle_hello(
            h.hello_req(&id.id, 1, "inst-persist-tf"),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            BASE_TIME_MS + 13_000,
            tx2,
        )
        .unwrap();
    assert!(hello_resumed.accepted && hello_resumed.resumed);
    let snap_resumed = hello_resumed.snapshot.unwrap();
    assert_eq!(snap_resumed.mappings[0].bytes_in, 70_000);
    assert_eq!(snap_resumed.mappings[0].bytes_out, 35_000);
    assert_eq!(
        h.runtime.mapping_live_counters(&sid, &mid),
        Some((0, 70_000, 35_000))
    );

    // Immediate tick after reconnect with 0 new bytes must stay idle with 0 bps.
    assert!(h.runtime.collect_traffic_tick(14_000, 2_000).is_none());
    assert_eq!(h.runtime.current_global_bps(), (0, 0));

    // Further traffic accumulates strictly monotonically from (70_000, 35_000) with exact delta bps!
    let m3 = h
        .runtime
        .get_session(&sid)
        .unwrap()
        .mappings
        .get(&mid)
        .unwrap()
        .clone();
    m3.add_bytes(2_500, 1_000);
    let tick_reconn = h
        .runtime
        .collect_traffic_tick(16_000, 2_000)
        .expect("delta tick after reconnect");
    match tick_reconn {
        ServerEventKind::TrafficTick {
            global_rx_bps,
            global_tx_bps,
            sessions,
            ..
        } => {
            assert_eq!(global_rx_bps, 10_000);
            assert_eq!(global_tx_bps, 4_000);
            assert_eq!(sessions[0].mappings[0].bytes_in, 72_500);
            assert_eq!(sessions[0].mappings[0].bytes_out, 36_000);
        }
        other => panic!("unexpected event: {other:?}"),
    }
}
