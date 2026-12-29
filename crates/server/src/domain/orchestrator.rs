//! Core PortGate server orchestration engine:
//! - Client handshake (`HelloReq`), multi-session concurrency & quota enforcement, and
//!   same-`instance_id` disconnect/restart seamless resume preserving session ID, expiry & sticky ports.
//! - 4-way incremental mapping diff (`Removed` / `MetaOnly` / `TargetChanged` / `AddedOrReproto`)
//!   under both `auto` and `manual` approval modes without disrupting active mappings.
//! - Session renewal (`RenewSessionReq`), admin approve/reject, TTL adjustment, single-mapping
//!   pause/resume (preserving sticky port) & delete, force disconnect, graceful close, and
//!   server restart 60-second grace recovery.
//! - Authoritative [`StateSnapshot`] and [`OverviewData`] generation.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;

use dashmap::DashMap;
use parking_lot::Mutex;
use portgate_protocol::{
    validate_decision_note, validate_mapping_rule_input, validate_remark, validate_session_remark,
    ActorType, AdjustTtlMode, ApprovalMode, ApprovalStatus, ApprovalType, AuditEventType,
    ControlMessage, ErrorCode, GracefulCloseAck, GracefulCloseReq, HelloReq, HelloResp,
    MappingRuleInput, MappingSnapshot, MappingStatus, Paginated, PaginationQuery,
    PendingApprovalSummary, RenewSessionReq, RenewSessionResp, RenewSessionResult, SessionStatus,
    SessionTerminatePush, StateSnapshot, SyncMappingsReq, SyncMappingsResp, SyncMappingsResult,
    TargetHealth, TargetHealthReport, TerminateReason,
};
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::mpsc;

use crate::db::models::{
    AccessRuleRecord, ApprovalFilter, ApprovalListItem, ApprovalPayload, ApprovalRecord,
    AuditLogRecord, IdentityRecord, MapNode, MappingAddedProposal, MappingReprotoProposal,
    MappingTargetChangeProposal, OverviewData, OverviewSummary, ServerNodeInfo, SessionFilter,
    SessionListItem, SessionRecord, SocketMappingRecord, SystemSettingsRecord,
};
use crate::db::{new_id, repo, Database};
use crate::domain::crypto::{MasterKey, SecretVerifyResult};
use crate::domain::error::{DomainError, DomainResult};
use crate::domain::events::{EventBus, ServerEventKind};
use crate::domain::port_pool::{AllocatedPort, PortPool};
use crate::domain::runtime::RuntimeRegistry;
use crate::services::audit::sanitize_audit_value;
use crate::services::geoip::{parse_and_normalize_ip, GeoIpService};

/// Server restart grace window applied to non-expired sessions on boot (60 seconds).
pub const SERVER_RESTART_GRACE_MS: i64 = 60 * 1000;

/// Recently closed sessions window shown on the overview map (24 hours).
const RECENT_MAP_SESSION_WINDOW_MS: i64 = 24 * 60 * 60 * 1000;

/// Full session detail DTO backing `GET /api/v1/sessions/:id`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionDetailView {
    #[serde(flatten)]
    pub session: SessionRecord,
    pub identity_name: String,
    pub mappings: Vec<SocketMappingRecord>,
    pub access_rules: Vec<AccessRuleRecord>,
    pub approvals: Vec<ApprovalRecord>,
}

/// Outcome returned by `POST /api/v1/approvals/:id/approve`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalDecisionOutcome {
    pub approval: ApprovalRecord,
    pub snapshot: StateSnapshot,
}

/// Summary of `startup_recovery` (LLD §2.2 Transaction Boundary 6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartupRecoveryReport {
    pub expired_sessions: u64,
    pub reconnecting_sessions: u64,
    pub cancelled_approvals: u64,
    pub cleaned_cooling_leases: u64,
}

/// Internal result of closing a single session inside an open SQLite transaction.
pub(crate) struct CloseSessionTxOutcome {
    pub released_ports_count: u32,
    pub cancelled_approval_ids: Vec<String>,
}

/// Core PortGate tunnel & management orchestrator.
#[derive(Clone)]
pub struct TunnelOrchestrator {
    db: Database,
    master_key: MasterKey,
    port_pool: PortPool,
    runtime: RuntimeRegistry,
    events: EventBus,
    geoip: GeoIpService,
    identity_locks: Arc<DashMap<String, Arc<Mutex<()>>>>,
    session_locks: Arc<DashMap<String, Arc<Mutex<()>>>>,
}

impl std::fmt::Debug for TunnelOrchestrator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TunnelOrchestrator").finish_non_exhaustive()
    }
}

impl TunnelOrchestrator {
    pub fn new(
        db: Database,
        master_key: MasterKey,
        port_pool: PortPool,
        runtime: RuntimeRegistry,
        events: EventBus,
        geoip: GeoIpService,
    ) -> Self {
        Self {
            db,
            master_key,
            port_pool,
            runtime,
            events,
            geoip,
            identity_locks: Arc::new(DashMap::new()),
            session_locks: Arc::new(DashMap::new()),
        }
    }

    pub fn db(&self) -> &Database {
        &self.db
    }

    pub fn port_pool(&self) -> &PortPool {
        &self.port_pool
    }

    pub fn runtime(&self) -> &RuntimeRegistry {
        &self.runtime
    }

    pub fn events(&self) -> &EventBus {
        &self.events
    }

    pub fn geoip(&self) -> &GeoIpService {
        &self.geoip
    }

    fn identity_lock(&self, identity_id: &str) -> Arc<Mutex<()>> {
        self.identity_locks
            .entry(identity_id.to_owned())
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .value()
            .clone()
    }

    fn session_lock(&self, session_id: &str) -> Arc<Mutex<()>> {
        self.session_locks
            .entry(session_id.to_owned())
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .value()
            .clone()
    }

    // ========================================================================
    // Tunnel Control Plane: Hello / Multi-Session / Seamless Resume
    // ========================================================================

    /// Handles `0x01 HelloReq`: verifies identity status/expiry/credentials, enforces
    /// `max_concurrent_sessions` without evicting existing devices, and seamlessly resumes
    /// an existing non-expired session for `(identity_id, instance_id)` preserving its
    /// `session_id`, `expires_at_ms`, and sticky public ports.
    pub fn handle_hello(
        &self,
        req: HelloReq,
        remote_ip: IpAddr,
        now_ms: i64,
        control_tx: mpsc::Sender<ControlMessage>,
    ) -> DomainResult<HelloResp> {
        let server_now_ms = now_ms.max(0) as u64;

        if req.instance_id.trim().is_empty()
            || req.instance_id.len() > 128
            || req
                .instance_id
                .chars()
                .any(|c| c.is_control() || c.is_whitespace())
        {
            return Ok(hello_reject(
                ErrorCode::ValidationFailed,
                "instance_id 不能为空且不能包含空白或控制字符",
                server_now_ms,
            ));
        }
        if !req.arch.is_runtime_arch() {
            return Ok(hello_reject(
                ErrorCode::ValidationFailed,
                "运行时握手架构仅支持 amd64 或 arm64",
                server_now_ms,
            ));
        }
        if let Some(ref remark) = req.session_remark {
            if let Err(err) = validate_session_remark(remark) {
                return Ok(hello_reject(
                    ErrorCode::ValidationFailed,
                    err.to_string(),
                    server_now_ms,
                ));
            }
        }

        let Some(identity) = self
            .db
            .with_conn(|conn| repo::get_identity(conn, &req.identity_id))?
        else {
            return Ok(hello_reject(
                ErrorCode::AuthInvalidCredentials,
                ErrorCode::AuthInvalidCredentials.default_message(),
                server_now_ms,
            ));
        };

        if !identity.status.is_enabled() {
            return Ok(hello_reject(
                ErrorCode::IdentityDisabled,
                ErrorCode::IdentityDisabled.default_message(),
                server_now_ms,
            ));
        }
        if let Some(total_exp) = identity.total_expires_at_ms {
            if total_exp <= now_ms {
                return Ok(hello_reject(
                    ErrorCode::IdentityExpired,
                    ErrorCode::IdentityExpired.default_message(),
                    server_now_ms,
                ));
            }
        }

        match self
            .master_key
            .verify_identity_secret(&identity, &req.secret)
        {
            SecretVerifyResult::Valid => {}
            SecretVerifyResult::Rotated => {
                return Ok(hello_reject(
                    ErrorCode::IdentitySecretRotated,
                    ErrorCode::IdentitySecretRotated.default_message(),
                    server_now_ms,
                ));
            }
            SecretVerifyResult::Invalid => {
                return Ok(hello_reject(
                    ErrorCode::AuthInvalidCredentials,
                    ErrorCode::AuthInvalidCredentials.default_message(),
                    server_now_ms,
                ));
            }
        }

        let norm_ip = crate::domain::whitelist::normalize_ip(remote_ip);
        let geo = self.geoip.lookup(norm_ip);
        let remote_ip_str = norm_ip.to_string();

        let id_lock = self.identity_lock(&identity.id);
        let _id_guard = id_lock.lock();

        let existing = self.db.with_conn(|conn| {
            repo::get_active_session_by_instance(conn, &identity.id, &req.instance_id)
        })?;

        if let Some(sess) = existing {
            let is_expired = sess.expires_at_ms.is_some_and(|exp| exp <= now_ms);
            let grace_elapsed = sess.status == SessionStatus::Reconnecting
                && sess.grace_until_ms.is_some_and(|g| g <= now_ms);
            let version_mismatch = sess.secret_version != identity.secret_version;

            if is_expired || grace_elapsed || version_mismatch {
                let (final_status, reason_str, note, audit_evt) = if version_mismatch {
                    (
                        SessionStatus::ForceClosed,
                        TerminateReason::SecretRotated.as_str(),
                        "凭证版本不匹配，清理旧会话",
                        AuditEventType::SessionForceClosed,
                    )
                } else if is_expired {
                    (
                        SessionStatus::Expired,
                        TerminateReason::Expired.as_str(),
                        "会话已到期，重连前自动清理",
                        AuditEventType::SessionExpired,
                    )
                } else {
                    (
                        SessionStatus::Closed,
                        TerminateReason::ClientClosed.as_str(),
                        "断线重连宽限期已过，清理旧会话",
                        AuditEventType::SessionClosed,
                    )
                };
                self.runtime.terminate_session(&sess.id, None);
                self.db.tx(|tx| {
                    let cooldown = repo::get_port_pool_config(tx)?.cooldown_sec;
                    close_session_in_tx(
                        tx,
                        &sess.id,
                        final_status,
                        reason_str,
                        note,
                        cooldown,
                        ActorType::System,
                        "system",
                        &remote_ip_str,
                        audit_evt,
                        now_ms,
                    )?;
                    Ok(())
                })?;
                if version_mismatch {
                    return Ok(hello_reject(
                        ErrorCode::IdentitySecretRotated,
                        ErrorCode::IdentitySecretRotated.default_message(),
                        server_now_ms,
                    ));
                }
            } else {
                // Seamless resume of the existing valid session preserving ID, expiry & sticky ports.
                let (resumed_status, mappings_needing_rebind) = self.db.with_conn(|conn| {
                    let pending = repo::get_latest_pending_approval_by_session(conn, &sess.id)?;
                    let status = if sess.expires_at_ms.is_some() {
                        if pending
                            .as_ref()
                            .is_some_and(|p| p.request_type == ApprovalType::SessionRenew)
                        {
                            SessionStatus::PendingRenewal
                        } else {
                            SessionStatus::Active
                        }
                    } else if identity.approval_mode == ApprovalMode::Auto {
                        SessionStatus::Active
                    } else {
                        SessionStatus::PendingApproval
                    };

                    let mappings = repo::list_active_mappings_by_session(conn, &sess.id)?;
                    let need_rebind: Vec<SocketMappingRecord> = mappings
                        .into_iter()
                        .filter(|m| {
                            m.status == MappingStatus::Listening
                                && !self.runtime.has_live_mapping(&sess.id, &m.id)
                        })
                        .collect();
                    Ok((status, need_rebind))
                })?;

                let mut port_guard = self.port_pool.begin_allocation();
                let mut rebound: Vec<(SocketMappingRecord, AllocatedPort, bool)> = Vec::new();
                for m in mappings_needing_rebind {
                    let (alloc, port_changed) = if let Some(sticky_port) = m.public_port {
                        if let Some(bound) = port_guard.try_bind_sticky(sticky_port, m.protocol)? {
                            (bound, false)
                        } else {
                            let fresh = port_guard.allocate_one(m.protocol, now_ms)?;
                            (fresh, true)
                        }
                    } else {
                        let fresh = port_guard.allocate_one(m.protocol, now_ms)?;
                        (fresh, true)
                    };
                    rebound.push((m, alloc, port_changed));
                }

                let remark_opt = req.session_remark.as_deref();
                self.db.tx(|tx| {
                    let cooldown = repo::get_port_pool_config(tx)?.cooldown_sec;
                    repo::update_session_resumed(
                        tx,
                        &sess.id,
                        resumed_status,
                        remark_opt,
                        &req.hostname,
                        &req.client_version,
                        &remote_ip_str,
                        geo.source,
                        &geo.country_code,
                        &geo.country,
                        &geo.city,
                        geo.lat,
                        geo.lng,
                        now_ms,
                    )?;
                    for (m, alloc, changed) in &rebound {
                        if *changed {
                            repo::transition_mapping_lease_to_cooling(
                                tx, &m.id, now_ms, cooldown,
                            )?;
                            repo::update_mapping_activated(tx, &m.id, alloc.port, now_ms)?;
                            repo::upsert_allocated_lease(
                                tx,
                                alloc.port,
                                alloc.protocol,
                                &m.id,
                                &sess.id,
                                &identity.id,
                                now_ms,
                            )?;
                        }
                    }
                    let audit = make_inline_audit_record(
                        AuditEventType::SessionResumed,
                        ActorType::Identity,
                        &identity.name,
                        Some(&identity.id),
                        Some(&sess.id),
                        None,
                        &remote_ip_str,
                        json!({
                            "instance_id": req.instance_id,
                            "rebound_mappings": rebound.len(),
                        }),
                        now_ms,
                    );
                    repo::insert_audit_log(tx, &audit)?;
                    Ok(())
                })?;
                drop(port_guard);

                self.runtime
                    .register_or_attach_session(&sess.id, &identity.id, control_tx);
                for (m, alloc, _) in rebound {
                    self.runtime.activate_mapping(
                        &sess.id,
                        &identity.id,
                        identity.bandwidth_limit_kbps,
                        m.id,
                        m.local_rule_id,
                        m.mapping_slot,
                        m.protocol,
                        alloc.port,
                        m.target_ip,
                        m.target_port,
                        m.bytes_in,
                        m.bytes_out,
                        alloc.socket,
                    );
                }

                let snapshot = self.build_state_snapshot(&sess.id, now_ms)?;
                self.publish_session_updated(&sess.id);

                return Ok(HelloResp {
                    accepted: true,
                    error_code: None,
                    error_msg: None,
                    session_id: Some(sess.id),
                    resumed: true,
                    approval_mode: Some(identity.approval_mode),
                    quota: Some(identity.quota()),
                    server_now_ms,
                    snapshot: Some(snapshot),
                });
            }
        }

        // Brand-new session: enforce max_concurrent_sessions without evicting existing peers.
        let active_count = self
            .db
            .with_conn(|conn| repo::count_active_sessions_by_identity(conn, &identity.id))?;
        if active_count >= u64::from(identity.max_concurrent_sessions) {
            return Ok(hello_reject(
                ErrorCode::QuotaMaxSessionsExceeded,
                format!(
                    "该标识当前并行在线会话数已达上限（{}/{}），已拒绝新接入并保留既有在线会话",
                    active_count, identity.max_concurrent_sessions
                ),
                server_now_ms,
            ));
        }

        let session_id = new_id();
        let initial_status = match identity.approval_mode {
            ApprovalMode::Auto => SessionStatus::Active,
            ApprovalMode::Manual => SessionStatus::PendingApproval,
        };
        let new_session = SessionRecord {
            id: session_id.clone(),
            identity_id: identity.id.clone(),
            instance_id: req.instance_id.clone(),
            secret_version: identity.secret_version,
            session_remark: req.session_remark.unwrap_or_default(),
            hostname: req.hostname,
            platform: req.platform,
            arch: req.arch,
            client_version: req.client_version,
            remote_ip: remote_ip_str.clone(),
            geo_source: geo.source,
            geo_country_code: geo.country_code,
            geo_country: geo.country,
            geo_city: geo.city,
            geo_lat: geo.lat,
            geo_lng: geo.lng,
            status: initial_status,
            expires_at_ms: None,
            renew_count: 0,
            total_granted_sec: 0,
            last_heartbeat_at_ms: now_ms,
            rtt_ms: 0,
            grace_until_ms: None,
            terminate_reason: String::new(),
            created_at_ms: now_ms,
            closed_at_ms: None,
        };

        self.db.tx(|tx| {
            let count = repo::count_active_sessions_by_identity(tx, &identity.id)?;
            if count >= u64::from(identity.max_concurrent_sessions) {
                return Err(DomainError::from_code(ErrorCode::QuotaMaxSessionsExceeded));
            }
            repo::insert_session(tx, &new_session)?;
            let audit = make_inline_audit_record(
                AuditEventType::SessionConnected,
                ActorType::Identity,
                &identity.name,
                Some(&identity.id),
                Some(&session_id),
                None,
                &remote_ip_str,
                json!({
                    "instance_id": new_session.instance_id,
                    "platform": new_session.platform,
                    "arch": new_session.arch,
                    "client_version": new_session.client_version,
                }),
                now_ms,
            );
            repo::insert_audit_log(tx, &audit)?;
            Ok(())
        })?;

        self.runtime
            .register_or_attach_session(&session_id, &identity.id, control_tx);
        let snapshot = self.build_state_snapshot(&session_id, now_ms)?;
        self.publish_session_updated(&session_id);

        Ok(HelloResp {
            accepted: true,
            error_code: None,
            error_msg: None,
            session_id: Some(session_id),
            resumed: false,
            approval_mode: Some(identity.approval_mode),
            quota: Some(identity.quota()),
            server_now_ms,
            snapshot: Some(snapshot),
        })
    }

    // ========================================================================
    // Tunnel Control Plane: Incremental Mapping Sync & Dual Approval Matrix
    // ========================================================================

    /// Handles `0x03 SyncMappingsReq` with 4-way diff (`Removed`, `MetaOnly`,
    /// `TargetChanged`, `AddedOrReproto`) under both `auto` and `manual` modes.
    pub fn handle_sync_mappings(
        &self,
        session_id: &str,
        req: SyncMappingsReq,
        now_ms: i64,
    ) -> DomainResult<SyncMappingsResp> {
        let sess_lock = self.session_lock(session_id);
        let _sess_guard = sess_lock.lock();

        let (session, identity, existing_mappings) = self.db.with_conn(|conn| {
            let session = repo::get_session(conn, session_id)?
                .ok_or_else(|| DomainError::from_code(ErrorCode::SessionNotFound))?;
            let identity = repo::get_identity(conn, &session.identity_id)?
                .ok_or_else(|| DomainError::from_code(ErrorCode::IdentityNotFound))?;
            let mappings = repo::list_active_mappings_by_session(conn, session_id)?;
            Ok((session, identity, mappings))
        })?;

        if session.status.is_terminal() {
            let code = if session.status == SessionStatus::Expired {
                ErrorCode::SessionExpired
            } else {
                ErrorCode::SessionNotActive
            };
            return Err(DomainError::from_code(code));
        }
        if session.expires_at_ms.is_some_and(|exp| exp <= now_ms) {
            return Err(DomainError::from_code(ErrorCode::SessionExpired));
        }
        if !identity.status.is_enabled() {
            return Err(DomainError::from_code(ErrorCode::IdentityDisabled));
        }

        // Step 1: Validate all inputs & quotas before touching any state.
        if let Some(ref remark) = req.session_remark {
            validate_session_remark(remark)?;
        }
        if req.mappings.len() > identity.max_mappings_per_session as usize {
            return Err(DomainError::new(
                ErrorCode::QuotaMaxMappingsExceeded,
                format!(
                    "单会话映射条数 ({}) 超出配额上限 ({})",
                    req.mappings.len(),
                    identity.max_mappings_per_session
                ),
            ));
        }

        let mut seen_rule_ids = HashSet::with_capacity(req.mappings.len());
        for rule in &req.mappings {
            validate_mapping_rule_input(rule)?;
            if !seen_rule_ids.insert(rule.local_rule_id.as_str()) {
                return Err(DomainError::validation(
                    "local_rule_id",
                    format!("请求中存在重复的 local_rule_id: '{}'", rule.local_rule_id),
                ));
            }
            if !identity.allowed_protocols.allows(rule.protocol) {
                return Err(DomainError::new(
                    ErrorCode::QuotaProtocolNotAllowed,
                    format!(
                        "该标识策略仅允许 {} 协议，拒绝规则 '{}' 的 {} 协议",
                        identity.allowed_protocols, rule.local_rule_id, rule.protocol
                    ),
                ));
            }
        }

        let is_initial = session.expires_at_ms.is_none();
        let initial_duration_sec = if is_initial {
            let dur = req.requested_duration_sec.ok_or_else(|| {
                DomainError::validation("requested_duration_sec", "首次激活会话必须指定有效时长")
            })?;
            validate_initial_duration(&identity, dur, now_ms)?;
            Some(dur)
        } else {
            None
        };

        // Step 2: 4-way set diff keyed by `local_rule_id`.
        let mut existing_by_rule: HashMap<String, SocketMappingRecord> = existing_mappings
            .into_iter()
            .map(|m| (m.local_rule_id.clone(), m))
            .collect();

        let mut meta_only: Vec<(SocketMappingRecord, String)> = Vec::new();
        let mut target_changed: Vec<(SocketMappingRecord, MappingRuleInput)> = Vec::new();
        let mut reproto: Vec<(SocketMappingRecord, MappingRuleInput)> = Vec::new();
        let mut added: Vec<MappingRuleInput> = Vec::new();
        let mut kept_pending: Vec<(SocketMappingRecord, MappingRuleInput)> = Vec::new();

        for rule in &req.mappings {
            if let Some(old) = existing_by_rule.remove(&rule.local_rule_id) {
                let new_remark = rule.remark.clone().unwrap_or_default();
                if old.status == MappingStatus::PendingApproval {
                    kept_pending.push((old, rule.clone()));
                } else if old.protocol != rule.protocol {
                    reproto.push((old, rule.clone()));
                } else if old.target_ip != rule.target_ip || old.target_port != rule.target_port {
                    target_changed.push((old, rule.clone()));
                } else if old.remark != new_remark {
                    meta_only.push((old, new_remark));
                }
            } else {
                added.push(rule.clone());
            }
        }
        let removed: Vec<SocketMappingRecord> = existing_by_rule.into_values().collect();

        match identity.approval_mode {
            ApprovalMode::Auto => self.apply_sync_auto(
                &session,
                &identity,
                req.session_remark.as_deref(),
                initial_duration_sec,
                removed,
                meta_only,
                target_changed,
                reproto,
                added,
                kept_pending,
                now_ms,
            ),
            ApprovalMode::Manual => self.apply_sync_manual(
                &session,
                &identity,
                &req,
                initial_duration_sec,
                removed,
                meta_only,
                target_changed,
                reproto,
                added,
                kept_pending,
                now_ms,
            ),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_sync_auto(
        &self,
        session: &SessionRecord,
        identity: &IdentityRecord,
        new_remark: Option<&str>,
        initial_duration_sec: Option<u64>,
        removed: Vec<SocketMappingRecord>,
        meta_only: Vec<(SocketMappingRecord, String)>,
        target_changed: Vec<(SocketMappingRecord, MappingRuleInput)>,
        reproto: Vec<(SocketMappingRecord, MappingRuleInput)>,
        added: Vec<MappingRuleInput>,
        kept_pending: Vec<(SocketMappingRecord, MappingRuleInput)>,
        now_ms: i64,
    ) -> DomainResult<SyncMappingsResp> {
        let mut port_guard = self.port_pool.begin_allocation();
        let cooldown_sec = port_guard.cooldown_sec()?;

        let mut added_bound: Vec<(MappingRuleInput, AllocatedPort)> = Vec::with_capacity(added.len());
        for rule in added {
            let alloc = port_guard.allocate_one(rule.protocol, now_ms)?;
            added_bound.push((rule, alloc));
        }

        let mut reproto_bound: Vec<(SocketMappingRecord, MappingRuleInput, AllocatedPort)> =
            Vec::with_capacity(reproto.len());
        for (old, rule) in reproto {
            let alloc = port_guard.allocate_one(rule.protocol, now_ms)?;
            reproto_bound.push((old, rule, alloc));
        }

        let mut pending_bound: Vec<(SocketMappingRecord, MappingRuleInput, AllocatedPort)> =
            Vec::with_capacity(kept_pending.len());
        for (old, rule) in kept_pending {
            let alloc = port_guard.allocate_one(rule.protocol, now_ms)?;
            pending_bound.push((old, rule, alloc));
        }

        // Stop listeners for removed & replaced-protocol mappings before cooling.
        for m in &removed {
            self.runtime.stop_mapping(&session.id, &m.id);
        }
        for (old, _, _) in &reproto_bound {
            self.runtime.stop_mapping(&session.id, &old.id);
        }

        let (added_records, reproto_records, pending_records, mapping_events) =
            self.db.tx(|tx| {
                if let Some(remark) = new_remark {
                    repo::update_session_remark(tx, &session.id, remark)?;
                }
                if let Some(dur) = initial_duration_sec {
                    let expires_at_ms = now_ms + (dur as i64) * 1000;
                    repo::update_session_activation(
                        tx,
                        &session.id,
                        SessionStatus::Active,
                        expires_at_ms,
                        dur,
                        session.renew_count,
                    )?;
                }

                let mut events_out: Vec<(String, MappingStatus, Option<u16>, TargetHealth)> =
                    Vec::new();

                // 1. Removed -> release + cool
                for m in &removed {
                    repo::update_mapping_status(tx, &m.id, MappingStatus::Released, true, now_ms)?;
                    repo::transition_mapping_lease_to_cooling(tx, &m.id, now_ms, cooldown_sec)?;
                    events_out.push((m.id.clone(), MappingStatus::Released, None, m.target_health));
                }

                // 2. MetaOnly -> remark only
                for (m, remark) in &meta_only {
                    repo::update_mapping_remark(tx, &m.id, remark, now_ms)?;
                }

                // 3. TargetChanged -> preserve sticky public_port
                for (m, rule) in &target_changed {
                    let remark = rule.remark.as_deref().unwrap_or("");
                    repo::update_mapping_target(
                        tx,
                        &m.id,
                        &rule.target_ip,
                        rule.target_port,
                        remark,
                        now_ms,
                    )?;
                    events_out.push((m.id.clone(), m.status, m.public_port, m.target_health));
                }

                // 4. Reproto -> release old & cool old port, then insert new mapping & lease
                let mut reproto_recs = Vec::with_capacity(reproto_bound.len());
                for (old, rule, alloc) in &reproto_bound {
                    repo::update_mapping_status(
                        tx,
                        &old.id,
                        MappingStatus::Released,
                        true,
                        now_ms,
                    )?;
                    repo::transition_mapping_lease_to_cooling(tx, &old.id, now_ms, cooldown_sec)?;
                    events_out.push((
                        old.id.clone(),
                        MappingStatus::Released,
                        None,
                        old.target_health,
                    ));

                    let slot = repo::next_mapping_slot(tx, &session.id)?;
                    let rec = SocketMappingRecord {
                        id: new_id(),
                        session_id: session.id.clone(),
                        local_rule_id: rule.local_rule_id.clone(),
                        mapping_slot: slot,
                        protocol: rule.protocol,
                        target_ip: rule.target_ip.clone(),
                        target_port: rule.target_port,
                        remark: rule.remark.clone().unwrap_or_default(),
                        public_port: Some(alloc.port),
                        status: MappingStatus::Listening,
                        target_health: TargetHealth::Unknown,
                        target_health_msg: String::new(),
                        active_conns: 0,
                        bytes_in: 0,
                        bytes_out: 0,
                        created_at_ms: now_ms,
                        updated_at_ms: now_ms,
                    };
                    repo::insert_mapping(tx, &rec)?;
                    repo::upsert_allocated_lease(
                        tx,
                        alloc.port,
                        alloc.protocol,
                        &rec.id,
                        &session.id,
                        &identity.id,
                        now_ms,
                    )?;
                    events_out.push((
                        rec.id.clone(),
                        MappingStatus::Listening,
                        Some(alloc.port),
                        TargetHealth::Unknown,
                    ));
                    reproto_recs.push(rec);
                }

                // 5. Previously pending rules -> activate
                let mut pending_recs = Vec::with_capacity(pending_bound.len());
                for (old, rule, alloc) in &pending_bound {
                    if old.protocol == rule.protocol {
                        let remark = rule.remark.as_deref().unwrap_or("");
                        repo::update_mapping_target(
                            tx,
                            &old.id,
                            &rule.target_ip,
                            rule.target_port,
                            remark,
                            now_ms,
                        )?;
                        repo::update_mapping_activated(tx, &old.id, alloc.port, now_ms)?;
                        repo::upsert_allocated_lease(
                            tx,
                            alloc.port,
                            alloc.protocol,
                            &old.id,
                            &session.id,
                            &identity.id,
                            now_ms,
                        )?;
                        let mut updated = old.clone();
                        updated.target_ip = rule.target_ip.clone();
                        updated.target_port = rule.target_port;
                        updated.remark = remark.to_owned();
                        updated.public_port = Some(alloc.port);
                        updated.status = MappingStatus::Listening;
                        events_out.push((
                            updated.id.clone(),
                            MappingStatus::Listening,
                            Some(alloc.port),
                            updated.target_health,
                        ));
                        pending_recs.push(updated);
                    } else {
                        repo::update_mapping_status(
                            tx,
                            &old.id,
                            MappingStatus::Released,
                            true,
                            now_ms,
                        )?;
                        let slot = repo::next_mapping_slot(tx, &session.id)?;
                        let rec = SocketMappingRecord {
                            id: new_id(),
                            session_id: session.id.clone(),
                            local_rule_id: rule.local_rule_id.clone(),
                            mapping_slot: slot,
                            protocol: rule.protocol,
                            target_ip: rule.target_ip.clone(),
                            target_port: rule.target_port,
                            remark: rule.remark.clone().unwrap_or_default(),
                            public_port: Some(alloc.port),
                            status: MappingStatus::Listening,
                            target_health: TargetHealth::Unknown,
                            target_health_msg: String::new(),
                            active_conns: 0,
                            bytes_in: 0,
                            bytes_out: 0,
                            created_at_ms: now_ms,
                            updated_at_ms: now_ms,
                        };
                        repo::insert_mapping(tx, &rec)?;
                        repo::upsert_allocated_lease(
                            tx,
                            alloc.port,
                            alloc.protocol,
                            &rec.id,
                            &session.id,
                            &identity.id,
                            now_ms,
                        )?;
                        events_out.push((
                            rec.id.clone(),
                            MappingStatus::Listening,
                            Some(alloc.port),
                            TargetHealth::Unknown,
                        ));
                        pending_recs.push(rec);
                    }
                }

                // 6. Newly added rules -> insert + allocate lease
                let mut added_recs = Vec::with_capacity(added_bound.len());
                for (rule, alloc) in &added_bound {
                    let slot = repo::next_mapping_slot(tx, &session.id)?;
                    let rec = SocketMappingRecord {
                        id: new_id(),
                        session_id: session.id.clone(),
                        local_rule_id: rule.local_rule_id.clone(),
                        mapping_slot: slot,
                        protocol: rule.protocol,
                        target_ip: rule.target_ip.clone(),
                        target_port: rule.target_port,
                        remark: rule.remark.clone().unwrap_or_default(),
                        public_port: Some(alloc.port),
                        status: MappingStatus::Listening,
                        target_health: TargetHealth::Unknown,
                        target_health_msg: String::new(),
                        active_conns: 0,
                        bytes_in: 0,
                        bytes_out: 0,
                        created_at_ms: now_ms,
                        updated_at_ms: now_ms,
                    };
                    repo::insert_mapping(tx, &rec)?;
                    repo::upsert_allocated_lease(
                        tx,
                        alloc.port,
                        alloc.protocol,
                        &rec.id,
                        &session.id,
                        &identity.id,
                        now_ms,
                    )?;
                    events_out.push((
                        rec.id.clone(),
                        MappingStatus::Listening,
                        Some(alloc.port),
                        TargetHealth::Unknown,
                    ));
                    added_recs.push(rec);
                }

                let audit = make_inline_audit_record(
                    AuditEventType::MappingChanged,
                    ActorType::Identity,
                    &identity.name,
                    Some(&identity.id),
                    Some(&session.id),
                    None,
                    &session.remote_ip,
                    json!({
                        "mode": "auto",
                        "initial": initial_duration_sec.is_some(),
                        "added": added_recs.len() + pending_recs.len(),
                        "target_changed": target_changed.len(),
                        "reproto": reproto_recs.len(),
                        "removed": removed.len(),
                        "meta_only": meta_only.len(),
                    }),
                    now_ms,
                );
                repo::insert_audit_log(tx, &audit)?;

                Ok((added_recs, reproto_recs, pending_recs, events_out))
            })?;

        // DB commit succeeded -> release allocation lock and hand off pre-bound sockets!
        drop(port_guard);

        for (m, rule) in &target_changed {
            self.runtime.hot_swap_mapping_target(
                &session.id,
                &m.id,
                rule.target_ip.clone(),
                rule.target_port,
            );
        }

        for (rec, (_, alloc)) in added_records.into_iter().zip(added_bound) {
            self.runtime.activate_mapping(
                &session.id,
                &identity.id,
                identity.bandwidth_limit_kbps,
                rec.id,
                rec.local_rule_id,
                rec.mapping_slot,
                rec.protocol,
                alloc.port,
                rec.target_ip,
                rec.target_port,
                rec.bytes_in,
                rec.bytes_out,
                alloc.socket,
            );
        }
        for (rec, (_, _, alloc)) in reproto_records.into_iter().zip(reproto_bound) {
            self.runtime.activate_mapping(
                &session.id,
                &identity.id,
                identity.bandwidth_limit_kbps,
                rec.id,
                rec.local_rule_id,
                rec.mapping_slot,
                rec.protocol,
                alloc.port,
                rec.target_ip,
                rec.target_port,
                rec.bytes_in,
                rec.bytes_out,
                alloc.socket,
            );
        }
        for (rec, (_, _, alloc)) in pending_records.into_iter().zip(pending_bound) {
            self.runtime.activate_mapping(
                &session.id,
                &identity.id,
                identity.bandwidth_limit_kbps,
                rec.id,
                rec.local_rule_id,
                rec.mapping_slot,
                rec.protocol,
                alloc.port,
                rec.target_ip,
                rec.target_port,
                rec.bytes_in,
                rec.bytes_out,
                alloc.socket,
            );
        }

        for (mapping_id, status, public_port, target_health) in mapping_events {
            self.events.publish(ServerEventKind::MappingUpdated {
                session_id: session.id.clone(),
                mapping_id,
                status,
                public_port,
                target_health,
            });
        }
        self.publish_session_updated(&session.id);

        let snapshot = self.build_state_snapshot(&session.id, now_ms)?;
        Ok(SyncMappingsResp {
            result: SyncMappingsResult::Applied,
            approval_id: None,
            error_code: None,
            error_msg: None,
            snapshot: Some(snapshot),
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_sync_manual(
        &self,
        session: &SessionRecord,
        identity: &IdentityRecord,
        req: &SyncMappingsReq,
        initial_duration_sec: Option<u64>,
        removed: Vec<SocketMappingRecord>,
        meta_only: Vec<(SocketMappingRecord, String)>,
        target_changed: Vec<(SocketMappingRecord, MappingRuleInput)>,
        reproto: Vec<(SocketMappingRecord, MappingRuleInput)>,
        added: Vec<MappingRuleInput>,
        kept_pending: Vec<(SocketMappingRecord, MappingRuleInput)>,
        now_ms: i64,
    ) -> DomainResult<SyncMappingsResp> {
        let is_initial = initial_duration_sec.is_some();

        // In manual mode, removals ALWAYS take effect immediately (stop listeners & cool ports),
        // while existing active mappings involved in target_changed/reproto stay 100% untouched!
        for m in &removed {
            self.runtime.stop_mapping(&session.id, &m.id);
        }

        if is_initial {
            let duration_sec = initial_duration_sec.expect("checked is_initial");
            let session_remark = req
                .session_remark
                .clone()
                .unwrap_or_else(|| session.session_remark.clone());
            let payload = ApprovalPayload::NewSession {
                session_remark: session_remark.clone(),
                mappings: req.mappings.clone(),
            };
            let payload_json = serde_json::to_string(&payload)?;
            let approval_id = new_id();

            let (cancelled_ids, pending_count) = self.db.tx(|tx| {
                let cooldown = repo::get_port_pool_config(tx)?.cooldown_sec;
                if let Some(ref remark) = req.session_remark {
                    repo::update_session_remark(tx, &session.id, remark)?;
                }
                repo::update_session_status(tx, &session.id, SessionStatus::PendingApproval)?;

                // Release any old pending mappings before storing the fresh initial proposal.
                for m in &removed {
                    repo::update_mapping_status(tx, &m.id, MappingStatus::Released, true, now_ms)?;
                    repo::transition_mapping_lease_to_cooling(tx, &m.id, now_ms, cooldown)?;
                }
                for (old, rule) in &kept_pending {
                    if old.protocol == rule.protocol {
                        let remark = rule.remark.as_deref().unwrap_or("");
                        repo::update_mapping_target(
                            tx,
                            &old.id,
                            &rule.target_ip,
                            rule.target_port,
                            remark,
                            now_ms,
                        )?;
                    } else {
                        repo::update_mapping_status(
                            tx,
                            &old.id,
                            MappingStatus::Released,
                            true,
                            now_ms,
                        )?;
                        let slot = repo::next_mapping_slot(tx, &session.id)?;
                        let rec = pending_mapping_record(&session.id, slot, rule, now_ms);
                        repo::insert_mapping(tx, &rec)?;
                    }
                }
                for rule in &added {
                    let slot = repo::next_mapping_slot(tx, &session.id)?;
                    let rec = pending_mapping_record(&session.id, slot, rule, now_ms);
                    repo::insert_mapping(tx, &rec)?;
                }

                let cancelled = repo::cancel_pending_approvals_by_session(
                    tx,
                    &session.id,
                    Some(ApprovalType::NewSession),
                    "客户端重新提交了初始映射申请",
                    now_ms,
                )?;

                let approval = ApprovalRecord {
                    id: approval_id.clone(),
                    identity_id: identity.id.clone(),
                    session_id: session.id.clone(),
                    request_type: ApprovalType::NewSession,
                    payload_json,
                    requested_duration_sec: Some(duration_sec),
                    granted_duration_sec: None,
                    status: ApprovalStatus::Pending,
                    decision_note: String::new(),
                    created_at_ms: now_ms,
                    decided_at_ms: None,
                };
                repo::insert_approval(tx, &approval)?;

                let pending_count = repo::count_pending_approvals(tx)?;
                Ok((cancelled, pending_count))
            })?;

            for cid in cancelled_ids {
                self.events.publish(ServerEventKind::ApprovalDecided {
                    approval_id: cid,
                    status: ApprovalStatus::Cancelled,
                    session_id: session.id.clone(),
                    pending_approval_count: pending_count,
                });
            }
            self.events.publish(ServerEventKind::ApprovalCreated {
                approval_id: approval_id.clone(),
                request_type: ApprovalType::NewSession,
                identity_id: identity.id.clone(),
                identity_name: identity.name.clone(),
                session_id: session.id.clone(),
                pending_approval_count: pending_count,
            });
            self.publish_session_updated(&session.id);

            let snapshot = self.build_state_snapshot(&session.id, now_ms)?;
            return Ok(SyncMappingsResp {
                result: SyncMappingsResult::PendingApproval,
                approval_id: Some(approval_id),
                error_code: None,
                error_msg: None,
                snapshot: Some(snapshot),
            });
        }

        // Running session in manual mode:
        // - `removed` and `meta_only` apply immediately with zero impact on surviving mappings.
        // - `added`, `kept_pending`, `target_changed`, `reproto` require a `mapping_delta` ticket
        //   while keeping all existing listening mappings completely uninterrupted!
        let needs_approval = !added.is_empty()
            || !kept_pending.is_empty()
            || !target_changed.is_empty()
            || !reproto.is_empty();

        let (approval_id_opt, cancelled_ids, mapping_events, pending_count) = self.db.tx(|tx| {
            let cooldown = repo::get_port_pool_config(tx)?.cooldown_sec;
            if let Some(ref remark) = req.session_remark {
                repo::update_session_remark(tx, &session.id, remark)?;
            }

            let mut events_out: Vec<(String, MappingStatus, Option<u16>, TargetHealth)> = Vec::new();

            // 1. Apply removals immediately + cool their ports
            for m in &removed {
                repo::update_mapping_status(tx, &m.id, MappingStatus::Released, true, now_ms)?;
                repo::transition_mapping_lease_to_cooling(tx, &m.id, now_ms, cooldown)?;
                events_out.push((m.id.clone(), MappingStatus::Released, None, m.target_health));
            }

            // 2. Apply remark-only updates immediately
            for (m, remark) in &meta_only {
                repo::update_mapping_remark(tx, &m.id, remark, now_ms)?;
            }

            if !needs_approval {
                let cancelled = repo::cancel_pending_approvals_by_session(
                    tx,
                    &session.id,
                    Some(ApprovalType::MappingDelta),
                    "变更已撤回或仅包含删除与备注更新",
                    now_ms,
                )?;
                if !removed.is_empty() || !meta_only.is_empty() {
                    let audit = make_inline_audit_record(
                        AuditEventType::MappingChanged,
                        ActorType::Identity,
                        &identity.name,
                        Some(&identity.id),
                        Some(&session.id),
                        None,
                        &session.remote_ip,
                        json!({
                            "mode": "manual",
                            "removed": removed.len(),
                            "meta_only": meta_only.len(),
                        }),
                        now_ms,
                    );
                    repo::insert_audit_log(tx, &audit)?;
                }
                let pending_count = repo::count_pending_approvals(tx)?;
                return Ok((None, cancelled, events_out, pending_count));
            }

            // Build delta proposals without altering existing `listening` rows for target_changed / reproto.
            let mut added_proposals = Vec::new();

            for (old, rule) in &kept_pending {
                if old.protocol == rule.protocol {
                    let remark = rule.remark.as_deref().unwrap_or("");
                    repo::update_mapping_target(
                        tx,
                        &old.id,
                        &rule.target_ip,
                        rule.target_port,
                        remark,
                        now_ms,
                    )?;
                    added_proposals.push(MappingAddedProposal {
                        mapping_id: old.id.clone(),
                        local_rule_id: old.local_rule_id.clone(),
                        protocol: rule.protocol,
                        target_ip: rule.target_ip.clone(),
                        target_port: rule.target_port,
                        remark: remark.to_owned(),
                    });
                } else {
                    repo::update_mapping_status(tx, &old.id, MappingStatus::Released, true, now_ms)?;
                    let slot = repo::next_mapping_slot(tx, &session.id)?;
                    let rec = pending_mapping_record(&session.id, slot, rule, now_ms);
                    repo::insert_mapping(tx, &rec)?;
                    events_out.push((
                        rec.id.clone(),
                        MappingStatus::PendingApproval,
                        None,
                        TargetHealth::Unknown,
                    ));
                    added_proposals.push(MappingAddedProposal {
                        mapping_id: rec.id,
                        local_rule_id: rec.local_rule_id,
                        protocol: rec.protocol,
                        target_ip: rec.target_ip,
                        target_port: rec.target_port,
                        remark: rec.remark,
                    });
                }
            }

            for rule in &added {
                let slot = repo::next_mapping_slot(tx, &session.id)?;
                let rec = pending_mapping_record(&session.id, slot, rule, now_ms);
                repo::insert_mapping(tx, &rec)?;
                events_out.push((
                    rec.id.clone(),
                    MappingStatus::PendingApproval,
                    None,
                    TargetHealth::Unknown,
                ));
                added_proposals.push(MappingAddedProposal {
                    mapping_id: rec.id,
                    local_rule_id: rec.local_rule_id,
                    protocol: rec.protocol,
                    target_ip: rec.target_ip,
                    target_port: rec.target_port,
                    remark: rec.remark,
                });
            }

            let target_proposals: Vec<MappingTargetChangeProposal> = target_changed
                .iter()
                .map(|(old, rule)| MappingTargetChangeProposal {
                    mapping_id: old.id.clone(),
                    local_rule_id: old.local_rule_id.clone(),
                    protocol: old.protocol,
                    public_port: old.public_port,
                    old_target_ip: old.target_ip.clone(),
                    old_target_port: old.target_port,
                    new_target_ip: rule.target_ip.clone(),
                    new_target_port: rule.target_port,
                    new_remark: rule.remark.clone().unwrap_or_default(),
                })
                .collect();

            let reproto_proposals: Vec<MappingReprotoProposal> = reproto
                .iter()
                .map(|(old, rule)| MappingReprotoProposal {
                    old_mapping_id: old.id.clone(),
                    local_rule_id: old.local_rule_id.clone(),
                    old_protocol: old.protocol,
                    old_public_port: old.public_port,
                    new_protocol: rule.protocol,
                    new_target_ip: rule.target_ip.clone(),
                    new_target_port: rule.target_port,
                    new_remark: rule.remark.clone().unwrap_or_default(),
                })
                .collect();

            let payload = ApprovalPayload::MappingDelta {
                added: added_proposals,
                target_changed: target_proposals,
                reproto: reproto_proposals,
            };
            let payload_json = serde_json::to_string(&payload)?;

            let cancelled = repo::cancel_pending_approvals_by_session(
                tx,
                &session.id,
                Some(ApprovalType::MappingDelta),
                "客户端提交了更新的映射变更申请",
                now_ms,
            )?;

            let approval_id = new_id();
            let approval = ApprovalRecord {
                id: approval_id.clone(),
                identity_id: identity.id.clone(),
                session_id: session.id.clone(),
                request_type: ApprovalType::MappingDelta,
                payload_json,
                requested_duration_sec: None,
                granted_duration_sec: None,
                status: ApprovalStatus::Pending,
                decision_note: String::new(),
                created_at_ms: now_ms,
                decided_at_ms: None,
            };
            repo::insert_approval(tx, &approval)?;

            if !removed.is_empty() {
                let audit = make_inline_audit_record(
                    AuditEventType::MappingChanged,
                    ActorType::Identity,
                    &identity.name,
                    Some(&identity.id),
                    Some(&session.id),
                    None,
                    &session.remote_ip,
                    json!({ "mode": "manual", "removed": removed.len() }),
                    now_ms,
                );
                repo::insert_audit_log(tx, &audit)?;
            }

            let pending_count = repo::count_pending_approvals(tx)?;
            Ok((Some(approval_id), cancelled, events_out, pending_count))
        })?;

        for (mapping_id, status, public_port, target_health) in mapping_events {
            self.events.publish(ServerEventKind::MappingUpdated {
                session_id: session.id.clone(),
                mapping_id,
                status,
                public_port,
                target_health,
            });
        }
        for cid in cancelled_ids {
            self.events.publish(ServerEventKind::ApprovalDecided {
                approval_id: cid,
                status: ApprovalStatus::Cancelled,
                session_id: session.id.clone(),
                pending_approval_count: pending_count,
            });
        }
        if let Some(ref aid) = approval_id_opt {
            self.events.publish(ServerEventKind::ApprovalCreated {
                approval_id: aid.clone(),
                request_type: ApprovalType::MappingDelta,
                identity_id: identity.id.clone(),
                identity_name: identity.name.clone(),
                session_id: session.id.clone(),
                pending_approval_count: pending_count,
            });
        }

        let snapshot = self.build_state_snapshot(&session.id, now_ms)?;
        let result = if approval_id_opt.is_some() {
            SyncMappingsResult::PendingApproval
        } else {
            SyncMappingsResult::Applied
        };

        Ok(SyncMappingsResp {
            result,
            approval_id: approval_id_opt,
            error_code: None,
            error_msg: None,
            snapshot: Some(snapshot),
        })
    }

    // ========================================================================
    // Tunnel Control Plane: Session Renewal, Heartbeat, Health, Disconnect & Graceful Close
    // ========================================================================

    /// Handles `0x05 RenewSessionReq` under both `auto` and `manual` modes.
    pub fn handle_renew_session(
        &self,
        session_id: &str,
        req: RenewSessionReq,
        now_ms: i64,
    ) -> DomainResult<RenewSessionResp> {
        let sess_lock = self.session_lock(session_id);
        let _sess_guard = sess_lock.lock();

        if req.extend_duration_sec == 0 {
            return Err(DomainError::validation(
                "extend_duration_sec",
                "续期时长必须为正整数秒",
            ));
        }
        if let Some(ref reason) = req.reason {
            validate_remark(reason)?;
        }

        let (session, identity) = self.db.with_conn(|conn| {
            let session = repo::get_session(conn, session_id)?
                .ok_or_else(|| DomainError::from_code(ErrorCode::SessionNotFound))?;
            let identity = repo::get_identity(conn, &session.identity_id)?
                .ok_or_else(|| DomainError::from_code(ErrorCode::IdentityNotFound))?;
            Ok((session, identity))
        })?;

        if !session.status.is_forwarding_eligible() {
            let code = if session.status == SessionStatus::Expired {
                ErrorCode::SessionExpired
            } else {
                ErrorCode::SessionNotActive
            };
            return Err(DomainError::from_code(code));
        }
        let current_exp = session
            .expires_at_ms
            .ok_or_else(|| DomainError::from_code(ErrorCode::SessionNotActive))?;
        if current_exp <= now_ms {
            return Err(DomainError::from_code(ErrorCode::SessionExpired));
        }
        if !identity.status.is_enabled() {
            return Err(DomainError::from_code(ErrorCode::IdentityDisabled));
        }

        let new_expires_at_ms = validate_renewal_duration(
            &identity,
            &session,
            current_exp,
            req.extend_duration_sec,
            now_ms,
        )?;

        match identity.approval_mode {
            ApprovalMode::Auto => {
                let new_total = session
                    .total_granted_sec
                    .saturating_add(req.extend_duration_sec);
                let new_renew_count = session.renew_count.saturating_add(1);

                self.db.tx(|tx| {
                    repo::update_session_activation(
                        tx,
                        &session.id,
                        SessionStatus::Active,
                        new_expires_at_ms,
                        new_total,
                        new_renew_count,
                    )?;
                    let audit = make_inline_audit_record(
                        AuditEventType::ApprovalApproved,
                        ActorType::System,
                        "system",
                        Some(&identity.id),
                        Some(&session.id),
                        None,
                        &session.remote_ip,
                        json!({
                            "request_type": "session_renew",
                            "mode": "auto",
                            "extend_duration_sec": req.extend_duration_sec,
                            "new_expires_at_ms": new_expires_at_ms,
                        }),
                        now_ms,
                    );
                    repo::insert_audit_log(tx, &audit)?;
                    Ok(())
                })?;

                self.publish_session_updated(&session.id);
                let snapshot = self.build_state_snapshot(&session.id, now_ms)?;
                Ok(RenewSessionResp {
                    result: RenewSessionResult::Approved,
                    approval_id: None,
                    new_expires_at_ms: Some(new_expires_at_ms as u64),
                    error_code: None,
                    error_msg: None,
                    snapshot: Some(snapshot),
                })
            }
            ApprovalMode::Manual => {
                // Keep original tunnel running uninterrupted in `pending_renewal` state!
                let payload = ApprovalPayload::SessionRenew {
                    reason: req.reason.unwrap_or_default(),
                    current_expires_at_ms: current_exp,
                    current_total_granted_sec: session.total_granted_sec,
                };
                let payload_json = serde_json::to_string(&payload)?;
                let approval_id = new_id();

                let (cancelled_ids, pending_count) = self.db.tx(|tx| {
                    repo::update_session_status(tx, &session.id, SessionStatus::PendingRenewal)?;
                    let cancelled = repo::cancel_pending_approvals_by_session(
                        tx,
                        &session.id,
                        Some(ApprovalType::SessionRenew),
                        "客户端提交了新的续期申请",
                        now_ms,
                    )?;
                    let approval = ApprovalRecord {
                        id: approval_id.clone(),
                        identity_id: identity.id.clone(),
                        session_id: session.id.clone(),
                        request_type: ApprovalType::SessionRenew,
                        payload_json,
                        requested_duration_sec: Some(req.extend_duration_sec),
                        granted_duration_sec: None,
                        status: ApprovalStatus::Pending,
                        decision_note: String::new(),
                        created_at_ms: now_ms,
                        decided_at_ms: None,
                    };
                    repo::insert_approval(tx, &approval)?;
                    let pending_count = repo::count_pending_approvals(tx)?;
                    Ok((cancelled, pending_count))
                })?;

                for cid in cancelled_ids {
                    self.events.publish(ServerEventKind::ApprovalDecided {
                        approval_id: cid,
                        status: ApprovalStatus::Cancelled,
                        session_id: session.id.clone(),
                        pending_approval_count: pending_count,
                    });
                }
                self.events.publish(ServerEventKind::ApprovalCreated {
                    approval_id: approval_id.clone(),
                    request_type: ApprovalType::SessionRenew,
                    identity_id: identity.id.clone(),
                    identity_name: identity.name.clone(),
                    session_id: session.id.clone(),
                    pending_approval_count: pending_count,
                });
                self.publish_session_updated(&session.id);

                let snapshot = self.build_state_snapshot(&session.id, now_ms)?;
                Ok(RenewSessionResp {
                    result: RenewSessionResult::PendingApproval,
                    approval_id: Some(approval_id),
                    new_expires_at_ms: None,
                    error_code: None,
                    error_msg: None,
                    snapshot: Some(snapshot),
                })
            }
        }
    }

    /// Updates heartbeat timestamp and RTT in memory and SQLite.
    pub fn handle_heartbeat(
        &self,
        session_id: &str,
        rtt_ms: u64,
        now_ms: i64,
    ) -> DomainResult<()> {
        if let Some(handle) = self.runtime.get_session(session_id) {
            handle.set_rtt_ms(rtt_ms);
        }
        self.db
            .tx(|tx| repo::update_session_heartbeat(tx, session_id, rtt_ms, now_ms))
    }

    /// Handles `0x0B TargetHealthReport` from client.
    pub fn handle_target_health_report(
        &self,
        session_id: &str,
        report: TargetHealthReport,
        now_ms: i64,
    ) -> DomainResult<()> {
        let updated = self.db.tx(|tx| {
            let mapping = repo::get_mapping(tx, &report.mapping_id)?
                .ok_or_else(|| DomainError::from_code(ErrorCode::MappingNotFound))?;
            if mapping.session_id != session_id {
                return Err(DomainError::from_code(ErrorCode::MappingNotFound));
            }
            let msg = report.error_msg.as_deref().unwrap_or("");
            repo::update_mapping_health(tx, &mapping.id, report.health, msg, now_ms)?;
            Ok(mapping)
        })?;

        self.events.publish(ServerEventKind::MappingUpdated {
            session_id: session_id.to_owned(),
            mapping_id: updated.id,
            status: updated.status,
            public_port: updated.public_port,
            target_health: report.health,
        });
        Ok(())
    }

    /// Transitions a live session to `reconnecting` when transport drops unexpectedly,
    /// retaining sticky port leases in `allocated` status for seamless reconnect.
    pub fn handle_transport_disconnected(
        &self,
        session_id: &str,
        grace_until_ms: Option<i64>,
        now_ms: i64,
    ) -> DomainResult<()> {
        let sess_lock = self.session_lock(session_id);
        let _sess_guard = sess_lock.lock();

        // Flush live stats and cancel active forwarding streams / OS listeners.
        let final_stats = self.runtime.terminate_session(session_id, None);

        self.db.tx(|tx| {
            for (mid, _conns, bin, bout) in &final_stats {
                repo::update_mapping_stats(tx, mid, 0, *bin, *bout, now_ms)?;
            }
            let Some(session) = repo::get_session(tx, session_id)? else {
                return Ok(());
            };
            if session.status.is_terminal() {
                return Ok(());
            }
            if session.expires_at_ms.is_some_and(|exp| exp <= now_ms) {
                let cooldown = repo::get_port_pool_config(tx)?.cooldown_sec;
                close_session_in_tx(
                    tx,
                    session_id,
                    SessionStatus::Expired,
                    TerminateReason::Expired.as_str(),
                    "断线时会话已到期",
                    cooldown,
                    ActorType::System,
                    "system",
                    &session.remote_ip,
                    AuditEventType::SessionExpired,
                    now_ms,
                )?;
            } else {
                repo::update_session_reconnecting(tx, session_id, grace_until_ms)?;
            }
            Ok(())
        })?;

        self.publish_session_updated(session_id);
        Ok(())
    }

    /// Handles `0x0C GracefulCloseReq`: immediately releases all mappings, cools all port leases,
    /// cancels pending approvals, and marks the session `closed`.
    pub fn handle_graceful_close(
        &self,
        session_id: &str,
        req: GracefulCloseReq,
        now_ms: i64,
    ) -> DomainResult<GracefulCloseAck> {
        let sess_lock = self.session_lock(session_id);
        let _sess_guard = sess_lock.lock();

        let final_stats = self.runtime.terminate_session(session_id, None);

        let (close_out, pending_count) = self.db.tx(|tx| {
            for (mid, _conns, bin, bout) in &final_stats {
                repo::update_mapping_stats(tx, mid, 0, *bin, *bout, now_ms)?;
            }
            let session = repo::get_session(tx, session_id)?
                .ok_or_else(|| DomainError::from_code(ErrorCode::SessionNotFound))?;
            if session.status.is_terminal() {
                return Ok((
                    CloseSessionTxOutcome {
                        released_ports_count: 0,
                        cancelled_approval_ids: Vec::new(),
                    },
                    repo::count_pending_approvals(tx)?,
                ));
            }
            let identity_name = repo::get_identity(tx, &session.identity_id)?
                .map(|i| i.name)
                .unwrap_or_else(|| session.identity_id.clone());
            let cooldown = repo::get_port_pool_config(tx)?.cooldown_sec;
            let note = req.reason.as_deref().unwrap_or("客户端主动优雅断开");

            let out = close_session_in_tx(
                tx,
                session_id,
                SessionStatus::Closed,
                TerminateReason::ClientClosed.as_str(),
                note,
                cooldown,
                ActorType::Identity,
                &identity_name,
                &session.remote_ip,
                AuditEventType::SessionClosed,
                now_ms,
            )?;
            let pending_count = repo::count_pending_approvals(tx)?;
            Ok((out, pending_count))
        })?;

        for aid in close_out.cancelled_approval_ids {
            self.events.publish(ServerEventKind::ApprovalDecided {
                approval_id: aid,
                status: ApprovalStatus::Cancelled,
                session_id: session_id.to_owned(),
                pending_approval_count: pending_count,
            });
        }
        self.publish_session_updated(session_id);

        Ok(GracefulCloseAck {
            released_ports_count: close_out.released_ports_count,
        })
    }

    // ========================================================================
    // Admin Control Plane: Approvals, Disconnect, TTL, Mapping Toggle/Delete
    // ========================================================================

    /// Approves a pending approval request (LLD §2.2 Transaction Boundary 2).
    pub fn approve_request(
        &self,
        approval_id: &str,
        granted_duration_sec: Option<u64>,
        decision_note: Option<&str>,
        admin_name: &str,
        remote_ip: &str,
        now_ms: i64,
    ) -> DomainResult<ApprovalDecisionOutcome> {
        let note = decision_note.unwrap_or("");
        validate_decision_note(note)?;

        let approval = self
            .db
            .with_conn(|conn| repo::get_approval(conn, approval_id))?
            .ok_or_else(|| DomainError::from_code(ErrorCode::ApprovalNotFound))?;
        if approval.status != ApprovalStatus::Pending {
            return Err(DomainError::from_code(ErrorCode::ApprovalAlreadyDecided));
        }

        let sess_lock = self.session_lock(&approval.session_id);
        let _sess_guard = sess_lock.lock();

        // Re-fetch under session lock.
        let (approval, session, identity) = self.db.with_conn(|conn| {
            let approval = repo::get_approval(conn, approval_id)?
                .ok_or_else(|| DomainError::from_code(ErrorCode::ApprovalNotFound))?;
            if approval.status != ApprovalStatus::Pending {
                return Err(DomainError::from_code(ErrorCode::ApprovalAlreadyDecided));
            }
            let session = repo::get_session(conn, &approval.session_id)?
                .ok_or_else(|| DomainError::from_code(ErrorCode::SessionNotFound))?;
            let identity = repo::get_identity(conn, &approval.identity_id)?
                .ok_or_else(|| DomainError::from_code(ErrorCode::IdentityNotFound))?;
            Ok((approval, session, identity))
        })?;

        if session.status.is_terminal() || session.expires_at_ms.is_some_and(|exp| exp <= now_ms) {
            return Err(DomainError::from_code(ErrorCode::SessionNotActive));
        }
        if !identity.status.is_enabled() {
            return Err(DomainError::from_code(ErrorCode::IdentityDisabled));
        }

        match approval.request_type {
            ApprovalType::NewSession => self.approve_new_session(
                &approval,
                &session,
                &identity,
                granted_duration_sec,
                note,
                admin_name,
                remote_ip,
                now_ms,
            ),
            ApprovalType::MappingDelta => self.approve_mapping_delta(
                &approval,
                &session,
                &identity,
                note,
                admin_name,
                remote_ip,
                now_ms,
            ),
            ApprovalType::SessionRenew => self.approve_session_renew(
                &approval,
                &session,
                &identity,
                granted_duration_sec,
                note,
                admin_name,
                remote_ip,
                now_ms,
            ),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn approve_new_session(
        &self,
        approval: &ApprovalRecord,
        session: &SessionRecord,
        identity: &IdentityRecord,
        granted_duration_sec: Option<u64>,
        note: &str,
        admin_name: &str,
        remote_ip: &str,
        now_ms: i64,
    ) -> DomainResult<ApprovalDecisionOutcome> {
        let effective_duration = granted_duration_sec
            .or(approval.requested_duration_sec)
            .ok_or_else(|| {
                DomainError::validation("granted_duration_sec", "审批新建会话必须提供有效时长")
            })?;
        validate_initial_duration(identity, effective_duration, now_ms)?;

        let pending_mappings: Vec<SocketMappingRecord> = self
            .db
            .with_conn(|conn| repo::list_active_mappings_by_session(conn, &session.id))?
            .into_iter()
            .filter(|m| m.status == MappingStatus::PendingApproval)
            .collect();

        // Trial-bind OS sockets before DB transaction commit.
        let mut port_guard = self.port_pool.begin_allocation();
        let mut bound_pairs: Vec<(SocketMappingRecord, AllocatedPort)> =
            Vec::with_capacity(pending_mappings.len());
        for m in pending_mappings {
            let alloc = port_guard.allocate_one(m.protocol, now_ms)?;
            bound_pairs.push((m, alloc));
        }

        let expires_at_ms = now_ms + (effective_duration as i64) * 1000;
        let (updated_approval, pending_count) = self.db.tx(|tx| {
            let changed = repo::decide_approval_if_pending(
                tx,
                &approval.id,
                ApprovalStatus::Approved,
                Some(effective_duration),
                note,
                now_ms,
            )?;
            if !changed {
                return Err(DomainError::from_code(ErrorCode::ApprovalAlreadyDecided));
            }
            repo::update_session_activation(
                tx,
                &session.id,
                SessionStatus::Active,
                expires_at_ms,
                effective_duration,
                session.renew_count,
            )?;
            for (m, alloc) in &bound_pairs {
                repo::update_mapping_activated(tx, &m.id, alloc.port, now_ms)?;
                repo::upsert_allocated_lease(
                    tx,
                    alloc.port,
                    alloc.protocol,
                    &m.id,
                    &session.id,
                    &identity.id,
                    now_ms,
                )?;
            }
            let audit = make_inline_audit_record(
                AuditEventType::ApprovalApproved,
                ActorType::Admin,
                admin_name,
                Some(&identity.id),
                Some(&session.id),
                None,
                remote_ip,
                json!({
                    "approval_id": approval.id,
                    "request_type": "new_session",
                    "granted_duration_sec": effective_duration,
                    "activated_mappings": bound_pairs.len(),
                }),
                now_ms,
            );
            repo::insert_audit_log(tx, &audit)?;
            let updated_approval = repo::get_approval(tx, &approval.id)?
                .ok_or_else(|| DomainError::from_code(ErrorCode::ApprovalNotFound))?;
            let pending_count = repo::count_pending_approvals(tx)?;
            Ok((updated_approval, pending_count))
        })?;
        drop(port_guard);

        for (m, alloc) in bound_pairs {
            let port = alloc.port;
            let mapping_id = m.id.clone();
            let health = m.target_health;
            self.runtime.activate_mapping(
                &session.id,
                &identity.id,
                identity.bandwidth_limit_kbps,
                m.id,
                m.local_rule_id,
                m.mapping_slot,
                m.protocol,
                port,
                m.target_ip,
                m.target_port,
                m.bytes_in,
                m.bytes_out,
                alloc.socket,
            );
            self.events.publish(ServerEventKind::MappingUpdated {
                session_id: session.id.clone(),
                mapping_id,
                status: MappingStatus::Listening,
                public_port: Some(port),
                target_health: health,
            });
        }

        let snapshot = self.build_state_snapshot(&session.id, now_ms)?;
        self.runtime.push_snapshot(&session.id, snapshot.clone());
        self.events.publish(ServerEventKind::ApprovalDecided {
            approval_id: approval.id.clone(),
            status: ApprovalStatus::Approved,
            session_id: session.id.clone(),
            pending_approval_count: pending_count,
        });
        self.publish_session_updated(&session.id);

        Ok(ApprovalDecisionOutcome {
            approval: updated_approval,
            snapshot,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn approve_mapping_delta(
        &self,
        approval: &ApprovalRecord,
        session: &SessionRecord,
        identity: &IdentityRecord,
        note: &str,
        admin_name: &str,
        remote_ip: &str,
        now_ms: i64,
    ) -> DomainResult<ApprovalDecisionOutcome> {
        let payload: ApprovalPayload = serde_json::from_str(&approval.payload_json)?;
        let ApprovalPayload::MappingDelta {
            added,
            target_changed,
            reproto,
        } = payload
        else {
            return Err(DomainError::internal("映射增量工单载荷格式不匹配"));
        };

        // Load still-pending added mappings.
        let active_mappings = self
            .db
            .with_conn(|conn| repo::list_active_mappings_by_session(conn, &session.id))?;
        let active_by_id: HashMap<String, SocketMappingRecord> = active_mappings
            .into_iter()
            .map(|m| (m.id.clone(), m))
            .collect();

        let pending_added: Vec<SocketMappingRecord> = added
            .iter()
            .filter_map(|p| active_by_id.get(&p.mapping_id))
            .filter(|m| m.status == MappingStatus::PendingApproval)
            .cloned()
            .collect();

        let mut port_guard = self.port_pool.begin_allocation();
        let cooldown_sec = port_guard.cooldown_sec()?;

        let mut added_bound: Vec<(SocketMappingRecord, AllocatedPort)> =
            Vec::with_capacity(pending_added.len());
        for m in pending_added {
            let alloc = port_guard.allocate_one(m.protocol, now_ms)?;
            added_bound.push((m, alloc));
        }

        let mut reproto_bound: Vec<(MappingReprotoProposal, AllocatedPort)> =
            Vec::with_capacity(reproto.len());
        for prop in reproto {
            if active_by_id.contains_key(&prop.old_mapping_id) {
                let alloc = port_guard.allocate_one(prop.new_protocol, now_ms)?;
                reproto_bound.push((prop, alloc));
            }
        }

        // Stop old listeners for reproto items before DB cooling.
        for (prop, _) in &reproto_bound {
            self.runtime.stop_mapping(&session.id, &prop.old_mapping_id);
        }

        let (updated_approval, new_reproto_recs, events_out, pending_count) = self.db.tx(|tx| {
            let changed = repo::decide_approval_if_pending(
                tx,
                &approval.id,
                ApprovalStatus::Approved,
                None,
                note,
                now_ms,
            )?;
            if !changed {
                return Err(DomainError::from_code(ErrorCode::ApprovalAlreadyDecided));
            }

            let mut events_out = Vec::new();

            for (m, alloc) in &added_bound {
                repo::update_mapping_activated(tx, &m.id, alloc.port, now_ms)?;
                repo::upsert_allocated_lease(
                    tx,
                    alloc.port,
                    alloc.protocol,
                    &m.id,
                    &session.id,
                    &identity.id,
                    now_ms,
                )?;
                events_out.push((
                    m.id.clone(),
                    MappingStatus::Listening,
                    Some(alloc.port),
                    m.target_health,
                ));
            }

            for prop in &target_changed {
                if let Some(existing) = repo::get_mapping(tx, &prop.mapping_id)? {
                    if existing.status.is_active_rule() {
                        repo::update_mapping_target(
                            tx,
                            &existing.id,
                            &prop.new_target_ip,
                            prop.new_target_port,
                            &prop.new_remark,
                            now_ms,
                        )?;
                        events_out.push((
                            existing.id,
                            existing.status,
                            existing.public_port,
                            existing.target_health,
                        ));
                    }
                }
            }

            let mut new_reproto_recs = Vec::with_capacity(reproto_bound.len());
            for (prop, alloc) in &reproto_bound {
                repo::update_mapping_status(
                    tx,
                    &prop.old_mapping_id,
                    MappingStatus::Released,
                    true,
                    now_ms,
                )?;
                repo::transition_mapping_lease_to_cooling(
                    tx,
                    &prop.old_mapping_id,
                    now_ms,
                    cooldown_sec,
                )?;
                events_out.push((
                    prop.old_mapping_id.clone(),
                    MappingStatus::Released,
                    None,
                    TargetHealth::Unknown,
                ));

                let slot = repo::next_mapping_slot(tx, &session.id)?;
                let rec = SocketMappingRecord {
                    id: new_id(),
                    session_id: session.id.clone(),
                    local_rule_id: prop.local_rule_id.clone(),
                    mapping_slot: slot,
                    protocol: prop.new_protocol,
                    target_ip: prop.new_target_ip.clone(),
                    target_port: prop.new_target_port,
                    remark: prop.new_remark.clone(),
                    public_port: Some(alloc.port),
                    status: MappingStatus::Listening,
                    target_health: TargetHealth::Unknown,
                    target_health_msg: String::new(),
                    active_conns: 0,
                    bytes_in: 0,
                    bytes_out: 0,
                    created_at_ms: now_ms,
                    updated_at_ms: now_ms,
                };
                repo::insert_mapping(tx, &rec)?;
                repo::upsert_allocated_lease(
                    tx,
                    alloc.port,
                    alloc.protocol,
                    &rec.id,
                    &session.id,
                    &identity.id,
                    now_ms,
                )?;
                events_out.push((
                    rec.id.clone(),
                    MappingStatus::Listening,
                    Some(alloc.port),
                    TargetHealth::Unknown,
                ));
                new_reproto_recs.push(rec);
            }

            let audit = make_inline_audit_record(
                AuditEventType::ApprovalApproved,
                ActorType::Admin,
                admin_name,
                Some(&identity.id),
                Some(&session.id),
                None,
                remote_ip,
                json!({
                    "approval_id": approval.id,
                    "request_type": "mapping_delta",
                    "added": added_bound.len(),
                    "target_changed": target_changed.len(),
                    "reproto": new_reproto_recs.len(),
                }),
                now_ms,
            );
            repo::insert_audit_log(tx, &audit)?;

            let updated_approval = repo::get_approval(tx, &approval.id)?
                .ok_or_else(|| DomainError::from_code(ErrorCode::ApprovalNotFound))?;
            let pending_count = repo::count_pending_approvals(tx)?;
            Ok((updated_approval, new_reproto_recs, events_out, pending_count))
        })?;
        drop(port_guard);

        for prop in &target_changed {
            self.runtime.hot_swap_mapping_target(
                &session.id,
                &prop.mapping_id,
                prop.new_target_ip.clone(),
                prop.new_target_port,
            );
        }
        for (m, alloc) in added_bound {
            self.runtime.activate_mapping(
                &session.id,
                &identity.id,
                identity.bandwidth_limit_kbps,
                m.id,
                m.local_rule_id,
                m.mapping_slot,
                m.protocol,
                alloc.port,
                m.target_ip,
                m.target_port,
                m.bytes_in,
                m.bytes_out,
                alloc.socket,
            );
        }
        for (rec, (_, alloc)) in new_reproto_recs.into_iter().zip(reproto_bound) {
            self.runtime.activate_mapping(
                &session.id,
                &identity.id,
                identity.bandwidth_limit_kbps,
                rec.id,
                rec.local_rule_id,
                rec.mapping_slot,
                rec.protocol,
                alloc.port,
                rec.target_ip,
                rec.target_port,
                rec.bytes_in,
                rec.bytes_out,
                alloc.socket,
            );
        }

        for (mapping_id, status, public_port, target_health) in events_out {
            self.events.publish(ServerEventKind::MappingUpdated {
                session_id: session.id.clone(),
                mapping_id,
                status,
                public_port,
                target_health,
            });
        }

        let snapshot = self.build_state_snapshot(&session.id, now_ms)?;
        self.runtime.push_snapshot(&session.id, snapshot.clone());
        self.events.publish(ServerEventKind::ApprovalDecided {
            approval_id: approval.id.clone(),
            status: ApprovalStatus::Approved,
            session_id: session.id.clone(),
            pending_approval_count: pending_count,
        });
        self.publish_session_updated(&session.id);

        Ok(ApprovalDecisionOutcome {
            approval: updated_approval,
            snapshot,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn approve_session_renew(
        &self,
        approval: &ApprovalRecord,
        session: &SessionRecord,
        identity: &IdentityRecord,
        granted_duration_sec: Option<u64>,
        note: &str,
        admin_name: &str,
        remote_ip: &str,
        now_ms: i64,
    ) -> DomainResult<ApprovalDecisionOutcome> {
        let current_exp = session
            .expires_at_ms
            .ok_or_else(|| DomainError::from_code(ErrorCode::SessionNotActive))?;
        let extend_sec = granted_duration_sec
            .or(approval.requested_duration_sec)
            .ok_or_else(|| {
                DomainError::validation("granted_duration_sec", "续期审批必须提供延长时间")
            })?;
        let new_expires_at_ms =
            validate_renewal_duration(identity, session, current_exp, extend_sec, now_ms)?;
        let new_total = session.total_granted_sec.saturating_add(extend_sec);
        let new_renew_count = session.renew_count.saturating_add(1);

        let (updated_approval, pending_count) = self.db.tx(|tx| {
            let changed = repo::decide_approval_if_pending(
                tx,
                &approval.id,
                ApprovalStatus::Approved,
                Some(extend_sec),
                note,
                now_ms,
            )?;
            if !changed {
                return Err(DomainError::from_code(ErrorCode::ApprovalAlreadyDecided));
            }
            repo::update_session_activation(
                tx,
                &session.id,
                SessionStatus::Active,
                new_expires_at_ms,
                new_total,
                new_renew_count,
            )?;
            let audit = make_inline_audit_record(
                AuditEventType::ApprovalApproved,
                ActorType::Admin,
                admin_name,
                Some(&identity.id),
                Some(&session.id),
                None,
                remote_ip,
                json!({
                    "approval_id": approval.id,
                    "request_type": "session_renew",
                    "granted_duration_sec": extend_sec,
                    "new_expires_at_ms": new_expires_at_ms,
                }),
                now_ms,
            );
            repo::insert_audit_log(tx, &audit)?;
            let updated_approval = repo::get_approval(tx, &approval.id)?
                .ok_or_else(|| DomainError::from_code(ErrorCode::ApprovalNotFound))?;
            let pending_count = repo::count_pending_approvals(tx)?;
            Ok((updated_approval, pending_count))
        })?;

        let snapshot = self.build_state_snapshot(&session.id, now_ms)?;
        self.runtime.push_snapshot(&session.id, snapshot.clone());
        self.events.publish(ServerEventKind::ApprovalDecided {
            approval_id: approval.id.clone(),
            status: ApprovalStatus::Approved,
            session_id: session.id.clone(),
            pending_approval_count: pending_count,
        });
        self.publish_session_updated(&session.id);

        Ok(ApprovalDecisionOutcome {
            approval: updated_approval,
            snapshot,
        })
    }

    /// Rejects a pending approval request without disrupting existing active mappings
    /// (for `mapping_delta` / `session_renew`).
    pub fn reject_request(
        &self,
        approval_id: &str,
        decision_note: Option<&str>,
        admin_name: &str,
        remote_ip: &str,
        now_ms: i64,
    ) -> DomainResult<ApprovalRecord> {
        let note = decision_note.unwrap_or("");
        validate_decision_note(note)?;

        let approval = self
            .db
            .with_conn(|conn| repo::get_approval(conn, approval_id))?
            .ok_or_else(|| DomainError::from_code(ErrorCode::ApprovalNotFound))?;
        if approval.status != ApprovalStatus::Pending {
            return Err(DomainError::from_code(ErrorCode::ApprovalAlreadyDecided));
        }

        let sess_lock = self.session_lock(&approval.session_id);
        let _sess_guard = sess_lock.lock();

        let (updated_approval, pending_count, was_new_session) = self.db.tx(|tx| {
            let approval = repo::get_approval(tx, approval_id)?
                .ok_or_else(|| DomainError::from_code(ErrorCode::ApprovalNotFound))?;
            let changed = repo::decide_approval_if_pending(
                tx,
                approval_id,
                ApprovalStatus::Rejected,
                None,
                note,
                now_ms,
            )?;
            if !changed {
                return Err(DomainError::from_code(ErrorCode::ApprovalAlreadyDecided));
            }

            let mut was_new_session = false;
            match approval.request_type {
                ApprovalType::NewSession => {
                    was_new_session = true;
                    repo::release_all_session_mappings(
                        tx,
                        &approval.session_id,
                        MappingStatus::Rejected,
                        now_ms,
                    )?;
                    repo::mark_session_terminal(
                        tx,
                        &approval.session_id,
                        SessionStatus::Rejected,
                        "rejected",
                        now_ms,
                    )?;
                }
                ApprovalType::MappingDelta => {
                    if let Ok(ApprovalPayload::MappingDelta { added, .. }) =
                        serde_json::from_str::<ApprovalPayload>(&approval.payload_json)
                    {
                        for item in added {
                            if let Some(m) = repo::get_mapping(tx, &item.mapping_id)? {
                                if m.status == MappingStatus::PendingApproval {
                                    repo::update_mapping_status(
                                        tx,
                                        &m.id,
                                        MappingStatus::Rejected,
                                        true,
                                        now_ms,
                                    )?;
                                }
                            }
                        }
                    }
                }
                ApprovalType::SessionRenew => {
                    if let Some(sess) = repo::get_session(tx, &approval.session_id)? {
                        if sess.status == SessionStatus::PendingRenewal {
                            repo::update_session_status(tx, &sess.id, SessionStatus::Active)?;
                        }
                    }
                }
            }

            let audit = make_inline_audit_record(
                AuditEventType::ApprovalRejected,
                ActorType::Admin,
                admin_name,
                Some(&approval.identity_id),
                Some(&approval.session_id),
                None,
                remote_ip,
                json!({
                    "approval_id": approval.id,
                    "request_type": approval.request_type,
                    "decision_note": note,
                }),
                now_ms,
            );
            repo::insert_audit_log(tx, &audit)?;

            let updated_approval = repo::get_approval(tx, approval_id)?
                .ok_or_else(|| DomainError::from_code(ErrorCode::ApprovalNotFound))?;
            let pending_count = repo::count_pending_approvals(tx)?;
            Ok((updated_approval, pending_count, was_new_session))
        })?;

        if let Ok(snapshot) = self.build_state_snapshot(&updated_approval.session_id, now_ms) {
            self.runtime
                .push_snapshot(&updated_approval.session_id, snapshot);
        }
        if was_new_session {
            self.runtime
                .terminate_session(&updated_approval.session_id, None);
        }
        self.events.publish(ServerEventKind::ApprovalDecided {
            approval_id: updated_approval.id.clone(),
            status: ApprovalStatus::Rejected,
            session_id: updated_approval.session_id.clone(),
            pending_approval_count: pending_count,
        });
        self.publish_session_updated(&updated_approval.session_id);

        Ok(updated_approval)
    }

    /// Force-disconnects a session by admin action (LLD §2.2 Transaction Boundary 4).
    pub fn disconnect_session(
        &self,
        session_id: &str,
        reason: Option<&str>,
        admin_name: &str,
        remote_ip: &str,
        now_ms: i64,
    ) -> DomainResult<u32> {
        let sess_lock = self.session_lock(session_id);
        let _sess_guard = sess_lock.lock();

        let session = self
            .db
            .with_conn(|conn| repo::get_session(conn, session_id))?
            .ok_or_else(|| DomainError::from_code(ErrorCode::SessionNotFound))?;
        if session.status.is_terminal() {
            return Err(DomainError::from_code(ErrorCode::SessionAlreadyClosed));
        }

        let msg = reason
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("会话已被管理员强制断开")
            .to_owned();

        // Step 1: Immediately sever listeners and forwarding streams in memory first.
        let final_stats = self.runtime.terminate_session(
            session_id,
            Some(SessionTerminatePush {
                reason_code: TerminateReason::AdminForceClose,
                message: msg.clone(),
                allow_reconnect: false,
            }),
        );

        // Step 2: Single atomic transaction updating session, mappings, leases, approvals, audit.
        let (close_out, pending_count) = self.db.tx(|tx| {
            for (mid, _conns, bin, bout) in &final_stats {
                repo::update_mapping_stats(tx, mid, 0, *bin, *bout, now_ms)?;
            }
            let cooldown = repo::get_port_pool_config(tx)?.cooldown_sec;
            let out = close_session_in_tx(
                tx,
                session_id,
                SessionStatus::ForceClosed,
                TerminateReason::AdminForceClose.as_str(),
                &msg,
                cooldown,
                ActorType::Admin,
                admin_name,
                remote_ip,
                AuditEventType::SessionForceClosed,
                now_ms,
            )?;
            let pending_count = repo::count_pending_approvals(tx)?;
            Ok((out, pending_count))
        })?;

        for aid in close_out.cancelled_approval_ids {
            self.events.publish(ServerEventKind::ApprovalDecided {
                approval_id: aid,
                status: ApprovalStatus::Cancelled,
                session_id: session_id.to_owned(),
                pending_approval_count: pending_count,
            });
        }
        self.publish_session_updated(session_id);

        Ok(close_out.released_ports_count)
    }

    /// Manually adjusts an active session's unified expiration timestamp (`POST /sessions/:id/adjust-ttl`).
    #[allow(clippy::too_many_arguments)]
    pub fn adjust_session_ttl(
        &self,
        session_id: &str,
        mode: AdjustTtlMode,
        value: i64,
        note: Option<&str>,
        admin_name: &str,
        remote_ip: &str,
        now_ms: i64,
    ) -> DomainResult<i64> {
        if let Some(n) = note {
            validate_remark(n)?;
        }

        let sess_lock = self.session_lock(session_id);
        let _sess_guard = sess_lock.lock();

        let new_expires_at_ms = self.db.tx(|tx| {
            let session = repo::get_session(tx, session_id)?
                .ok_or_else(|| DomainError::from_code(ErrorCode::SessionNotFound))?;
            if !session.status.is_forwarding_eligible() {
                return Err(DomainError::from_code(ErrorCode::SessionNotActive));
            }
            let current_exp = session
                .expires_at_ms
                .ok_or_else(|| DomainError::from_code(ErrorCode::SessionNotActive))?;

            let target_exp = match mode {
                AdjustTtlMode::ExtendSec => {
                    current_exp.saturating_add(value.saturating_mul(1000))
                }
                AdjustTtlMode::SetExpiresAtMs => value,
            };
            if target_exp <= now_ms {
                return Err(DomainError::validation(
                    "value",
                    "调整后的到期时间必须晚于当前服务端时间",
                ));
            }

            repo::update_session_expires_at(tx, session_id, target_exp)?;
            let audit = make_inline_audit_record(
                AuditEventType::ApprovalApproved,
                ActorType::Admin,
                admin_name,
                Some(&session.identity_id),
                Some(session_id),
                None,
                remote_ip,
                json!({
                    "action": "adjust_ttl",
                    "mode": mode,
                    "value": value,
                    "old_expires_at_ms": current_exp,
                    "new_expires_at_ms": target_exp,
                    "note": note.unwrap_or(""),
                }),
                now_ms,
            );
            repo::insert_audit_log(tx, &audit)?;
            Ok(target_exp)
        })?;

        let snapshot = self.build_state_snapshot(session_id, now_ms)?;
        self.runtime.push_snapshot(session_id, snapshot);
        self.publish_session_updated(session_id);

        Ok(new_expires_at_ms)
    }

    /// Pauses (`paused=true`, retaining sticky port lease) or resumes (`paused=false`,
    /// re-binding sticky port) a single mapping (`POST /mappings/:id/toggle`).
    pub fn toggle_mapping(
        &self,
        mapping_id: &str,
        paused: bool,
        admin_name: &str,
        remote_ip: &str,
        now_ms: i64,
    ) -> DomainResult<SocketMappingRecord> {
        let initial = self
            .db
            .with_conn(|conn| repo::get_mapping(conn, mapping_id))?
            .ok_or_else(|| DomainError::from_code(ErrorCode::MappingNotFound))?;

        let sess_lock = self.session_lock(&initial.session_id);
        let _sess_guard = sess_lock.lock();

        let (mapping, session, identity) = self.db.with_conn(|conn| {
            let mapping = repo::get_mapping(conn, mapping_id)?
                .ok_or_else(|| DomainError::from_code(ErrorCode::MappingNotFound))?;
            let session = repo::get_session(conn, &mapping.session_id)?
                .ok_or_else(|| DomainError::from_code(ErrorCode::SessionNotFound))?;
            let identity = repo::get_identity(conn, &session.identity_id)?
                .ok_or_else(|| DomainError::from_code(ErrorCode::IdentityNotFound))?;
            Ok((mapping, session, identity))
        })?;

        if !session.status.is_forwarding_eligible() {
            return Err(DomainError::from_code(ErrorCode::SessionNotActive));
        }

        if paused {
            if mapping.status == MappingStatus::PausedByAdmin {
                return Ok(mapping);
            }
            if mapping.status != MappingStatus::Listening {
                return Err(DomainError::validation(
                    "status",
                    "仅监听中的映射可被暂停",
                ));
            }
            // Stop OS listener immediately, but keep `port_leases` allocated and `public_port` sticky!
            let counters = self.runtime.stop_mapping(&session.id, &mapping.id);

            let updated = self.db.tx(|tx| {
                if let Some((_conns, bin, bout)) = counters {
                    repo::update_mapping_stats(tx, &mapping.id, 0, bin, bout, now_ms)?;
                }
                repo::update_mapping_status(
                    tx,
                    &mapping.id,
                    MappingStatus::PausedByAdmin,
                    false,
                    now_ms,
                )?;
                let audit = make_inline_audit_record(
                    AuditEventType::MappingChanged,
                    ActorType::Admin,
                    admin_name,
                    Some(&identity.id),
                    Some(&session.id),
                    Some(&mapping.id),
                    remote_ip,
                    json!({ "action": "paused_by_admin", "public_port": mapping.public_port }),
                    now_ms,
                );
                repo::insert_audit_log(tx, &audit)?;
                repo::get_mapping(tx, &mapping.id)?
                    .ok_or_else(|| DomainError::from_code(ErrorCode::MappingNotFound))
            })?;

            let snapshot = self.build_state_snapshot(&session.id, now_ms)?;
            self.runtime.push_snapshot(&session.id, snapshot);
            self.events.publish(ServerEventKind::MappingUpdated {
                session_id: session.id,
                mapping_id: updated.id.clone(),
                status: updated.status,
                public_port: updated.public_port,
                target_health: updated.target_health,
            });
            return Ok(updated);
        }

        // Resume paused mapping -> re-bind sticky port (fallback only if externally hijacked).
        if mapping.status == MappingStatus::Listening {
            return Ok(mapping);
        }
        if mapping.status != MappingStatus::PausedByAdmin {
            return Err(DomainError::validation(
                "status",
                "仅被管理员暂停的映射可恢复监听",
            ));
        }

        let mut port_guard = self.port_pool.begin_allocation();
        let (alloc, port_changed) = if let Some(sticky_port) = mapping.public_port {
            if let Some(bound) = port_guard.try_bind_sticky(sticky_port, mapping.protocol)? {
                (bound, false)
            } else {
                let fresh = port_guard.allocate_one(mapping.protocol, now_ms)?;
                (fresh, true)
            }
        } else {
            let fresh = port_guard.allocate_one(mapping.protocol, now_ms)?;
            (fresh, true)
        };

        let updated = self.db.tx(|tx| {
            if port_changed {
                let cooldown = repo::get_port_pool_config(tx)?.cooldown_sec;
                repo::transition_mapping_lease_to_cooling(tx, &mapping.id, now_ms, cooldown)?;
            }
            repo::update_mapping_activated(tx, &mapping.id, alloc.port, now_ms)?;
            repo::upsert_allocated_lease(
                tx,
                alloc.port,
                alloc.protocol,
                &mapping.id,
                &session.id,
                &identity.id,
                now_ms,
            )?;
            let audit = make_inline_audit_record(
                AuditEventType::MappingChanged,
                ActorType::Admin,
                admin_name,
                Some(&identity.id),
                Some(&session.id),
                Some(&mapping.id),
                remote_ip,
                json!({ "action": "resumed_by_admin", "public_port": alloc.port }),
                now_ms,
            );
            repo::insert_audit_log(tx, &audit)?;
            repo::get_mapping(tx, &mapping.id)?
                .ok_or_else(|| DomainError::from_code(ErrorCode::MappingNotFound))
        })?;
        drop(port_guard);

        self.runtime.activate_mapping(
            &session.id,
            &identity.id,
            identity.bandwidth_limit_kbps,
            updated.id.clone(),
            updated.local_rule_id.clone(),
            updated.mapping_slot,
            updated.protocol,
            alloc.port,
            updated.target_ip.clone(),
            updated.target_port,
            updated.bytes_in,
            updated.bytes_out,
            alloc.socket,
        );

        let snapshot = self.build_state_snapshot(&session.id, now_ms)?;
        self.runtime.push_snapshot(&session.id, snapshot);
        self.events.publish(ServerEventKind::MappingUpdated {
            session_id: session.id,
            mapping_id: updated.id.clone(),
            status: updated.status,
            public_port: updated.public_port,
            target_health: updated.target_health,
        });

        Ok(updated)
    }

    /// Deletes a single mapping by admin action, releasing its port into cooldown (`DELETE /mappings/:id`).
    pub fn delete_mapping(
        &self,
        mapping_id: &str,
        admin_name: &str,
        remote_ip: &str,
        now_ms: i64,
    ) -> DomainResult<()> {
        let initial = self
            .db
            .with_conn(|conn| repo::get_mapping(conn, mapping_id))?
            .ok_or_else(|| DomainError::from_code(ErrorCode::MappingNotFound))?;

        let sess_lock = self.session_lock(&initial.session_id);
        let _sess_guard = sess_lock.lock();

        let counters = self.runtime.stop_mapping(&initial.session_id, mapping_id);

        let (session_id, target_health) = self.db.tx(|tx| {
            let mapping = repo::get_mapping(tx, mapping_id)?
                .ok_or_else(|| DomainError::from_code(ErrorCode::MappingNotFound))?;
            let session = repo::get_session(tx, &mapping.session_id)?
                .ok_or_else(|| DomainError::from_code(ErrorCode::SessionNotFound))?;
            let cooldown = repo::get_port_pool_config(tx)?.cooldown_sec;

            if let Some((_conns, bin, bout)) = counters {
                repo::update_mapping_stats(tx, &mapping.id, 0, bin, bout, now_ms)?;
            }
            repo::update_mapping_status(tx, &mapping.id, MappingStatus::Released, true, now_ms)?;
            repo::transition_mapping_lease_to_cooling(tx, &mapping.id, now_ms, cooldown)?;

            let audit = make_inline_audit_record(
                AuditEventType::MappingChanged,
                ActorType::Admin,
                admin_name,
                Some(&session.identity_id),
                Some(&session.id),
                Some(&mapping.id),
                remote_ip,
                json!({ "action": "deleted_by_admin", "old_public_port": mapping.public_port }),
                now_ms,
            );
            repo::insert_audit_log(tx, &audit)?;
            Ok((session.id, mapping.target_health))
        })?;

        if let Ok(snapshot) = self.build_state_snapshot(&session_id, now_ms) {
            self.runtime.push_snapshot(&session_id, snapshot);
        }
        self.events.publish(ServerEventKind::MappingUpdated {
            session_id,
            mapping_id: mapping_id.to_owned(),
            status: MappingStatus::Released,
            public_port: None,
            target_health,
        });
        Ok(())
    }

    // ========================================================================
    // Server Startup 60-Second Grace Recovery (LLD §2.2 Transaction Boundary 6)
    // ========================================================================

    /// Scans all residual non-terminal sessions on server startup in a single atomic transaction:
    /// - Already expired sessions are finalized immediately (`expired`), mappings released,
    ///   leases moved into cooldown, and pending approvals cancelled.
    /// - Still-valid sessions are transitioned to `reconnecting` with `grace_until_ms = now + 60s`
    ///   so reconnecting clients reclaim their original session ID, countdown, and sticky ports.
    pub fn startup_recovery(&self, now_ms: i64) -> DomainResult<StartupRecoveryReport> {
        let grace_until = now_ms + SERVER_RESTART_GRACE_MS;

        self.db.tx(|tx| {
            let cooldown = repo::get_port_pool_config(tx)?.cooldown_sec;
            let residual = repo::list_non_terminal_sessions(tx)?;
            let mut expired_sessions = 0u64;
            let mut reconnecting_sessions = 0u64;
            let mut cancelled_approvals = 0u64;

            for sess in residual {
                let already_expired = sess.expires_at_ms.is_some_and(|exp| exp <= now_ms);
                if already_expired {
                    let close_out = close_session_in_tx(
                        tx,
                        &sess.id,
                        SessionStatus::Expired,
                        TerminateReason::Expired.as_str(),
                        "服务端重启清洗：会话已过期",
                        cooldown,
                        ActorType::System,
                        "system",
                        &sess.remote_ip,
                        AuditEventType::SessionExpired,
                        now_ms,
                    )?;
                    expired_sessions += 1;
                    cancelled_approvals += close_out.cancelled_approval_ids.len() as u64;
                } else {
                    repo::update_session_reconnecting(tx, &sess.id, Some(grace_until))?;
                    reconnecting_sessions += 1;
                }
            }

            let cleaned_cooling_leases = repo::cleanup_expired_cooling_leases(tx, now_ms)?;
            Ok(StartupRecoveryReport {
                expired_sessions,
                reconnecting_sessions,
                cancelled_approvals,
                cleaned_cooling_leases,
            })
        })
    }

    // ========================================================================
    // Authoritative Snapshots, Overview, Queries & System Settings
    // ========================================================================

    /// Builds an authoritative [`StateSnapshot`] merging DB state with live atomic counters.
    pub fn build_state_snapshot(
        &self,
        session_id: &str,
        now_ms: i64,
    ) -> DomainResult<StateSnapshot> {
        self.db.with_conn(|conn| {
            let session = repo::get_session(conn, session_id)?
                .ok_or_else(|| DomainError::from_code(ErrorCode::SessionNotFound))?;
            let settings = repo::get_system_settings(conn)?;
            let pending = repo::get_latest_pending_approval_by_session(conn, session_id)?;
            let all_mappings = repo::list_mappings_by_session(conn, session_id)?;
            let recent_approvals = repo::list_approvals_by_session(conn, session_id, 5)?;

            let latest_rejected_note = recent_approvals
                .iter()
                .find(|a| a.status == ApprovalStatus::Rejected && !a.decision_note.is_empty())
                .map(|a| a.decision_note.clone());

            let active_rule_ids: HashSet<String> = all_mappings
                .iter()
                .filter(|m| m.status.is_active_rule())
                .map(|m| m.local_rule_id.clone())
                .collect();

            let mut mappings = Vec::new();
            for m in all_mappings {
                if m.status == MappingStatus::Released {
                    continue;
                }
                if m.status == MappingStatus::Rejected
                    && active_rule_ids.contains(m.local_rule_id.as_str())
                {
                    continue;
                }
                let (active_conns, bytes_in, bytes_out) = self
                    .runtime
                    .mapping_live_counters(session_id, &m.id)
                    .unwrap_or((m.active_conns, m.bytes_in, m.bytes_out));
                let decision_note = if m.status == MappingStatus::Rejected {
                    latest_rejected_note.clone()
                } else {
                    None
                };
                mappings.push(MappingSnapshot {
                    mapping_id: m.id,
                    local_rule_id: m.local_rule_id,
                    mapping_slot: m.mapping_slot,
                    protocol: m.protocol,
                    target_ip: m.target_ip,
                    target_port: m.target_port,
                    remark: m.remark,
                    public_port: m.public_port,
                    status: m.status,
                    target_health: m.target_health,
                    active_conns,
                    bytes_in,
                    bytes_out,
                    decision_note,
                });
            }

            Ok(StateSnapshot {
                server_now_ms: now_ms.max(0) as u64,
                session_id: session.id,
                session_status: session.status,
                expires_at_ms: session.expires_at_ms.map(|v| v.max(0) as u64),
                public_host: settings.public_host,
                pending_approval: pending.map(|p| PendingApprovalSummary {
                    approval_id: p.id,
                    request_type: p.request_type,
                    created_at_ms: p.created_at_ms.max(0) as u64,
                }),
                mappings,
            })
        })
    }

    /// Builds the full dashboard [`OverviewData`] (`GET /api/v1/overview`).
    pub fn build_overview(&self, now_ms: i64) -> DomainResult<OverviewData> {
        let port_stats = self.port_pool.stats(now_ms)?;
        let (rx_bps, tx_bps) = self.runtime.current_global_bps();

        self.db.with_conn(|conn| {
            let identity_total = repo::count_identities(conn)?;
            let pending_approvals = repo::count_pending_approvals(conn)?;
            let settings = repo::get_system_settings(conn)?;
            let (active_mappings, db_conns, db_bytes_in, db_bytes_out) =
                repo::sum_mapping_totals(conn)?;

            let recent_cutoff = now_ms.saturating_sub(RECENT_MAP_SESSION_WINDOW_MS);
            let rows = repo::list_recent_map_sessions(conn, recent_cutoff)?;

            let mut online_sessions = 0u64;
            let mut live_conns_sum = 0u64;
            let mut map_nodes = Vec::with_capacity(rows.len());

            for (sess, identity_name, active_map_cnt, db_sess_conns) in rows {
                if sess.status.is_non_terminal() {
                    online_sessions += 1;
                }
                let (live_conns, rtt_ms) = if let Some(handle) = self.runtime.get_session(&sess.id) {
                    let c: u64 = handle
                        .mappings
                        .iter()
                        .map(|e| e.value().snapshot_counters().0)
                        .sum();
                    (c, handle.rtt_ms().max(sess.rtt_ms))
                } else {
                    (db_sess_conns, sess.rtt_ms)
                };
                live_conns_sum = live_conns_sum.saturating_add(live_conns);

                map_nodes.push(MapNode {
                    session_id: sess.id,
                    identity_id: sess.identity_id,
                    identity_name,
                    session_remark: sess.session_remark,
                    status: sess.status,
                    remote_ip: sess.remote_ip,
                    geo_source: sess.geo_source,
                    country_code: sess.geo_country_code,
                    country: sess.geo_country,
                    city: sess.geo_city,
                    lat: sess.geo_lat,
                    lng: sess.geo_lng,
                    active_mappings: active_map_cnt,
                    active_conns: live_conns,
                    expires_at_ms: sess.expires_at_ms,
                    rtt_ms,
                });
            }

            let server_geo = parse_and_normalize_ip(&settings.public_host)
                .map(|ip| self.geoip.lookup(ip))
                .unwrap_or_else(crate::services::geoip::GeoLocation::unknown);

            let server_node = ServerNodeInfo {
                public_host: settings.public_host,
                geo_source: server_geo.source,
                country_code: server_geo.country_code,
                country: server_geo.country,
                city: server_geo.city,
                lat: server_geo.lat,
                lng: server_geo.lng,
                version: env!("CARGO_PKG_VERSION").to_owned(),
            };

            let summary = OverviewSummary {
                identity_total,
                online_sessions,
                pending_approvals,
                active_mappings,
                active_conns: live_conns_sum.max(db_conns),
                port_pool_used: port_stats.total.saturating_sub(port_stats.available),
                port_pool_total: port_stats.total,
                rx_bps,
                tx_bps,
                bytes_in_total: db_bytes_in,
                bytes_out_total: db_bytes_out,
            };

            Ok(OverviewData {
                summary,
                server_node,
                map_nodes,
            })
        })
    }

    /// Paginated session query (`GET /api/v1/sessions`).
    pub fn list_sessions(
        &self,
        filter: &SessionFilter,
        pagination: &PaginationQuery,
    ) -> DomainResult<Paginated<SessionListItem>> {
        self.db
            .with_conn(|conn| repo::list_sessions(conn, filter, pagination))
    }

    /// Full session detail view (`GET /api/v1/sessions/:id`).
    pub fn get_session_detail(&self, session_id: &str) -> DomainResult<SessionDetailView> {
        self.db.with_conn(|conn| {
            let session = repo::get_session(conn, session_id)?
                .ok_or_else(|| DomainError::from_code(ErrorCode::SessionNotFound))?;
            let identity_name = repo::get_identity(conn, &session.identity_id)?
                .map(|i| i.name)
                .unwrap_or_default();
            let mut mappings = repo::list_mappings_by_session(conn, session_id)?;
            for m in &mut mappings {
                if let Some((c, bin, bout)) = self.runtime.mapping_live_counters(session_id, &m.id) {
                    m.active_conns = c;
                    m.bytes_in = bin;
                    m.bytes_out = bout;
                }
            }
            let access_rules = repo::list_access_rules_for_session_detail(conn, session_id)?;
            let approvals = repo::list_approvals_by_session(conn, session_id, 50)?;
            Ok(SessionDetailView {
                session,
                identity_name,
                mappings,
                access_rules,
                approvals,
            })
        })
    }

    /// Paginated approvals list (`GET /api/v1/approvals`).
    pub fn list_approvals(
        &self,
        filter: &ApprovalFilter,
        pagination: &PaginationQuery,
    ) -> DomainResult<Paginated<ApprovalListItem>> {
        self.db
            .with_conn(|conn| repo::list_approvals(conn, filter, pagination))
    }

    /// Reads current system settings (`GET /api/v1/system/settings`).
    pub fn get_system_settings(&self) -> DomainResult<SystemSettingsRecord> {
        self.db.with_conn(repo::get_system_settings)
    }

    /// Updates mutable system settings (`PUT /api/v1/system/settings`).
    pub fn update_system_settings(
        &self,
        public_host: String,
        server_port: Option<u16>,
        trusted_proxy_headers: Vec<String>,
        enable_quic: bool,
        now_ms: i64,
    ) -> DomainResult<SystemSettingsRecord> {
        let trimmed_host = public_host.trim().to_owned();
        if trimmed_host.is_empty()
            || trimmed_host.contains("://")
            || trimmed_host
                .chars()
                .any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(DomainError::validation(
                "public_host",
                "公网展示主机不能为空且不得包含协议前缀或空白字符",
            ));
        }
        if let Some(p) = server_port {
            if p == 0 {
                return Err(DomainError::validation("server_port", "服务端端口必须 >= 1"));
            }
        }

        let cleaned_headers: Vec<String> = trusted_proxy_headers
            .into_iter()
            .map(|h| h.trim().to_owned())
            .filter(|h| !h.is_empty())
            .collect();

        self.db.tx(|tx| {
            let mut current = repo::get_system_settings(tx)?;
            current.public_host = trimmed_host;
            if let Some(p) = server_port {
                current.server_port = p;
            }
            current.trusted_proxy_headers = cleaned_headers;
            current.enable_quic = enable_quic;
            repo::set_system_settings(tx, &current, now_ms)?;
            Ok(current)
        })
    }

    pub(crate) fn publish_session_updated(&self, session_id: &str) {
        if let Ok(Some(node)) = self
            .db
            .with_conn(|conn| build_map_node_from_db(conn, &self.runtime, session_id))
        {
            let terminate_reason = self
                .db
                .with_conn(|conn| repo::get_session(conn, session_id))
                .ok()
                .flatten()
                .map(|s| s.terminate_reason)
                .unwrap_or_default();
            let status = node.status;
            self.events.publish(ServerEventKind::SessionUpdated {
                map_node: node,
                session_status: status,
                terminate_reason,
            });
        }
    }
}

// ============================================================================
// Shared Internal Transaction & Builder Helpers
// ============================================================================

/// Atomically closes a single session within an active SQLite transaction:
/// marks terminal status, releases all mappings, moves allocated leases to cooling,
/// cancels pending approval tickets, and writes a sanitized audit log entry.
#[allow(clippy::too_many_arguments)]
pub(crate) fn close_session_in_tx(
    conn: &Connection,
    session_id: &str,
    final_status: SessionStatus,
    terminate_reason: &str,
    decision_note: &str,
    cooldown_sec: u64,
    actor_type: ActorType,
    actor_name: &str,
    remote_ip: &str,
    audit_event: AuditEventType,
    now_ms: i64,
) -> DomainResult<CloseSessionTxOutcome> {
    let session = repo::get_session(conn, session_id)?
        .ok_or_else(|| DomainError::from_code(ErrorCode::SessionNotFound))?;

    repo::mark_session_terminal(conn, session_id, final_status, terminate_reason, now_ms)?;
    repo::release_all_session_mappings(conn, session_id, MappingStatus::Released, now_ms)?;
    let released_ports =
        repo::transition_session_leases_to_cooling(conn, session_id, now_ms, cooldown_sec)?;
    let cancelled_approval_ids = repo::cancel_pending_approvals_by_session(
        conn,
        session_id,
        None,
        decision_note,
        now_ms,
    )?;

    let audit = make_inline_audit_record(
        audit_event,
        actor_type,
        actor_name,
        Some(&session.identity_id),
        Some(session_id),
        None,
        remote_ip,
        json!({
            "final_status": final_status,
            "terminate_reason": terminate_reason,
            "released_ports": released_ports,
            "cancelled_approvals": cancelled_approval_ids.len(),
            "note": decision_note,
        }),
        now_ms,
    );
    repo::insert_audit_log(conn, &audit)?;

    Ok(CloseSessionTxOutcome {
        released_ports_count: released_ports as u32,
        cancelled_approval_ids,
    })
}

pub(crate) fn build_map_node_from_db(
    conn: &Connection,
    runtime: &RuntimeRegistry,
    session_id: &str,
) -> DomainResult<Option<MapNode>> {
    let Some(sess) = repo::get_session(conn, session_id)? else {
        return Ok(None);
    };
    let identity_name = repo::get_identity(conn, &sess.identity_id)?
        .map(|i| i.name)
        .unwrap_or_default();
    let mappings = repo::list_active_mappings_by_session(conn, session_id)?;
    let active_mappings = mappings
        .iter()
        .filter(|m| m.status == MappingStatus::Listening)
        .count() as u64;
    let db_conns: u64 = mappings.iter().map(|m| m.active_conns).sum();
    let (active_conns, rtt_ms) = if let Some(handle) = runtime.get_session(session_id) {
        let c: u64 = handle
            .mappings
            .iter()
            .map(|e| e.value().snapshot_counters().0)
            .sum();
        (c, handle.rtt_ms().max(sess.rtt_ms))
    } else {
        (db_conns, sess.rtt_ms)
    };

    Ok(Some(MapNode {
        session_id: sess.id,
        identity_id: sess.identity_id,
        identity_name,
        session_remark: sess.session_remark,
        status: sess.status,
        remote_ip: sess.remote_ip,
        geo_source: sess.geo_source,
        country_code: sess.geo_country_code,
        country: sess.geo_country,
        city: sess.geo_city,
        lat: sess.geo_lat,
        lng: sess.geo_lng,
        active_mappings,
        active_conns,
        expires_at_ms: sess.expires_at_ms,
        rtt_ms,
    }))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn make_inline_audit_record(
    event_type: AuditEventType,
    actor_type: ActorType,
    actor_name: &str,
    identity_id: Option<&str>,
    session_id: Option<&str>,
    mapping_id: Option<&str>,
    remote_ip: &str,
    detail: Value,
    created_at_ms: i64,
) -> AuditLogRecord {
    let sanitized = sanitize_audit_value(detail);
    AuditLogRecord {
        id: new_id(),
        event_type: event_type.as_str().to_owned(),
        actor_type,
        actor_name: actor_name.to_owned(),
        identity_id: identity_id.map(str::to_owned),
        session_id: session_id.map(str::to_owned),
        mapping_id: mapping_id.map(str::to_owned),
        remote_ip: remote_ip.to_owned(),
        detail_json: serde_json::to_string(&sanitized).unwrap_or_else(|_| "{}".to_owned()),
        created_at_ms,
    }
}

fn hello_reject(code: ErrorCode, msg: impl Into<String>, server_now_ms: u64) -> HelloResp {
    HelloResp {
        accepted: false,
        error_code: Some(code),
        error_msg: Some(msg.into()),
        session_id: None,
        resumed: false,
        approval_mode: None,
        quota: None,
        server_now_ms,
        snapshot: None,
    }
}

fn pending_mapping_record(
    session_id: &str,
    slot: u16,
    rule: &MappingRuleInput,
    now_ms: i64,
) -> SocketMappingRecord {
    SocketMappingRecord {
        id: new_id(),
        session_id: session_id.to_owned(),
        local_rule_id: rule.local_rule_id.clone(),
        mapping_slot: slot,
        protocol: rule.protocol,
        target_ip: rule.target_ip.clone(),
        target_port: rule.target_port,
        remark: rule.remark.clone().unwrap_or_default(),
        public_port: None,
        status: MappingStatus::PendingApproval,
        target_health: TargetHealth::Unknown,
        target_health_msg: String::new(),
        active_conns: 0,
        bytes_in: 0,
        bytes_out: 0,
        created_at_ms: now_ms,
        updated_at_ms: now_ms,
    }
}

fn validate_initial_duration(
    identity: &IdentityRecord,
    duration_sec: u64,
    now_ms: i64,
) -> DomainResult<()> {
    if duration_sec == 0 {
        return Err(DomainError::validation("requested_duration_sec", "有效时长必须 >= 1 秒"));
    }
    if duration_sec > identity.max_single_duration_sec {
        return Err(DomainError::new(
            ErrorCode::QuotaDurationExceeded,
            format!(
                "申请时长 ({duration_sec}s) 超出单次上限 ({}s)",
                identity.max_single_duration_sec
            ),
        ));
    }
    if duration_sec > identity.max_total_duration_sec {
        return Err(DomainError::new(
            ErrorCode::QuotaDurationExceeded,
            format!(
                "申请时长 ({duration_sec}s) 超出累计上限 ({}s)",
                identity.max_total_duration_sec
            ),
        ));
    }
    if let Some(total_exp) = identity.total_expires_at_ms {
        if total_exp <= now_ms {
            return Err(DomainError::from_code(ErrorCode::IdentityExpired));
        }
        let requested_end = now_ms.saturating_add((duration_sec as i64).saturating_mul(1000));
        if requested_end > total_exp {
            let max_rem = ((total_exp - now_ms) / 1000).max(0);
            return Err(DomainError::new(
                ErrorCode::QuotaDurationExceeded,
                format!("申请时长超出标识总有效期，剩余可申请上限约 {max_rem} 秒"),
            ));
        }
    }
    Ok(())
}

fn validate_renewal_duration(
    identity: &IdentityRecord,
    session: &SessionRecord,
    current_exp_ms: i64,
    extend_sec: u64,
    now_ms: i64,
) -> DomainResult<i64> {
    if extend_sec == 0 {
        return Err(DomainError::validation("extend_duration_sec", "续期时长必须 >= 1 秒"));
    }
    if extend_sec > identity.max_single_duration_sec {
        return Err(DomainError::new(
            ErrorCode::QuotaDurationExceeded,
            format!(
                "单次续期时长 ({extend_sec}s) 超出单次上限 ({}s)",
                identity.max_single_duration_sec
            ),
        ));
    }
    let projected_total = session.total_granted_sec.saturating_add(extend_sec);
    if projected_total > identity.max_total_duration_sec {
        let remaining_quota = identity
            .max_total_duration_sec
            .saturating_sub(session.total_granted_sec);
        return Err(DomainError::new(
            ErrorCode::QuotaDurationExceeded,
            format!(
                "续期后累计总时长 ({projected_total}s) 超出上限 ({}s)，最多还可续期 {remaining_quota} 秒",
                identity.max_total_duration_sec
            ),
        ));
    }

    let new_expires_at_ms = current_exp_ms.saturating_add((extend_sec as i64).saturating_mul(1000));
    if let Some(total_exp) = identity.total_expires_at_ms {
        if total_exp <= now_ms {
            return Err(DomainError::from_code(ErrorCode::IdentityExpired));
        }
        if new_expires_at_ms > total_exp {
            let remaining_sec = ((total_exp - current_exp_ms) / 1000).max(0);
            return Err(DomainError::new(
                ErrorCode::QuotaDurationExceeded,
                format!("续期后将超出标识总有效期，最多还可延长 {remaining_sec} 秒"),
            ));
        }
    }

    Ok(new_expires_at_ms)
}
