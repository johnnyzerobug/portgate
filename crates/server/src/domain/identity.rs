//! Identity management service: CRUD, policy/quota validation, enable/disable cascading
//! force-close, secret version rotation cascading force-close, and cascading deletion.

use portgate_protocol::{
    validate_group_tag, validate_identity_name, validate_remark, ActorType, AllowedProtocols,
    ApprovalMode, AuditEventType, ErrorCode, IdentityStatus, Paginated, PaginationQuery,
    SessionStatus, SessionTerminatePush, TerminateReason,
};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::db::{
    new_id, repo, ClientArtifactRecord, Database, IdentityFilter, IdentityListItem, IdentityRecord,
    SessionRecord,
};
use crate::domain::crypto::MasterKey;
use crate::domain::error::{DomainError, DomainResult};
use crate::domain::events::{EventBus, ServerEventKind};
use crate::domain::orchestrator::{
    build_map_node_from_db, close_session_in_tx, make_inline_audit_record,
};
use crate::domain::runtime::RuntimeRegistry;
use crate::services::audit::{AuditEntry, AuditLogger};

/// Request payload for creating or updating an identity.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdentityUpsertInput {
    pub name: String,
    #[serde(default)]
    pub group_tag: String,
    #[serde(default)]
    pub remark: String,
    pub approval_mode: ApprovalMode,
    pub max_concurrent_sessions: u32,
    pub max_mappings_per_session: u32,
    pub allowed_protocols: AllowedProtocols,
    pub max_single_duration_sec: u64,
    pub max_total_duration_sec: u64,
    #[serde(default)]
    pub bandwidth_limit_kbps: u64,
    #[serde(default)]
    pub total_expires_at_ms: Option<i64>,
}

/// Detailed view returned by `GET /api/v1/identities/:id`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdentityDetailView {
    #[serde(flatten)]
    pub identity: IdentityRecord,
    pub active_sessions: Vec<SessionRecord>,
    pub available_artifacts: Vec<ClientArtifactRecord>,
}

/// Result returned by `POST /api/v1/identities/:id/toggle`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdentityToggleResult {
    pub identity: IdentityRecord,
    pub disconnected_sessions: u64,
}

/// Result returned by `POST /api/v1/identities/:id/rotate-secret`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdentityRotateResult {
    pub secret_version: u32,
    pub disconnected_sessions: u64,
}

/// Identity CRUD and lifecycle cascading service.
#[derive(Clone)]
pub struct IdentityService {
    db: Database,
    master_key: MasterKey,
    runtime: RuntimeRegistry,
    events: EventBus,
    audit: AuditLogger,
}

impl std::fmt::Debug for IdentityService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdentityService").finish_non_exhaustive()
    }
}

impl IdentityService {
    pub fn new(
        db: Database,
        master_key: MasterKey,
        runtime: RuntimeRegistry,
        events: EventBus,
        audit: AuditLogger,
    ) -> Self {
        Self {
            db,
            master_key,
            runtime,
            events,
            audit,
        }
    }

    /// Validates an identity policy & quota configuration.
    pub fn validate_input(input: &IdentityUpsertInput) -> DomainResult<()> {
        validate_identity_name(&input.name)?;
        validate_group_tag(&input.group_tag)?;
        validate_remark(&input.remark)?;

        if input.max_concurrent_sessions == 0 || input.max_concurrent_sessions > 1000 {
            return Err(DomainError::validation(
                "max_concurrent_sessions",
                "最大并行会话数必须在 1 到 1000 之间",
            ));
        }
        if input.max_mappings_per_session == 0 || input.max_mappings_per_session > 1000 {
            return Err(DomainError::validation(
                "max_mappings_per_session",
                "单会话最大映射条数必须在 1 到 1000 之间",
            ));
        }
        if input.max_single_duration_sec == 0 {
            return Err(DomainError::validation(
                "max_single_duration_sec",
                "单次最长有效秒数必须 >= 1",
            ));
        }
        if input.max_total_duration_sec < input.max_single_duration_sec {
            return Err(DomainError::validation(
                "max_total_duration_sec",
                "单会话累计最长有效秒数不能小于单次最长有效秒数",
            ));
        }
        Ok(())
    }

    /// Lists identities with pagination, filtering, and live session/mapping counts.
    pub fn list(
        &self,
        filter: &IdentityFilter,
        pagination: &PaginationQuery,
    ) -> DomainResult<Paginated<IdentityListItem>> {
        self.db
            .with_conn(|conn| repo::list_identities(conn, filter, pagination))
    }

    /// Returns identity details along with active sessions and available client artifacts.
    pub fn get_detail(&self, identity_id: &str) -> DomainResult<IdentityDetailView> {
        self.db.with_conn(|conn| {
            let identity = repo::get_identity(conn, identity_id)?
                .ok_or_else(|| DomainError::from_code(ErrorCode::IdentityNotFound))?;
            let active_sessions = repo::list_active_sessions_by_identity(conn, identity_id)?;
            let available_artifacts = repo::list_active_artifacts(conn)?;
            Ok(IdentityDetailView {
                identity,
                active_sessions,
                available_artifacts,
            })
        })
    }

    /// Fetches a single identity record.
    pub fn get(&self, identity_id: &str) -> DomainResult<IdentityRecord> {
        self.db
            .with_conn(|conn| repo::get_identity(conn, identity_id))?
            .ok_or_else(|| DomainError::from_code(ErrorCode::IdentityNotFound))
    }

    /// Creates a new identity with a derived 256-bit HMAC secret (persisting ONLY its SHA-256 hash).
    pub fn create(
        &self,
        input: IdentityUpsertInput,
        admin_name: &str,
        remote_ip: &str,
        now_ms: i64,
    ) -> DomainResult<IdentityRecord> {
        Self::validate_input(&input)?;
        let id = new_id();
        let secret_version = 1;
        let (_ephemeral_secret, secret_hash) = self
            .master_key
            .derive_identity_secret_and_hash(&id, secret_version);

        let record = IdentityRecord {
            id: id.clone(),
            name: input.name.trim().to_owned(),
            group_tag: input.group_tag.trim().to_owned(),
            remark: input.remark,
            secret_hash,
            secret_version,
            approval_mode: input.approval_mode,
            max_concurrent_sessions: input.max_concurrent_sessions,
            max_mappings_per_session: input.max_mappings_per_session,
            allowed_protocols: input.allowed_protocols,
            max_single_duration_sec: input.max_single_duration_sec,
            max_total_duration_sec: input.max_total_duration_sec,
            bandwidth_limit_kbps: input.bandwidth_limit_kbps,
            total_expires_at_ms: input.total_expires_at_ms,
            status: IdentityStatus::Enabled,
            created_at_ms: now_ms,
            updated_at_ms: now_ms,
        };

        self.db.tx(|tx| {
            repo::insert_identity(tx, &record)?;
            let audit = make_inline_audit_record(
                AuditEventType::IdentityCreated,
                ActorType::Admin,
                admin_name,
                Some(&record.id),
                None,
                None,
                remote_ip,
                json!({
                    "name": record.name,
                    "approval_mode": record.approval_mode,
                    "max_concurrent_sessions": record.max_concurrent_sessions,
                }),
                now_ms,
            );
            repo::insert_audit_log(tx, &audit)?;
            Ok(())
        })?;

        Ok(record)
    }

    /// Updates an existing identity's metadata, approval policy, quotas, and expiration.
    pub fn update(
        &self,
        identity_id: &str,
        input: IdentityUpsertInput,
        admin_name: &str,
        remote_ip: &str,
        now_ms: i64,
    ) -> DomainResult<IdentityRecord> {
        Self::validate_input(&input)?;

        let updated = self.db.tx(|tx| {
            let mut record = repo::get_identity(tx, identity_id)?
                .ok_or_else(|| DomainError::from_code(ErrorCode::IdentityNotFound))?;
            record.name = input.name.trim().to_owned();
            record.group_tag = input.group_tag.trim().to_owned();
            record.remark = input.remark;
            record.approval_mode = input.approval_mode;
            record.max_concurrent_sessions = input.max_concurrent_sessions;
            record.max_mappings_per_session = input.max_mappings_per_session;
            record.allowed_protocols = input.allowed_protocols;
            record.max_single_duration_sec = input.max_single_duration_sec;
            record.max_total_duration_sec = input.max_total_duration_sec;
            record.bandwidth_limit_kbps = input.bandwidth_limit_kbps;
            record.total_expires_at_ms = input.total_expires_at_ms;
            record.updated_at_ms = now_ms;

            repo::update_identity(tx, &record)?;
            let audit = make_inline_audit_record(
                AuditEventType::IdentityUpdated,
                ActorType::Admin,
                admin_name,
                Some(&record.id),
                None,
                None,
                remote_ip,
                json!({
                    "name": record.name,
                    "approval_mode": record.approval_mode,
                    "max_concurrent_sessions": record.max_concurrent_sessions,
                }),
                now_ms,
            );
            repo::insert_audit_log(tx, &audit)?;
            Ok(record)
        })?;

        Ok(updated)
    }

    /// Enables or disables an identity (LLD §2.2 Transaction Boundary 5).
    ///
    /// Disabling atomically updates the identity and force-closes all its non-terminal sessions,
    /// releases listeners, transitions port leases to cooling, cancels pending approvals, and
    /// pushes `SessionTerminatePush(IdentityDisabled, allow_reconnect=false)`.
    pub fn toggle(
        &self,
        identity_id: &str,
        new_status: IdentityStatus,
        admin_name: &str,
        remote_ip: &str,
        now_ms: i64,
    ) -> DomainResult<IdentityToggleResult> {
        let (updated, closed_sessions, cancelled_approvals, pending_count) = self.db.tx(|tx| {
            let mut identity = repo::get_identity(tx, identity_id)?
                .ok_or_else(|| DomainError::from_code(ErrorCode::IdentityNotFound))?;
            let cooldown_sec = repo::get_port_pool_config(tx)?.cooldown_sec;

            repo::update_identity_status(tx, identity_id, new_status, now_ms)?;
            identity.status = new_status;
            identity.updated_at_ms = now_ms;

            let mut closed_ids = Vec::new();
            let mut cancelled_all = Vec::new();

            if new_status == IdentityStatus::Disabled {
                let active_sessions = repo::list_active_sessions_by_identity(tx, identity_id)?;
                for sess in active_sessions {
                    let close_out = close_session_in_tx(
                        tx,
                        &sess.id,
                        SessionStatus::ForceClosed,
                        TerminateReason::IdentityDisabled.as_str(),
                        "所属标识已被管理员禁用",
                        cooldown_sec,
                        ActorType::Admin,
                        admin_name,
                        remote_ip,
                        AuditEventType::SessionForceClosed,
                        now_ms,
                    )?;
                    for aid in close_out.cancelled_approval_ids {
                        cancelled_all.push((aid, sess.id.clone()));
                    }
                    closed_ids.push(sess.id);
                }

                let audit = make_inline_audit_record(
                    AuditEventType::IdentityDisabled,
                    ActorType::Admin,
                    admin_name,
                    Some(identity_id),
                    None,
                    None,
                    remote_ip,
                    json!({ "disconnected_sessions": closed_ids.len() }),
                    now_ms,
                );
                repo::insert_audit_log(tx, &audit)?;
            } else {
                let audit = make_inline_audit_record(
                    AuditEventType::IdentityUpdated,
                    ActorType::Admin,
                    admin_name,
                    Some(identity_id),
                    None,
                    None,
                    remote_ip,
                    json!({ "status": "enabled" }),
                    now_ms,
                );
                repo::insert_audit_log(tx, &audit)?;
            }

            let pending_count = repo::count_pending_approvals(tx)?;
            Ok((identity, closed_ids, cancelled_all, pending_count))
        })?;

        // Immediately sever live tunnels & listeners and notify connected clients.
        for sid in &closed_sessions {
            self.runtime.terminate_session(
                sid,
                Some(SessionTerminatePush {
                    reason_code: TerminateReason::IdentityDisabled,
                    message: ErrorCode::IdentityDisabled.default_message().to_owned(),
                    allow_reconnect: false,
                }),
            );
            if let Ok(Some(node)) = self
                .db
                .with_conn(|conn| build_map_node_from_db(conn, &self.runtime, sid))
            {
                self.events.publish(ServerEventKind::SessionUpdated {
                    map_node: node,
                    session_status: SessionStatus::ForceClosed,
                    terminate_reason: TerminateReason::IdentityDisabled.as_str().to_owned(),
                });
            }
        }
        for (aid, sid) in cancelled_approvals {
            self.events.publish(ServerEventKind::ApprovalDecided {
                approval_id: aid,
                status: portgate_protocol::ApprovalStatus::Cancelled,
                session_id: sid,
                pending_approval_count: pending_count,
            });
        }

        Ok(IdentityToggleResult {
            identity: updated,
            disconnected_sessions: closed_sessions.len() as u64,
        })
    }

    /// Rotates an identity's credential version (LLD §2.2 Transaction Boundary 5).
    ///
    /// Increments `secret_version`, persists the new derived secret's SHA-256 hash,
    /// and atomically force-closes every active session using the old secret version.
    pub fn rotate_secret(
        &self,
        identity_id: &str,
        admin_name: &str,
        remote_ip: &str,
        now_ms: i64,
    ) -> DomainResult<IdentityRotateResult> {
        let (new_version, closed_sessions, cancelled_approvals, pending_count) = self.db.tx(|tx| {
            let identity = repo::get_identity(tx, identity_id)?
                .ok_or_else(|| DomainError::from_code(ErrorCode::IdentityNotFound))?;
            let new_version = identity.secret_version.saturating_add(1);
            let (_ephemeral_secret, new_hash) = self
                .master_key
                .derive_identity_secret_and_hash(identity_id, new_version);
            let cooldown_sec = repo::get_port_pool_config(tx)?.cooldown_sec;

            repo::update_identity_secret(tx, identity_id, &new_hash, new_version, now_ms)?;

            let active_sessions = repo::list_active_sessions_by_identity(tx, identity_id)?;
            let mut closed_ids = Vec::new();
            let mut cancelled_all = Vec::new();

            for sess in active_sessions {
                let close_out = close_session_in_tx(
                    tx,
                    &sess.id,
                    SessionStatus::ForceClosed,
                    TerminateReason::SecretRotated.as_str(),
                    "标识凭证已轮换，旧会话强制断开",
                    cooldown_sec,
                    ActorType::Admin,
                    admin_name,
                    remote_ip,
                    AuditEventType::SessionForceClosed,
                    now_ms,
                )?;
                for aid in close_out.cancelled_approval_ids {
                    cancelled_all.push((aid, sess.id.clone()));
                }
                closed_ids.push(sess.id);
            }

            let audit = make_inline_audit_record(
                AuditEventType::IdentitySecretRotated,
                ActorType::Admin,
                admin_name,
                Some(identity_id),
                None,
                None,
                remote_ip,
                json!({
                    "secret_version": new_version,
                    "disconnected_sessions": closed_ids.len(),
                }),
                now_ms,
            );
            repo::insert_audit_log(tx, &audit)?;

            let pending_count = repo::count_pending_approvals(tx)?;
            Ok((new_version, closed_ids, cancelled_all, pending_count))
        })?;

        for sid in &closed_sessions {
            self.runtime.terminate_session(
                sid,
                Some(SessionTerminatePush {
                    reason_code: TerminateReason::SecretRotated,
                    message: ErrorCode::IdentitySecretRotated.default_message().to_owned(),
                    allow_reconnect: false,
                }),
            );
            if let Ok(Some(node)) = self
                .db
                .with_conn(|conn| build_map_node_from_db(conn, &self.runtime, sid))
            {
                self.events.publish(ServerEventKind::SessionUpdated {
                    map_node: node,
                    session_status: SessionStatus::ForceClosed,
                    terminate_reason: TerminateReason::SecretRotated.as_str().to_owned(),
                });
            }
        }
        for (aid, sid) in cancelled_approvals {
            self.events.publish(ServerEventKind::ApprovalDecided {
                approval_id: aid,
                status: portgate_protocol::ApprovalStatus::Cancelled,
                session_id: sid,
                pending_approval_count: pending_count,
            });
        }

        Ok(IdentityRotateResult {
            secret_version: new_version,
            disconnected_sessions: closed_sessions.len() as u64,
        })
    }

    /// Deletes an identity after cascading force-close on all active sessions.
    pub fn delete(
        &self,
        identity_id: &str,
        admin_name: &str,
        remote_ip: &str,
        now_ms: i64,
    ) -> DomainResult<u64> {
        let (identity_name, active_session_ids) = self.db.tx(|tx| {
            let identity = repo::get_identity(tx, identity_id)?
                .ok_or_else(|| DomainError::from_code(ErrorCode::IdentityNotFound))?;
            let active_sessions = repo::list_active_sessions_by_identity(tx, identity_id)?;
            let ids: Vec<String> = active_sessions.into_iter().map(|s| s.id).collect();
            repo::delete_identity(tx, identity_id)?;
            Ok((identity.name, ids))
        })?;

        for sid in &active_session_ids {
            self.runtime.terminate_session(
                sid,
                Some(SessionTerminatePush {
                    reason_code: TerminateReason::IdentityDisabled,
                    message: "所属标识已被管理员删除".to_owned(),
                    allow_reconnect: false,
                }),
            );
        }

        self.audit.record(AuditEntry {
            event_type: AuditEventType::IdentityDisabled,
            actor_type: ActorType::Admin,
            actor_name: admin_name.to_owned(),
            identity_id: Some(identity_id.to_owned()),
            session_id: None,
            mapping_id: None,
            remote_ip: remote_ip.to_owned(),
            detail: json!({
                "action": "deleted",
                "name": identity_name,
                "disconnected_sessions": active_session_ids.len(),
            }),
            created_at_ms: Some(now_ms),
        });

        Ok(active_session_ids.len() as u64)
    }
}
