//! HTTP API response DTO adapters strictly aligning Wave 1B domain records with
//! `docs/api-and-protocol.md` §3 and `web/src/types/api.ts` + `ApprovalDiffView.tsx`.

use portgate_protocol::{
    Arch, GeoSource, GeoipCityStatus, IdentityStatus, MappingStatus, Platform, SessionStatus,
    StateSnapshot,
};
use serde::Serialize;
use serde_json::{json, Value};

use crate::db::{
    repo, AccessRuleRecord, AdminSummary, ApprovalListItem, ApprovalRecord, ClientArtifactRecord,
    IdentityRecord, SessionListItem, SessionRecord, SocketMappingRecord, SystemSettingsRecord,
};
use crate::domain::{DomainResult, IdentityDetailView, SessionDetailView};
use crate::gateway::ServerState;
use crate::services::GeoipUploadResult;

/// Auth response payload for `POST /api/v1/auth/setup` and `POST /api/v1/auth/login`.
#[derive(Debug, Clone, Serialize)]
pub struct AuthSessionDto {
    pub admin: AdminSummary,
    pub csrf_token: String,
}

/// Sanitized client artifact DTO (omits internal server filesystem `file_path`).
#[derive(Debug, Clone, Serialize)]
pub struct ClientArtifactDto {
    pub id: String,
    pub platform: Platform,
    pub arch: Arch,
    pub version: String,
    pub file_size: u64,
    pub sha256: String,
    pub is_active: bool,
    pub uploaded_at_ms: i64,
}

impl From<ClientArtifactRecord> for ClientArtifactDto {
    fn from(r: ClientArtifactRecord) -> Self {
        Self {
            id: r.id,
            platform: r.platform,
            arch: r.arch,
            version: r.version,
            file_size: r.file_size,
            sha256: r.sha256,
            is_active: r.is_active,
            uploaded_at_ms: r.uploaded_at_ms,
        }
    }
}

/// Identity creation DTO matching frontend `IdentityItem`.
#[derive(Debug, Clone, Serialize)]
pub struct IdentityItemDto {
    #[serde(flatten)]
    pub identity: IdentityRecord,
    pub online_session_count: u64,
    pub active_mapping_count: u64,
}

/// Per-session summary nested inside `IdentityDetailDto` (`web/src/types/api.ts: IdentitySessionSummary`).
#[derive(Debug, Clone, Serialize)]
pub struct IdentitySessionSummaryDto {
    pub id: String,
    pub instance_id: String,
    pub session_remark: String,
    pub hostname: String,
    pub platform: Platform,
    pub arch: Arch,
    pub client_version: String,
    pub remote_ip: String,
    pub geo_source: GeoSource,
    pub geo_country: String,
    pub geo_city: String,
    pub status: SessionStatus,
    pub expires_at_ms: Option<i64>,
    pub rtt_ms: u64,
    pub active_mappings: u64,
    pub active_conns: u64,
    pub created_at_ms: i64,
}

/// Identity detail DTO matching frontend `IdentityDetail` (`GET / PUT /api/v1/identities/:id`).
#[derive(Debug, Clone, Serialize)]
pub struct IdentityDetailDto {
    #[serde(flatten)]
    pub identity: IdentityRecord,
    pub online_session_count: u64,
    pub active_mapping_count: u64,
    pub active_sessions: Vec<IdentitySessionSummaryDto>,
    pub available_artifacts: Vec<ClientArtifactDto>,
}

/// Enriches a Wave 1B [`IdentityDetailView`] with live session/mapping counts and sanitized artifacts.
pub fn build_identity_detail_dto(
    state: &ServerState,
    view: IdentityDetailView,
) -> DomainResult<IdentityDetailDto> {
    let mut active_sessions = Vec::with_capacity(view.active_sessions.len());
    let mut total_active_mappings = 0u64;

    state.db.with_conn(|conn| {
        for sess in &view.active_sessions {
            let mappings = repo::list_active_mappings_by_session(conn, &sess.id)?;
            let mut active_mappings = 0u64;
            let mut active_conns = 0u64;
            for m in &mappings {
                if m.status == MappingStatus::Listening {
                    active_mappings += 1;
                }
                let live_conns = state
                    .runtime
                    .mapping_live_counters(&sess.id, &m.id)
                    .map(|(c, _, _)| c)
                    .unwrap_or(m.active_conns);
                active_conns = active_conns.saturating_add(live_conns);
            }
            let rtt_ms = state
                .runtime
                .get_session(&sess.id)
                .map(|h| h.rtt_ms().max(sess.rtt_ms))
                .unwrap_or(sess.rtt_ms);

            total_active_mappings = total_active_mappings.saturating_add(active_mappings);
            active_sessions.push(IdentitySessionSummaryDto {
                id: sess.id.clone(),
                instance_id: sess.instance_id.clone(),
                session_remark: sess.session_remark.clone(),
                hostname: sess.hostname.clone(),
                platform: sess.platform,
                arch: sess.arch,
                client_version: sess.client_version.clone(),
                remote_ip: sess.remote_ip.clone(),
                geo_source: sess.geo_source,
                geo_country: sess.geo_country.clone(),
                geo_city: sess.geo_city.clone(),
                status: sess.status,
                expires_at_ms: sess.expires_at_ms,
                rtt_ms,
                active_mappings,
                active_conns,
                created_at_ms: sess.created_at_ms,
            });
        }
        Ok(())
    })?;

    let online_session_count = active_sessions.len() as u64;
    let available_artifacts = view
        .available_artifacts
        .into_iter()
        .map(ClientArtifactDto::from)
        .collect();

    Ok(IdentityDetailDto {
        identity: view.identity,
        online_session_count,
        active_mapping_count: total_active_mappings,
        active_sessions,
        available_artifacts,
    })
}

/// Response DTO for `POST /api/v1/identities/:id/toggle`.
#[derive(Debug, Clone, Serialize)]
pub struct ToggleIdentityDto {
    pub id: String,
    pub status: IdentityStatus,
    pub disconnected_sessions: u64,
    pub identity: IdentityRecord,
}

/// Response DTO for `POST /api/v1/identities/:id/rotate-secret`.
#[derive(Debug, Clone, Serialize)]
pub struct RotateSecretDto {
    pub id: String,
    pub secret_version: u32,
    pub disconnected_sessions: u64,
}

/// Response DTO for `DELETE /api/v1/identities/:id`.
#[derive(Debug, Clone, Serialize)]
pub struct DeleteIdentityDto {
    pub disconnected_sessions: u64,
}

/// Response DTO for `POST /api/v1/identities/:id/linux-bootstrap`.
#[derive(Debug, Clone, Serialize)]
pub struct LinuxBootstrapDto {
    pub command: String,
    pub download_url: String,
    pub expires_at_ms: i64,
}

/// Session list item DTO aligning Wave 1B `SessionListItem` with frontend `SessionItem`
/// (provides `active_mappings` expected by Web UI alongside live runtime counters).
#[derive(Debug, Clone, Serialize)]
pub struct SessionListItemDto {
    #[serde(flatten)]
    pub session: SessionRecord,
    pub identity_name: String,
    pub active_mappings: u64,
    pub active_mapping_count: u64,
    pub active_conns: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
}

impl SessionListItemDto {
    pub fn from_record(state: &ServerState, mut item: SessionListItem) -> Self {
        if let Some(handle) = state.runtime.get_session(&item.session.id) {
            item.session.rtt_ms = handle.rtt_ms().max(item.session.rtt_ms);
            let mut live_conns = 0u64;
            let mut live_in = 0u64;
            let mut live_out = 0u64;
            for entry in handle.mappings.iter() {
                let (c, bin, bout) = entry.value().snapshot_counters();
                live_conns = live_conns.saturating_add(c);
                live_in = live_in.saturating_add(bin);
                live_out = live_out.saturating_add(bout);
            }
            item.active_conns = live_conns;
            item.bytes_in = item.bytes_in.max(live_in);
            item.bytes_out = item.bytes_out.max(live_out);
        }

        Self {
            session: item.session,
            identity_name: item.identity_name,
            active_mappings: item.active_mapping_count,
            active_mapping_count: item.active_mapping_count,
            active_conns: item.active_conns,
            bytes_in: item.bytes_in,
            bytes_out: item.bytes_out,
        }
    }
}

/// Session detail DTO aligning Wave 1B `SessionDetailView` with frontend `SessionDetail`.
#[derive(Debug, Clone, Serialize)]
pub struct SessionDetailDto {
    #[serde(flatten)]
    pub session: SessionRecord,
    pub identity_name: String,
    pub public_host: String,
    pub active_mappings: u64,
    pub active_conns: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub mappings: Vec<SocketMappingRecord>,
    pub access_rules: Vec<AccessRuleRecord>,
    pub approvals: Vec<ApprovalListItem>,
}

pub fn build_session_detail_dto(
    state: &ServerState,
    mut view: SessionDetailView,
) -> SessionDetailDto {
    if let Some(handle) = state.runtime.get_session(&view.session.id) {
        view.session.rtt_ms = handle.rtt_ms().max(view.session.rtt_ms);
    }

    let public_host = state
        .orchestrator
        .get_system_settings()
        .map(|s| s.public_host)
        .unwrap_or_default();

    let active_mappings = view
        .mappings
        .iter()
        .filter(|m| m.status == MappingStatus::Listening)
        .count() as u64;
    let active_conns: u64 = view.mappings.iter().map(|m| m.active_conns).sum();
    let bytes_in: u64 = view.mappings.iter().map(|m| m.bytes_in).sum();
    let bytes_out: u64 = view.mappings.iter().map(|m| m.bytes_out).sum();

    let approvals = view
        .approvals
        .into_iter()
        .map(|a| approval_record_to_list_item(&view.session, &view.identity_name, a))
        .collect();

    SessionDetailDto {
        session: view.session,
        identity_name: view.identity_name,
        public_host,
        active_mappings,
        active_conns,
        bytes_in,
        bytes_out,
        mappings: view.mappings,
        access_rules: view.access_rules,
        approvals,
    }
}

/// Response DTO for `POST /api/v1/approvals/:id/approve`:
/// exposes flattened `ApprovalRequestItem` fields (for frontend), plus `approval` and `snapshot` (for Spec §3.5).
#[derive(Debug, Clone, Serialize)]
pub struct ApproveApprovalDto {
    #[serde(flatten)]
    pub item: ApprovalListItem,
    pub approval: ApprovalRecord,
    pub snapshot: StateSnapshot,
}

/// Builds a UI-enriched [`ApprovalListItem`] for a single [`ApprovalRecord`].
pub fn build_approval_list_item(
    state: &ServerState,
    approval: ApprovalRecord,
) -> ApprovalListItem {
    let meta = state.db.with_conn(|conn| {
        let identity_name = repo::get_identity(conn, &approval.identity_id)?
            .map(|i| i.name)
            .unwrap_or_default();
        let session = repo::get_session(conn, &approval.session_id)?;
        Ok((identity_name, session))
    });

    match meta {
        Ok((identity_name, Some(sess))) => {
            approval_record_to_list_item(&sess, &identity_name, approval)
        }
        Ok((identity_name, None)) => {
            let payload = enrich_approval_payload_json(
                &approval.payload_json,
                approval.requested_duration_sec,
            );
            ApprovalListItem {
                approval,
                identity_name,
                session_remark: String::new(),
                hostname: String::new(),
                remote_ip: String::new(),
                geo_source: GeoSource::Unknown,
                geo_country_code: String::new(),
                geo_country: String::new(),
                geo_city: String::new(),
                payload,
            }
        }
        Err(_) => {
            let payload = enrich_approval_payload_json(
                &approval.payload_json,
                approval.requested_duration_sec,
            );
            ApprovalListItem {
                approval,
                identity_name: String::new(),
                session_remark: String::new(),
                hostname: String::new(),
                remote_ip: String::new(),
                geo_source: GeoSource::Unknown,
                geo_country_code: String::new(),
                geo_country: String::new(),
                geo_city: String::new(),
                payload,
            }
        }
    }
}

fn approval_record_to_list_item(
    sess: &SessionRecord,
    identity_name: &str,
    approval: ApprovalRecord,
) -> ApprovalListItem {
    let payload = enrich_approval_payload_json(
        &approval.payload_json,
        approval.requested_duration_sec,
    );
    ApprovalListItem {
        approval,
        identity_name: identity_name.to_owned(),
        session_remark: sess.session_remark.clone(),
        hostname: sess.hostname.clone(),
        remote_ip: sess.remote_ip.clone(),
        geo_source: sess.geo_source,
        geo_country_code: sess.geo_country_code.clone(),
        geo_country: sess.geo_country.clone(),
        geo_city: sess.geo_city.clone(),
        payload,
    }
}

/// Enriches `ApprovalListItem.payload` in place so frontend `ApprovalDiffView.tsx` can render
/// `modified` diffs synthesized from Wave 1B's `target_changed` and `reproto` proposals while
/// preserving all original Wave 1B fields verbatim.
pub fn enrich_approval_list_item(mut item: ApprovalListItem) -> ApprovalListItem {
    item.payload = enrich_approval_payload_value(item.payload, item.approval.requested_duration_sec);
    item
}

fn enrich_approval_payload_json(raw: &str, requested_duration_sec: Option<u64>) -> Value {
    let parsed = serde_json::from_str::<Value>(raw)
        .unwrap_or_else(|_| Value::Object(serde_json::Map::new()));
    enrich_approval_payload_value(parsed, requested_duration_sec)
}

fn enrich_approval_payload_value(mut payload: Value, requested_duration_sec: Option<u64>) -> Value {
    let Some(obj) = payload.as_object_mut() else {
        return payload;
    };

    let kind = obj
        .get("kind")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_owned();

    if kind == "mapping_delta" && !obj.contains_key("modified") {
        let mut modified: Vec<Value> = Vec::new();

        if let Some(arr) = obj.get("target_changed").and_then(|v| v.as_array()) {
            for entry in arr {
                modified.push(json!({
                    "local_rule_id": entry.get("local_rule_id").cloned().unwrap_or(Value::Null),
                    "before": {
                        "local_rule_id": entry.get("local_rule_id").cloned().unwrap_or(Value::Null),
                        "protocol": entry.get("protocol").cloned().unwrap_or(Value::Null),
                        "target_ip": entry.get("old_target_ip").cloned().unwrap_or(Value::Null),
                        "target_port": entry.get("old_target_port").cloned().unwrap_or(Value::Null),
                        "public_port": entry.get("public_port").cloned().unwrap_or(Value::Null),
                    },
                    "after": {
                        "local_rule_id": entry.get("local_rule_id").cloned().unwrap_or(Value::Null),
                        "protocol": entry.get("protocol").cloned().unwrap_or(Value::Null),
                        "target_ip": entry.get("new_target_ip").cloned().unwrap_or(Value::Null),
                        "target_port": entry.get("new_target_port").cloned().unwrap_or(Value::Null),
                        "remark": entry.get("new_remark").cloned().unwrap_or(Value::Null),
                        "public_port": entry.get("public_port").cloned().unwrap_or(Value::Null),
                    }
                }));
            }
        }

        if let Some(arr) = obj.get("reproto").and_then(|v| v.as_array()) {
            for entry in arr {
                modified.push(json!({
                    "local_rule_id": entry.get("local_rule_id").cloned().unwrap_or(Value::Null),
                    "before": {
                        "local_rule_id": entry.get("local_rule_id").cloned().unwrap_or(Value::Null),
                        "protocol": entry.get("old_protocol").cloned().unwrap_or(Value::Null),
                        "target_ip": entry.get("new_target_ip").cloned().unwrap_or(Value::Null),
                        "target_port": entry.get("new_target_port").cloned().unwrap_or(Value::Null),
                        "public_port": entry.get("old_public_port").cloned().unwrap_or(Value::Null),
                    },
                    "after": {
                        "local_rule_id": entry.get("local_rule_id").cloned().unwrap_or(Value::Null),
                        "protocol": entry.get("new_protocol").cloned().unwrap_or(Value::Null),
                        "target_ip": entry.get("new_target_ip").cloned().unwrap_or(Value::Null),
                        "target_port": entry.get("new_target_port").cloned().unwrap_or(Value::Null),
                        "remark": entry.get("new_remark").cloned().unwrap_or(Value::Null),
                    }
                }));
            }
        }

        obj.insert("modified".to_owned(), Value::Array(modified));
    }

    if kind == "session_renew" && !obj.contains_key("extend_duration_sec") {
        if let Some(sec) = requested_duration_sec {
            obj.insert("extend_duration_sec".to_owned(), json!(sec));
        }
    }

    payload
}

/// Response DTO for `POST /api/v1/sessions/:id/disconnect`.
#[derive(Debug, Clone, Serialize)]
pub struct DisconnectSessionDto {
    pub released_ports_count: u32,
}

/// Response DTO for `POST /api/v1/sessions/:id/adjust-ttl`.
#[derive(Debug, Clone, Serialize)]
pub struct AdjustTtlDto {
    pub expires_at_ms: i64,
}

/// Sanitized system settings DTO (`GET / PUT /api/v1/system/settings`, omits `geoip_city_path`).
#[derive(Debug, Clone, Serialize)]
pub struct SystemSettingsDto {
    pub public_host: String,
    pub trusted_proxy_headers: Vec<String>,
    pub enable_quic: bool,
    pub geoip_city_status: GeoipCityStatus,
    pub geoip_updated_at_ms: Option<i64>,
}

impl From<SystemSettingsRecord> for SystemSettingsDto {
    fn from(s: SystemSettingsRecord) -> Self {
        Self {
            public_host: s.public_host,
            trusted_proxy_headers: s.trusted_proxy_headers,
            enable_quic: s.enable_quic,
            geoip_city_status: s.geoip_city_status,
            geoip_updated_at_ms: s.geoip_updated_at_ms,
        }
    }
}

/// Response DTO for `POST /api/v1/system/geoip/upload` matching both Spec §3.8 and `web/src/types/api.ts`.
#[derive(Debug, Clone, Serialize)]
pub struct GeoipUploadDto {
    pub geoip_city_status: GeoipCityStatus,
    pub geoip_updated_at_ms: i64,
    pub database_type: String,
    pub node_count: u32,
    pub build_epoch: u64,
    pub file_size: u64,
}

impl From<GeoipUploadResult> for GeoipUploadDto {
    fn from(r: GeoipUploadResult) -> Self {
        Self {
            geoip_city_status: r.status,
            geoip_updated_at_ms: r.updated_at_ms,
            database_type: r.database_type,
            node_count: r.node_count,
            build_epoch: r.build_epoch,
            file_size: r.file_size,
        }
    }
}
