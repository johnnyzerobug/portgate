//! Active session & per-mapping control REST endpoints
//! (`/api/v1/sessions/*` & `/api/v1/mappings/*`, Spec §3.6).

use std::sync::Arc;

use axum::extract::{Extension, Path, State};
use axum::http::HeaderMap;
use portgate_protocol::{AdjustTtlMode, ErrorCode, Paginated, PaginationQuery, Platform, SessionStatus};
use serde::Deserialize;

use crate::api::dto::{
    build_session_detail_dto, AdjustTtlDto, DisconnectSessionDto, SessionDetailDto,
    SessionListItemDto,
};
use crate::api::middleware::AdminAuth;
use crate::api::response::{
    extract_real_client_ip, ApiErr, ApiOk, ApiResult, OptionalJson, PeerAddr, TraceId,
    ValidatedJson, ValidatedQuery,
};
use crate::db::{now_unix_ms, SessionFilter, SocketMappingRecord};
use crate::gateway::ServerState;

#[derive(Debug, Default, Deserialize)]
pub struct ListSessionsQuery {
    pub page: Option<u32>,
    pub page_size: Option<u32>,
    pub identity_id: Option<String>,
    pub status: Option<SessionStatus>,
    pub platform: Option<Platform>,
    pub keyword: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub struct DisconnectSessionRequest {
    pub reason: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct AdjustTtlRequest {
    pub mode: AdjustTtlMode,
    pub value: i64,
    pub note: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct ToggleMappingRequest {
    pub paused: bool,
}

/// `GET /api/v1/sessions`
pub async fn list_sessions(
    State(state): State<Arc<ServerState>>,
    _auth: AdminAuth,
    TraceId(trace_id): TraceId,
    ValidatedQuery(query): ValidatedQuery<ListSessionsQuery>,
) -> ApiResult<Paginated<SessionListItemDto>> {
    let filter = SessionFilter {
        identity_id: query.identity_id,
        status: query.status,
        platform: query.platform,
        keyword: query.keyword.clone(),
    };
    let pagination = PaginationQuery {
        page: query.page,
        page_size: query.page_size,
        keyword: query.keyword,
    };

    let page = state
        .orchestrator
        .list_sessions(&filter, &pagination)
        .map_err(|err| ApiErr::from_domain(err, trace_id.clone()))?;

    let items = page
        .items
        .into_iter()
        .map(|item| SessionListItemDto::from_record(&state, item))
        .collect();

    Ok(ApiOk::new(
        Paginated::new(items, page.total, page.page, page.page_size),
        trace_id,
    ))
}

/// `GET /api/v1/sessions/{id}`
pub async fn get_session_detail(
    State(state): State<Arc<ServerState>>,
    _auth: AdminAuth,
    TraceId(trace_id): TraceId,
    Path(session_id): Path<String>,
) -> ApiResult<SessionDetailDto> {
    let view = state
        .orchestrator
        .get_session_detail(&session_id)
        .map_err(|err| ApiErr::from_domain(err, trace_id.clone()))?;
    let dto = build_session_detail_dto(&state, view);
    Ok(ApiOk::new(dto, trace_id))
}

/// `POST /api/v1/sessions/{id}/disconnect`
pub async fn disconnect_session(
    State(state): State<Arc<ServerState>>,
    AdminAuth(admin): AdminAuth,
    TraceId(trace_id): TraceId,
    peer: Option<Extension<PeerAddr>>,
    headers: HeaderMap,
    Path(session_id): Path<String>,
    OptionalJson(body): OptionalJson<DisconnectSessionRequest>,
) -> ApiResult<DisconnectSessionDto> {
    let remote_ip = extract_real_client_ip(&state, &headers, peer.map(|Extension(p)| p)).to_string();
    let now_ms = now_unix_ms();

    let released_ports_count = state
        .orchestrator
        .disconnect_session(
            &session_id,
            body.reason.as_deref(),
            &admin.username,
            &remote_ip,
            now_ms,
        )
        .map_err(|err| ApiErr::from_domain(err, trace_id.clone()))?;

    Ok(ApiOk::new(
        DisconnectSessionDto {
            released_ports_count,
        },
        trace_id,
    ))
}

/// `POST /api/v1/sessions/{id}/adjust-ttl`
pub async fn adjust_session_ttl(
    State(state): State<Arc<ServerState>>,
    AdminAuth(admin): AdminAuth,
    TraceId(trace_id): TraceId,
    peer: Option<Extension<PeerAddr>>,
    headers: HeaderMap,
    Path(session_id): Path<String>,
    ValidatedJson(body): ValidatedJson<AdjustTtlRequest>,
) -> ApiResult<AdjustTtlDto> {
    let remote_ip = extract_real_client_ip(&state, &headers, peer.map(|Extension(p)| p)).to_string();
    let now_ms = now_unix_ms();

    let expires_at_ms = state
        .orchestrator
        .adjust_session_ttl(
            &session_id,
            body.mode,
            body.value,
            body.note.as_deref(),
            &admin.username,
            &remote_ip,
            now_ms,
        )
        .map_err(|err| ApiErr::from_domain(err, trace_id.clone()))?;

    Ok(ApiOk::new(AdjustTtlDto { expires_at_ms }, trace_id))
}

/// `POST /api/v1/mappings/{id}/toggle`
pub async fn toggle_mapping(
    State(state): State<Arc<ServerState>>,
    AdminAuth(admin): AdminAuth,
    TraceId(trace_id): TraceId,
    peer: Option<Extension<PeerAddr>>,
    headers: HeaderMap,
    Path(mapping_id): Path<String>,
    ValidatedJson(body): ValidatedJson<ToggleMappingRequest>,
) -> ApiResult<SocketMappingRecord> {
    let remote_ip = extract_real_client_ip(&state, &headers, peer.map(|Extension(p)| p)).to_string();
    let now_ms = now_unix_ms();

    let state_clone = Arc::clone(&state);
    let mid = mapping_id.clone();
    let username = admin.username.clone();
    let updated = tokio::task::spawn_blocking(move || {
        state_clone
            .orchestrator
            .toggle_mapping(&mid, body.paused, &username, &remote_ip, now_ms)
    })
    .await
    .map_err(|_| ApiErr::from_code(ErrorCode::InternalError, trace_id.clone()))?
    .map_err(|err| ApiErr::from_domain(err, trace_id.clone()))?;

    Ok(ApiOk::new(updated, trace_id))
}

/// `DELETE /api/v1/mappings/{id}`
pub async fn delete_mapping(
    State(state): State<Arc<ServerState>>,
    AdminAuth(admin): AdminAuth,
    TraceId(trace_id): TraceId,
    peer: Option<Extension<PeerAddr>>,
    headers: HeaderMap,
    Path(mapping_id): Path<String>,
) -> ApiResult<Option<()>> {
    let remote_ip = extract_real_client_ip(&state, &headers, peer.map(|Extension(p)| p)).to_string();
    let now_ms = now_unix_ms();

    state
        .orchestrator
        .delete_mapping(&mapping_id, &admin.username, &remote_ip, now_ms)
        .map_err(|err| ApiErr::from_domain(err, trace_id.clone()))?;

    Ok(ApiOk::new(None, trace_id))
}
