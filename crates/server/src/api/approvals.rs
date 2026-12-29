//! Approval workflow REST endpoints (`/api/v1/approvals/*`, Spec §3.5).

use std::sync::Arc;

use axum::extract::{Extension, Path, State};
use axum::http::HeaderMap;
use portgate_protocol::{ApprovalStatus, ApprovalType, ErrorCode, Paginated, PaginationQuery};
use serde::Deserialize;

use crate::api::dto::{
    build_approval_list_item, enrich_approval_list_item, ApproveApprovalDto,
};
use crate::api::middleware::AdminAuth;
use crate::api::response::{
    extract_real_client_ip, ApiErr, ApiOk, ApiResult, OptionalJson, PeerAddr, TraceId,
    ValidatedQuery,
};
use crate::db::{now_unix_ms, ApprovalFilter, ApprovalListItem};
use crate::gateway::ServerState;

#[derive(Debug, Default, Deserialize)]
pub struct ListApprovalsQuery {
    pub page: Option<u32>,
    pub page_size: Option<u32>,
    pub status: Option<ApprovalStatus>,
    pub request_type: Option<ApprovalType>,
    pub identity_id: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub struct ApproveRequest {
    pub granted_duration_sec: Option<u64>,
    pub decision_note: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub struct RejectRequest {
    pub decision_note: Option<String>,
}

/// `GET /api/v1/approvals`
pub async fn list_approvals(
    State(state): State<Arc<ServerState>>,
    _auth: AdminAuth,
    TraceId(trace_id): TraceId,
    ValidatedQuery(query): ValidatedQuery<ListApprovalsQuery>,
) -> ApiResult<Paginated<ApprovalListItem>> {
    let filter = ApprovalFilter {
        status: query.status,
        request_type: query.request_type,
        identity_id: query.identity_id,
    };
    let pagination = PaginationQuery {
        page: query.page,
        page_size: query.page_size,
        keyword: None,
    };

    let mut page = state
        .orchestrator
        .list_approvals(&filter, &pagination)
        .map_err(|err| ApiErr::from_domain(err, trace_id.clone()))?;
    page.items = page
        .items
        .into_iter()
        .map(enrich_approval_list_item)
        .collect();

    Ok(ApiOk::new(page, trace_id))
}

/// `POST /api/v1/approvals/{id}/approve`
pub async fn approve_request(
    State(state): State<Arc<ServerState>>,
    AdminAuth(admin): AdminAuth,
    TraceId(trace_id): TraceId,
    peer: Option<Extension<PeerAddr>>,
    headers: HeaderMap,
    Path(approval_id): Path<String>,
    OptionalJson(body): OptionalJson<ApproveRequest>,
) -> ApiResult<ApproveApprovalDto> {
    let remote_ip = extract_real_client_ip(&state, &headers, peer.map(|Extension(p)| p)).to_string();
    let now_ms = now_unix_ms();

    let state_clone = Arc::clone(&state);
    let id_clone = approval_id.clone();
    let username = admin.username.clone();
    let outcome = tokio::task::spawn_blocking(move || {
        state_clone.orchestrator.approve_request(
            &id_clone,
            body.granted_duration_sec,
            body.decision_note.as_deref(),
            &username,
            &remote_ip,
            now_ms,
        )
    })
    .await
    .map_err(|_| ApiErr::from_code(ErrorCode::InternalError, trace_id.clone()))?
    .map_err(|err| ApiErr::from_domain(err, trace_id.clone()))?;

    let item = build_approval_list_item(&state, outcome.approval.clone());
    Ok(ApiOk::new(
        ApproveApprovalDto {
            item,
            approval: outcome.approval,
            snapshot: outcome.snapshot,
        },
        trace_id,
    ))
}

/// `POST /api/v1/approvals/{id}/reject`
pub async fn reject_request(
    State(state): State<Arc<ServerState>>,
    AdminAuth(admin): AdminAuth,
    TraceId(trace_id): TraceId,
    peer: Option<Extension<PeerAddr>>,
    headers: HeaderMap,
    Path(approval_id): Path<String>,
    OptionalJson(body): OptionalJson<RejectRequest>,
) -> ApiResult<ApprovalListItem> {
    let remote_ip = extract_real_client_ip(&state, &headers, peer.map(|Extension(p)| p)).to_string();
    let now_ms = now_unix_ms();

    let state_clone = Arc::clone(&state);
    let id_clone = approval_id.clone();
    let username = admin.username.clone();
    let record = tokio::task::spawn_blocking(move || {
        state_clone.orchestrator.reject_request(
            &id_clone,
            body.decision_note.as_deref(),
            &username,
            &remote_ip,
            now_ms,
        )
    })
    .await
    .map_err(|_| ApiErr::from_code(ErrorCode::InternalError, trace_id.clone()))?
    .map_err(|err| ApiErr::from_domain(err, trace_id.clone()))?;

    let item = build_approval_list_item(&state, record);
    Ok(ApiOk::new(item, trace_id))
}
