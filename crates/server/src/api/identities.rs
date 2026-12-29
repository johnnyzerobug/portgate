//! Identity management & zero-tamper signed client delivery REST endpoints
//! (`/api/v1/identities/*` & `/api/v1/bootstrap/linux/{token}`, Spec §3.4).

use std::sync::Arc;

use axum::extract::{Extension, Path, State};
use axum::http::header::{HeaderName, HeaderValue, CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_TYPE};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use portgate_protocol::{
    ActorType, ApprovalMode, Arch, AuditEventType, ErrorCode, IdentityStatus, Paginated,
    PaginationQuery, Platform,
};
use serde::Deserialize;
use serde_json::json;

use crate::api::dto::{
    build_identity_detail_dto, DeleteIdentityDto, IdentityDetailDto, IdentityItemDto,
    LinuxBootstrapDto, RotateSecretDto, ToggleIdentityDto,
};
use crate::api::middleware::AdminAuth;
use crate::api::response::{
    compute_request_base_url, extract_real_client_ip, ApiErr, ApiOk, ApiResult, IsTls, PeerAddr,
    TraceId, ValidatedJson, ValidatedQuery, X_TRACE_ID,
};
use crate::db::{now_unix_ms, IdentityFilter, IdentityListItem};
use crate::domain::IdentityUpsertInput;
use crate::gateway::ServerState;
use crate::services::AuditEntry;

static X_PACKAGE_SHA256: HeaderName = HeaderName::from_static("x-package-sha256");

#[derive(Debug, Default, Deserialize)]
pub struct ListIdentitiesQuery {
    pub page: Option<u32>,
    pub page_size: Option<u32>,
    pub keyword: Option<String>,
    pub group_tag: Option<String>,
    pub approval_mode: Option<ApprovalMode>,
    pub status: Option<IdentityStatus>,
}

#[derive(Debug, Deserialize)]
pub struct ToggleIdentityRequest {
    pub status: IdentityStatus,
}

#[derive(Debug, Deserialize)]
pub struct PackageDownloadQuery {
    pub platform: Platform,
    pub arch: Arch,
}

#[derive(Debug, Deserialize)]
pub struct LinuxBootstrapRequest {
    pub arch: Arch,
}

/// `GET /api/v1/identities`
pub async fn list_identities(
    State(state): State<Arc<ServerState>>,
    _auth: AdminAuth,
    TraceId(trace_id): TraceId,
    ValidatedQuery(query): ValidatedQuery<ListIdentitiesQuery>,
) -> ApiResult<Paginated<IdentityListItem>> {
    let filter = IdentityFilter {
        keyword: query.keyword.clone(),
        group_tag: query.group_tag,
        approval_mode: query.approval_mode,
        status: query.status,
    };
    let pagination = PaginationQuery {
        page: query.page,
        page_size: query.page_size,
        keyword: query.keyword,
    };

    let page = state
        .identities
        .list(&filter, &pagination)
        .map_err(|err| ApiErr::from_domain(err, trace_id.clone()))?;
    Ok(ApiOk::new(page, trace_id))
}

/// `POST /api/v1/identities`
pub async fn create_identity(
    State(state): State<Arc<ServerState>>,
    AdminAuth(admin): AdminAuth,
    TraceId(trace_id): TraceId,
    peer: Option<Extension<PeerAddr>>,
    headers: HeaderMap,
    ValidatedJson(input): ValidatedJson<IdentityUpsertInput>,
) -> ApiResult<IdentityItemDto> {
    let remote_ip = extract_real_client_ip(&state, &headers, peer.map(|Extension(p)| p)).to_string();
    let now_ms = now_unix_ms();

    let record = state
        .identities
        .create(input, &admin.username, &remote_ip, now_ms)
        .map_err(|err| ApiErr::from_domain(err, trace_id.clone()))?;

    Ok(ApiOk::new(
        IdentityItemDto {
            identity: record,
            online_session_count: 0,
            active_mapping_count: 0,
        },
        trace_id,
    ))
}

/// `GET /api/v1/identities/{id}`
pub async fn get_identity_detail(
    State(state): State<Arc<ServerState>>,
    _auth: AdminAuth,
    TraceId(trace_id): TraceId,
    Path(identity_id): Path<String>,
) -> ApiResult<IdentityDetailDto> {
    let view = state
        .identities
        .get_detail(&identity_id)
        .map_err(|err| ApiErr::from_domain(err, trace_id.clone()))?;
    let dto = build_identity_detail_dto(&state, view)
        .map_err(|err| ApiErr::from_domain(err, trace_id.clone()))?;
    Ok(ApiOk::new(dto, trace_id))
}

/// `PUT /api/v1/identities/{id}`
pub async fn update_identity(
    State(state): State<Arc<ServerState>>,
    AdminAuth(admin): AdminAuth,
    TraceId(trace_id): TraceId,
    peer: Option<Extension<PeerAddr>>,
    headers: HeaderMap,
    Path(identity_id): Path<String>,
    ValidatedJson(input): ValidatedJson<IdentityUpsertInput>,
) -> ApiResult<IdentityDetailDto> {
    let remote_ip = extract_real_client_ip(&state, &headers, peer.map(|Extension(p)| p)).to_string();
    let now_ms = now_unix_ms();

    let updated = state
        .identities
        .update(&identity_id, input, &admin.username, &remote_ip, now_ms)
        .map_err(|err| ApiErr::from_domain(err, trace_id.clone()))?;

    // Immediately apply updated bandwidth quota to live tunnels for this identity.
    state
        .data_plane
        .update_rate_limiter(&updated.id, updated.bandwidth_limit_kbps);

    let view = state
        .identities
        .get_detail(&identity_id)
        .map_err(|err| ApiErr::from_domain(err, trace_id.clone()))?;
    let dto = build_identity_detail_dto(&state, view)
        .map_err(|err| ApiErr::from_domain(err, trace_id.clone()))?;
    Ok(ApiOk::new(dto, trace_id))
}

/// `DELETE /api/v1/identities/{id}`
pub async fn delete_identity(
    State(state): State<Arc<ServerState>>,
    AdminAuth(admin): AdminAuth,
    TraceId(trace_id): TraceId,
    peer: Option<Extension<PeerAddr>>,
    headers: HeaderMap,
    Path(identity_id): Path<String>,
) -> ApiResult<DeleteIdentityDto> {
    let remote_ip = extract_real_client_ip(&state, &headers, peer.map(|Extension(p)| p)).to_string();
    let now_ms = now_unix_ms();

    let disconnected_sessions = state
        .identities
        .delete(&identity_id, &admin.username, &remote_ip, now_ms)
        .map_err(|err| ApiErr::from_domain(err, trace_id.clone()))?;

    Ok(ApiOk::new(
        DeleteIdentityDto {
            disconnected_sessions,
        },
        trace_id,
    ))
}

/// `POST /api/v1/identities/{id}/toggle`
pub async fn toggle_identity(
    State(state): State<Arc<ServerState>>,
    AdminAuth(admin): AdminAuth,
    TraceId(trace_id): TraceId,
    peer: Option<Extension<PeerAddr>>,
    headers: HeaderMap,
    Path(identity_id): Path<String>,
    ValidatedJson(body): ValidatedJson<ToggleIdentityRequest>,
) -> ApiResult<ToggleIdentityDto> {
    let remote_ip = extract_real_client_ip(&state, &headers, peer.map(|Extension(p)| p)).to_string();
    let now_ms = now_unix_ms();

    let result = state
        .identities
        .toggle(&identity_id, body.status, &admin.username, &remote_ip, now_ms)
        .map_err(|err| ApiErr::from_domain(err, trace_id.clone()))?;

    Ok(ApiOk::new(
        ToggleIdentityDto {
            id: result.identity.id.clone(),
            status: result.identity.status,
            disconnected_sessions: result.disconnected_sessions,
            identity: result.identity,
        },
        trace_id,
    ))
}

/// `POST /api/v1/identities/{id}/rotate-secret`
pub async fn rotate_identity_secret(
    State(state): State<Arc<ServerState>>,
    AdminAuth(admin): AdminAuth,
    TraceId(trace_id): TraceId,
    peer: Option<Extension<PeerAddr>>,
    headers: HeaderMap,
    Path(identity_id): Path<String>,
) -> ApiResult<RotateSecretDto> {
    let remote_ip = extract_real_client_ip(&state, &headers, peer.map(|Extension(p)| p)).to_string();
    let now_ms = now_unix_ms();

    let result = state
        .identities
        .rotate_secret(&identity_id, &admin.username, &remote_ip, now_ms)
        .map_err(|err| ApiErr::from_domain(err, trace_id.clone()))?;

    Ok(ApiOk::new(
        RotateSecretDto {
            id: identity_id,
            secret_version: result.secret_version,
            disconnected_sessions: result.disconnected_sessions,
        },
        trace_id,
    ))
}

/// `GET /api/v1/identities/{id}/package?platform=...&arch=...`
pub async fn download_identity_package(
    State(state): State<Arc<ServerState>>,
    AdminAuth(admin): AdminAuth,
    TraceId(trace_id): TraceId,
    peer: Option<Extension<PeerAddr>>,
    headers: HeaderMap,
    Path(identity_id): Path<String>,
    ValidatedQuery(query): ValidatedQuery<PackageDownloadQuery>,
) -> Result<Response, ApiErr> {
    let remote_ip = extract_real_client_ip(&state, &headers, peer.map(|Extension(p)| p)).to_string();
    let cert_pin = state.bootstrap_cert_sha256();
    let quic_available = state.is_quic_effectively_enabled();
    let state_clone = Arc::clone(&state);
    let id_clone = identity_id.clone();

    let packaged = tokio::task::spawn_blocking(move || {
        state_clone.packages.build_identity_package_with_quic(
            &id_clone,
            query.platform,
            query.arch,
            cert_pin,
            quic_available,
        )
    })
    .await
    .map_err(|_| ApiErr::from_code(ErrorCode::InternalError, trace_id.clone()))?
    .map_err(|err| ApiErr::from_domain(err, trace_id.clone()))?;

    state.audit.record(AuditEntry {
        event_type: AuditEventType::IdentityPackageDownloaded,
        actor_type: ActorType::Admin,
        actor_name: admin.username,
        identity_id: Some(identity_id),
        session_id: None,
        mapping_id: None,
        remote_ip,
        detail: json!({
            "platform": query.platform,
            "arch": query.arch,
            "artifact_version": packaged.artifact_version,
            "package_sha256": packaged.package_sha256,
        }),
        created_at_ms: Some(now_unix_ms()),
    });

    let mut resp = (StatusCode::OK, packaged.zip_bytes).into_response();
    resp.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/zip"));
    resp.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if let Ok(disp) = HeaderValue::from_str(&format!(
        "attachment; filename=\"{}\"",
        packaged.filename
    )) {
        resp.headers_mut().insert(CONTENT_DISPOSITION, disp);
    }
    if let Ok(sha) = HeaderValue::from_str(&packaged.package_sha256) {
        resp.headers_mut().insert(X_PACKAGE_SHA256.clone(), sha);
    }
    if let Ok(tid) = HeaderValue::from_str(&trace_id) {
        resp.headers_mut().insert(X_TRACE_ID.clone(), tid);
    }

    Ok(resp)
}

/// `POST /api/v1/identities/{id}/linux-bootstrap`
pub async fn create_linux_bootstrap(
    State(state): State<Arc<ServerState>>,
    _auth: AdminAuth,
    TraceId(trace_id): TraceId,
    is_tls: Option<Extension<IsTls>>,
    headers: HeaderMap,
    Path(identity_id): Path<String>,
    ValidatedJson(body): ValidatedJson<LinuxBootstrapRequest>,
) -> ApiResult<LinuxBootstrapDto> {
    let base_url = compute_request_base_url(&state, &headers, is_tls.map(|Extension(t)| t));
    let now_ms = now_unix_ms();

    let result = state
        .packages
        .create_linux_bootstrap_token(&identity_id, body.arch, &base_url, now_ms)
        .map_err(|err| ApiErr::from_domain(err, trace_id.clone()))?;

    Ok(ApiOk::new(
        LinuxBootstrapDto {
            command: result.command,
            download_url: result.download_url,
            expires_at_ms: result.expires_at_ms,
        },
        trace_id,
    ))
}

/// `GET /api/v1/bootstrap/linux/{token}` (PUBLIC one-time burn-after-reading bootstrap script).
pub async fn consume_linux_bootstrap(
    State(state): State<Arc<ServerState>>,
    TraceId(trace_id): TraceId,
    peer: Option<Extension<PeerAddr>>,
    headers: HeaderMap,
    Path(token): Path<String>,
) -> Result<Response, ApiErr> {
    let remote_ip = extract_real_client_ip(&state, &headers, peer.map(|Extension(p)| p)).to_string();
    let now_ms = now_unix_ms();
    let cert_pin = state.bootstrap_cert_sha256();
    let quic_available = state.is_quic_effectively_enabled();

    let consumed = state
        .packages
        .consume_linux_bootstrap_token_with_quic(&token, cert_pin, quic_available, now_ms)
        .map_err(|err| ApiErr::from_domain(err, trace_id.clone()))?;

    state.audit.record(AuditEntry {
        event_type: AuditEventType::IdentityPackageDownloaded,
        actor_type: ActorType::Identity,
        actor_name: consumed.identity_name,
        identity_id: Some(consumed.identity_id),
        session_id: None,
        mapping_id: None,
        remote_ip,
        detail: json!({
            "channel": "linux_bootstrap_onetime",
            "arch": consumed.arch,
        }),
        created_at_ms: Some(now_ms),
    });

    let mut resp = (StatusCode::OK, consumed.script).into_response();
    resp.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/x-shellscript; charset=utf-8"),
    );
    resp.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if let Ok(tid) = HeaderValue::from_str(&trace_id) {
        resp.headers_mut().insert(X_TRACE_ID.clone(), tid);
    }
    Ok(resp)
}
