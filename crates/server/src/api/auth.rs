//! Administrator authentication REST endpoints (`/api/v1/auth/*`, Spec §3.2).

use std::sync::Arc;

use axum::extract::{Extension, State};
use axum::http::{HeaderMap, StatusCode};
use portgate_protocol::ErrorCode;
use serde::Deserialize;

use crate::api::dto::AuthSessionDto;
use crate::api::middleware::{
    build_clear_session_cookie_header, build_session_cookie_header, default_cookie_ttl_ms,
    extract_session_cookie, set_cookie_header_name, AdminAuth,
};
use crate::api::response::{
    extract_real_client_ip, extract_user_agent, is_request_secure, ApiErr, ApiOk, ApiResult, IsTls,
    PeerAddr, TraceId, ValidatedJson,
};
use crate::db::now_unix_ms;
use crate::domain::AuthStatusData;
use crate::gateway::ServerState;

#[derive(Debug, Deserialize)]
pub struct SetupRequest {
    pub username: String,
    pub password: String,
}

#[derive(Debug, Deserialize)]
pub struct LoginRequest {
    pub username: String,
    pub password: String,
}

#[derive(Debug, Deserialize)]
pub struct ChangePasswordRequest {
    pub current_password: String,
    pub new_password: String,
}

/// `GET /api/v1/auth/status` (public).
pub async fn auth_status(
    State(state): State<Arc<ServerState>>,
    TraceId(trace_id): TraceId,
    headers: HeaderMap,
) -> ApiResult<AuthStatusData> {
    let raw_token = extract_session_cookie(&headers);
    let now_ms = now_unix_ms();
    let status = state
        .auth
        .status(raw_token.as_deref(), now_ms)
        .map_err(|err| ApiErr::from_domain(err, trace_id.clone()))?;
    Ok(ApiOk::new(status, trace_id))
}

/// `POST /api/v1/auth/setup` (public, only permitted before first admin exists).
pub async fn auth_setup(
    State(state): State<Arc<ServerState>>,
    TraceId(trace_id): TraceId,
    peer: Option<Extension<PeerAddr>>,
    is_tls: Option<Extension<IsTls>>,
    headers: HeaderMap,
    ValidatedJson(body): ValidatedJson<SetupRequest>,
) -> ApiResult<AuthSessionDto> {
    let remote_ip = extract_real_client_ip(&state, &headers, peer.map(|Extension(p)| p)).to_string();
    let user_agent = extract_user_agent(&headers);
    let secure = is_request_secure(&state, &headers, is_tls.map(|Extension(t)| t));
    let now_ms = now_unix_ms();

    let state_clone = Arc::clone(&state);
    let outcome = tokio::task::spawn_blocking(move || {
        state_clone
            .auth
            .setup(&body.username, &body.password, &remote_ip, &user_agent, now_ms)
    })
    .await
    .map_err(|_| ApiErr::from_code(ErrorCode::InternalError, trace_id.clone()))?
    .map_err(|err| ApiErr::from_domain(err, trace_id.clone()))?;

    let cookie_val =
        build_session_cookie_header(&outcome.session_token, secure, default_cookie_ttl_ms());

    Ok(ApiOk::new(
        AuthSessionDto {
            admin: outcome.admin,
            csrf_token: outcome.csrf_token,
        },
        trace_id,
    )
    .with_header(set_cookie_header_name(), cookie_val))
}

/// `POST /api/v1/auth/login` (public, IP rate-limited + per-account lockout).
pub async fn auth_login(
    State(state): State<Arc<ServerState>>,
    TraceId(trace_id): TraceId,
    peer: Option<Extension<PeerAddr>>,
    is_tls: Option<Extension<IsTls>>,
    headers: HeaderMap,
    ValidatedJson(body): ValidatedJson<LoginRequest>,
) -> ApiResult<AuthSessionDto> {
    let client_ip = extract_real_client_ip(&state, &headers, peer.map(|Extension(p)| p));
    if let Err(retry_after) = state.login_limiter.check_and_record(client_ip) {
        return Err(ApiErr::custom(
            StatusCode::TOO_MANY_REQUESTS,
            ErrorCode::RateLimited,
            format!("登录请求过于频繁，请 {retry_after} 秒后重试"),
            trace_id,
        ));
    }

    let remote_ip = client_ip.to_string();
    let user_agent = extract_user_agent(&headers);
    let secure = is_request_secure(&state, &headers, is_tls.map(|Extension(t)| t));
    let now_ms = now_unix_ms();

    let state_clone = Arc::clone(&state);
    let outcome = tokio::task::spawn_blocking(move || {
        state_clone
            .auth
            .login(&body.username, &body.password, &remote_ip, &user_agent, now_ms)
    })
    .await
    .map_err(|_| ApiErr::from_code(ErrorCode::InternalError, trace_id.clone()))?
    .map_err(|err| ApiErr::from_domain(err, trace_id.clone()))?;

    let cookie_val =
        build_session_cookie_header(&outcome.session_token, secure, default_cookie_ttl_ms());

    Ok(ApiOk::new(
        AuthSessionDto {
            admin: outcome.admin,
            csrf_token: outcome.csrf_token,
        },
        trace_id,
    )
    .with_header(set_cookie_header_name(), cookie_val))
}

/// `POST /api/v1/auth/logout` (requires auth + CSRF).
pub async fn auth_logout(
    State(state): State<Arc<ServerState>>,
    AdminAuth(admin): AdminAuth,
    TraceId(trace_id): TraceId,
    is_tls: Option<Extension<IsTls>>,
    headers: HeaderMap,
) -> ApiResult<Option<()>> {
    let secure = is_request_secure(&state, &headers, is_tls.map(|Extension(t)| t));
    let now_ms = now_unix_ms();
    state
        .auth
        .logout(&admin.session_id, now_ms)
        .map_err(|err| ApiErr::from_domain(err, trace_id.clone()))?;

    let clear_cookie = build_clear_session_cookie_header(secure);
    Ok(ApiOk::new(None, trace_id).with_header(set_cookie_header_name(), clear_cookie))
}

/// `PUT /api/v1/auth/password` (requires auth + CSRF; revokes other admin sessions).
pub async fn auth_change_password(
    State(state): State<Arc<ServerState>>,
    AdminAuth(admin): AdminAuth,
    TraceId(trace_id): TraceId,
    peer: Option<Extension<PeerAddr>>,
    headers: HeaderMap,
    ValidatedJson(body): ValidatedJson<ChangePasswordRequest>,
) -> ApiResult<Option<()>> {
    let remote_ip = extract_real_client_ip(&state, &headers, peer.map(|Extension(p)| p)).to_string();
    let now_ms = now_unix_ms();

    let state_clone = Arc::clone(&state);
    tokio::task::spawn_blocking(move || {
        state_clone.auth.change_password(
            &admin.admin_id,
            &admin.session_id,
            &body.current_password,
            &body.new_password,
            &remote_ip,
            now_ms,
        )
    })
    .await
    .map_err(|_| ApiErr::from_code(ErrorCode::InternalError, trace_id.clone()))?
    .map_err(|err| ApiErr::from_domain(err, trace_id.clone()))?;

    Ok(ApiOk::new(None, trace_id))
}
