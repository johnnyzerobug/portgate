//! Unified HTTP REST response envelopes, error mapping (`DomainError` -> `ApiErrorBody`),
//! typed JSON/Query extractors returning canonical JSON errors, and real client IP extraction.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use axum::body::Bytes;
use axum::extract::rejection::QueryRejection;
use axum::extract::{FromRequest, FromRequestParts, Query, Request};
use axum::http::header::{HeaderName, HeaderValue};
use axum::http::request::Parts;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use portgate_protocol::{ApiErrorBody, ApiResponse, ErrorCode};
use serde::de::DeserializeOwned;
use serde::Serialize;
use uuid::Uuid;

use crate::domain::DomainError;
use crate::gateway::ServerState;
use crate::services::extract_client_ip;

/// Header name carrying the per-request troubleshooting trace ID.
pub static X_TRACE_ID: HeaderName = HeaderName::from_static("x-trace-id");

/// Request extension injected by `gateway/ingress.rs` with the real TCP peer socket address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerAddr(pub SocketAddr);

/// Request extension injected by `gateway/ingress.rs` indicating whether the connection used TLS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IsTls(pub bool);

/// Per-request trace identifier (reused across success and error responses).
#[derive(Debug, Clone)]
pub struct TraceId(pub String);

impl TraceId {
    pub fn generate() -> Self {
        Self(Uuid::new_v4().to_string())
    }
}

impl<S> FromRequestParts<S> for TraceId
where
    S: Send + Sync,
{
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        if let Some(existing) = parts.extensions.get::<TraceId>() {
            return Ok(existing.clone());
        }
        let id = TraceId::generate();
        parts.extensions.insert(id.clone());
        Ok(id)
    }
}

/// Standard HTTP REST success envelope (`{ "data": ..., "trace_id": "..." }`).
#[derive(Debug)]
pub struct ApiOk<T> {
    pub status: StatusCode,
    pub data: T,
    pub trace_id: String,
    pub headers: HeaderMap,
}

impl<T: Serialize> ApiOk<T> {
    pub fn new(data: T, trace_id: impl Into<String>) -> Self {
        Self {
            status: StatusCode::OK,
            data,
            trace_id: trace_id.into(),
            headers: HeaderMap::new(),
        }
    }

    pub fn with_header(mut self, name: HeaderName, value: HeaderValue) -> Self {
        self.headers.append(name, value);
        self
    }
}

impl<T: Serialize> IntoResponse for ApiOk<T> {
    fn into_response(self) -> Response {
        let mut resp = (
            self.status,
            Json(ApiResponse::new(self.data, self.trace_id.clone())),
        )
            .into_response();
        if let Ok(val) = HeaderValue::from_str(&self.trace_id) {
            resp.headers_mut().insert(X_TRACE_ID.clone(), val);
        }
        for (name, value) in self.headers.iter() {
            resp.headers_mut().append(name, value.clone());
        }
        resp
    }
}

/// Unified HTTP REST error response mapping [`DomainError`] or raw [`ErrorCode`] into
/// `{ "code": ..., "message": ..., "trace_id": ..., "details": ... }`.
#[derive(Debug)]
pub struct ApiErr {
    pub status: StatusCode,
    pub body: ApiErrorBody,
}

impl ApiErr {
    pub fn from_domain(err: DomainError, trace_id: impl Into<String>) -> Self {
        let status = StatusCode::from_u16(err.http_status())
            .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        let body = err.to_api_error(trace_id);
        Self { status, body }
    }

    pub fn from_code(code: ErrorCode, trace_id: impl Into<String>) -> Self {
        let status = StatusCode::from_u16(code.http_status())
            .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        let body = ApiErrorBody::from_code(code, trace_id);
        Self { status, body }
    }

    pub fn custom(
        status: StatusCode,
        code: ErrorCode,
        message: impl Into<String>,
        trace_id: impl Into<String>,
    ) -> Self {
        Self {
            status,
            body: ApiErrorBody::new(code, message, trace_id),
        }
    }
}

impl IntoResponse for ApiErr {
    fn into_response(self) -> Response {
        let trace_id = self.body.trace_id.clone();
        let mut resp = (self.status, Json(self.body)).into_response();
        if let Ok(val) = HeaderValue::from_str(&trace_id) {
            resp.headers_mut().insert(X_TRACE_ID.clone(), val);
        }
        resp
    }
}

pub type ApiResult<T> = Result<ApiOk<T>, ApiErr>;

/// JSON body extractor that converts malformed JSON rejections into canonical
/// `400 VALIDATION_FAILED` [`ApiErr`] responses instead of plain-text errors.
#[derive(Debug)]
pub struct ValidatedJson<T>(pub T);

impl<S, T> FromRequest<S> for ValidatedJson<T>
where
    S: Send + Sync,
    T: DeserializeOwned,
{
    type Rejection = ApiErr;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        let trace_id = req
            .extensions()
            .get::<TraceId>()
            .map(|t| t.0.clone())
            .unwrap_or_else(|| TraceId::generate().0);

        let bytes = Bytes::from_request(req, state).await.map_err(|err| {
            ApiErr::custom(
                StatusCode::BAD_REQUEST,
                ErrorCode::ValidationFailed,
                format!("读取请求体失败: {err}"),
                trace_id.clone(),
            )
        })?;

        if bytes.is_empty() {
            return Err(ApiErr::custom(
                StatusCode::BAD_REQUEST,
                ErrorCode::ValidationFailed,
                "请求体不能为空",
                trace_id,
            ));
        }

        serde_json::from_slice::<T>(&bytes).map(Self).map_err(|err| {
            ApiErr::custom(
                StatusCode::BAD_REQUEST,
                ErrorCode::ValidationFailed,
                format!("JSON 请求参数格式错误: {err}"),
                trace_id,
            )
        })
    }
}

/// Optional JSON body extractor that accepts an empty body as `T::default()` while
/// rejecting malformed non-empty JSON with `400 VALIDATION_FAILED`.
#[derive(Debug)]
pub struct OptionalJson<T>(pub T);

impl<S, T> FromRequest<S> for OptionalJson<T>
where
    S: Send + Sync,
    T: DeserializeOwned + Default,
{
    type Rejection = ApiErr;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        let trace_id = req
            .extensions()
            .get::<TraceId>()
            .map(|t| t.0.clone())
            .unwrap_or_else(|| TraceId::generate().0);

        let bytes = Bytes::from_request(req, state).await.map_err(|err| {
            ApiErr::custom(
                StatusCode::BAD_REQUEST,
                ErrorCode::ValidationFailed,
                format!("读取请求体失败: {err}"),
                trace_id.clone(),
            )
        })?;

        if bytes.iter().all(|b| b.is_ascii_whitespace()) {
            return Ok(Self(T::default()));
        }

        serde_json::from_slice::<T>(&bytes).map(Self).map_err(|err| {
            ApiErr::custom(
                StatusCode::BAD_REQUEST,
                ErrorCode::ValidationFailed,
                format!("JSON 请求参数格式错误: {err}"),
                trace_id,
            )
        })
    }
}

/// Query string extractor converting invalid parameters into canonical `400 VALIDATION_FAILED`.
#[derive(Debug)]
pub struct ValidatedQuery<T>(pub T);

impl<S, T> FromRequestParts<S> for ValidatedQuery<T>
where
    S: Send + Sync,
    T: DeserializeOwned,
{
    type Rejection = ApiErr;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let trace_id = parts
            .extensions
            .get::<TraceId>()
            .map(|t| t.0.clone())
            .unwrap_or_else(|| TraceId::generate().0);

        Query::<T>::from_request_parts(parts, state)
            .await
            .map(|Query(v)| Self(v))
            .map_err(|err: QueryRejection| {
                ApiErr::custom(
                    StatusCode::BAD_REQUEST,
                    ErrorCode::ValidationFailed,
                    format!("查询参数格式错误: {err}"),
                    trace_id,
                )
            })
    }
}

/// Extracts the normalized real client IP using the TCP peer address and any configured
/// `system_settings.trusted_proxy_headers`.
pub fn extract_real_client_ip(
    state: &ServerState,
    headers: &HeaderMap,
    peer_addr: Option<PeerAddr>,
) -> IpAddr {
    let peer_ip = peer_addr
        .map(|p| p.0.ip())
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));

    let trusted = state
        .orchestrator
        .get_system_settings()
        .map(|s| s.trusted_proxy_headers)
        .unwrap_or_default();

    if trusted.is_empty() {
        return crate::domain::normalize_ip(peer_ip);
    }

    let pairs: Vec<(String, String)> = headers
        .iter()
        .filter_map(|(k, v)| {
            v.to_str()
                .ok()
                .map(|val| (k.as_str().to_owned(), val.to_owned()))
        })
        .collect();

    extract_client_ip(peer_ip, &pairs, &trusted)
}

/// Determines whether the request arrived over HTTPS (direct TLS or trusted reverse proxy).
pub fn is_request_secure(state: &ServerState, headers: &HeaderMap, is_tls: Option<IsTls>) -> bool {
    if is_tls.is_some_and(|t| t.0) {
        return true;
    }
    let has_trusted = state
        .orchestrator
        .get_system_settings()
        .map(|s| !s.trusted_proxy_headers.is_empty())
        .unwrap_or(false);
    if has_trusted {
        if let Some(proto) = headers
            .get("x-forwarded-proto")
            .and_then(|v| v.to_str().ok())
        {
            return proto.trim().eq_ignore_ascii_case("https");
        }
    }
    false
}

/// Extracts the caller's User-Agent string (truncated to 255 chars for DB storage).
pub fn extract_user_agent(headers: &HeaderMap) -> String {
    headers
        .get(axum::http::header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .chars()
        .take(255)
        .collect()
}

/// Computes the public base URL (`https://host[:port]`) for generating one-time bootstrap URLs.
pub fn compute_request_base_url(
    state: &ServerState,
    headers: &HeaderMap,
    is_tls: Option<IsTls>,
) -> String {
    let scheme = if is_request_secure(state, headers, is_tls) {
        "https"
    } else {
        "http"
    };

    if let Some(host) = headers
        .get(axum::http::header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|h| !h.is_empty() && !h.contains('/') && !h.chars().any(char::is_whitespace))
    {
        return format!("{scheme}://{host}");
    }

    if let Ok(settings) = state.orchestrator.get_system_settings() {
        let host = if settings.public_host.contains(':') && !settings.public_host.starts_with('[') {
            format!("[{}]", settings.public_host)
        } else {
            settings.public_host
        };
        if (scheme == "https" && settings.server_port == 443)
            || (scheme == "http" && settings.server_port == 80)
        {
            return format!("{scheme}://{host}");
        }
        return format!("{scheme}://{host}:{}", settings.server_port);
    }

    format!("{scheme}://127.0.0.1")
}
