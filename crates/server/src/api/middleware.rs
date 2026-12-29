//! Session cookie handling (`pg_admin_session`), mandatory CSRF enforcement on all
//! authenticated mutating endpoints, and per-IP sliding-window login brute-force limiter.

use std::collections::VecDeque;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::extract::FromRequestParts;
use axum::http::header::{COOKIE, SET_COOKIE};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, Method};
use dashmap::DashMap;
use parking_lot::Mutex;
use portgate_protocol::ErrorCode;

use crate::api::response::{ApiErr, TraceId};
use crate::db::now_unix_ms;
use crate::domain::{AuthenticatedAdmin, DEFAULT_ADMIN_SESSION_TTL_MS};
use crate::gateway::ServerState;

/// Canonical HttpOnly session cookie name for PortGate admin web authentication.
pub const ADMIN_SESSION_COOKIE: &str = "pg_admin_session";

/// Custom header carrying the session-bound CSRF token.
pub const X_CSRF_TOKEN_HEADER: &str = "x-csrf-token";

/// Custom AJAX/fetch marker header required on all mutating API requests.
pub const X_REQUESTED_WITH_HEADER: &str = "x-requested-with";

/// Extracts the `pg_admin_session` cookie value from HTTP request headers.
pub fn extract_session_cookie(headers: &HeaderMap) -> Option<String> {
    for value in headers.get_all(COOKIE) {
        let Ok(raw) = value.to_str() else {
            continue;
        };
        for pair in raw.split(';') {
            let trimmed = pair.trim();
            if let Some((k, v)) = trimmed.split_once('=') {
                if k.trim() == ADMIN_SESSION_COOKIE {
                    let val = v.trim();
                    if !val.is_empty() {
                        return Some(val.to_owned());
                    }
                }
            }
        }
    }
    None
}

/// Builds the `Set-Cookie` header value for a newly authenticated admin session.
pub fn build_session_cookie_header(raw_token: &str, secure: bool, ttl_ms: i64) -> HeaderValue {
    let max_age_sec = (ttl_ms / 1000).max(60);
    let secure_attr = if secure { "; Secure" } else { "" };
    let cookie = format!(
        "{ADMIN_SESSION_COOKIE}={raw_token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age_sec}{secure_attr}"
    );
    HeaderValue::from_str(&cookie)
        .unwrap_or_else(|_| HeaderValue::from_static("pg_admin_session=; Path=/; Max-Age=0"))
}

/// Builds the `Set-Cookie` header value clearing `pg_admin_session` on logout.
pub fn build_clear_session_cookie_header(secure: bool) -> HeaderValue {
    let secure_attr = if secure { "; Secure" } else { "" };
    let cookie = format!(
        "{ADMIN_SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0{secure_attr}"
    );
    HeaderValue::from_str(&cookie)
        .unwrap_or_else(|_| HeaderValue::from_static("pg_admin_session=; Path=/; Max-Age=0"))
}

/// Returns the canonical `Set-Cookie` header name.
pub const fn set_cookie_header_name() -> axum::http::header::HeaderName {
    SET_COOKIE
}

/// Default admin cookie lifetime in milliseconds.
pub const fn default_cookie_ttl_ms() -> i64 {
    DEFAULT_ADMIN_SESSION_TTL_MS
}

/// Authenticated administrator extractor enforcing:
/// 1. Valid `pg_admin_session` HttpOnly cookie (`401 AUTH_UNAUTHORIZED`).
/// 2. For every non-`GET`/`HEAD` request, valid `X-Requested-With` header AND
///    session-bound `X-CSRF-Token` verified in constant time (`403 AUTH_CSRF_INVALID`).
#[derive(Debug, Clone)]
pub struct AdminAuth(pub AuthenticatedAdmin);

impl FromRequestParts<Arc<ServerState>> for AdminAuth {
    type Rejection = ApiErr;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<ServerState>,
    ) -> Result<Self, Self::Rejection> {
        let trace_id = if let Some(t) = parts.extensions.get::<TraceId>() {
            t.0.clone()
        } else {
            let t = TraceId::generate();
            parts.extensions.insert(t.clone());
            t.0
        };

        let raw_token = extract_session_cookie(&parts.headers)
            .ok_or_else(|| ApiErr::from_code(ErrorCode::AuthUnauthorized, trace_id.clone()))?;

        let now_ms = now_unix_ms();
        let auth = state
            .auth
            .verify_session(&raw_token, now_ms)
            .map_err(|err| ApiErr::from_domain(err, trace_id.clone()))?;

        // Enforce CSRF defense on all non-GET/HEAD mutating methods.
        if !matches!(parts.method, Method::GET | Method::HEAD) {
            let has_requested_with = parts
                .headers
                .get(X_REQUESTED_WITH_HEADER)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| !v.trim().is_empty());

            let csrf_header = parts
                .headers
                .get(X_CSRF_TOKEN_HEADER)
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .unwrap_or("");

            if !has_requested_with || state.auth.verify_csrf(&auth.session_id, csrf_header).is_err()
            {
                return Err(ApiErr::from_code(ErrorCode::AuthCsrfInvalid, trace_id));
            }
        }

        Ok(Self(auth))
    }
}

/// Per-IP sliding-window login brute-force rate limiter (`429 RATE_LIMITED`).
#[derive(Clone, Debug)]
pub struct LoginRateLimiter {
    max_attempts: usize,
    window: Duration,
    buckets: Arc<DashMap<IpAddr, Mutex<VecDeque<Instant>>>>,
}

impl LoginRateLimiter {
    pub fn new(max_attempts: usize, window: Duration) -> Self {
        Self {
            max_attempts: max_attempts.max(1),
            window: window.max(Duration::from_secs(1)),
            buckets: Arc::new(DashMap::new()),
        }
    }

    /// Checks and records one login attempt for `ip`.
    ///
    /// Returns `Ok(())` when within quota, or `Err(retry_after_sec)` when rate-limited.
    pub fn check_and_record(&self, ip: IpAddr) -> Result<(), u64> {
        let now = Instant::now();
        let entry = self
            .buckets
            .entry(ip)
            .or_insert_with(|| Mutex::new(VecDeque::new()));
        let mut queue = entry.value().lock();

        while let Some(&oldest) = queue.front() {
            if now.saturating_duration_since(oldest) >= self.window {
                queue.pop_front();
            } else {
                break;
            }
        }

        if queue.len() >= self.max_attempts {
            let retry_after = queue
                .front()
                .map(|&oldest| {
                    let elapsed = now.saturating_duration_since(oldest);
                    self.window.saturating_sub(elapsed).as_secs().max(1)
                })
                .unwrap_or(1);
            return Err(retry_after);
        }

        queue.push_back(now);
        drop(queue);
        drop(entry);

        // Opportunistic sweep when bucket map grows large.
        if self.buckets.len() > 4096 {
            self.buckets.retain(|_, q| {
                let mut g = q.lock();
                while let Some(&oldest) = g.front() {
                    if now.saturating_duration_since(oldest) >= self.window {
                        g.pop_front();
                    } else {
                        break;
                    }
                }
                !g.is_empty()
            });
        }

        Ok(())
    }
}
