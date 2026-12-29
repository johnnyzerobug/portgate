//! Complete `/api/v1` REST API, SSE real-time event stream, security middleware,
//! and embedded React Web UI static asset router (`docs/api-and-protocol.md` §3).

pub mod approvals;
pub mod auth;
pub mod dto;
pub mod identities;
pub mod middleware;
pub mod overview;
pub mod response;
pub mod security;
pub mod sessions;
pub mod static_assets;
pub mod system;

use std::sync::Arc;

use axum::extract::DefaultBodyLimit;
use axum::routing::{delete, get, post, put};
use axum::Router;

use crate::gateway::ServerState;
use crate::services::MAX_GEOIP_UPLOAD_BYTES;

pub use middleware::{
    AdminAuth, LoginRateLimiter, ADMIN_SESSION_COOKIE, X_CSRF_TOKEN_HEADER,
    X_REQUESTED_WITH_HEADER,
};
pub use response::{IsTls, PeerAddr, TraceId};

/// Builds the complete Axum router mounting all 8 business domains under `/api/v1`
/// and the `rust-embed` Web UI SPA fallback.
pub fn build_router(state: Arc<ServerState>) -> Router {
    let geoip_upload_limit = MAX_GEOIP_UPLOAD_BYTES + 4 * 1024 * 1024;
    let artifact_upload_limit = system::MAX_ARTIFACT_UPLOAD_BYTES + 4 * 1024 * 1024;

    let api_v1 = Router::new()
        // 1. Auth domain (§3.2)
        .route("/auth/status", get(auth::auth_status))
        .route("/auth/setup", post(auth::auth_setup))
        .route("/auth/login", post(auth::auth_login))
        .route("/auth/logout", post(auth::auth_logout))
        .route("/auth/password", put(auth::auth_change_password))
        // 2. Overview & SSE (§3.3 & §3.9)
        .route("/overview", get(overview::get_overview))
        .route("/events/stream", get(overview::events_stream))
        // 3. Identities & zero-tamper client delivery (§3.4)
        .route(
            "/identities",
            get(identities::list_identities).post(identities::create_identity),
        )
        .route(
            "/identities/{id}",
            get(identities::get_identity_detail)
                .put(identities::update_identity)
                .delete(identities::delete_identity),
        )
        .route("/identities/{id}/toggle", post(identities::toggle_identity))
        .route(
            "/identities/{id}/rotate-secret",
            post(identities::rotate_identity_secret),
        )
        .route(
            "/identities/{id}/package",
            get(identities::download_identity_package),
        )
        .route(
            "/identities/{id}/linux-bootstrap",
            post(identities::create_linux_bootstrap),
        )
        .route(
            "/bootstrap/linux/{token}",
            get(identities::consume_linux_bootstrap),
        )
        // 4. Approvals (§3.5)
        .route("/approvals", get(approvals::list_approvals))
        .route(
            "/approvals/{id}/approve",
            post(approvals::approve_request),
        )
        .route("/approvals/{id}/reject", post(approvals::reject_request))
        // 5. Sessions & mappings (§3.6)
        .route("/sessions", get(sessions::list_sessions))
        .route("/sessions/{id}", get(sessions::get_session_detail))
        .route(
            "/sessions/{id}/disconnect",
            post(sessions::disconnect_session),
        )
        .route(
            "/sessions/{id}/adjust-ttl",
            post(sessions::adjust_session_ttl),
        )
        .route("/mappings/{id}/toggle", post(sessions::toggle_mapping))
        .route("/mappings/{id}", delete(sessions::delete_mapping))
        // 6. Port pool & 3-tier CIDR access rules (§3.7)
        .route(
            "/port-pool/config",
            get(security::get_port_pool_config).put(security::update_port_pool_config),
        )
        .route("/port-pool/leases", get(security::list_port_pool_leases))
        .route(
            "/access-rules",
            get(security::list_access_rules).post(security::create_access_rule),
        )
        .route("/access-rules/{id}", delete(security::delete_access_rule))
        // 7. Audit logs, system settings, GeoIP & artifacts (§3.8)
        .route("/audit-logs", get(system::list_audit_logs))
        .route(
            "/system/settings",
            get(system::get_system_settings).put(system::update_system_settings),
        )
        .route(
            "/system/geoip/upload",
            post(system::upload_geoip_database).layer(DefaultBodyLimit::max(geoip_upload_limit)),
        )
        .route(
            "/system/artifacts",
            get(system::list_system_artifacts)
                .post(system::upload_system_artifact)
                .layer(DefaultBodyLimit::max(artifact_upload_limit)),
        )
        .with_state(state);

    Router::new()
        .nest("/api/v1", api_v1)
        .fallback(static_assets::serve_static_or_spa)
}
