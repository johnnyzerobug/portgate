//! Embedded React Web UI static assets (`web/dist`) via `rust-embed` with MIME detection,
//! cache headers, BrowserRouter SPA fallback, and canonical JSON 404 for unknown `/api/*` paths.

use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE};
use axum::http::{HeaderValue, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use portgate_protocol::ErrorCode;
use rust_embed::RustEmbed;

use crate::api::response::{ApiErr, TraceId};

#[derive(RustEmbed)]
#[folder = "../../web/dist"]
struct WebDistAssets;

/// Fallback handler for all non-API routes: serves embedded static files from `web/dist`
/// and falls back to `index.html` for client-side React Router paths.
pub async fn serve_static_or_spa(uri: Uri) -> Response {
    let raw_path = uri.path();

    // Never return SPA HTML for unmatched `/api/*` routes.
    if raw_path == "/api" || raw_path.starts_with("/api/") {
        return ApiErr::custom(
            StatusCode::NOT_FOUND,
            ErrorCode::ValidationFailed,
            format!("API 路径不存在: {raw_path}"),
            TraceId::generate().0,
        )
        .into_response();
    }

    let trimmed = raw_path.trim_start_matches('/');
    let lookup_path = if trimmed.is_empty() {
        "index.html"
    } else {
        trimmed
    };

    if let Some(asset) = WebDistAssets::get(lookup_path) {
        return build_asset_response(lookup_path, asset.data.into_owned());
    }

    // Missing hashed asset under `/assets/` should return 404 instead of HTML.
    if lookup_path.starts_with("assets/") {
        return (StatusCode::NOT_FOUND, "Asset not found").into_response();
    }

    // SPA BrowserRouter fallback -> `index.html`.
    if let Some(index) = WebDistAssets::get("index.html") {
        return build_asset_response("index.html", index.data.into_owned());
    }

    (
        StatusCode::SERVICE_UNAVAILABLE,
        "PortGate Web UI assets are not embedded",
    )
        .into_response()
}

fn build_asset_response(path: &str, bytes: Vec<u8>) -> Response {
    let mime = mime_guess::from_path(path).first_or_octet_stream();
    let content_type = if mime.type_() == mime_guess::mime::TEXT
        || mime.subtype() == mime_guess::mime::JAVASCRIPT
        || mime.subtype() == mime_guess::mime::JSON
    {
        format!("{}; charset=utf-8", mime.essence_str())
    } else {
        mime.essence_str().to_owned()
    };

    let cache_control = if path.starts_with("assets/") {
        "public, max-age=31536000, immutable"
    } else if path == "index.html" {
        "no-cache"
    } else {
        "public, max-age=3600"
    };

    let mut resp = (StatusCode::OK, bytes).into_response();
    if let Ok(ct) = HeaderValue::from_str(&content_type) {
        resp.headers_mut().insert(CONTENT_TYPE, ct);
    }
    resp.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static(cache_control));
    resp
}
