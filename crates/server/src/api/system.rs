//! Audit logs, system settings, offline GeoIP city DB upload (128 MiB cap), and
//! presigned client artifacts REST endpoints (`/api/v1/audit-logs`, `/api/v1/system/*`, Spec §3.8).

use std::str::FromStr;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use axum::extract::{Multipart, State};
use axum::http::StatusCode;
use portgate_protocol::{Arch, ErrorCode, Paginated, PaginationQuery, Platform};
use serde::Deserialize;

use crate::api::dto::{ClientArtifactDto, GeoipUploadDto, SystemSettingsDto};
use crate::api::middleware::AdminAuth;
use crate::api::response::{ApiErr, ApiOk, ApiResult, TraceId, ValidatedJson, ValidatedQuery};
use crate::db::{now_unix_ms, AuditLogFilter, AuditLogRecord};
use crate::gateway::ServerState;
use crate::services::MAX_GEOIP_UPLOAD_BYTES;

/// Maximum permitted presigned client artifact upload size (256 MiB, covering macOS Universal `.app.zip`).
pub const MAX_ARTIFACT_UPLOAD_BYTES: usize = 256 * 1024 * 1024;

#[derive(Debug, Default, Deserialize)]
pub struct ListAuditLogsQuery {
    pub page: Option<u32>,
    pub page_size: Option<u32>,
    pub identity_id: Option<String>,
    pub event_type: Option<String>,
    pub from_ms: Option<i64>,
    pub to_ms: Option<i64>,
    pub keyword: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct UpdateSystemSettingsRequest {
    pub public_host: String,
    #[serde(default)]
    pub server_port: Option<u16>,
    #[serde(default)]
    pub trusted_proxy_headers: Vec<String>,
    pub enable_quic: bool,
}

/// `GET /api/v1/audit-logs`
pub async fn list_audit_logs(
    State(state): State<Arc<ServerState>>,
    _auth: AdminAuth,
    TraceId(trace_id): TraceId,
    ValidatedQuery(query): ValidatedQuery<ListAuditLogsQuery>,
) -> ApiResult<Paginated<AuditLogRecord>> {
    // Best-effort flush so recently enqueued audit records are immediately visible.
    let _ = state.audit.flush().await;

    let filter = AuditLogFilter {
        identity_id: query.identity_id,
        event_type: query.event_type,
        from_ms: query.from_ms,
        to_ms: query.to_ms,
        keyword: query.keyword.clone(),
    };
    let pagination = PaginationQuery {
        page: query.page,
        page_size: query.page_size,
        keyword: query.keyword,
    };

    let page = state
        .audit
        .list(&filter, &pagination)
        .map_err(|err| ApiErr::from_domain(err, trace_id.clone()))?;
    Ok(ApiOk::new(page, trace_id))
}

/// `GET /api/v1/system/settings`
pub async fn get_system_settings(
    State(state): State<Arc<ServerState>>,
    _auth: AdminAuth,
    TraceId(trace_id): TraceId,
) -> ApiResult<SystemSettingsDto> {
    let mut settings = state
        .orchestrator
        .get_system_settings()
        .map_err(|err| ApiErr::from_domain(err, trace_id.clone()))?;
    settings.enable_quic = settings.enable_quic && state.is_quic_effectively_enabled();
    Ok(ApiOk::new(SystemSettingsDto::from(settings), trace_id))
}

/// `PUT /api/v1/system/settings`
pub async fn update_system_settings(
    State(state): State<Arc<ServerState>>,
    _auth: AdminAuth,
    TraceId(trace_id): TraceId,
    ValidatedJson(body): ValidatedJson<UpdateSystemSettingsRequest>,
) -> ApiResult<SystemSettingsDto> {
    let now_ms = now_unix_ms();
    let effective_enable_quic = state.quic_endpoint_bound && body.enable_quic;
    let updated = state
        .orchestrator
        .update_system_settings(
            body.public_host,
            body.server_port,
            body.trusted_proxy_headers,
            effective_enable_quic,
            now_ms,
        )
        .map_err(|err| ApiErr::from_domain(err, trace_id.clone()))?;

    state
        .quic_enabled
        .store(state.quic_endpoint_bound && updated.enable_quic, Ordering::Release);

    Ok(ApiOk::new(SystemSettingsDto::from(updated), trace_id))
}

/// `POST /api/v1/system/geoip/upload` (`multipart/form-data`, `file`, max 128 MiB).
pub async fn upload_geoip_database(
    State(state): State<Arc<ServerState>>,
    _auth: AdminAuth,
    TraceId(trace_id): TraceId,
    mut multipart: Multipart,
) -> ApiResult<GeoipUploadDto> {
    let mut file_bytes: Option<Vec<u8>> = None;

    while let Some(mut field) = multipart.next_field().await.map_err(|err| {
        ApiErr::custom(
            StatusCode::BAD_REQUEST,
            ErrorCode::ValidationFailed,
            format!("解析上传表单失败: {err}"),
            trace_id.clone(),
        )
    })? {
        if field.name() != Some("file") {
            continue;
        }
        let mut buf = Vec::new();
        while let Some(chunk) = field.chunk().await.map_err(|err| {
            ApiErr::custom(
                StatusCode::BAD_REQUEST,
                ErrorCode::ValidationFailed,
                format!("读取 GeoIP 文件内容失败: {err}"),
                trace_id.clone(),
            )
        })? {
            if buf.len().saturating_add(chunk.len()) > MAX_GEOIP_UPLOAD_BYTES {
                return Err(ApiErr::from_code(
                    ErrorCode::PayloadTooLarge,
                    trace_id.clone(),
                ));
            }
            buf.extend_from_slice(&chunk);
        }
        file_bytes = Some(buf);
        break;
    }

    let bytes = file_bytes.ok_or_else(|| {
        ApiErr::custom(
            StatusCode::BAD_REQUEST,
            ErrorCode::ValidationFailed,
            "缺少 GeoIP 数据库上传字段 'file'",
            trace_id.clone(),
        )
    })?;

    let state_clone = Arc::clone(&state);
    let result = tokio::task::spawn_blocking(move || state_clone.geoip.upload_city_database(&bytes))
        .await
        .map_err(|_| ApiErr::from_code(ErrorCode::InternalError, trace_id.clone()))?
        .map_err(|err| ApiErr::from_domain(err, trace_id.clone()))?;

    Ok(ApiOk::new(GeoipUploadDto::from(result), trace_id))
}

/// `GET /api/v1/system/artifacts`
pub async fn list_system_artifacts(
    State(state): State<Arc<ServerState>>,
    _auth: AdminAuth,
    TraceId(trace_id): TraceId,
) -> ApiResult<Vec<ClientArtifactDto>> {
    let list = state
        .packages
        .list_artifacts()
        .map_err(|err| ApiErr::from_domain(err, trace_id.clone()))?;
    let dtos = list.into_iter().map(ClientArtifactDto::from).collect();
    Ok(ApiOk::new(dtos, trace_id))
}

/// `POST /api/v1/system/artifacts` (`multipart/form-data`: `platform`, `arch`, `version`, `file`).
pub async fn upload_system_artifact(
    State(state): State<Arc<ServerState>>,
    _auth: AdminAuth,
    TraceId(trace_id): TraceId,
    mut multipart: Multipart,
) -> ApiResult<ClientArtifactDto> {
    let mut platform_raw: Option<String> = None;
    let mut arch_raw: Option<String> = None;
    let mut version_raw: Option<String> = None;
    let mut original_filename: Option<String> = None;
    let mut file_bytes: Option<Vec<u8>> = None;

    while let Some(mut field) = multipart.next_field().await.map_err(|err| {
        ApiErr::custom(
            StatusCode::BAD_REQUEST,
            ErrorCode::ValidationFailed,
            format!("解析制品上传表单失败: {err}"),
            trace_id.clone(),
        )
    })? {
        match field.name() {
            Some("platform") => {
                platform_raw = Some(field.text().await.map_err(|err| {
                    ApiErr::custom(
                        StatusCode::BAD_REQUEST,
                        ErrorCode::ValidationFailed,
                        format!("读取 platform 字段失败: {err}"),
                        trace_id.clone(),
                    )
                })?);
            }
            Some("arch") => {
                arch_raw = Some(field.text().await.map_err(|err| {
                    ApiErr::custom(
                        StatusCode::BAD_REQUEST,
                        ErrorCode::ValidationFailed,
                        format!("读取 arch 字段失败: {err}"),
                        trace_id.clone(),
                    )
                })?);
            }
            Some("version") => {
                version_raw = Some(field.text().await.map_err(|err| {
                    ApiErr::custom(
                        StatusCode::BAD_REQUEST,
                        ErrorCode::ValidationFailed,
                        format!("读取 version 字段失败: {err}"),
                        trace_id.clone(),
                    )
                })?);
            }
            Some("file") => {
                original_filename = field.file_name().map(str::to_owned);
                let mut buf = Vec::new();
                while let Some(chunk) = field.chunk().await.map_err(|err| {
                    ApiErr::custom(
                        StatusCode::BAD_REQUEST,
                        ErrorCode::ValidationFailed,
                        format!("读取制品文件内容失败: {err}"),
                        trace_id.clone(),
                    )
                })? {
                    if buf.len().saturating_add(chunk.len()) > MAX_ARTIFACT_UPLOAD_BYTES {
                        return Err(ApiErr::from_code(
                            ErrorCode::PayloadTooLarge,
                            trace_id.clone(),
                        ));
                    }
                    buf.extend_from_slice(&chunk);
                }
                file_bytes = Some(buf);
            }
            _ => {}
        }
    }

    let platform_str = platform_raw.as_deref().map(str::trim).unwrap_or("");
    let platform = Platform::from_str(platform_str).map_err(|_| {
        ApiErr::custom(
            StatusCode::BAD_REQUEST,
            ErrorCode::ValidationFailed,
            "platform 必须为 linux、macos 或 windows",
            trace_id.clone(),
        )
    })?;

    let arch_str = arch_raw.as_deref().map(str::trim).unwrap_or("");
    let arch = Arch::from_str(arch_str).map_err(|_| {
        ApiErr::custom(
            StatusCode::BAD_REQUEST,
            ErrorCode::ValidationFailed,
            "arch 必须为 amd64、arm64 或 universal",
            trace_id.clone(),
        )
    })?;

    let version = version_raw.unwrap_or_default();
    let filename = original_filename.unwrap_or_default();
    let bytes = file_bytes.ok_or_else(|| {
        ApiErr::custom(
            StatusCode::BAD_REQUEST,
            ErrorCode::ValidationFailed,
            "缺少客户端制品上传字段 'file'",
            trace_id.clone(),
        )
    })?;

    let now_ms = now_unix_ms();
    let state_clone = Arc::clone(&state);
    let record = tokio::task::spawn_blocking(move || {
        state_clone
            .packages
            .register_artifact(platform, arch, &version, &filename, &bytes, now_ms)
    })
    .await
    .map_err(|_| ApiErr::from_code(ErrorCode::InternalError, trace_id.clone()))?
    .map_err(|err| ApiErr::from_domain(err, trace_id.clone()))?;

    Ok(ApiOk::new(ClientArtifactDto::from(record), trace_id))
}
