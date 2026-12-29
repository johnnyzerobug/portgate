//! Safe C-string conversion, JSON payload validation, and `FfiResponse` serialization helpers.

use std::ffi::{CStr, CString};
use std::io::ErrorKind;
use std::os::raw::c_char;
use std::path::PathBuf;

use portgate_client_core::{validate_mapping_list, ClientError};
use portgate_protocol::{
    validate_remark, validate_session_remark, ClientStateSnapshot, ErrorCode, FfiResponse,
    IpcProbeTarget, MappingRuleInput,
};
use serde::{Deserialize, Serialize};

/// Structured FFI-layer error mapped directly into a canonical [`FfiResponse`] envelope.
#[derive(Debug, Clone)]
pub(crate) struct FfiCallError {
    pub code: ErrorCode,
    pub message: String,
}

impl FfiCallError {
    pub(crate) fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    pub(crate) fn validation(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::ValidationFailed, message)
    }

    pub(crate) fn internal(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::InternalError, message)
    }
}

impl From<ClientError> for FfiCallError {
    fn from(err: ClientError) -> Self {
        let code = match &err {
            ClientError::ConfigRead { source, .. }
                if matches!(
                    source.kind(),
                    ErrorKind::NotFound | ErrorKind::InvalidInput | ErrorKind::IsADirectory
                ) =>
            {
                ErrorCode::ValidationFailed
            }
            _ => err.error_code(),
        };
        Self {
            code,
            message: err.to_string(),
        }
    }
}

/// Redacted response payload returned in `FfiResponse.data` by `pg_core_import_bootstrap`.
///
/// Intentionally omits `identity_secret` so credentials are never echoed back across FFI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FfiImportBootstrapData {
    pub identity_id: String,
    pub identity_name: String,
    pub server_addr: String,
    pub enable_quic: bool,
    pub snapshot: ClientStateSnapshot,
}

/// Immediate submission confirmation payload returned in `FfiResponse.data` by asynchronous
/// non-blocking FFI commands (`connect`, `sync_mappings`, `renew`, `probe_targets`, `disconnect`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FfiCommandAcceptedData {
    pub accepted: bool,
    pub command: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub count: Option<usize>,
}

/// Converts an optional NUL-terminated UTF-8 C string into `Option<String>`.
///
/// Returns `Ok(None)` when `ptr` is null, and `Err(VALIDATION_FAILED)` if `ptr` points to invalid UTF-8.
///
/// # Safety
/// If `ptr` is non-null, it must point to a valid NUL-terminated byte sequence for the duration of this call.
pub(crate) unsafe fn cstr_to_optional_string(
    ptr: *const c_char,
    field: &str,
) -> Result<Option<String>, FfiCallError> {
    if ptr.is_null() {
        return Ok(None);
    }
    let raw = unsafe { CStr::from_ptr(ptr) };
    let text = raw
        .to_str()
        .map_err(|_| FfiCallError::validation(format!("{field} must be valid UTF-8")))?;
    Ok(Some(text.to_owned()))
}

/// Converts a required NUL-terminated UTF-8 C string into `String`.
///
/// # Safety
/// If `ptr` is non-null, it must point to a valid NUL-terminated byte sequence for the duration of this call.
pub(crate) unsafe fn cstr_to_required_string(
    ptr: *const c_char,
    field: &str,
) -> Result<String, FfiCallError> {
    unsafe { cstr_to_optional_string(ptr, field) }?
        .ok_or_else(|| FfiCallError::validation(format!("{field} must not be null")))
}

/// Converts an optional C string path into `Option<PathBuf>` (`NULL` or empty/whitespace => `None`).
///
/// # Safety
/// If `ptr` is non-null, it must point to a valid NUL-terminated byte sequence for the duration of this call.
pub(crate) unsafe fn cstr_to_optional_path(
    ptr: *const c_char,
    field: &str,
) -> Result<Option<PathBuf>, FfiCallError> {
    match unsafe { cstr_to_optional_string(ptr, field) }? {
        None => Ok(None),
        Some(s) if s.trim().is_empty() => Ok(None),
        Some(s) => Ok(Some(PathBuf::from(s))),
    }
}

/// Converts a required non-empty C string path into `PathBuf`.
///
/// # Safety
/// If `ptr` is non-null, it must point to a valid NUL-terminated byte sequence for the duration of this call.
pub(crate) unsafe fn cstr_to_required_path(
    ptr: *const c_char,
    field: &str,
) -> Result<PathBuf, FfiCallError> {
    let text = unsafe { cstr_to_required_string(ptr, field) }?;
    if text.trim().is_empty() {
        return Err(FfiCallError::validation(format!(
            "{field} must not be empty"
        )));
    }
    Ok(PathBuf::from(text))
}

/// Parses and validates an optional `session_remark` C string (`0..=128` chars, no control chars).
///
/// # Safety
/// If `ptr` is non-null, it must point to a valid NUL-terminated byte sequence for the duration of this call.
pub(crate) unsafe fn parse_session_remark(
    ptr: *const c_char,
) -> Result<Option<String>, FfiCallError> {
    let Some(remark) = (unsafe { cstr_to_optional_string(ptr, "session_remark") })? else {
        return Ok(None);
    };
    validate_session_remark(&remark).map_err(|e| FfiCallError::validation(e.to_string()))?;
    Ok(Some(remark))
}

/// Parses and validates an optional renewal `reason` C string (`0..=255` chars, no control chars).
///
/// # Safety
/// If `ptr` is non-null, it must point to a valid NUL-terminated byte sequence for the duration of this call.
pub(crate) unsafe fn parse_renew_reason(
    ptr: *const c_char,
) -> Result<Option<String>, FfiCallError> {
    let Some(reason) = (unsafe { cstr_to_optional_string(ptr, "reason") })? else {
        return Ok(None);
    };
    if reason.is_empty() {
        return Ok(None);
    }
    validate_remark(&reason).map_err(|e| FfiCallError::validation(e.to_string()))?;
    Ok(Some(reason))
}

/// Parses and strictly validates a required JSON array of [`MappingRuleInput`].
///
/// Rejects null pointers, invalid UTF-8, malformed JSON, domain targets, port 0,
/// invalid or duplicate `local_rule_id`, and invalid remarks.
///
/// # Safety
/// If `ptr` is non-null, it must point to a valid NUL-terminated byte sequence for the duration of this call.
pub(crate) unsafe fn parse_mappings_json(
    ptr: *const c_char,
) -> Result<Vec<MappingRuleInput>, FfiCallError> {
    let raw = unsafe { cstr_to_required_string(ptr, "mappings_json") }?;
    let mappings: Vec<MappingRuleInput> = serde_json::from_str(&raw)
        .map_err(|e| FfiCallError::validation(format!("invalid mappings_json: {e}")))?;
    validate_mapping_list(&mappings).map_err(FfiCallError::from)?;
    Ok(mappings)
}

/// Parses and strictly validates an optional JSON array of probe targets (`MappingRuleInput[]` or `IpcProbeTarget[]`).
///
/// Returns `Ok(None)` when `ptr` is null or empty/whitespace-only so the core probes
/// currently loaded snapshot/draft mappings.
///
/// # Safety
/// If `ptr` is non-null, it must point to a valid NUL-terminated byte sequence for the duration of this call.
pub(crate) unsafe fn parse_probe_targets_json(
    ptr: *const c_char,
) -> Result<Option<Vec<IpcProbeTarget>>, FfiCallError> {
    let Some(raw) = (unsafe { cstr_to_optional_string(ptr, "targets_json") })? else {
        return Ok(None);
    };
    if raw.trim().is_empty() {
        return Ok(None);
    }
    let rules: Vec<MappingRuleInput> = serde_json::from_str(&raw)
        .map_err(|e| FfiCallError::validation(format!("invalid targets_json: {e}")))?;
    validate_mapping_list(&rules).map_err(FfiCallError::from)?;
    let targets = rules
        .into_iter()
        .map(|r| IpcProbeTarget {
            local_rule_id: r.local_rule_id,
            protocol: r.protocol,
            target_ip: r.target_ip,
            target_port: r.target_port,
        })
        .collect();
    Ok(Some(targets))
}

/// Converts any UTF-8 `String` into a NUL-terminated [`CString`], safely sanitizing
/// any interior NUL bytes so conversion can never fail or panic.
pub(crate) fn string_to_cstring_sanitized(s: String) -> CString {
    let cleaned = if s.as_bytes().contains(&0) {
        s.replace('\0', " ")
    } else {
        s
    };
    CString::new(cleaned).unwrap_or_else(|_| {
        CString::new(
            r#"{"ok":false,"code":"INTERNAL_ERROR","message":"failed to encode C string"}"#,
        )
        .expect("static ASCII fallback contains no interior NUL bytes")
    })
}

/// Serializes an [`FfiResponse`] envelope into a heap-allocated C string freed via `pg_string_free`.
pub(crate) fn response_to_raw<T: Serialize>(resp: &FfiResponse<T>) -> *mut c_char {
    let json = match serde_json::to_string(resp) {
        Ok(text) => text,
        Err(err) => {
            let fallback: FfiResponse<()> = FfiResponse::err(
                ErrorCode::InternalError,
                format!("failed to serialize FFI response JSON: {err}"),
            );
            serde_json::to_string(&fallback).unwrap_or_else(|_| {
                r#"{"ok":false,"code":"INTERNAL_ERROR","message":"serialization failed"}"#.to_owned()
            })
        }
    };
    string_to_cstring_sanitized(json).into_raw()
}

pub(crate) fn ok_raw<T: Serialize>(data: T) -> *mut c_char {
    response_to_raw(&FfiResponse::ok(data))
}

pub(crate) fn ok_msg_raw<T: Serialize>(data: T, message: impl Into<String>) -> *mut c_char {
    response_to_raw(&FfiResponse::ok_with_message(data, message))
}

pub(crate) fn err_raw(code: ErrorCode, message: impl Into<String>) -> *mut c_char {
    let resp: FfiResponse<()> = FfiResponse::err(code, message);
    response_to_raw(&resp)
}

pub(crate) fn call_err_raw(err: FfiCallError) -> *mut c_char {
    err_raw(err.code, err.message)
}

pub(crate) fn panic_err_raw(fn_name: &str) -> *mut c_char {
    err_raw(
        ErrorCode::InternalError,
        format!("internal panic trapped at FFI boundary in {fn_name}"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitizes_interior_nul_bytes_without_truncating_or_panicking() {
        let with_nuls = "hello\0world\0end".to_owned();
        let cstr = string_to_cstring_sanitized(with_nuls);
        assert_eq!(cstr.to_str().unwrap(), "hello world end");
    }

    #[test]
    fn maps_not_found_config_read_to_validation_failed() {
        let err = ClientError::ConfigRead {
            path: PathBuf::from("/missing/bootstrap.json"),
            source: std::io::Error::new(ErrorKind::NotFound, "not found"),
        };
        let ffi_err = FfiCallError::from(err);
        assert_eq!(ffi_err.code, ErrorCode::ValidationFailed);
    }
}
