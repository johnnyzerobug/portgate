//! Cross-language C-ABI bridge (`portgate-client-ffi`) for PortGate native desktop clients.
//!
//! Exposes the 11 canonical C-ABI functions specified in `docs/detailed-design.md` §6.2.2
//! and `docs/api-and-protocol.md` §5.2:
//! - [`pg_core_create`]
//! - [`pg_core_destroy`]
//! - [`pg_core_import_bootstrap`]
//! - [`pg_core_connect`]
//! - [`pg_core_sync_mappings`]
//! - [`pg_core_renew`]
//! - [`pg_core_probe_targets`]
//! - [`pg_core_disconnect`]
//! - [`pg_core_get_snapshot`]
//! - [`pg_core_export_logs`]
//! - [`pg_string_free`]
//!
//! Every exported `extern "C"` function traps panics via [`std::panic::catch_unwind`],
//! validates raw pointers and UTF-8 / JSON inputs before touching internal state, isolates
//! host callbacks onto a dedicated bounded-queue OS thread, and enforces zero callbacks
//! after [`pg_core_destroy`] returns.

mod callback;
mod convert;
mod handle;

use std::ffi::{c_void, CString};
use std::os::raw::c_char;
use std::panic::{self, AssertUnwindSafe};
use std::ptr;

use portgate_protocol::ErrorCode;

pub use callback::{PgLogCallback, PgStateCallback};
pub use convert::{FfiCommandAcceptedData, FfiImportBootstrapData};
pub use handle::PgCoreHandle;

use convert::{
    call_err_raw, cstr_to_optional_path, cstr_to_required_path, err_raw, ok_msg_raw, ok_raw,
    panic_err_raw, parse_mappings_json, parse_probe_targets_json, parse_renew_reason,
    parse_session_remark, FfiCallError,
};

fn catch_unwind_json<F>(fn_name: &str, f: F) -> *mut c_char
where
    F: FnOnce() -> *mut c_char,
{
    match panic::catch_unwind(AssertUnwindSafe(f)) {
        Ok(ptr) => ptr,
        Err(_) => panic_err_raw(fn_name),
    }
}

unsafe fn deref_handle<'a>(handle: *mut PgCoreHandle) -> Result<&'a PgCoreHandle, FfiCallError> {
    if handle.is_null() {
        return Err(FfiCallError::validation("handle must not be null"));
    }
    Ok(unsafe { &*handle })
}

/// Creates a new PortGate client core instance with an isolated Tokio runtime and dedicated
/// callback dispatcher thread, then enqueues the initial `ClientStateSnapshot` to `state_cb`.
///
/// Returns an opaque [`PgCoreHandle`] pointer on success, or `NULL` if initialization fails
/// (for example invalid UTF-8 paths, unreadable/corrupted bootstrap hint file, or I/O error).
///
/// # Safety
/// - `config_dir` and `bootstrap_hint_dir` may be `NULL`; if non-null, they must point to valid
///   NUL-terminated UTF-8 C strings for the duration of this call.
/// - `state_cb` and `log_cb` may be `NULL`.
/// - `user_data` may be `NULL`; if non-null, it must remain valid and thread-safe for callback
///   invocations until [`pg_core_destroy`] returns.
/// - The returned non-null handle must be freed exactly once via [`pg_core_destroy`].
#[no_mangle]
pub unsafe extern "C" fn pg_core_create(
    config_dir: *const c_char,
    bootstrap_hint_dir: *const c_char,
    state_cb: Option<PgStateCallback>,
    log_cb: Option<PgLogCallback>,
    user_data: *mut c_void,
) -> *mut PgCoreHandle {
    let result = panic::catch_unwind(AssertUnwindSafe(|| {
        let cfg_dir = match unsafe { cstr_to_optional_path(config_dir, "config_dir") } {
            Ok(p) => p,
            Err(_) => return ptr::null_mut(),
        };
        let hint_dir =
            match unsafe { cstr_to_optional_path(bootstrap_hint_dir, "bootstrap_hint_dir") } {
                Ok(p) => p,
                Err(_) => return ptr::null_mut(),
            };

        match PgCoreHandle::create(cfg_dir, hint_dir, state_cb, log_cb, user_data) {
            Ok(handle) => Box::into_raw(Box::new(handle)),
            Err(_) => ptr::null_mut(),
        }
    }));

    result.unwrap_or(ptr::null_mut())
}

/// Gracefully disconnects any active tunnel session (up to 3 seconds), stops and joins the
/// dedicated callback thread (guaranteeing zero callbacks after return), shuts down the
/// Tokio runtime, and frees `handle`.
///
/// Passing `NULL` is a safe no-op.
///
/// # Safety
/// - `handle` must be `NULL` or a live pointer previously returned by [`pg_core_create`] that
///   has not yet been destroyed.
/// - No other threads may dereference `handle` concurrently during or after this call.
#[no_mangle]
pub unsafe extern "C" fn pg_core_destroy(handle: *mut PgCoreHandle) {
    let _ = panic::catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null() {
            return;
        }
        // SAFETY: Caller transfers unique ownership of the Box-allocated PgCoreHandle.
        let boxed = unsafe { Box::from_raw(handle) };
        boxed.shutdown_in_place();
        drop(boxed);
    }));
}

/// Synchronously validates and imports a `portgate-bootstrap.json` file (gracefully disconnecting
/// any active session first) and returns an `FfiResponse<FfiImportBootstrapData>` JSON string.
///
/// The returned string must be freed with [`pg_string_free`].
///
/// # Safety
/// - `handle` must be `NULL` or a live pointer returned by [`pg_core_create`].
/// - `file_path` must be `NULL` or a valid NUL-terminated UTF-8 C string.
#[no_mangle]
pub unsafe extern "C" fn pg_core_import_bootstrap(
    handle: *mut PgCoreHandle,
    file_path: *const c_char,
) -> *mut c_char {
    catch_unwind_json("pg_core_import_bootstrap", || {
        let h = match unsafe { deref_handle(handle) } {
            Ok(h) => h,
            Err(err) => return call_err_raw(err),
        };
        let path = match unsafe { cstr_to_required_path(file_path, "file_path") } {
            Ok(p) => p,
            Err(err) => return call_err_raw(err),
        };
        match h.import_bootstrap(path) {
            Ok(data) => ok_raw(data),
            Err(err) => call_err_raw(err),
        }
    })
}

/// Validates session parameters and `mappings_json` synchronously, then submits a non-blocking
/// connect command and immediately returns an `FfiResponse` JSON string.
///
/// Asynchronous connection progress and errors are delivered through `state_cb` and `log_cb`.
/// The returned string must be freed with [`pg_string_free`].
///
/// # Safety
/// - `handle` must be `NULL` or a live pointer returned by [`pg_core_create`].
/// - `session_remark` may be `NULL`; `mappings_json` must be a valid NUL-terminated UTF-8 JSON array.
#[no_mangle]
pub unsafe extern "C" fn pg_core_connect(
    handle: *mut PgCoreHandle,
    session_remark: *const c_char,
    duration_sec: u64,
    mappings_json: *const c_char,
) -> *mut c_char {
    catch_unwind_json("pg_core_connect", || {
        let h = match unsafe { deref_handle(handle) } {
            Ok(h) => h,
            Err(err) => return call_err_raw(err),
        };
        if duration_sec == 0 {
            return err_raw(
                ErrorCode::ValidationFailed,
                "duration_sec must be greater than 0",
            );
        }
        let remark = match unsafe { parse_session_remark(session_remark) } {
            Ok(r) => r,
            Err(err) => return call_err_raw(err),
        };
        let mappings = match unsafe { parse_mappings_json(mappings_json) } {
            Ok(m) => m,
            Err(err) => return call_err_raw(err),
        };
        match h.connect(remark, duration_sec, mappings) {
            Ok(data) => ok_msg_raw(data, "connect command submitted"),
            Err(err) => call_err_raw(err),
        }
    })
}

/// Validates `session_remark` and `mappings_json` synchronously, then submits a non-blocking
/// zero-downtime mapping synchronization command and immediately returns an `FfiResponse` JSON string.
///
/// The returned string must be freed with [`pg_string_free`].
///
/// # Safety
/// - `handle` must be `NULL` or a live pointer returned by [`pg_core_create`].
/// - `session_remark` may be `NULL`; `mappings_json` must be a valid NUL-terminated UTF-8 JSON array.
#[no_mangle]
pub unsafe extern "C" fn pg_core_sync_mappings(
    handle: *mut PgCoreHandle,
    session_remark: *const c_char,
    mappings_json: *const c_char,
) -> *mut c_char {
    catch_unwind_json("pg_core_sync_mappings", || {
        let h = match unsafe { deref_handle(handle) } {
            Ok(h) => h,
            Err(err) => return call_err_raw(err),
        };
        let remark = match unsafe { parse_session_remark(session_remark) } {
            Ok(r) => r,
            Err(err) => return call_err_raw(err),
        };
        let mappings = match unsafe { parse_mappings_json(mappings_json) } {
            Ok(m) => m,
            Err(err) => return call_err_raw(err),
        };
        match h.sync_mappings(remark, mappings) {
            Ok(data) => ok_msg_raw(data, "sync_mappings command submitted"),
            Err(err) => call_err_raw(err),
        }
    })
}

/// Validates `extend_sec` and optional `reason` synchronously, then submits a non-blocking
/// session renewal request and immediately returns an `FfiResponse` JSON string.
///
/// The returned string must be freed with [`pg_string_free`].
///
/// # Safety
/// - `handle` must be `NULL` or a live pointer returned by [`pg_core_create`].
/// - `reason` may be `NULL`; if non-null, it must be a valid NUL-terminated UTF-8 C string.
#[no_mangle]
pub unsafe extern "C" fn pg_core_renew(
    handle: *mut PgCoreHandle,
    extend_sec: u64,
    reason: *const c_char,
) -> *mut c_char {
    catch_unwind_json("pg_core_renew", || {
        let h = match unsafe { deref_handle(handle) } {
            Ok(h) => h,
            Err(err) => return call_err_raw(err),
        };
        if extend_sec == 0 {
            return err_raw(
                ErrorCode::ValidationFailed,
                "extend_sec must be greater than 0",
            );
        }
        let reason_opt = match unsafe { parse_renew_reason(reason) } {
            Ok(r) => r,
            Err(err) => return call_err_raw(err),
        };
        match h.renew(extend_sec, reason_opt) {
            Ok(data) => ok_msg_raw(data, "renew command submitted"),
            Err(err) => call_err_raw(err),
        }
    })
}

/// Validates optional `targets_json` synchronously, then submits concurrent local LAN target
/// probing and immediately returns an `FfiResponse` JSON string.
///
/// When `targets_json` is `NULL` or empty/whitespace, probes the currently loaded snapshot/draft
/// mappings. Probe results are written back into `ClientStateSnapshot` and pushed to `state_cb`.
/// The returned string must be freed with [`pg_string_free`].
///
/// # Safety
/// - `handle` must be `NULL` or a live pointer returned by [`pg_core_create`].
/// - `targets_json` may be `NULL`; if non-null, it must be a valid NUL-terminated UTF-8 C string.
#[no_mangle]
pub unsafe extern "C" fn pg_core_probe_targets(
    handle: *mut PgCoreHandle,
    targets_json: *const c_char,
) -> *mut c_char {
    catch_unwind_json("pg_core_probe_targets", || {
        let h = match unsafe { deref_handle(handle) } {
            Ok(h) => h,
            Err(err) => return call_err_raw(err),
        };
        let targets = match unsafe { parse_probe_targets_json(targets_json) } {
            Ok(t) => t,
            Err(err) => return call_err_raw(err),
        };
        match h.probe_targets(targets) {
            Ok(data) => ok_msg_raw(data, "probe_targets command submitted"),
            Err(err) => call_err_raw(err),
        }
    })
}

/// Submits a non-blocking graceful disconnect command and immediately returns an `FfiResponse`
/// JSON string. Disconnection state is reported asynchronously via `state_cb` and `log_cb`.
///
/// The returned string must be freed with [`pg_string_free`].
///
/// # Safety
/// - `handle` must be `NULL` or a live pointer returned by [`pg_core_create`].
#[no_mangle]
pub unsafe extern "C" fn pg_core_disconnect(handle: *mut PgCoreHandle) -> *mut c_char {
    catch_unwind_json("pg_core_disconnect", || {
        let h = match unsafe { deref_handle(handle) } {
            Ok(h) => h,
            Err(err) => return call_err_raw(err),
        };
        match h.disconnect() {
            Ok(data) => ok_msg_raw(data, "disconnect command submitted"),
            Err(err) => call_err_raw(err),
        }
    })
}

/// Synchronously pulls the latest authoritative `ClientStateSnapshot` wrapped in `FfiResponse`.
///
/// The returned string must be freed with [`pg_string_free`].
///
/// # Safety
/// - `handle` must be `NULL` or a live pointer returned by [`pg_core_create`].
#[no_mangle]
pub unsafe extern "C" fn pg_core_get_snapshot(handle: *mut PgCoreHandle) -> *mut c_char {
    catch_unwind_json("pg_core_get_snapshot", || {
        let h = match unsafe { deref_handle(handle) } {
            Ok(h) => h,
            Err(err) => return call_err_raw(err),
        };
        match h.get_snapshot() {
            Ok(snapshot) => ok_raw(snapshot),
            Err(err) => call_err_raw(err),
        }
    })
}

/// Synchronously exports the sanitized ring log buffer and redacted diagnostic summary
/// into a ZIP archive at `output_zip_path`, returning `FfiResponse<IpcExportLogsData>`.
///
/// The returned string must be freed with [`pg_string_free`].
///
/// # Safety
/// - `handle` must be `NULL` or a live pointer returned by [`pg_core_create`].
/// - `output_zip_path` must be `NULL` or a valid NUL-terminated UTF-8 C string.
#[no_mangle]
pub unsafe extern "C" fn pg_core_export_logs(
    handle: *mut PgCoreHandle,
    output_zip_path: *const c_char,
) -> *mut c_char {
    catch_unwind_json("pg_core_export_logs", || {
        let h = match unsafe { deref_handle(handle) } {
            Ok(h) => h,
            Err(err) => return call_err_raw(err),
        };
        let path = match unsafe { cstr_to_required_path(output_zip_path, "output_zip_path") } {
            Ok(p) => p,
            Err(err) => return call_err_raw(err),
        };
        match h.export_logs(path) {
            Ok(data) => ok_raw(data),
            Err(err) => call_err_raw(err),
        }
    })
}

/// Releases a heap-allocated UTF-8 C string returned by any `pg_core_*` function.
///
/// Passing `NULL` is a safe no-op. Host code must NEVER pass pointers returned by this library
/// to libc `free()` or Swift/C++ allocators.
///
/// # Safety
/// - `ptr` must be `NULL` or a pointer previously returned by a `pg_core_*` function in this
///   library and must not be freed more than once.
#[no_mangle]
pub unsafe extern "C" fn pg_string_free(ptr: *mut c_char) {
    let _ = panic::catch_unwind(AssertUnwindSafe(|| {
        if !ptr.is_null() {
            // SAFETY: `ptr` was produced via `CString::into_raw` by this crate.
            unsafe {
                drop(CString::from_raw(ptr));
            }
        }
    }));
}

#[cfg(test)]
mod tests {
    use std::ffi::CStr;

    use portgate_protocol::FfiResponse;

    use super::*;

    #[test]
    fn catch_unwind_json_converts_panic_to_internal_error_envelope() {
        let raw = catch_unwind_json("test_panicking_entry", || {
            panic!("simulated unexpected panic");
        });
        assert!(!raw.is_null());
        let text = unsafe { CStr::from_ptr(raw) }.to_str().unwrap().to_owned();
        unsafe { pg_string_free(raw) };

        let resp: FfiResponse<serde_json::Value> = serde_json::from_str(&text).unwrap();
        assert!(!resp.ok);
        assert_eq!(resp.code, Some(ErrorCode::InternalError));
        assert!(resp.message.contains("test_panicking_entry"));
    }
}
