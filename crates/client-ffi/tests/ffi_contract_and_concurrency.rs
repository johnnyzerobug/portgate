//! Comprehensive C-ABI contract, defensive boundary, multithreaded concurrency stress,
//! post-destroy zero-callback guarantee, and real `clang` static-library link tests
//! for `portgate-client-ffi`.

use std::ffi::{c_void, CStr, CString};
use std::fs;
use std::net::TcpListener;
use std::os::raw::c_char;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use portgate_client_core::{BOOTSTRAP_HINT_FILENAME, MAPPINGS_DRAFT_FILENAME};
use portgate_client_ffi::{
    pg_core_connect, pg_core_create, pg_core_destroy, pg_core_disconnect, pg_core_export_logs,
    pg_core_get_snapshot, pg_core_import_bootstrap, pg_core_probe_targets, pg_core_renew,
    pg_core_sync_mappings, pg_string_free, FfiImportBootstrapData,
};
use portgate_protocol::{
    BootstrapConfig, ClientStateSnapshot, ErrorCode, FfiResponse, IpcExportLogsData, LogEvent,
    MappingProtocol, MappingRuleInput, TargetHealth, BOOTSTRAP_SCHEMA_VERSION,
};
use serde::de::DeserializeOwned;
use serde_json::Value;
use tempfile::TempDir;

// ============================================================================
// Shared FFI Test Harness & Callback Recorder
// ============================================================================

struct CallbackRecorder {
    destroyed: AtomicBool,
    state_count: AtomicUsize,
    log_count: AtomicUsize,
    callbacks_after_destroy: AtomicUsize,
    slow_delay: Duration,
    states: Mutex<Vec<ClientStateSnapshot>>,
    logs: Mutex<Vec<LogEvent>>,
    raw_logs: Mutex<Vec<String>>,
}

impl CallbackRecorder {
    fn new(slow_delay: Duration) -> Box<Self> {
        Box::new(Self {
            destroyed: AtomicBool::new(false),
            state_count: AtomicUsize::new(0),
            log_count: AtomicUsize::new(0),
            callbacks_after_destroy: AtomicUsize::new(0),
            slow_delay,
            states: Mutex::new(Vec::new()),
            logs: Mutex::new(Vec::new()),
            raw_logs: Mutex::new(Vec::new()),
        })
    }

    fn as_user_data(&self) -> *mut c_void {
        (self as *const Self as *mut Self).cast::<c_void>()
    }

    fn mark_destroyed(&self) {
        self.destroyed.store(true, Ordering::SeqCst);
    }

    fn wait_for_state<F>(&self, timeout: Duration, predicate: F) -> ClientStateSnapshot
    where
        F: Fn(&ClientStateSnapshot) -> bool,
    {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(found) = self
                .states
                .lock()
                .iter()
                .rev()
                .find(|s| predicate(s))
                .cloned()
            {
                return found;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for matching state_cb snapshot (received {} snapshots)",
                self.state_count.load(Ordering::SeqCst)
            );
            thread::sleep(Duration::from_millis(15));
        }
    }

    fn wait_for_log<F>(&self, timeout: Duration, predicate: F) -> LogEvent
    where
        F: Fn(&LogEvent) -> bool,
    {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(found) = self
                .logs
                .lock()
                .iter()
                .rev()
                .find(|l| predicate(l))
                .cloned()
            {
                return found;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for matching log_cb event (received {} logs)",
                self.log_count.load(Ordering::SeqCst)
            );
            thread::sleep(Duration::from_millis(15));
        }
    }
}

unsafe extern "C" fn test_state_cb(snapshot_json: *const c_char, user_data: *mut c_void) {
    assert!(!snapshot_json.is_null(), "state_cb received NULL json");
    assert!(!user_data.is_null(), "state_cb received NULL user_data");
    let rec = unsafe { &*(user_data.cast::<CallbackRecorder>()) };
    if rec.destroyed.load(Ordering::SeqCst) {
        rec.callbacks_after_destroy.fetch_add(1, Ordering::SeqCst);
        return;
    }
    if !rec.slow_delay.is_zero() {
        thread::sleep(rec.slow_delay);
    }
    let text = unsafe { CStr::from_ptr(snapshot_json) }
        .to_str()
        .expect("state_cb json must be valid UTF-8");
    let snap: ClientStateSnapshot =
        serde_json::from_str(text).expect("state_cb json must decode to ClientStateSnapshot");
    rec.states.lock().push(snap);
    rec.state_count.fetch_add(1, Ordering::SeqCst);
}

unsafe extern "C" fn test_log_cb(log_json: *const c_char, user_data: *mut c_void) {
    assert!(!log_json.is_null(), "log_cb received NULL json");
    assert!(!user_data.is_null(), "log_cb received NULL user_data");
    let rec = unsafe { &*(user_data.cast::<CallbackRecorder>()) };
    if rec.destroyed.load(Ordering::SeqCst) {
        rec.callbacks_after_destroy.fetch_add(1, Ordering::SeqCst);
        return;
    }
    if !rec.slow_delay.is_zero() {
        thread::sleep(rec.slow_delay);
    }
    let text = unsafe { CStr::from_ptr(log_json) }
        .to_str()
        .expect("log_cb json must be valid UTF-8");
    let ev: LogEvent = serde_json::from_str(text).expect("log_cb json must decode to LogEvent");
    rec.raw_logs.lock().push(text.to_owned());
    rec.logs.lock().push(ev);
    rec.log_count.fetch_add(1, Ordering::SeqCst);
}

fn cstr(s: &str) -> CString {
    CString::new(s).expect("test string has no interior NUL")
}

unsafe fn take_ffi_json<T: DeserializeOwned>(raw: *mut c_char) -> (String, FfiResponse<T>) {
    assert!(!raw.is_null(), "FFI function returned NULL JSON string");
    let text = unsafe { CStr::from_ptr(raw) }
        .to_str()
        .expect("FFI response must be valid UTF-8")
        .to_owned();
    unsafe { pg_string_free(raw) };
    let env: FfiResponse<Value> = serde_json::from_str(&text)
        .unwrap_or_else(|e| panic!("failed to parse FFI JSON ({e}): {text}"));
    let data = env.data.map(|v| {
        serde_json::from_value::<T>(v)
            .unwrap_or_else(|e| panic!("failed to decode FFI data ({e}): {text}"))
    });
    (
        text,
        FfiResponse {
            ok: env.ok,
            code: env.code,
            message: env.message,
            data,
        },
    )
}

fn sample_bootstrap(id: &str, name: &str, secret: &str) -> BootstrapConfig {
    BootstrapConfig {
        schema_version: BOOTSTRAP_SCHEMA_VERSION,
        server_host: "127.0.0.1".to_owned(),
        server_port: 443,
        enable_quic: true,
        server_cert_sha256: None,
        identity_id: id.to_owned(),
        identity_name: name.to_owned(),
        identity_secret: secret.to_owned(),
    }
}

fn spawn_local_tcp_listener() -> (u16, Arc<AtomicBool>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral local TCP port");
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_flag = Arc::clone(&stop);
    thread::spawn(move || {
        while !stop_flag.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((stream, _)) => drop(stream),
                Err(_) => thread::sleep(Duration::from_millis(10)),
            }
        }
    });
    (port, stop)
}

fn unused_tcp_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind temp port");
    listener.local_addr().unwrap().port()
}

// ============================================================================
// 1. All 11 C-ABI Functions End-to-End Functional Lifecycle
// ============================================================================

#[test]
fn all_11_c_abi_functions_functional_lifecycle_and_sibling_auto_import() {
    let (open_port, stop_listener) = spawn_local_tcp_listener();
    let closed_port = unused_tcp_port();

    let cfg_tmp = TempDir::new().unwrap();
    let hint_tmp = TempDir::new().unwrap();
    let manual_tmp = TempDir::new().unwrap();

    // Seed sibling hint bootstrap (secret must NEVER leak anywhere).
    let secret_alpha = "SUPER_SECRET_FFI_ALPHA_998877";
    let cfg_alpha = sample_bootstrap("ident-alpha-001", "Alpha-Station", secret_alpha);
    let hint_file = hint_tmp.path().join(BOOTSTRAP_HINT_FILENAME);
    fs::write(&hint_file, serde_json::to_vec_pretty(&cfg_alpha).unwrap()).unwrap();

    // Pre-seed local mappings draft so initial snapshot + NULL probe_targets are both exercised.
    let seeded_mappings = vec![
        MappingRuleInput {
            local_rule_id: "tcp-open".to_owned(),
            protocol: MappingProtocol::Tcp,
            target_ip: "127.0.0.1".to_owned(),
            target_port: open_port,
            remark: Some("local open tcp".to_owned()),
        },
        MappingRuleInput {
            local_rule_id: "tcp-closed".to_owned(),
            protocol: MappingProtocol::Tcp,
            target_ip: "127.0.0.1".to_owned(),
            target_port: closed_port,
            remark: Some("local closed tcp".to_owned()),
        },
    ];
    fs::write(
        cfg_tmp.path().join(MAPPINGS_DRAFT_FILENAME),
        serde_json::to_vec_pretty(&seeded_mappings).unwrap(),
    )
    .unwrap();

    let recorder = CallbackRecorder::new(Duration::ZERO);
    let cfg_c = cstr(cfg_tmp.path().to_str().unwrap());
    let hint_c = cstr(hint_tmp.path().to_str().unwrap());

    // 1. pg_core_create
    let handle = unsafe {
        pg_core_create(
            cfg_c.as_ptr(),
            hint_c.as_ptr(),
            Some(test_state_cb),
            Some(test_log_cb),
            recorder.as_user_data(),
        )
    };
    assert!(!handle.is_null(), "pg_core_create must return live handle");

    // Verify immediate initial state snapshot pushed via state_cb.
    let initial_cb_snap = recorder.wait_for_state(Duration::from_secs(3), |s| {
        s.identity.loaded
            && s.identity.identity_id.as_deref() == Some("ident-alpha-001")
            && s.mappings.len() == 2
    });
    assert_eq!(
        initial_cb_snap.identity.identity_name.as_deref(),
        Some("Alpha-Station")
    );

    // 2. pg_core_get_snapshot
    let (snap_raw, snap_resp) =
        unsafe { take_ffi_json::<ClientStateSnapshot>(pg_core_get_snapshot(handle)) };
    assert!(snap_resp.ok);
    assert!(!snap_raw.contains(secret_alpha));
    let snap = snap_resp.data.expect("snapshot data present");
    assert!(snap.identity.loaded);
    assert_eq!(snap.identity.identity_id.as_deref(), Some("ident-alpha-001"));
    assert_eq!(snap.mappings.len(), 2);

    // 3. pg_core_probe_targets with NULL (probes currently loaded mappings)
    let (_, probe_null_resp) =
        unsafe { take_ffi_json::<Value>(pg_core_probe_targets(handle, ptr::null())) };
    assert!(probe_null_resp.ok);

    let probed_snap = recorder.wait_for_state(Duration::from_secs(5), |s| {
        s.mappings.len() == 2
            && s.mappings[0].target_health == TargetHealth::Ok
            && s.mappings[1].target_health == TargetHealth::Unreachable
    });
    assert!(probed_snap.mappings[0].probe_rtt_ms.is_some());
    assert!(probed_snap.mappings[1].probe_error.is_some());

    // Also probe with explicit MappingRuleInput[] JSON and empty string "".
    let explicit_probe_json = cstr(
        &serde_json::to_string(&vec![MappingRuleInput {
            local_rule_id: "tcp-open".to_owned(),
            protocol: MappingProtocol::Tcp,
            target_ip: "127.0.0.1".to_owned(),
            target_port: open_port,
            remark: Some("explicit".to_owned()),
        }])
        .unwrap(),
    );
    let (_, probe_explicit_resp) = unsafe {
        take_ffi_json::<Value>(pg_core_probe_targets(handle, explicit_probe_json.as_ptr()))
    };
    assert!(probe_explicit_resp.ok);

    let empty_c = cstr("");
    let (_, probe_empty_resp) =
        unsafe { take_ffi_json::<Value>(pg_core_probe_targets(handle, empty_c.as_ptr())) };
    assert!(probe_empty_resp.ok);

    recorder.wait_for_log(Duration::from_secs(3), |l| {
        l.module == "probe" && l.message.contains("reachable")
    });

    // 4. pg_core_import_bootstrap (switch identity; secret must NEVER appear in response or logs)
    let secret_beta = "SUPER_SECRET_FFI_BETA_112233";
    let cfg_beta = sample_bootstrap("ident-beta-002", "Beta-Workshop", secret_beta);
    let manual_file = manual_tmp.path().join("beta-bootstrap.json");
    fs::write(&manual_file, serde_json::to_vec_pretty(&cfg_beta).unwrap()).unwrap();
    let manual_c = cstr(manual_file.to_str().unwrap());

    let (import_raw, import_resp) = unsafe {
        take_ffi_json::<FfiImportBootstrapData>(pg_core_import_bootstrap(
            handle,
            manual_c.as_ptr(),
        ))
    };
    assert!(import_resp.ok, "import failed: {import_raw}");
    assert!(!import_raw.contains(secret_beta));
    let import_data = import_resp.data.unwrap();
    assert_eq!(import_data.identity_id, "ident-beta-002");
    assert_eq!(import_data.identity_name, "Beta-Workshop");
    assert!(import_data.snapshot.identity.loaded);

    recorder.wait_for_state(Duration::from_secs(3), |s| {
        s.identity.identity_id.as_deref() == Some("ident-beta-002")
    });

    // 5. pg_core_sync_mappings (valid JSON while disconnected -> accepted + async warn log + draft saved)
    let sync_mappings = vec![MappingRuleInput {
        local_rule_id: "sync-rule-1".to_owned(),
        protocol: MappingProtocol::Tcp,
        target_ip: "127.0.0.1".to_owned(),
        target_port: open_port,
        remark: Some("synced draft".to_owned()),
    }];
    let sync_json_c = cstr(&serde_json::to_string(&sync_mappings).unwrap());
    let remark_c = cstr("workshop-remark");
    let (_, sync_resp) = unsafe {
        take_ffi_json::<Value>(pg_core_sync_mappings(
            handle,
            remark_c.as_ptr(),
            sync_json_c.as_ptr(),
        ))
    };
    assert!(sync_resp.ok);
    recorder.wait_for_log(Duration::from_secs(3), |l| {
        l.module == "ffi" && l.message.contains("sync_mappings failed")
    });

    // 6. pg_core_renew (valid extend_sec while disconnected -> accepted + async warn log)
    let reason_c = cstr("offline renew test");
    let (_, renew_resp) =
        unsafe { take_ffi_json::<Value>(pg_core_renew(handle, 1800, reason_c.as_ptr())) };
    assert!(renew_resp.ok);
    recorder.wait_for_log(Duration::from_secs(3), |l| {
        l.module == "ffi" && l.message.contains("renew failed")
    });

    // 7. pg_core_connect (valid submission -> accepted asynchronously; then immediately disconnect)
    let (_, conn_resp) = unsafe {
        take_ffi_json::<Value>(pg_core_connect(
            handle,
            remark_c.as_ptr(),
            3600,
            sync_json_c.as_ptr(),
        ))
    };
    assert!(conn_resp.ok);

    // 8. pg_core_disconnect
    let (_, disc_resp) = unsafe { take_ffi_json::<Value>(pg_core_disconnect(handle)) };
    assert!(disc_resp.ok);

    // 9. pg_core_export_logs
    let zip_path = manual_tmp.path().join("ffi-diagnostics.zip");
    let zip_c = cstr(zip_path.to_str().unwrap());
    let (_, export_resp) = unsafe {
        take_ffi_json::<IpcExportLogsData>(pg_core_export_logs(handle, zip_c.as_ptr()))
    };
    assert!(export_resp.ok);
    let export_data = export_resp.data.unwrap();
    assert!(export_data.file_size > 0);
    assert!(export_data.log_entries_count > 0);
    let zip_bytes = fs::read(&zip_path).expect("exported ZIP should exist");
    assert!(zip_bytes.starts_with(b"PK\x03\x04"), "valid ZIP magic header");

    // Verify all callback logs never leaked plaintext secrets.
    for raw_log in recorder.raw_logs.lock().iter() {
        assert!(!raw_log.contains(secret_alpha), "alpha secret leaked in log_cb");
        assert!(!raw_log.contains(secret_beta), "beta secret leaked in log_cb");
    }

    // 10. pg_core_destroy + strict zero callbacks after destroy
    unsafe { pg_core_destroy(handle) };
    recorder.mark_destroyed();
    thread::sleep(Duration::from_millis(120));
    assert_eq!(
        recorder.callbacks_after_destroy.load(Ordering::SeqCst),
        0,
        "callbacks must NEVER fire after pg_core_destroy returns"
    );

    // 11. Safe NULL no-ops for pg_core_destroy & pg_string_free
    unsafe {
        pg_core_destroy(ptr::null_mut());
        pg_string_free(ptr::null_mut());
    }

    stop_listener.store(true, Ordering::Relaxed);
}

// ============================================================================
// 2. Defensive Boundaries: NULL, Invalid UTF-8, Bad JSON, Domains, Port 0
// ============================================================================

#[test]
fn defensive_null_pointers_invalid_utf8_invalid_json_and_validation_boundaries() {
    let invalid_utf8: [u8; 4] = [0xFF, 0xFE, 0x80, 0x00];
    let bad_utf8_ptr = invalid_utf8.as_ptr().cast::<c_char>();

    // pg_core_create with invalid UTF-8 paths returns NULL safely.
    assert!(unsafe {
        pg_core_create(bad_utf8_ptr, ptr::null(), None, None, ptr::null_mut())
    }
    .is_null());
    let cfg_tmp = TempDir::new().unwrap();
    let cfg_c = cstr(cfg_tmp.path().to_str().unwrap());
    assert!(unsafe {
        pg_core_create(cfg_c.as_ptr(), bad_utf8_ptr, None, None, ptr::null_mut())
    }
    .is_null());

    // pg_core_create with corrupted sibling bootstrap file returns NULL cleanly (no leak/panic).
    let bad_hint_tmp = TempDir::new().unwrap();
    fs::write(
        bad_hint_tmp.path().join(BOOTSTRAP_HINT_FILENAME),
        b"{broken json",
    )
    .unwrap();
    let bad_hint_c = cstr(bad_hint_tmp.path().to_str().unwrap());
    assert!(unsafe {
        pg_core_create(
            cfg_c.as_ptr(),
            bad_hint_c.as_ptr(),
            None,
            None,
            ptr::null_mut(),
        )
    }
    .is_null());

    // NULL handle on all 8 JSON-returning functions -> VALIDATION_FAILED.
    let valid_json_c = cstr("[]");
    let some_path_c = cstr("/tmp/ignored.json");
    let null_handle_calls: [(&'static str, *mut c_char); 8] = unsafe {
        [
            ("import_bootstrap", pg_core_import_bootstrap(ptr::null_mut(), some_path_c.as_ptr())),
            (
                "connect",
                pg_core_connect(ptr::null_mut(), ptr::null(), 3600, valid_json_c.as_ptr()),
            ),
            (
                "sync_mappings",
                pg_core_sync_mappings(ptr::null_mut(), ptr::null(), valid_json_c.as_ptr()),
            ),
            ("renew", pg_core_renew(ptr::null_mut(), 600, ptr::null())),
            ("probe_targets", pg_core_probe_targets(ptr::null_mut(), ptr::null())),
            ("disconnect", pg_core_disconnect(ptr::null_mut())),
            ("get_snapshot", pg_core_get_snapshot(ptr::null_mut())),
            ("export_logs", pg_core_export_logs(ptr::null_mut(), some_path_c.as_ptr())),
        ]
    };
    for (name, ptr_res) in null_handle_calls {
        let (_, resp) = unsafe { take_ffi_json::<Value>(ptr_res) };
        assert!(!resp.ok, "{name} should fail on NULL handle");
        assert_eq!(
            resp.code,
            Some(ErrorCode::ValidationFailed),
            "{name} should return VALIDATION_FAILED on NULL handle"
        );
    }

    // Create a clean live handle WITHOUT callbacks and WITHOUT bootstrap.
    let empty_hint = TempDir::new().unwrap();
    let empty_hint_c = cstr(empty_hint.path().to_str().unwrap());
    let handle = unsafe {
        pg_core_create(
            cfg_c.as_ptr(),
            empty_hint_c.as_ptr(),
            None,
            None,
            ptr::null_mut(),
        )
    };
    assert!(!handle.is_null());

    // Connect without bootstrap -> VALIDATION_FAILED synchronously.
    let (_, no_boot_resp) =
        unsafe { take_ffi_json::<Value>(pg_core_connect(handle, ptr::null(), 3600, valid_json_c.as_ptr())) };
    assert!(!no_boot_resp.ok);
    assert_eq!(no_boot_resp.code, Some(ErrorCode::ValidationFailed));

    // import_bootstrap defensive checks: NULL, empty, invalid UTF-8, nonexistent file, bad JSON.
    let empty_c = cstr("");
    let missing_c = cstr("/nonexistent/path/portgate-bootstrap.json");
    let bad_json_file = empty_hint.path().join("bad.json");
    fs::write(&bad_json_file, b"not json").unwrap();
    let bad_json_file_c = cstr(bad_json_file.to_str().unwrap());

    for bad_path in [
        ptr::null(),
        empty_c.as_ptr(),
        bad_utf8_ptr,
        missing_c.as_ptr(),
        bad_json_file_c.as_ptr(),
    ] {
        let (_, resp) =
            unsafe { take_ffi_json::<Value>(pg_core_import_bootstrap(handle, bad_path)) };
        assert!(!resp.ok);
        assert_eq!(resp.code, Some(ErrorCode::ValidationFailed));
    }

    // export_logs defensive checks: NULL, empty, invalid UTF-8.
    for bad_out in [ptr::null(), empty_c.as_ptr(), bad_utf8_ptr] {
        let (_, resp) = unsafe { take_ffi_json::<Value>(pg_core_export_logs(handle, bad_out)) };
        assert!(!resp.ok);
        assert_eq!(resp.code, Some(ErrorCode::ValidationFailed));
    }

    // Import valid bootstrap so connect/sync/renew/probe validation rules are exercised directly.
    let valid_boot_file = empty_hint.path().join("good-bootstrap.json");
    fs::write(
        &valid_boot_file,
        serde_json::to_vec(&sample_bootstrap("id-val-1", "ValNode", "val-secret-xyz")).unwrap(),
    )
    .unwrap();
    let valid_boot_c = cstr(valid_boot_file.to_str().unwrap());
    let (_, ok_boot) =
        unsafe { take_ffi_json::<Value>(pg_core_import_bootstrap(handle, valid_boot_c.as_ptr())) };
    assert!(ok_boot.ok);

    // Invalid mapping payloads: malformed JSON, domain targets, port 0, duplicate rule IDs, empty rule ID.
    let bad_payloads = [
        "{not an array}",
        r#"[{"local_rule_id":"r1","protocol":"tcp","target_ip":"localhost","target_port":22}]"#,
        r#"[{"local_rule_id":"r1","protocol":"tcp","target_ip":"db.internal","target_port":5432}]"#,
        r#"[{"local_rule_id":"r1","protocol":"tcp","target_ip":"127.0.0.1","target_port":0}]"#,
        r#"[{"local_rule_id":"","protocol":"tcp","target_ip":"127.0.0.1","target_port":80}]"#,
        r#"[{"local_rule_id":"dup","protocol":"tcp","target_ip":"127.0.0.1","target_port":80},{"local_rule_id":"dup","protocol":"udp","target_ip":"127.0.0.1","target_port":53}]"#,
    ];

    for payload in bad_payloads {
        let payload_c = cstr(payload);
        let (_, r_conn) = unsafe {
            take_ffi_json::<Value>(pg_core_connect(handle, ptr::null(), 3600, payload_c.as_ptr()))
        };
        assert!(!r_conn.ok, "connect should reject payload: {payload}");
        assert_eq!(r_conn.code, Some(ErrorCode::ValidationFailed));

        let (_, r_sync) = unsafe {
            take_ffi_json::<Value>(pg_core_sync_mappings(handle, ptr::null(), payload_c.as_ptr()))
        };
        assert!(!r_sync.ok, "sync_mappings should reject payload: {payload}");
        assert_eq!(r_sync.code, Some(ErrorCode::ValidationFailed));

        let (_, r_probe) =
            unsafe { take_ffi_json::<Value>(pg_core_probe_targets(handle, payload_c.as_ptr())) };
        assert!(!r_probe.ok, "probe_targets should reject payload: {payload}");
        assert_eq!(r_probe.code, Some(ErrorCode::ValidationFailed));
    }

    // NULL mappings_json, invalid UTF-8, duration_sec == 0, overlong/control session_remark.
    let overlong_remark_c = cstr(&"a".repeat(129));
    let ctrl_remark_c = cstr("bad\nremark");
    let (_, r_null_map) =
        unsafe { take_ffi_json::<Value>(pg_core_connect(handle, ptr::null(), 3600, ptr::null())) };
    assert_eq!(r_null_map.code, Some(ErrorCode::ValidationFailed));

    let (_, r_zero_dur) = unsafe {
        take_ffi_json::<Value>(pg_core_connect(handle, ptr::null(), 0, valid_json_c.as_ptr()))
    };
    assert_eq!(r_zero_dur.code, Some(ErrorCode::ValidationFailed));

    let (_, r_utf8_map) =
        unsafe { take_ffi_json::<Value>(pg_core_connect(handle, ptr::null(), 3600, bad_utf8_ptr)) };
    assert_eq!(r_utf8_map.code, Some(ErrorCode::ValidationFailed));

    let (_, r_utf8_rem) = unsafe {
        take_ffi_json::<Value>(pg_core_connect(
            handle,
            bad_utf8_ptr,
            3600,
            valid_json_c.as_ptr(),
        ))
    };
    assert_eq!(r_utf8_rem.code, Some(ErrorCode::ValidationFailed));

    let (_, r_long_rem) = unsafe {
        take_ffi_json::<Value>(pg_core_connect(
            handle,
            overlong_remark_c.as_ptr(),
            3600,
            valid_json_c.as_ptr(),
        ))
    };
    assert_eq!(r_long_rem.code, Some(ErrorCode::ValidationFailed));

    let (_, r_ctrl_rem) = unsafe {
        take_ffi_json::<Value>(pg_core_sync_mappings(
            handle,
            ctrl_remark_c.as_ptr(),
            valid_json_c.as_ptr(),
        ))
    };
    assert_eq!(r_ctrl_rem.code, Some(ErrorCode::ValidationFailed));

    // pg_core_renew defensive checks: extend_sec == 0, bad UTF-8, overlong reason.
    let overlong_reason_c = cstr(&"r".repeat(256));
    let (_, r_zero_ext) = unsafe { take_ffi_json::<Value>(pg_core_renew(handle, 0, ptr::null())) };
    assert_eq!(r_zero_ext.code, Some(ErrorCode::ValidationFailed));
    let (_, r_bad_reason) = unsafe { take_ffi_json::<Value>(pg_core_renew(handle, 600, bad_utf8_ptr)) };
    assert_eq!(r_bad_reason.code, Some(ErrorCode::ValidationFailed));
    let (_, r_long_reason) = unsafe {
        take_ffi_json::<Value>(pg_core_renew(handle, 600, overlong_reason_c.as_ptr()))
    };
    assert_eq!(r_long_reason.code, Some(ErrorCode::ValidationFailed));

    // pg_core_probe_targets invalid UTF-8 check.
    let (_, r_probe_utf8) =
        unsafe { take_ffi_json::<Value>(pg_core_probe_targets(handle, bad_utf8_ptr)) };
    assert_eq!(r_probe_utf8.code, Some(ErrorCode::ValidationFailed));

    unsafe { pg_core_destroy(handle) };
}

// ============================================================================
// 3. High-Concurrency 10-Thread Stress & Slow-Callback Zero-After-Destroy Test
// ============================================================================

#[test]
fn high_concurrency_multithreaded_stress_and_zero_callbacks_after_destroy() {
    let (open_port, stop_listener) = spawn_local_tcp_listener();
    let cfg_tmp = TempDir::new().unwrap();
    let hint_tmp = TempDir::new().unwrap();
    let export_tmp = TempDir::new().unwrap();

    fs::write(
        hint_tmp.path().join(BOOTSTRAP_HINT_FILENAME),
        serde_json::to_vec(&sample_bootstrap("id-stress-1", "StressNode", "stress-secret")).unwrap(),
    )
    .unwrap();

    // Intentionally slow host callbacks (2ms each) to verify Tokio threads & callers never stall
    // and destroy cleanly drains/stops without any post-destroy callback firing.
    let recorder = CallbackRecorder::new(Duration::from_millis(2));
    let cfg_c = cstr(cfg_tmp.path().to_str().unwrap());
    let hint_c = cstr(hint_tmp.path().to_str().unwrap());

    let handle = unsafe {
        pg_core_create(
            cfg_c.as_ptr(),
            hint_c.as_ptr(),
            Some(test_state_cb),
            Some(test_log_cb),
            recorder.as_user_data(),
        )
    };
    assert!(!handle.is_null());

    // Share raw pointer address across 10 worker threads for concurrent FFI hammering.
    let handle_addr = handle as usize;
    let export_dir = export_tmp.path().to_path_buf();
    let thread_count = 10usize;
    let barrier = Arc::new(Barrier::new(thread_count));
    let started = Instant::now();

    let mut workers = Vec::with_capacity(thread_count);
    for tid in 0..thread_count {
        let bar = Arc::clone(&barrier);
        let out_dir = export_dir.clone();
        workers.push(thread::spawn(move || {
            let h = handle_addr as *mut portgate_client_ffi::PgCoreHandle;
            let probe_json = cstr(
                &serde_json::to_string(&vec![MappingRuleInput {
                    local_rule_id: format!("stress-t{tid}"),
                    protocol: MappingProtocol::Tcp,
                    target_ip: "127.0.0.1".to_owned(),
                    target_port: open_port,
                    remark: Some(format!("worker {tid}")),
                }])
                .unwrap(),
            );
            bar.wait();

            for iter in 0..35usize {
                match tid {
                    0..=3 => {
                        let (_, resp) = unsafe {
                            take_ffi_json::<ClientStateSnapshot>(pg_core_get_snapshot(h))
                        };
                        assert!(resp.ok);
                        assert!(resp.data.unwrap().identity.loaded);
                    }
                    4..=5 => {
                        let ptr_json = if iter % 2 == 0 {
                            probe_json.as_ptr()
                        } else {
                            ptr::null()
                        };
                        let (_, resp) =
                            unsafe { take_ffi_json::<Value>(pg_core_probe_targets(h, ptr_json)) };
                        assert!(resp.ok);
                    }
                    6..=7 => {
                        let (_, resp) = unsafe {
                            take_ffi_json::<Value>(pg_core_sync_mappings(
                                h,
                                ptr::null(),
                                probe_json.as_ptr(),
                            ))
                        };
                        assert!(resp.ok);
                    }
                    _ => {
                        let zip_file = out_dir.join(format!("logs-t{tid}-i{iter}.zip"));
                        let zip_c = cstr(zip_file.to_str().unwrap());
                        let (_, resp) = unsafe {
                            take_ffi_json::<IpcExportLogsData>(pg_core_export_logs(
                                h,
                                zip_c.as_ptr(),
                            ))
                        };
                        assert!(resp.ok);
                        assert!(resp.data.unwrap().file_size > 0);
                        let _ = fs::remove_file(&zip_file);
                    }
                }
            }
        }));
    }

    for w in workers {
        w.join().expect("stress worker thread panicked");
    }
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(15),
        "10-thread FFI stress burst should remain non-blocking (took {elapsed:?})"
    );

    // Destroy immediately while slow callbacks are actively queued and running.
    unsafe { pg_core_destroy(handle) };
    recorder.mark_destroyed();
    thread::sleep(Duration::from_millis(120));

    assert!(
        recorder.state_count.load(Ordering::SeqCst) > 0
            || recorder.log_count.load(Ordering::SeqCst) > 0,
        "at least one callback should have been delivered before destroy"
    );
    assert_eq!(
        recorder.callbacks_after_destroy.load(Ordering::SeqCst),
        0,
        "strictly zero callbacks permitted after pg_core_destroy returns"
    );

    // Part B: Rapid create / burst / destroy cycles with slow 5ms callbacks.
    for cycle in 0..10usize {
        let cycle_cfg = TempDir::new().unwrap();
        let cycle_hint = TempDir::new().unwrap();
        fs::write(
            cycle_hint.path().join(BOOTSTRAP_HINT_FILENAME),
            serde_json::to_vec(&sample_bootstrap(
                &format!("cycle-id-{cycle}"),
                "CycleNode",
                "cycle-secret",
            ))
            .unwrap(),
        )
        .unwrap();

        let rec = CallbackRecorder::new(Duration::from_millis(5));
        let c_cfg = cstr(cycle_cfg.path().to_str().unwrap());
        let c_hint = cstr(cycle_hint.path().to_str().unwrap());
        let h = unsafe {
            pg_core_create(
                c_cfg.as_ptr(),
                c_hint.as_ptr(),
                Some(test_state_cb),
                Some(test_log_cb),
                rec.as_user_data(),
            )
        };
        assert!(!h.is_null());

        let burst_json = cstr(
            &serde_json::to_string(&vec![MappingRuleInput {
                local_rule_id: format!("burst-{cycle}"),
                protocol: MappingProtocol::Tcp,
                target_ip: "127.0.0.1".to_owned(),
                target_port: open_port,
                remark: None,
            }])
            .unwrap(),
        );
        for _ in 0..8 {
            let (_, r1) =
                unsafe { take_ffi_json::<Value>(pg_core_probe_targets(h, burst_json.as_ptr())) };
            assert!(r1.ok);
            let (_, r2) = unsafe {
                take_ffi_json::<Value>(pg_core_sync_mappings(h, ptr::null(), burst_json.as_ptr()))
            };
            assert!(r2.ok);
        }

        // Destroy right in the middle of active queued slow callbacks.
        unsafe { pg_core_destroy(h) };
        rec.mark_destroyed();
        thread::sleep(Duration::from_millis(35));
        assert_eq!(
            rec.callbacks_after_destroy.load(Ordering::SeqCst),
            0,
            "cycle {cycle}: callbacks_after_destroy must be 0"
        );
    }

    stop_listener.store(true, Ordering::Relaxed);
}

// ============================================================================
// 4. Header / Modulemap ABI Consistency & Real `clang` Staticlib Link Test
// ============================================================================

#[test]
fn header_modulemap_contract_and_real_clang_staticlib_link_test() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let include_dir = manifest_dir.join("include");
    let header_path = include_dir.join("portgate_client_ffi.h");
    let modulemap_path = include_dir.join("module.modulemap");

    let header = fs::read_to_string(&header_path).expect("portgate_client_ffi.h must exist");
    let modulemap = fs::read_to_string(&modulemap_path).expect("module.modulemap must exist");

    // Verify header guards, C++ extern "C", opaque handle & callback typedefs.
    for token in [
        "#ifndef PORTGATE_CLIENT_FFI_H",
        "#define PORTGATE_CLIENT_FFI_H",
        "#ifdef __cplusplus",
        "extern \"C\"",
        "typedef struct PgCoreHandle PgCoreHandle;",
        "typedef void (*PgStateCallback)(const char *snapshot_json, void *user_data);",
        "typedef void (*PgLogCallback)(const char *log_json, void *user_data);",
    ] {
        assert!(header.contains(token), "header missing expected declaration: {token}");
    }

    // Verify all 11 canonical C-ABI symbols are declared in the header.
    let expected_symbols = [
        "pg_core_create",
        "pg_core_destroy",
        "pg_core_import_bootstrap",
        "pg_core_connect",
        "pg_core_sync_mappings",
        "pg_core_renew",
        "pg_core_probe_targets",
        "pg_core_disconnect",
        "pg_core_get_snapshot",
        "pg_core_export_logs",
        "pg_string_free",
    ];
    for sym in expected_symbols {
        assert!(
            header.contains(&format!("{sym}(")),
            "header missing function prototype for {sym}"
        );
    }

    // Verify Swift module.modulemap contract.
    assert!(modulemap.contains("module PortGateFFI"));
    assert!(modulemap.contains("header \"portgate_client_ffi.h\""));
    assert!(modulemap.contains("export *"));

    // Locate or build `libportgate_client_ffi.a` in the current target profile directory.
    let staticlib_path = ensure_staticlib_built(&manifest_dir);
    assert!(
        staticlib_path.is_file(),
        "staticlib missing at {}",
        staticlib_path.display()
    );

    // Verify all 11 symbols are exported by the archive via `nm`.
    let nm_args: &[&str] = if cfg!(target_os = "macos") {
        &["-gU", "--no-llvm-bc"]
    } else {
        &["-g", "--defined-only"]
    };
    let nm_out = Command::new("nm")
        .args(nm_args)
        .arg(&staticlib_path)
        .output()
        .expect("run nm on staticlib");
    assert!(
        nm_out.status.success(),
        "nm failed: {}",
        String::from_utf8_lossy(&nm_out.stderr)
    );
    let nm_text = String::from_utf8_lossy(&nm_out.stdout);
    let sym_prefix = if cfg!(target_os = "macos") { "_" } else { "" };
    for sym in expected_symbols {
        let needle = format!(" {sym_prefix}{sym}");
        assert!(
            nm_text.lines().any(|line| line.ends_with(&needle)),
            "staticlib {} missing exported symbol {sym_prefix}{sym}",
            staticlib_path.display()
        );
    }

    // Compile, link, and execute a real C11 program exercising all 11 functions via the C header!
    let c_tmp = TempDir::new().unwrap();
    let c_src = c_tmp.path().join("ffi_smoke.c");
    let c_bin = c_tmp.path().join("ffi_smoke");

    let c_code = r#"
#include "portgate_client_ffi.h"
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

typedef struct {
    atomic_int destroyed;
    atomic_int state_count;
    atomic_int log_count;
    atomic_int after_destroy;
} Ctx;

static void on_state(const char *snapshot_json, void *user_data) {
    Ctx *ctx = (Ctx *)user_data;
    if (atomic_load(&ctx->destroyed)) {
        atomic_fetch_add(&ctx->after_destroy, 1);
        return;
    }
    if (snapshot_json == NULL || strstr(snapshot_json, "\"identity\"") == NULL) {
        fprintf(stderr, "invalid state_cb JSON\n");
        exit(10);
    }
    atomic_fetch_add(&ctx->state_count, 1);
}

static void on_log(const char *log_json, void *user_data) {
    Ctx *ctx = (Ctx *)user_data;
    if (atomic_load(&ctx->destroyed)) {
        atomic_fetch_add(&ctx->after_destroy, 1);
        return;
    }
    if (log_json == NULL || strstr(log_json, "\"message\"") == NULL) {
        fprintf(stderr, "invalid log_cb JSON\n");
        exit(11);
    }
    atomic_fetch_add(&ctx->log_count, 1);
}

static void expect_substr(char *resp, const char *needle, const char *label) {
    if (resp == NULL || strstr(resp, needle) == NULL) {
        fprintf(stderr, "[%s] expected '%s' in: %s\n", label, needle, resp ? resp : "(null)");
        pg_string_free(resp);
        exit(20);
    }
    pg_string_free(resp);
}

int main(int argc, char **argv) {
    if (argc != 4) {
        fprintf(stderr, "usage: %s <cfg_dir> <bootstrap_file> <zip_out>\n", argv[0]);
        return 2;
    }
    const char *cfg_dir = argv[1];
    const char *boot_file = argv[2];
    const char *zip_out = argv[3];

    pg_core_destroy(NULL);
    pg_string_free(NULL);

    Ctx ctx;
    atomic_init(&ctx.destroyed, 0);
    atomic_init(&ctx.state_count, 0);
    atomic_init(&ctx.log_count, 0);
    atomic_init(&ctx.after_destroy, 0);

    PgCoreHandle *h = pg_core_create(cfg_dir, cfg_dir, on_state, on_log, &ctx);
    if (h == NULL) {
        fprintf(stderr, "pg_core_create returned NULL\n");
        return 3;
    }

    expect_substr(pg_core_get_snapshot(h), "\"ok\":true", "get_snapshot_initial");
    expect_substr(pg_core_import_bootstrap(h, boot_file), "\"ok\":true", "import_bootstrap");
    expect_substr(pg_core_get_snapshot(h), "\"loaded\":true", "get_snapshot_loaded");

    /* Defensive validation checks through C ABI */
    expect_substr(
        pg_core_connect(h, NULL, 0, "[]"),
        "VALIDATION_FAILED",
        "connect_zero_duration"
    );
    expect_substr(
        pg_core_sync_mappings(h, NULL, "[{\"local_rule_id\":\"r1\",\"protocol\":\"tcp\",\"target_ip\":\"localhost\",\"target_port\":80}]"),
        "VALIDATION_FAILED",
        "sync_rejects_domain"
    );
    expect_substr(
        pg_core_renew(h, 0, NULL),
        "VALIDATION_FAILED",
        "renew_zero_extend"
    );

    /* Valid non-blocking commands */
    expect_substr(
        pg_core_probe_targets(h, "[{\"local_rule_id\":\"c-probe\",\"protocol\":\"tcp\",\"target_ip\":\"127.0.0.1\",\"target_port\":1}]"),
        "\"ok\":true",
        "probe_targets"
    );
    expect_substr(
        pg_core_sync_mappings(h, "c-remark", "[{\"local_rule_id\":\"c-rule\",\"protocol\":\"tcp\",\"target_ip\":\"127.0.0.1\",\"target_port\":22}]"),
        "\"ok\":true",
        "sync_mappings"
    );
    expect_substr(
        pg_core_connect(h, "c-session", 3600, "[{\"local_rule_id\":\"c-rule\",\"protocol\":\"tcp\",\"target_ip\":\"127.0.0.1\",\"target_port\":22}]"),
        "\"ok\":true",
        "connect"
    );
    expect_substr(
        pg_core_renew(h, 600, "c-renew"),
        "\"ok\":true",
        "renew"
    );
    expect_substr(pg_core_disconnect(h), "\"ok\":true", "disconnect");
    expect_substr(pg_core_export_logs(h, zip_out), "\"ok\":true", "export_logs");

    usleep(50000);
    pg_core_destroy(h);
    atomic_store(&ctx.destroyed, 1);
    usleep(80000);

    if (atomic_load(&ctx.state_count) == 0) {
        fprintf(stderr, "expected at least one state_cb invocation\n");
        return 30;
    }
    if (atomic_load(&ctx.after_destroy) != 0) {
        fprintf(stderr, "callbacks fired after pg_core_destroy: %d\n", atomic_load(&ctx.after_destroy));
        return 31;
    }
    return 0;
}
"#;
    fs::write(&c_src, c_code).unwrap();

    let mut clang_cmd = Command::new("clang");
    clang_cmd
        .args(["-std=c11", "-Wall", "-Wextra", "-Werror"])
        .arg("-I")
        .arg(&include_dir)
        .arg(&c_src)
        .arg(&staticlib_path)
        .arg("-o")
        .arg(&c_bin);

    if cfg!(target_os = "macos") {
        clang_cmd.args([
            "-fsanitize=address",
            "-g",
            "-framework",
            "Security",
            "-framework",
            "CoreFoundation",
            "-framework",
            "SystemConfiguration",
            "-liconv",
            "-lm",
        ]);
    } else {
        clang_cmd.args(["-lpthread", "-ldl", "-lm"]);
    }

    let compile_out = clang_cmd.output().expect("invoke clang to compile C FFI smoke test");
    assert!(
        compile_out.status.success(),
        "clang compile/link failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&compile_out.stdout),
        String::from_utf8_lossy(&compile_out.stderr)
    );

    // Prepare bootstrap file & run compiled C binary.
    let run_cfg = c_tmp.path().join("cfg");
    fs::create_dir_all(&run_cfg).unwrap();
    let run_boot = c_tmp.path().join("c-bootstrap.json");
    fs::write(
        &run_boot,
        serde_json::to_vec(&sample_bootstrap("c-id-001", "C-Smoke-Node", "c-smoke-secret")).unwrap(),
    )
    .unwrap();
    let run_zip = c_tmp.path().join("c-logs.zip");

    let run_out = Command::new(&c_bin)
        .arg(&run_cfg)
        .arg(&run_boot)
        .arg(&run_zip)
        .output()
        .expect("execute compiled C FFI smoke binary");
    assert!(
        run_out.status.success(),
        "C FFI smoke binary failed (status {:?}):\nstdout: {}\nstderr: {}",
        run_out.status.code(),
        String::from_utf8_lossy(&run_out.stdout),
        String::from_utf8_lossy(&run_out.stderr)
    );
    assert!(run_zip.is_file(), "C smoke test should have created log ZIP");
}

fn ensure_staticlib_built(manifest_dir: &Path) -> PathBuf {
    let exe = std::env::current_exe().expect("current_exe");
    // Integration test exe sits in `<target_dir>/<profile>/deps/<bin>`.
    let profile_dir = exe
        .parent()
        .and_then(Path::parent)
        .expect("profile directory");
    let lib_name = if cfg!(windows) {
        "portgate_client_ffi.lib"
    } else {
        "libportgate_client_ffi.a"
    };
    let candidate = profile_dir.join(lib_name);

    let workspace_root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .expect("workspace root");

    let mut cmd = Command::new(env!("CARGO"));
    cmd.current_dir(workspace_root)
        .args(["build", "-p", "portgate-client-ffi", "--lib"]);
    if profile_dir
        .file_name()
        .is_some_and(|n| n == "release")
    {
        cmd.arg("--release");
    }
    let status = cmd.status().expect("cargo build -p portgate-client-ffi --lib");
    assert!(status.success(), "building portgate-client-ffi staticlib failed");

    if candidate.is_file() {
        candidate
    } else {
        workspace_root.join("target").join("debug").join(lib_name)
    }
}
