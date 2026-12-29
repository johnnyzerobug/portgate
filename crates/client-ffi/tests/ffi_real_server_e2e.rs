//! Real end-to-end integration test driving a live `portgate-server` purely through the
//! C-ABI (`portgate-client-ffi`): bootstrap import -> TLS/QUIC connect -> real TCP data
//! forwarding -> live `state_cb` snapshots -> incremental `sync_mappings` -> `renew` ->
//! local `probe_targets` -> sanitized `log_cb` & `export_logs` -> graceful `pg_core_destroy`.

use std::ffi::{c_void, CStr, CString};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::raw::c_char;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use portgate_client_ffi::{
    pg_core_connect, pg_core_create, pg_core_destroy, pg_core_disconnect, pg_core_export_logs,
    pg_core_get_snapshot, pg_core_import_bootstrap, pg_core_probe_targets, pg_core_renew,
    pg_core_sync_mappings, pg_string_free, FfiImportBootstrapData,
};
use portgate_protocol::{
    BootstrapConfig, ClientStateSnapshot, ConnectionPhase, FfiResponse, IpcExportLogsData,
    LogEvent, MappingProtocol, MappingRuleInput, MappingStatus, SessionStatus, TargetHealth,
};
use serde::de::DeserializeOwned;
use serde_json::{json, Value};
use tempfile::TempDir;

// ============================================================================
// Managed `portgate-server` Process & Zero-Dependency Plain HTTP/1.1 Helper
// ============================================================================

struct ServerProcess {
    child: Child,
    plain_http_addr: SocketAddr,
    stdout_buf: Arc<Mutex<Vec<String>>>,
    stderr_buf: Arc<Mutex<Vec<String>>>,
}

impl ServerProcess {
    fn start(data_dir: &Path) -> Self {
        let server_bin = ensure_server_binary_built();
        let mut cmd = Command::new(&server_bin);
        cmd.args([
            "--listen",
            "127.0.0.1:0",
            "--plain-http-listen",
            "127.0.0.1:0",
            "--public-host",
            "127.0.0.1",
            "--enable-quic",
            "true",
            "--log-level",
            "info",
        ])
        .arg("--data-dir")
        .arg(data_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

        let mut child = cmd.spawn().expect("spawn portgate-server");
        let stdout_buf = Arc::new(Mutex::new(Vec::new()));
        let stderr_buf = Arc::new(Mutex::new(Vec::new()));

        let (tx, rx) = std::sync::mpsc::channel::<String>();
        if let Some(stdout) = child.stdout.take() {
            let buf = Arc::clone(&stdout_buf);
            thread::spawn(move || {
                let reader = BufReader::new(stdout);
                for line in reader.lines().map_while(Result::ok) {
                    let _ = tx.send(line.clone());
                    buf.lock().push(line);
                }
            });
        }
        if let Some(stderr) = child.stderr.take() {
            let buf = Arc::clone(&stderr_buf);
            thread::spawn(move || {
                let reader = BufReader::new(stderr);
                for line in reader.lines().map_while(Result::ok) {
                    buf.lock().push(line);
                }
            });
        }

        let mut tls_ready = false;
        let mut plain_http_addr: Option<SocketAddr> = None;
        let mut cert_ready = false;
        let deadline = Instant::now() + Duration::from_secs(15);

        while Instant::now() < deadline {
            let remain = deadline.saturating_duration_since(Instant::now());
            match rx.recv_timeout(remain) {
                Ok(line) => {
                    if line.contains("https://") {
                        tls_ready = true;
                    }
                    if let Some(rest) = line.split("http://").nth(1) {
                        if let Some(addr_str) = rest.split_whitespace().next() {
                            if let Ok(addr) = addr_str.parse::<SocketAddr>() {
                                plain_http_addr = Some(addr);
                            }
                        }
                    }
                    if line.contains("TLS Cert SHA-256 :") {
                        cert_ready = true;
                    }
                    if tls_ready && plain_http_addr.is_some() && cert_ready {
                        break;
                    }
                }
                Err(_) => break,
            }
        }

        let plain_http_addr = plain_http_addr.unwrap_or_else(|| {
            panic!(
                "portgate-server failed to start in time:\nstdout:\n{}\nstderr:\n{}",
                stdout_buf.lock().join("\n"),
                stderr_buf.lock().join("\n")
            )
        });

        Self {
            child,
            plain_http_addr,
            stdout_buf,
            stderr_buf,
        }
    }

    fn dump_logs(&self) -> String {
        format!(
            "stdout:\n{}\nstderr:\n{}",
            self.stdout_buf.lock().join("\n"),
            self.stderr_buf.lock().join("\n")
        )
    }
}

impl Drop for ServerProcess {
    fn drop(&mut self) {
        if let Ok(None) = self.child.try_wait() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

fn ensure_server_binary_built() -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .expect("workspace root");
    let exe = std::env::current_exe().expect("current_exe");
    let profile_dir = exe
        .parent()
        .and_then(Path::parent)
        .expect("profile dir");
    let bin_name = format!("portgate-server{}", std::env::consts::EXE_SUFFIX);
    let candidate = profile_dir.join(&bin_name);
    if candidate.is_file() {
        return candidate;
    }
    let debug_candidate = workspace_root.join("target").join("debug").join(&bin_name);
    if debug_candidate.is_file() {
        return debug_candidate;
    }

    let status = Command::new(env!("CARGO"))
        .current_dir(workspace_root)
        .args(["build", "-p", "portgate-server", "--bin", "portgate-server"])
        .status()
        .expect("build portgate-server binary");
    assert!(status.success(), "cargo build portgate-server failed");
    assert!(
        debug_candidate.is_file(),
        "portgate-server binary not found at {}",
        debug_candidate.display()
    );
    debug_candidate
}

struct HttpResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
}

fn http_request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
    content_type: Option<&str>,
    body: &[u8],
) -> HttpResponse {
    let mut stream = TcpStream::connect(addr).expect("connect to server plain HTTP port");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(10)))
        .unwrap();

    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    if let Some(ct) = content_type {
        req.push_str(&format!("Content-Type: {ct}\r\n"));
    }
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");

    stream.write_all(req.as_bytes()).unwrap();
    if !body.is_empty() {
        stream.write_all(body).unwrap();
    }
    stream.flush().unwrap();

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let split_pos = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("valid HTTP response headers");
    let head_text = String::from_utf8_lossy(&raw[..split_pos]).into_owned();
    let body_bytes = &raw[split_pos + 4..];

    let mut lines = head_text.lines();
    let status_line = lines.next().expect("HTTP status line");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .expect("HTTP status code")
        .parse()
        .expect("numeric HTTP status");

    let mut headers = Vec::new();
    let mut is_chunked = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_owned();
            if key == "transfer-encoding" && val.to_ascii_lowercase().contains("chunked") {
                is_chunked = true;
            }
            headers.push((key, val));
        }
    }

    let decoded_body = if is_chunked {
        decode_chunked(body_bytes)
    } else {
        body_bytes.to_vec()
    };

    HttpResponse {
        status,
        headers,
        body: String::from_utf8_lossy(&decoded_body).into_owned(),
    }
}

fn decode_chunked(mut input: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(pos) = input.windows(2).position(|w| w == b"\r\n") {
        let size_str = std::str::from_utf8(&input[..pos])
            .unwrap_or("0")
            .split(';')
            .next()
            .unwrap_or("0")
            .trim();
        let size = usize::from_str_radix(size_str, 16).unwrap_or(0);
        input = &input[pos + 2..];
        if size == 0 || input.len() < size {
            break;
        }
        out.extend_from_slice(&input[..size]);
        input = &input[size..];
        if input.starts_with(b"\r\n") {
            input = &input[2..];
        }
    }
    out
}

fn provision_auto_identity_bootstrap(server: &ServerProcess) -> BootstrapConfig {
    let addr = server.plain_http_addr;

    // 1. Initialize admin account
    let setup_body = serde_json::to_vec(&json!({
        "username": "ffiadmin",
        "password": "PortGateFfiPassword123!"
    }))
    .unwrap();
    let setup_resp = http_request(
        addr,
        "POST",
        "/api/v1/auth/setup",
        &[],
        Some("application/json"),
        &setup_body,
    );
    assert_eq!(
        setup_resp.status,
        200,
        "setup failed ({}): {}\n{}",
        setup_resp.status,
        setup_resp.body,
        server.dump_logs()
    );
    let cookie = setup_resp
        .headers
        .iter()
        .find(|(k, _)| k == "set-cookie")
        .and_then(|(_, v)| v.split(';').next())
        .expect("pg_admin_session Set-Cookie")
        .to_owned();
    let setup_json: Value = serde_json::from_str(&setup_resp.body).unwrap();
    let csrf = setup_json["data"]["csrf_token"]
        .as_str()
        .expect("csrf_token")
        .to_owned();

    let auth_headers = [
        ("Cookie", cookie.as_str()),
        ("X-Requested-With", "PortGateFfiE2E"),
        ("X-CSRF-Token", csrf.as_str()),
    ];

    // 2. Upload a small dummy Linux amd64 artifact so one-time bootstrap script endpoint works
    let boundary = "----PortGateFfiBoundary7MA4YWxkTrZu0gW";
    let mut mp = Vec::new();
    for (name, val) in [
        ("platform", "linux"),
        ("arch", "amd64"),
        ("version", "0.4.0"),
    ] {
        mp.extend_from_slice(
            format!(
                "--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{val}\r\n"
            )
            .as_bytes(),
        );
    }
    mp.extend_from_slice(
        format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"portgate\"\r\nContent-Type: application/octet-stream\r\n\r\n"
        )
        .as_bytes(),
    );
    mp.extend_from_slice(b"#!/bin/sh\necho portgate-ffi-test\n");
    mp.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());

    let mp_ct = format!("multipart/form-data; boundary={boundary}");
    let art_resp = http_request(
        addr,
        "POST",
        "/api/v1/system/artifacts",
        &auth_headers,
        Some(&mp_ct),
        &mp,
    );
    assert_eq!(
        art_resp.status, 200,
        "artifact upload failed ({}): {}",
        art_resp.status, art_resp.body
    );

    // 3. Create an auto-approval identity
    let id_body = serde_json::to_vec(&json!({
        "name": "FFI-Real-E2E-Node",
        "group_tag": "wave4",
        "remark": "C-ABI real server test",
        "approval_mode": "auto",
        "max_concurrent_sessions": 4,
        "max_mappings_per_session": 10,
        "allowed_protocols": "both",
        "max_single_duration_sec": 14400,
        "max_total_duration_sec": 28800,
        "bandwidth_limit_kbps": 0
    }))
    .unwrap();
    let id_resp = http_request(
        addr,
        "POST",
        "/api/v1/identities",
        &auth_headers,
        Some("application/json"),
        &id_body,
    );
    assert_eq!(
        id_resp.status, 200,
        "create identity failed ({}): {}",
        id_resp.status, id_resp.body
    );
    let id_json: Value = serde_json::from_str(&id_resp.body).unwrap();
    let identity_id = id_json["data"]["id"]
        .as_str()
        .or_else(|| id_json["data"]["identity"]["id"].as_str())
        .unwrap_or_else(|| panic!("missing identity id in: {}", id_resp.body))
        .to_owned();

    // 4. Generate & consume one-time Linux bootstrap script to extract exact BootstrapConfig
    let token_body = serde_json::to_vec(&json!({ "arch": "amd64" })).unwrap();
    let token_resp = http_request(
        addr,
        "POST",
        &format!("/api/v1/identities/{identity_id}/linux-bootstrap"),
        &auth_headers,
        Some("application/json"),
        &token_body,
    );
    assert_eq!(
        token_resp.status, 200,
        "linux-bootstrap token failed ({}): {}",
        token_resp.status, token_resp.body
    );
    let token_json: Value = serde_json::from_str(&token_resp.body).unwrap();
    let download_url = token_json["data"]["download_url"]
        .as_str()
        .expect("download_url");
    let token_path = download_url
        .split("/api/v1/bootstrap/linux/")
        .nth(1)
        .expect("bootstrap token in download_url");

    let script_resp = http_request(
        addr,
        "GET",
        &format!("/api/v1/bootstrap/linux/{token_path}"),
        &[],
        None,
        &[],
    );
    assert_eq!(
        script_resp.status, 200,
        "consume bootstrap script failed ({}): {}",
        script_resp.status, script_resp.body
    );

    let start_marker = "cat <<'PORTGATE_BOOTSTRAP_EOF' > \"$BOOTSTRAP_FILE\"\n";
    let end_marker = "\nPORTGATE_BOOTSTRAP_EOF";
    let after_start = script_resp
        .body
        .split(start_marker)
        .nth(1)
        .expect("bootstrap script start marker");
    let json_text = after_start
        .split(end_marker)
        .next()
        .expect("bootstrap script end marker");

    serde_json::from_str(json_text)
        .unwrap_or_else(|e| panic!("failed to parse extracted bootstrap JSON ({e}): {json_text}"))
}

// ============================================================================
// Local Echo Server & FFI Callback Recorder
// ============================================================================

fn spawn_tcp_echo_server() -> (u16, Arc<AtomicBool>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind local echo server");
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_flag = Arc::clone(&stop);

    thread::spawn(move || {
        while !stop_flag.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut sock, _)) => {
                    thread::spawn(move || {
                        let _ = sock.set_nonblocking(false);
                        let _ = sock.set_read_timeout(Some(Duration::from_secs(5)));
                        let mut buf = [0u8; 4096];
                        while let Ok(n) = sock.read(&mut buf) {
                            if n == 0 {
                                break;
                            }
                            if sock.write_all(&buf[..n]).is_err() {
                                break;
                            }
                        }
                    });
                }
                Err(_) => thread::sleep(Duration::from_millis(10)),
            }
        }
    });
    (port, stop)
}

struct E2eRecorder {
    destroyed: AtomicBool,
    callbacks_after_destroy: AtomicUsize,
    states: Mutex<Vec<ClientStateSnapshot>>,
    logs: Mutex<Vec<LogEvent>>,
    raw_logs: Mutex<Vec<String>>,
}

impl E2eRecorder {
    fn new() -> Box<Self> {
        Box::new(Self {
            destroyed: AtomicBool::new(false),
            callbacks_after_destroy: AtomicUsize::new(0),
            states: Mutex::new(Vec::new()),
            logs: Mutex::new(Vec::new()),
            raw_logs: Mutex::new(Vec::new()),
        })
    }

    fn as_user_data(&self) -> *mut c_void {
        (self as *const Self as *mut Self).cast::<c_void>()
    }

    fn wait_for_state<F>(&self, timeout: Duration, label: &str, pred: F) -> ClientStateSnapshot
    where
        F: Fn(&ClientStateSnapshot) -> bool,
    {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(snap) = self.states.lock().iter().rev().find(|s| pred(s)).cloned() {
                return snap;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for state '{label}'; latest snapshot: {:?}",
                self.states.lock().last()
            );
            thread::sleep(Duration::from_millis(25));
        }
    }
}

unsafe extern "C" fn e2e_state_cb(snapshot_json: *const c_char, user_data: *mut c_void) {
    let rec = unsafe { &*(user_data.cast::<E2eRecorder>()) };
    if rec.destroyed.load(Ordering::SeqCst) {
        rec.callbacks_after_destroy.fetch_add(1, Ordering::SeqCst);
        return;
    }
    let text = unsafe { CStr::from_ptr(snapshot_json) }.to_str().unwrap();
    let snap: ClientStateSnapshot = serde_json::from_str(text).unwrap();
    rec.states.lock().push(snap);
}

unsafe extern "C" fn e2e_log_cb(log_json: *const c_char, user_data: *mut c_void) {
    let rec = unsafe { &*(user_data.cast::<E2eRecorder>()) };
    if rec.destroyed.load(Ordering::SeqCst) {
        rec.callbacks_after_destroy.fetch_add(1, Ordering::SeqCst);
        return;
    }
    let text = unsafe { CStr::from_ptr(log_json) }.to_str().unwrap();
    let ev: LogEvent = serde_json::from_str(text).unwrap();
    rec.raw_logs.lock().push(text.to_owned());
    rec.logs.lock().push(ev);
}

fn cstr(s: &str) -> CString {
    CString::new(s).unwrap()
}

unsafe fn take_ffi_json<T: DeserializeOwned>(raw: *mut c_char) -> (String, FfiResponse<T>) {
    assert!(!raw.is_null());
    let text = unsafe { CStr::from_ptr(raw) }.to_str().unwrap().to_owned();
    unsafe { pg_string_free(raw) };
    let env: FfiResponse<Value> = serde_json::from_str(&text)
        .unwrap_or_else(|e| panic!("failed to decode FFI JSON ({e}): {text}"));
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

// ============================================================================
// Real End-to-End C-ABI <-> `portgate-server` Verification Test
// ============================================================================

#[test]
fn ffi_real_server_connect_forward_sync_renew_probe_and_graceful_destroy() {
    let server_data = TempDir::new().unwrap();
    let client_cfg = TempDir::new().unwrap();
    let client_hint = TempDir::new().unwrap();
    let work_tmp = TempDir::new().unwrap();

    let server = ServerProcess::start(server_data.path());
    let bootstrap = provision_auto_identity_bootstrap(&server);
    let secret = bootstrap.identity_secret.clone();

    let boot_path = work_tmp.path().join("portgate-bootstrap.json");
    fs::write(&boot_path, serde_json::to_vec_pretty(&bootstrap).unwrap()).unwrap();

    let (echo_port_1, stop_echo_1) = spawn_tcp_echo_server();
    let (echo_port_2, stop_echo_2) = spawn_tcp_echo_server();

    let rec = E2eRecorder::new();
    let cfg_c = cstr(client_cfg.path().to_str().unwrap());
    let hint_c = cstr(client_hint.path().to_str().unwrap());

    // 1. Create FFI handle
    let handle = unsafe {
        pg_core_create(
            cfg_c.as_ptr(),
            hint_c.as_ptr(),
            Some(e2e_state_cb),
            Some(e2e_log_cb),
            rec.as_user_data(),
        )
    };
    assert!(!handle.is_null());

    // Wait for initial unloaded snapshot.
    rec.wait_for_state(Duration::from_secs(3), "initial unloaded", |s| {
        !s.identity.loaded
    });

    // 2. Import real server-generated bootstrap JSON via C-ABI
    let boot_c = cstr(boot_path.to_str().unwrap());
    let (import_raw, import_resp) = unsafe {
        take_ffi_json::<FfiImportBootstrapData>(pg_core_import_bootstrap(handle, boot_c.as_ptr()))
    };
    assert!(import_resp.ok, "import_bootstrap failed: {import_raw}");
    assert!(
        !import_raw.contains(&secret),
        "import_bootstrap response must NEVER leak identity_secret"
    );
    assert_eq!(import_resp.data.unwrap().identity_id, bootstrap.identity_id);

    // 3. Connect through real TLS/QUIC tunnel with mapping #1
    let m1 = vec![MappingRuleInput {
        local_rule_id: "echo-1".to_owned(),
        protocol: MappingProtocol::Tcp,
        target_ip: "127.0.0.1".to_owned(),
        target_port: echo_port_1,
        remark: Some("ffi echo 1".to_owned()),
    }];
    let m1_c = cstr(&serde_json::to_string(&m1).unwrap());
    let remark_c = cstr("ffi-e2e-session");
    let (_, conn_resp) =
        unsafe { take_ffi_json::<Value>(pg_core_connect(handle, remark_c.as_ptr(), 3600, m1_c.as_ptr())) };
    assert!(conn_resp.ok);

    let active_snap = rec.wait_for_state(Duration::from_secs(12), "active listening mapping #1", |s| {
        s.connection.phase == ConnectionPhase::Connected
            && s.session.status == Some(SessionStatus::Active)
            && s.mappings.len() == 1
            && s.mappings[0].status == MappingStatus::Listening
            && s.mappings[0].public_addr.is_some()
    });
    let pub_addr_1 = active_snap.mappings[0]
        .public_addr
        .clone()
        .expect("public_addr for echo-1");
    let orig_expires_ms = active_snap
        .session
        .expires_at_ms
        .expect("expires_at_ms present");

    // 4. Verify real TCP data-plane forwarding through the FFI-managed tunnel!
    {
        let mut client_sock = TcpStream::connect(&pub_addr_1)
            .unwrap_or_else(|e| panic!("connect to public port {pub_addr_1}: {e}"));
        client_sock
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let payload = b"hello-from-portgate-ffi-c-abi";
        client_sock.write_all(payload).unwrap();
        let mut reply = vec![0u8; payload.len()];
        client_sock.read_exact(&mut reply).unwrap();
        assert_eq!(reply, payload, "TCP tunnel echo payload mismatch");
    }

    // 5. Probe local targets via C-ABI (NULL -> probes active mappings) and verify snapshot writeback
    let (_, probe_resp) =
        unsafe { take_ffi_json::<Value>(pg_core_probe_targets(handle, ptr::null())) };
    assert!(probe_resp.ok);
    rec.wait_for_state(Duration::from_secs(5), "probe target health ok", |s| {
        s.mappings.iter().any(|m| {
            m.local_rule_id == "echo-1"
                && m.target_health == TargetHealth::Ok
                && m.probe_rtt_ms.is_some()
        })
    });

    // 6. Zero-downtime incremental sync_mappings adding mapping #2
    let m2 = vec![
        m1[0].clone(),
        MappingRuleInput {
            local_rule_id: "echo-2".to_owned(),
            protocol: MappingProtocol::Tcp,
            target_ip: "127.0.0.1".to_owned(),
            target_port: echo_port_2,
            remark: Some("ffi echo 2".to_owned()),
        },
    ];
    let m2_c = cstr(&serde_json::to_string(&m2).unwrap());
    let updated_remark_c = cstr("ffi-e2e-updated");
    let (_, sync_resp) = unsafe {
        take_ffi_json::<Value>(pg_core_sync_mappings(
            handle,
            updated_remark_c.as_ptr(),
            m2_c.as_ptr(),
        ))
    };
    assert!(sync_resp.ok);

    let synced_snap = rec.wait_for_state(Duration::from_secs(8), "2 listening mappings", |s| {
        s.mappings.len() == 2
            && s.mappings
                .iter()
                .all(|m| m.status == MappingStatus::Listening && m.public_addr.is_some())
    });
    let pub_addr_2 = synced_snap
        .mappings
        .iter()
        .find(|m| m.local_rule_id == "echo-2")
        .and_then(|m| m.public_addr.clone())
        .expect("public_addr for echo-2");
    assert_ne!(pub_addr_1, pub_addr_2);

    // 7. Renew session via C-ABI and verify expires_at_ms extends
    let reason_c = cstr("extend field maintenance");
    let (_, renew_resp) =
        unsafe { take_ffi_json::<Value>(pg_core_renew(handle, 1800, reason_c.as_ptr())) };
    assert!(renew_resp.ok);
    rec.wait_for_state(Duration::from_secs(8), "extended expires_at_ms", |s| {
        s.session
            .expires_at_ms
            .is_some_and(|exp| exp > orig_expires_ms)
    });

    // 8. Synchronous pg_core_get_snapshot & pg_core_export_logs
    let (snap_raw, snap_resp) =
        unsafe { take_ffi_json::<ClientStateSnapshot>(pg_core_get_snapshot(handle)) };
    assert!(snap_resp.ok);
    assert!(!snap_raw.contains(&secret));
    assert_eq!(snap_resp.data.unwrap().mappings.len(), 2);

    let zip_path = work_tmp.path().join("e2e-logs.zip");
    let zip_c = cstr(zip_path.to_str().unwrap());
    let (_, exp_resp) =
        unsafe { take_ffi_json::<IpcExportLogsData>(pg_core_export_logs(handle, zip_c.as_ptr())) };
    assert!(exp_resp.ok);
    assert!(exp_resp.data.unwrap().file_size > 0);

    // Verify all log_cb events received are sanitized (zero plaintext secret)
    {
        let raw_logs = rec.raw_logs.lock();
        assert!(!raw_logs.is_empty(), "expected sanitized log_cb events");
        for line in raw_logs.iter() {
            assert!(
                !line.contains(&secret),
                "identity_secret leaked into log_cb: {line}"
            );
        }
    }

    // 9. Explicit pg_core_disconnect -> verify Disconnected/Closed snapshot & port release,
    //    then reconnect and verify pg_core_destroy also gracefully disconnects within 3s.
    let (_, disc_resp) = unsafe { take_ffi_json::<Value>(pg_core_disconnect(handle)) };
    assert!(disc_resp.ok);
    rec.wait_for_state(Duration::from_secs(5), "explicit disconnect", |s| {
        s.connection.phase == ConnectionPhase::Disconnected
            && s.session.status == Some(SessionStatus::Closed)
    });

    // Reconnect briefly so pg_core_destroy also exercises live graceful disconnect.
    let (_, reconn_resp) =
        unsafe { take_ffi_json::<Value>(pg_core_connect(handle, remark_c.as_ptr(), 3600, m1_c.as_ptr())) };
    assert!(reconn_resp.ok);
    let reconn_snap = rec.wait_for_state(Duration::from_secs(12), "reconnected active mapping", |s| {
        s.connection.phase == ConnectionPhase::Connected
            && s.session.status == Some(SessionStatus::Active)
            && s.mappings.len() == 1
            && s.mappings[0].status == MappingStatus::Listening
            && s.mappings[0].public_addr.is_some()
    });
    let pub_addr_reconn = reconn_snap.mappings[0]
        .public_addr
        .clone()
        .expect("reconnected public_addr");

    // 10. Graceful pg_core_destroy while connected -> completes cleanly within 3s, 0 callbacks after return
    let destroy_started = Instant::now();
    unsafe { pg_core_destroy(handle) };
    let destroy_elapsed = destroy_started.elapsed();
    rec.destroyed.store(true, Ordering::SeqCst);
    assert!(
        destroy_elapsed < Duration::from_secs(3),
        "pg_core_destroy must complete within 3s graceful bound (took {destroy_elapsed:?})"
    );

    thread::sleep(Duration::from_millis(150));
    assert_eq!(
        rec.callbacks_after_destroy.load(Ordering::SeqCst),
        0,
        "strictly 0 callbacks allowed after pg_core_destroy"
    );

    // Verify server released the allocated public port cleanly after graceful close.
    let release_deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < release_deadline {
        if TcpStream::connect(&pub_addr_reconn).is_err() {
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    assert!(
        TcpStream::connect(&pub_addr_reconn).is_err(),
        "public port {pub_addr_reconn} should be closed after pg_core_destroy graceful disconnect"
    );

    stop_echo_1.store(true, Ordering::Relaxed);
    stop_echo_2.store(true, Ordering::Relaxed);
}
