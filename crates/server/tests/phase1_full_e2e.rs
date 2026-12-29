//! Wave 3 · Phase 1 Real Cross-Binary End-to-End Verification Suite.
//!
//! Spawns the REAL compiled `portgate-server` single binary and REAL compiled `portgate` CLI
//! binary (including executing the exact byte-for-byte binary extracted from downloaded
//! identity delivery ZIPs) to verify all 4 Phase 1 acceptance checklists end-to-end:
//!
//! 1. Single-binary TLS ALPN + QUIC boot, embedded React Web UI & SPA fallback, JS/CSS MIME
//!    verification, `/auth/status` -> `/auth/setup` -> `/auth/logout` -> `/auth/login` with
//!    Secure/HttpOnly/SameSite cookies + CSRF enforcement (`403 AUTH_CSRF_INVALID`), real
//!    `portgate` artifact upload + SHA-256 check, `auto` & `manual` identities, zero-tamper
//!    ZIP download (`X-Package-SHA256` + byte-for-byte binary equality + `portgate-bootstrap.json`),
//!    and one-time burn-after-reading Linux bootstrap token (`200` then `410 TOKEN_INVALID_OR_EXPIRED`).
//! 2. Dual concurrent `portgate run` instances sharing the same `auto` identity ZIP without
//!    eviction (distinct `session_id`, `instance_id`, disjoint public ports), real CLI
//!    `status` / `status --json` / `probe`, and `SIGKILL` crash + restart seamlessly resuming
//!    the exact original `session_id`, sticky public ports, and `expires_at_ms` countdown.
//! 3. Real TCP & UDP data-plane echo forwarding + live traffic counters, zero-downtime
//!    `portgate reload` keeping long-lived TCP connections alive in both `auto` and `manual`
//!    (`mapping_delta` approval) modes, `portgate renew` in `auto` and `manual` (`session_renew`
//!    with admin duration adjustment), second-level expiration fusing (`/adjust-ttl`) cutting
//!    active TCP streams + cooling port leases + stopping client reconnect, and sanitized
//!    `portgate export-logs` ZIP verification (zero plaintext `identity_secret`).
//! 4. Lock-free 3-tier source IP CIDR whitelist enforcement (global / session / mapping) across
//!    TCP & UDP, `/api/v1/overview` offline topology map (`geo_source = lan`) & KPI summary,
//!    secret rotation kicking live `portgate run` sessions and rejecting old bootstrap packages
//!    with `IDENTITY_SECRET_ROTATED`, and real-time `/api/v1/events/stream` SSE verification
//!    of all 6 canonical event types (`connected`, `approval.created`, `approval.decided`,
//!    `session.updated`, `mapping.updated`, `traffic.tick`).

use std::collections::{HashMap, HashSet};
use std::io::{BufRead, BufReader, Cursor, Read};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use portgate_protocol::{
    BootstrapConfig, ClientStateSnapshot, ConnectionPhase, ErrorCode, MappingStatus, SessionStatus,
    TerminateReason, TransportKind,
};
use portgate_server::domain::sha256_hex;
use portgate_transport::init_crypto_provider;
use reqwest::header::{HeaderMap, HeaderValue, CONTENT_TYPE, SET_COOKIE};
use reqwest::multipart::{Form, Part};
use reqwest::{Client, Method, StatusCode};
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use zip::ZipArchive;

// ============================================================================
// Managed Child Process & Binary Locator Helpers
// ============================================================================

struct ManagedProcess {
    label: String,
    child: Child,
    stdout_lines: Arc<Mutex<Vec<String>>>,
    stderr_lines: Arc<Mutex<Vec<String>>>,
}

impl ManagedProcess {
    fn spawn(label: impl Into<String>, mut cmd: Command) -> (Self, mpsc::UnboundedReceiver<String>) {
        let label = label.into();
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = cmd
            .spawn()
            .unwrap_or_else(|e| panic!("failed to spawn {label}: {e}"));

        let stdout_lines = Arc::new(Mutex::new(Vec::new()));
        let stderr_lines = Arc::new(Mutex::new(Vec::new()));
        let (line_tx, line_rx) = mpsc::unbounded_channel();

        if let Some(stdout) = child.stdout.take() {
            let buf = Arc::clone(&stdout_lines);
            std::thread::spawn(move || {
                let reader = BufReader::new(stdout);
                for line in reader.lines().map_while(Result::ok) {
                    let _ = line_tx.send(line.clone());
                    buf.lock().unwrap().push(line);
                }
            });
        }
        if let Some(stderr) = child.stderr.take() {
            let buf = Arc::clone(&stderr_lines);
            std::thread::spawn(move || {
                let reader = BufReader::new(stderr);
                for line in reader.lines().map_while(Result::ok) {
                    buf.lock().unwrap().push(line);
                }
            });
        }

        (
            Self {
                label,
                child,
                stdout_lines,
                stderr_lines,
            },
            line_rx,
        )
    }

    fn pid(&self) -> u32 {
        self.child.id()
    }

    /// Sends `SIGKILL` immediately (simulating abrupt crash / power cut with no graceful close).
    fn sigkill_and_wait(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }

    /// Sends `SIGTERM` on Unix and waits up to `timeout` for clean exit.
    fn terminate_gracefully(&mut self, timeout: Duration) -> Option<std::process::ExitStatus> {
        #[cfg(unix)]
        {
            let pid = self.child.id().to_string();
            let _ = Command::new("kill")
                .args(["-TERM", &pid])
                .status();
        }
        #[cfg(not(unix))]
        {
            let _ = self.child.kill();
        }

        let deadline = Instant::now() + timeout;
        loop {
            match self.child.try_wait() {
                Ok(Some(status)) => return Some(status),
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = self.child.kill();
                        return self.child.wait().ok();
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
                Err(_) => return None,
            }
        }
    }

    fn dump_logs(&self) -> String {
        let out = self.stdout_lines.lock().unwrap().join("\n");
        let err = self.stderr_lines.lock().unwrap().join("\n");
        format!(
            "=== {} (pid={}) stdout ===\n{}\n=== {} stderr ===\n{}",
            self.label, self.pid(), out, self.label, err
        )
    }
}

impl Drop for ManagedProcess {
    fn drop(&mut self) {
        if let Ok(None) = self.child.try_wait() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

struct RealServerHandle {
    proc: ManagedProcess,
    tls_addr: SocketAddr,
    quic_addr: Option<SocketAddr>,
    cert_sha256: String,
}

impl RealServerHandle {
    async fn start(server_bin: &Path, data_dir: &Path, enable_quic: bool) -> Self {
        let mut cmd = Command::new(server_bin);
        cmd.arg("--listen")
            .arg("127.0.0.1:0")
            .arg("--public-host")
            .arg("127.0.0.1")
            .arg("--data-dir")
            .arg(data_dir)
            .arg("--enable-quic")
            .arg(if enable_quic { "true" } else { "false" })
            .arg("--log-level")
            .arg("info");

        let (proc, mut stdout_rx) = ManagedProcess::spawn("portgate-server", cmd);

        let mut tls_addr: Option<SocketAddr> = None;
        let mut quic_addr: Option<SocketAddr> = None;
        let mut cert_sha256: Option<String> = None;

        let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
        while tokio::time::Instant::now() < deadline {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            match tokio::time::timeout(remaining, stdout_rx.recv()).await {
                Ok(Some(line)) => {
                    if let Some(rest) = line.split("https://").nth(1) {
                        if let Some(addr_str) = rest.split_whitespace().next() {
                            if let Ok(addr) = addr_str.parse::<SocketAddr>() {
                                tls_addr = Some(addr);
                            }
                        }
                    }
                    if let Some(rest) = line.split("udp://").nth(1) {
                        if let Some(addr_str) = rest.split_whitespace().next() {
                            if let Ok(addr) = addr_str.parse::<SocketAddr>() {
                                quic_addr = Some(addr);
                            }
                        }
                    }
                    if let Some(rest) = line.split("TLS Cert SHA-256 :").nth(1) {
                        let fp = rest.trim().to_owned();
                        if fp.len() == 64 {
                            cert_sha256 = Some(fp);
                        }
                    }
                    if tls_addr.is_some() && cert_sha256.is_some() {
                        break;
                    }
                }
                Ok(None) => {
                    panic!(
                        "portgate-server exited prematurely during startup:\n{}",
                        proc.dump_logs()
                    );
                }
                Err(_) => break,
            }
        }

        let tls_addr = tls_addr.unwrap_or_else(|| {
            panic!(
                "timed out waiting for portgate-server TLS address:\n{}",
                proc.dump_logs()
            )
        });
        let cert_sha256 = cert_sha256.unwrap_or_else(|| {
            panic!(
                "timed out waiting for portgate-server cert fingerprint:\n{}",
                proc.dump_logs()
            )
        });

        Self {
            proc,
            tls_addr,
            quic_addr,
            cert_sha256,
        }
    }
}

fn locate_real_binaries() -> (PathBuf, PathBuf) {
    let server_bin = PathBuf::from(env!("CARGO_BIN_EXE_portgate-server"));
    assert!(
        server_bin.is_file(),
        "portgate-server binary missing at {}",
        server_bin.display()
    );
    let bin_dir = server_bin
        .parent()
        .expect("server binary should have parent directory");
    let cli_name = format!("portgate{}", std::env::consts::EXE_SUFFIX);
    let cli_bin = bin_dir.join(cli_name);

    if !cli_bin.is_file() {
        let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .expect("workspace root");
        let status = Command::new(env!("CARGO"))
            .current_dir(workspace_root)
            .args(["build", "--bin", "portgate"])
            .status()
            .expect("failed to build portgate binary");
        assert!(status.success(), "cargo build --bin portgate failed");
    }
    assert!(
        cli_bin.is_file(),
        "portgate CLI binary missing at {}",
        cli_bin.display()
    );
    (server_bin, cli_bin)
}

fn run_cli_sync(cli_bin: &Path, args: &[&str]) -> Output {
    Command::new(cli_bin)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .unwrap_or_else(|e| panic!("failed to execute {} {:?}: {e}", cli_bin.display(), args))
}

async fn run_cli(cli_bin: &Path, args: Vec<String>) -> Output {
    let bin = cli_bin.to_path_buf();
    tokio::task::spawn_blocking(move || {
        Command::new(&bin)
            .args(&args)
            .stdin(Stdio::null())
            .output()
            .unwrap_or_else(|e| panic!("failed to execute {} {:?}: {e}", bin.display(), args))
    })
    .await
    .expect("spawn_blocking cli")
}

async fn query_cli_status(cli_bin: &Path, socket: &Path) -> Result<ClientStateSnapshot, String> {
    let out = run_cli(
        cli_bin,
        vec![
            "status".to_owned(),
            "--json".to_owned(),
            "--socket".to_owned(),
            socket.display().to_string(),
        ],
    )
    .await;
    if !out.status.success() {
        return Err(format!(
            "exit={:?} stderr={}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    serde_json::from_slice::<ClientStateSnapshot>(&out.stdout).map_err(|e| {
        format!(
            "invalid status JSON: {e}\nraw={}",
            String::from_utf8_lossy(&out.stdout)
        )
    })
}

async fn wait_for_cli_state<F>(
    cli_bin: &Path,
    socket: &Path,
    proc: &ManagedProcess,
    timeout: Duration,
    desc: &str,
    predicate: F,
) -> ClientStateSnapshot
where
    F: Fn(&ClientStateSnapshot) -> bool,
{
    let deadline = tokio::time::Instant::now() + timeout;
    let mut last_err = String::new();
    let mut last_snap: Option<ClientStateSnapshot> = None;

    while tokio::time::Instant::now() < deadline {
        match query_cli_status(cli_bin, socket).await {
            Ok(snap) => {
                if predicate(&snap) {
                    return snap;
                }
                last_snap = Some(snap);
            }
            Err(err) => {
                last_err = err;
            }
        }
        tokio::time::sleep(Duration::from_millis(120)).await;
    }

    panic!(
        "timed out waiting for CLI condition '{desc}'\nlast_snap={:#?}\nlast_err={}\n{}",
        last_snap,
        last_err,
        proc.dump_logs()
    );
}

fn spawn_portgate_run(
    label: &str,
    portgate_bin: &Path,
    config_path: &Path,
    config_dir: &Path,
    socket_path: &Path,
    duration_override: Option<&str>,
) -> ManagedProcess {
    let mut cmd = Command::new(portgate_bin);
    cmd.arg("run")
        .arg("--config")
        .arg(config_path)
        .arg("--config-dir")
        .arg(config_dir)
        .arg("--socket")
        .arg(socket_path);
    if let Some(dur) = duration_override {
        cmd.arg("--duration").arg(dur);
    }
    // Note: we deliberately omit `--bootstrap-dir` when running the extracted binary so
    // ClientCore exercises real sibling `portgate-bootstrap.json` auto-discovery via current_exe()!
    let (proc, _rx) = ManagedProcess::spawn(label, cmd);
    proc
}

// ============================================================================
// HTTP Admin API & SSE Collector Helpers
// ============================================================================

struct AdminHttp {
    http: Client,
    base_url: String,
    csrf_token: Option<String>,
}

impl AdminHttp {
    fn new(tls_addr: SocketAddr) -> Self {
        init_crypto_provider();
        let http = Client::builder()
            .danger_accept_invalid_certs(true)
            .cookie_store(true)
            .timeout(Duration::from_secs(20))
            .build()
            .expect("reqwest client");
        Self {
            http,
            base_url: format!("https://127.0.0.1:{}", tls_addr.port()),
            csrf_token: None,
        }
    }

    fn url(&self, path: &str) -> String {
        format!("{}{}", self.base_url, path)
    }

    fn csrf_headers(&self) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert("X-Requested-With", HeaderValue::from_static("XMLHttpRequest"));
        if let Some(ref tok) = self.csrf_token {
            h.insert("X-CSRF-Token", HeaderValue::from_str(tok).unwrap());
        }
        h
    }

    async fn api_json(
        &self,
        method: Method,
        path: &str,
        payload: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut req = self.http.request(method.clone(), self.url(path));
        if method != Method::GET && method != Method::HEAD {
            req = req.headers(self.csrf_headers());
        }
        if let Some(body) = payload {
            req = req.json(&body);
        }
        let resp = req.send().await.expect("api request");
        let status = resp.status();
        let text = resp.text().await.expect("api body text");
        let json = serde_json::from_str(&text).unwrap_or_else(|_| json!({ "raw": text }));
        (status, json)
    }

    async fn create_identity(
        &self,
        name: &str,
        approval_mode: &str,
        max_concurrent_sessions: u32,
    ) -> String {
        let (status, body) = self
            .api_json(
                Method::POST,
                "/api/v1/identities",
                Some(json!({
                    "name": name,
                    "group_tag": "phase1-e2e",
                    "remark": format!("e2e {approval_mode} identity"),
                    "approval_mode": approval_mode,
                    "max_concurrent_sessions": max_concurrent_sessions,
                    "max_mappings_per_session": 10,
                    "allowed_protocols": "both",
                    "max_single_duration_sec": 7200,
                    "max_total_duration_sec": 28800,
                    "bandwidth_limit_kbps": 0,
                    "total_expires_at_ms": null
                })),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "create identity failed: {body}");
        body["data"]["id"].as_str().unwrap().to_owned()
    }
}

#[derive(Debug, Clone)]
struct SseRecord {
    id: u64,
    event: String,
    data: Value,
}

async fn start_sse_collector(
    tls_addr: SocketAddr,
    username: &str,
    password: &str,
) -> (Arc<Mutex<Vec<SseRecord>>>, tokio::task::JoinHandle<()>) {
    let base_url = format!("https://127.0.0.1:{}", tls_addr.port());
    let sse_http = Client::builder()
        .danger_accept_invalid_certs(true)
        .cookie_store(true)
        .build()
        .expect("sse reqwest client");

    let login = sse_http
        .post(format!("{base_url}/api/v1/auth/login"))
        .header("X-Requested-With", "XMLHttpRequest")
        .json(&json!({ "username": username, "password": password }))
        .send()
        .await
        .expect("sse login");
    assert_eq!(login.status(), StatusCode::OK);

    let mut resp = sse_http
        .get(format!("{base_url}/api/v1/events/stream"))
        .send()
        .await
        .expect("sse connect");
    assert_eq!(resp.status(), StatusCode::OK);
    let ct = resp
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(
        ct.contains("text/event-stream"),
        "expected text/event-stream, got '{ct}'"
    );

    let records = Arc::new(Mutex::new(Vec::<SseRecord>::new()));
    let records_clone = Arc::clone(&records);

    let handle = tokio::spawn(async move {
        let mut buf = String::new();
        while let Ok(Some(chunk)) = resp.chunk().await {
            buf.push_str(&String::from_utf8_lossy(&chunk));
            while let Some(pos) = buf.find("\n\n") {
                let block = buf[..pos].to_owned();
                buf.drain(..pos + 2);

                let mut ev_id = 0u64;
                let mut ev_name = String::new();
                let mut data_lines = Vec::new();
                for line in block.lines() {
                    if let Some(rest) = line.strip_prefix("id:") {
                        ev_id = rest.trim().parse().unwrap_or(0);
                    } else if let Some(rest) = line.strip_prefix("event:") {
                        ev_name = rest.trim().to_owned();
                    } else if let Some(rest) = line.strip_prefix("data:") {
                        data_lines.push(rest.trim_start().to_owned());
                    }
                }
                if !ev_name.is_empty() && !data_lines.is_empty() {
                    let joined = data_lines.join("\n");
                    if let Ok(parsed) = serde_json::from_str::<Value>(&joined) {
                        records_clone.lock().unwrap().push(SseRecord {
                            id: ev_id,
                            event: ev_name,
                            data: parsed,
                        });
                    }
                }
            }
        }
    });

    (records, handle)
}

// ============================================================================
// Local Echo Backends & ZIP / Network Probe Helpers
// ============================================================================

async fn spawn_tcp_echo_server(cancel: CancellationToken) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let accept = tokio::select! {
                _ = cancel.cancelled() => break,
                res = listener.accept() => res,
            };
            let Ok((mut stream, _)) = accept else {
                break;
            };
            let c = cancel.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 8192];
                loop {
                    let n = tokio::select! {
                        _ = c.cancelled() => break,
                        r = stream.read(&mut buf) => match r {
                            Ok(0) | Err(_) => break,
                            Ok(n) => n,
                        },
                    };
                    if stream.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    addr
}

async fn spawn_udp_echo_server(cancel: CancellationToken) -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        loop {
            let (n, peer) = tokio::select! {
                _ = cancel.cancelled() => break,
                r = socket.recv_from(&mut buf) => match r {
                    Ok(pair) => pair,
                    Err(_) => break,
                },
            };
            let _ = socket.send_to(&buf[..n], peer).await;
        }
    });
    addr
}

fn extract_delivery_zip(zip_bytes: &[u8], dest_dir: &Path) -> (PathBuf, BootstrapConfig) {
    std::fs::create_dir_all(dest_dir).unwrap();
    let mut archive = ZipArchive::new(Cursor::new(zip_bytes)).expect("valid ZIP archive");

    let mut extracted_bin: Option<PathBuf> = None;
    let mut bootstrap_cfg: Option<BootstrapConfig> = None;

    for i in 0..archive.len() {
        let mut file = archive.by_index(i).unwrap();
        let name = file.name().to_owned();
        let out_path = dest_dir.join(&name);
        if file.is_dir() {
            std::fs::create_dir_all(&out_path).unwrap();
            continue;
        }
        if let Some(parent) = out_path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes).unwrap();
        std::fs::write(&out_path, &bytes).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = file.unix_mode().unwrap_or(if name == "portgate" { 0o755 } else { 0o600 });
            std::fs::set_permissions(&out_path, std::fs::Permissions::from_mode(mode)).unwrap();
        }

        if name == "portgate" {
            extracted_bin = Some(out_path);
        } else if name == "portgate-bootstrap.json" {
            let cfg: BootstrapConfig =
                serde_json::from_slice(&bytes).expect("valid portgate-bootstrap.json");
            cfg.validate().expect("bootstrap config must validate");
            bootstrap_cfg = Some(cfg);
        }
    }

    (
        extracted_bin.expect("ZIP must contain portgate binary"),
        bootstrap_cfg.expect("ZIP must contain sibling portgate-bootstrap.json"),
    )
}

fn extract_html_asset_paths(html: &str) -> (String, String) {
    let mut js_path = None;
    let mut css_path = None;
    for token in html.split('"') {
        if token.starts_with("/assets/") && token.ends_with(".js") && js_path.is_none() {
            js_path = Some(token.to_owned());
        } else if token.starts_with("/assets/") && token.ends_with(".css") && css_path.is_none() {
            css_path = Some(token.to_owned());
        }
    }
    (
        js_path.expect("index.html must reference an /assets/*.js bundle"),
        css_path.expect("index.html must reference an /assets/*.css stylesheet"),
    )
}

fn find_mapping_public_port(snap: &ClientStateSnapshot, rule_id: &str) -> Option<u16> {
    snap.mappings
        .iter()
        .find(|m| m.local_rule_id == rule_id)
        .and_then(|m| m.public_addr.as_deref())
        .and_then(|addr| addr.rsplit_once(':'))
        .and_then(|(_, port)| port.parse::<u16>().ok())
}

fn find_mapping_id(snap: &ClientStateSnapshot, rule_id: &str) -> Option<String> {
    snap.mappings
        .iter()
        .find(|m| m.local_rule_id == rule_id)
        .and_then(|m| m.mapping_id.clone())
}

async fn tcp_echo_once(port: u16, payload: &[u8]) -> Result<Vec<u8>, String> {
    let mut stream = tokio::time::timeout(
        Duration::from_secs(3),
        TcpStream::connect(("127.0.0.1", port)),
    )
    .await
    .map_err(|_| "tcp connect timeout".to_owned())?
    .map_err(|e| format!("tcp connect failed: {e}"))?;

    stream
        .write_all(payload)
        .await
        .map_err(|e| format!("tcp write failed: {e}"))?;

    let mut reply = vec![0u8; payload.len()];
    tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut reply))
        .await
        .map_err(|_| "tcp read timeout".to_owned())?
        .map_err(|e| format!("tcp read failed: {e}"))?;

    Ok(reply)
}

async fn tcp_echo_on_stream(stream: &mut TcpStream, payload: &[u8]) -> Result<(), String> {
    stream
        .write_all(payload)
        .await
        .map_err(|e| format!("write failed: {e}"))?;
    let mut reply = vec![0u8; payload.len()];
    tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut reply))
        .await
        .map_err(|_| "read timeout".to_owned())?
        .map_err(|e| format!("read failed: {e}"))?;
    if reply != payload {
        return Err(format!(
            "payload mismatch: expected {:?}, got {:?}",
            payload, reply
        ));
    }
    Ok(())
}

async fn udp_echo_once(port: u16, payload: &[u8], timeout: Duration) -> Result<Vec<u8>, String> {
    let sock = UdpSocket::bind("127.0.0.1:0")
        .await
        .map_err(|e| format!("udp bind failed: {e}"))?;
    sock.send_to(payload, ("127.0.0.1", port))
        .await
        .map_err(|e| format!("udp send failed: {e}"))?;
    let mut buf = vec![0u8; 2048];
    let (n, _) = tokio::time::timeout(timeout, sock.recv_from(&mut buf))
        .await
        .map_err(|_| "udp recv timeout".to_owned())?
        .map_err(|e| format!("udp recv failed: {e}"))?;
    buf.truncate(n);
    Ok(buf)
}

fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
}

// ============================================================================
// Comprehensive Real Cross-Binary Phase 1 E2E Test
// ============================================================================

#[tokio::test]
async fn phase1_full_cross_binary_e2e() {
    init_crypto_provider();
    let (server_bin, cli_bin) = locate_real_binaries();

    // Use a short `/tmp/pg-e2e-*` temp directory so macOS Unix domain socket paths stay well under 104 bytes.
    let root: TempDir = tempfile::Builder::new()
        .prefix("pg-e2e-")
        .tempdir_in("/tmp")
        .expect("create /tmp tempdir");
    let server_data_dir = root.path().join("srv");

    // ========================================================================
    // CHECKLIST 1: Single-binary startup, embedded Web UI, auth/CSRF,
    //              real binary artifact upload, dual identities, zero-tamper ZIP,
    //              and burn-after-reading Linux bootstrap token
    // ========================================================================
    let mut server = RealServerHandle::start(&server_bin, &server_data_dir, true).await;
    assert_eq!(server.cert_sha256.len(), 64);
    assert!(
        server.quic_addr.is_some(),
        "QUIC UDP ingress should be active when --enable-quic true"
    );

    let mut admin = AdminHttp::new(server.tls_addr);

    // 1.1 Verify GET / and SPA fallback GET /approvals return real embedded React index.html
    let root_resp = admin.http.get(admin.url("/")).send().await.unwrap();
    assert_eq!(root_resp.status(), StatusCode::OK);
    let root_ct = root_resp
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(
        root_ct.starts_with("text/html"),
        "GET / Content-Type must be text/html, got '{root_ct}'"
    );
    let index_html = root_resp.text().await.unwrap();
    assert!(
        index_html.contains("<div id=\"root\"") && index_html.contains("PortGate"),
        "GET / must serve real embedded React index.html"
    );

    let spa_resp = admin.http.get(admin.url("/approvals")).send().await.unwrap();
    assert_eq!(spa_resp.status(), StatusCode::OK);
    assert!(spa_resp
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .starts_with("text/html"));
    assert_eq!(
        spa_resp.text().await.unwrap(),
        index_html,
        "GET /approvals must SPA-fallback to identical index.html"
    );

    // Verify real JS & CSS assets download cleanly with proper Content-Type
    let (js_path, css_path) = extract_html_asset_paths(&index_html);
    let js_resp = admin.http.get(admin.url(&js_path)).send().await.unwrap();
    assert_eq!(js_resp.status(), StatusCode::OK);
    let js_ct = js_resp
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    assert!(
        js_ct.contains("javascript"),
        "JS asset Content-Type must contain javascript, got '{js_ct}'"
    );
    assert!(js_resp.bytes().await.unwrap().len() > 1024);

    let css_resp = admin.http.get(admin.url(&css_path)).send().await.unwrap();
    assert_eq!(css_resp.status(), StatusCode::OK);
    let css_ct = css_resp
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    assert!(
        css_ct.contains("text/css"),
        "CSS asset Content-Type must contain text/css, got '{css_ct}'"
    );
    assert!(css_resp.bytes().await.unwrap().len() > 512);

    // Verify unmatched /api/* returns JSON 404 (never SPA HTML)
    let api_404 = admin
        .http
        .get(admin.url("/api/v1/does-not-exist"))
        .send()
        .await
        .unwrap();
    assert_eq!(api_404.status(), StatusCode::NOT_FOUND);
    assert!(api_404
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .contains("application/json"));

    // 1.2 Auth status -> setup -> logout -> login (with Secure/HttpOnly/SameSite Cookie + CSRF)
    let (st, status_before) = admin.api_json(Method::GET, "/api/v1/auth/status", None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(status_before["data"]["initialized"], false);
    assert_eq!(status_before["data"]["authenticated"], false);

    let admin_user = "e2eadmin";
    let admin_pass = "PortGate#E2E!2026";
    let setup_resp = admin
        .http
        .post(admin.url("/api/v1/auth/setup"))
        .header("X-Requested-With", "XMLHttpRequest")
        .json(&json!({ "username": admin_user, "password": admin_pass }))
        .send()
        .await
        .unwrap();
    assert_eq!(setup_resp.status(), StatusCode::OK);
    let setup_cookie = setup_resp
        .headers()
        .get(SET_COOKIE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    assert!(
        setup_cookie.contains("pg_admin_session=")
            && setup_cookie.contains("HttpOnly")
            && setup_cookie.contains("SameSite=Lax")
            && setup_cookie.contains("Secure"),
        "setup Set-Cookie missing security attributes: {setup_cookie}"
    );
    let setup_body: Value = setup_resp.json().await.unwrap();
    admin.csrf_token = setup_body["data"]["csrf_token"].as_str().map(str::to_owned);
    assert!(admin.csrf_token.is_some());

    // Logout & re-login cleanly
    let (st, _) = admin.api_json(Method::POST, "/api/v1/auth/logout", None).await;
    assert_eq!(st, StatusCode::OK);
    admin.csrf_token = None;

    let login_resp = admin
        .http
        .post(admin.url("/api/v1/auth/login"))
        .header("X-Requested-With", "XMLHttpRequest")
        .json(&json!({ "username": admin_user, "password": admin_pass }))
        .send()
        .await
        .unwrap();
    assert_eq!(login_resp.status(), StatusCode::OK);
    let login_cookie = login_resp
        .headers()
        .get(SET_COOKIE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    assert!(
        login_cookie.contains("pg_admin_session=")
            && login_cookie.contains("HttpOnly")
            && login_cookie.contains("SameSite=Lax")
            && login_cookie.contains("Secure"),
        "login Set-Cookie missing security attributes: {login_cookie}"
    );
    let login_body: Value = login_resp.json().await.unwrap();
    admin.csrf_token = login_body["data"]["csrf_token"].as_str().map(str::to_owned);
    assert!(admin.csrf_token.is_some());

    // Verify missing CSRF headers on mutating endpoint returns 403 AUTH_CSRF_INVALID
    let no_csrf_resp = admin
        .http
        .post(admin.url("/api/v1/identities"))
        .json(&json!({ "name": "should-fail-csrf" }))
        .send()
        .await
        .unwrap();
    assert_eq!(no_csrf_resp.status(), StatusCode::FORBIDDEN);
    let no_csrf_body: Value = no_csrf_resp.json().await.unwrap();
    assert_eq!(no_csrf_body["code"], "AUTH_CSRF_INVALID");

    // 1.3 Upload real compiled `portgate` binary as linux/amd64 artifact and verify SHA-256
    let original_cli_bytes = std::fs::read(&cli_bin).expect("read compiled portgate binary");
    let expected_cli_sha256 = sha256_hex(&original_cli_bytes);
    let form = Form::new()
        .text("platform", "linux")
        .text("arch", "amd64")
        .text("version", env!("CARGO_PKG_VERSION").to_owned())
        .part(
            "file",
            Part::bytes(original_cli_bytes.clone()).file_name("portgate"),
        );
    let upload_resp = admin
        .http
        .post(admin.url("/api/v1/system/artifacts"))
        .headers(admin.csrf_headers())
        .multipart(form)
        .send()
        .await
        .unwrap();
    assert_eq!(upload_resp.status(), StatusCode::OK);
    let upload_json: Value = upload_resp.json().await.unwrap();
    assert_eq!(upload_json["data"]["sha256"], expected_cli_sha256);
    assert_eq!(
        upload_json["data"]["file_size"].as_u64(),
        Some(original_cli_bytes.len() as u64)
    );

    // Configure a dedicated port pool range (21000..=24999) to isolate from parallel test processes
    let (st, pool_resp) = admin
        .api_json(
            Method::PUT,
            "/api/v1/port-pool/config",
            Some(json!({
                "ranges": [{ "start": 21000, "end": 24999 }],
                "reserved_ports": [22, 80, 443, 8080, 8443],
                "cooldown_sec": 600
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "configure main E2E port pool failed: {pool_resp}");

    // 1.4 Create dual identities: `auto` (max_concurrent_sessions = 3) & `manual`
    let auto_id = admin.create_identity("site-auto-e2e", "auto", 3).await;
    let manual_id = admin.create_identity("site-manual-e2e", "manual", 3).await;

    // 1.5 Download identity ZIP packages for both identities, verify X-Package-SHA256 & zero-tamper binary
    let auto_pkg_resp = admin
        .http
        .get(admin.url(&format!(
            "/api/v1/identities/{auto_id}/package?platform=linux&arch=amd64"
        )))
        .send()
        .await
        .unwrap();
    assert_eq!(auto_pkg_resp.status(), StatusCode::OK);
    assert_eq!(
        auto_pkg_resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("application/zip")
    );
    let auto_pkg_hdr_sha = auto_pkg_resp
        .headers()
        .get("x-package-sha256")
        .and_then(|v| v.to_str().ok())
        .expect("X-Package-SHA256 header")
        .to_owned();
    let auto_zip_bytes = auto_pkg_resp.bytes().await.unwrap().to_vec();
    assert_eq!(sha256_hex(&auto_zip_bytes), auto_pkg_hdr_sha);

    let auto_pkg_dir = root.path().join("pkg-auto");
    let (auto_extracted_bin, auto_bootstrap) =
        extract_delivery_zip(&auto_zip_bytes, &auto_pkg_dir);
    assert_eq!(
        std::fs::read(&auto_extracted_bin).unwrap(),
        original_cli_bytes,
        "extracted portgate binary must be byte-for-byte identical to uploaded artifact (zero tamper)"
    );
    assert_eq!(auto_bootstrap.identity_id, auto_id);
    assert!(!auto_bootstrap.identity_secret.is_empty());
    assert_eq!(auto_bootstrap.server_host, "127.0.0.1");
    assert_eq!(auto_bootstrap.server_port, server.tls_addr.port());
    assert_eq!(
        auto_bootstrap.server_cert_sha256.as_deref(),
        Some(server.cert_sha256.as_str())
    );

    let manual_pkg_resp = admin
        .http
        .get(admin.url(&format!(
            "/api/v1/identities/{manual_id}/package?platform=linux&arch=amd64"
        )))
        .send()
        .await
        .unwrap();
    assert_eq!(manual_pkg_resp.status(), StatusCode::OK);
    let manual_pkg_hdr_sha = manual_pkg_resp
        .headers()
        .get("x-package-sha256")
        .and_then(|v| v.to_str().ok())
        .unwrap()
        .to_owned();
    let manual_zip_bytes = manual_pkg_resp.bytes().await.unwrap().to_vec();
    assert_eq!(sha256_hex(&manual_zip_bytes), manual_pkg_hdr_sha);

    let manual_pkg_dir = root.path().join("pkg-manual");
    let (manual_extracted_bin, manual_bootstrap) =
        extract_delivery_zip(&manual_zip_bytes, &manual_pkg_dir);
    assert_eq!(
        std::fs::read(&manual_extracted_bin).unwrap(),
        original_cli_bytes
    );
    assert_eq!(manual_bootstrap.identity_id, manual_id);
    assert!(!manual_bootstrap.identity_secret.is_empty());
    assert_eq!(manual_bootstrap.server_host, "127.0.0.1");
    assert_eq!(manual_bootstrap.server_port, server.tls_addr.port());
    assert_eq!(
        manual_bootstrap.server_cert_sha256.as_deref(),
        Some(server.cert_sha256.as_str())
    );

    // 1.6 Burn-after-reading Linux bootstrap token: first GET succeeds (200), second returns 410 TOKEN_INVALID_OR_EXPIRED
    let (st, boot_dto) = admin
        .api_json(
            Method::POST,
            &format!("/api/v1/identities/{auto_id}/linux-bootstrap"),
            Some(json!({ "arch": "amd64" })),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "linux-bootstrap failed: {boot_dto}");
    let download_url = boot_dto["data"]["download_url"].as_str().unwrap().to_owned();
    let token_path = download_url
        .split("/api/v1/")
        .nth(1)
        .map(|s| format!("/api/v1/{s}"))
        .expect("download_url must contain /api/v1/bootstrap/linux/<token>");

    let anon_http = Client::builder()
        .danger_accept_invalid_certs(true)
        .build()
        .unwrap();
    let first_boot = anon_http.get(admin.url(&token_path)).send().await.unwrap();
    assert_eq!(first_boot.status(), StatusCode::OK);
    let script = first_boot.text().await.unwrap();
    assert!(
        script.contains("portgate-bootstrap.json")
            && script.contains("chmod 600")
            && script.contains(&auto_id)
            && script.contains(&expected_cli_sha256),
        "bootstrap script missing expected content"
    );

    let second_boot = anon_http.get(admin.url(&token_path)).send().await.unwrap();
    assert_eq!(second_boot.status(), StatusCode::GONE);
    let second_json: Value = second_boot.json().await.unwrap();
    assert_eq!(second_json["code"], "TOKEN_INVALID_OR_EXPIRED");

    // Start live SSE event stream collector BEFORE Checklists 2-4 so it captures all 6 event types!
    let (sse_events, sse_task) =
        start_sse_collector(server.tls_addr, admin_user, admin_pass).await;
    let sse_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < sse_deadline {
        if sse_events.lock().unwrap().iter().any(|e| e.event == "connected") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        sse_events.lock().unwrap().iter().any(|e| e.event == "connected"),
        "SSE stream must immediately emit 'connected' event"
    );

    // ========================================================================
    // CHECKLIST 2: Dual concurrent instances (same auto identity ZIP, no eviction),
    //              CLI status/status --json/probe, and SIGKILL crash + resume preserving
    //              original session_id, sticky public ports, and expires_at_ms countdown
    // ========================================================================
    let echo_cancel = CancellationToken::new();
    let tcp_echo_1 = spawn_tcp_echo_server(echo_cancel.clone()).await;
    let tcp_echo_2 = spawn_tcp_echo_server(echo_cancel.clone()).await;
    let udp_echo_1 = spawn_udp_echo_server(echo_cancel.clone()).await;

    let inst1_dir = root.path().join("i1");
    let inst2_dir = root.path().join("i2");
    std::fs::create_dir_all(&inst1_dir).unwrap();
    std::fs::create_dir_all(&inst2_dir).unwrap();

    let inst1_sock = root.path().join("i1.sock");
    let inst2_sock = root.path().join("i2.sock");
    let inst1_cfg = inst1_dir.join("config.toml");
    let inst2_cfg = inst2_dir.join("config.toml");

    std::fs::write(
        &inst1_cfg,
        format!(
            "[session]\n\
             remark = \"auto-instance-1\"\n\
             default_duration = \"1h\"\n\n\
             [[mappings]]\n\
             id = \"tcp-1\"\n\
             protocol = \"tcp\"\n\
             target = \"127.0.0.1:{}\"\n\
             remark = \"echo tcp 1\"\n\n\
             [[mappings]]\n\
             id = \"udp-1\"\n\
             protocol = \"udp\"\n\
             target = \"127.0.0.1:{}\"\n\
             remark = \"echo udp 1\"\n",
            tcp_echo_1.port(),
            udp_echo_1.port()
        ),
    )
    .unwrap();

    std::fs::write(
        &inst2_cfg,
        format!(
            "[session]\n\
             remark = \"auto-instance-2\"\n\
             default_duration = \"1h\"\n\n\
             [[mappings]]\n\
             id = \"tcp-2\"\n\
             protocol = \"tcp\"\n\
             target = \"127.0.0.1:{}\"\n\
             remark = \"echo tcp 2\"\n",
            tcp_echo_2.port()
        ),
    )
    .unwrap();

    // Launch BOTH real instances from the exact extracted `auto` delivery package!
    let mut inst1_proc = spawn_portgate_run(
        "auto-inst1",
        &auto_extracted_bin,
        &inst1_cfg,
        &inst1_dir,
        &inst1_sock,
        None,
    );
    let inst2_proc = spawn_portgate_run(
        "auto-inst2",
        &auto_extracted_bin,
        &inst2_cfg,
        &inst2_dir,
        &inst2_sock,
        None,
    );

    let inst1_snap = wait_for_cli_state(
        &auto_extracted_bin,
        &inst1_sock,
        &inst1_proc,
        Duration::from_secs(15),
        "inst1 connected with tcp-1 and udp-1 listening",
        |s| {
            s.connection.phase == ConnectionPhase::Connected
                && s.session.status == Some(SessionStatus::Active)
                && s.session.expires_at_ms.is_some()
                && s.mappings.len() == 2
                && s.mappings
                    .iter()
                    .all(|m| m.status == MappingStatus::Listening && m.public_addr.is_some())
        },
    )
    .await;

    let inst2_snap = wait_for_cli_state(
        &auto_extracted_bin,
        &inst2_sock,
        &inst2_proc,
        Duration::from_secs(15),
        "inst2 connected with tcp-2 listening",
        |s| {
            s.connection.phase == ConnectionPhase::Connected
                && s.session.status == Some(SessionStatus::Active)
                && s.session.expires_at_ms.is_some()
                && s.mappings.len() == 1
                && s.mappings
                    .iter()
                    .all(|m| m.status == MappingStatus::Listening && m.public_addr.is_some())
        },
    )
    .await;

    let inst1_sid = inst1_snap.session.session_id.clone().unwrap();
    if server.quic_addr == Some(server.tls_addr) {
        assert_eq!(
            inst1_snap.connection.transport,
            TransportKind::Quic,
            "client should prefer QUIC when server QUIC UDP ingress shares the TLS port"
        );
    }
    let inst2_sid = inst2_snap.session.session_id.clone().unwrap();
    assert_ne!(
        inst1_sid, inst2_sid,
        "two concurrent instances must receive distinct session_ids without evicting each other"
    );

    let inst1_instance_id = std::fs::read_to_string(inst1_dir.join("instance_id"))
        .unwrap()
        .trim()
        .to_owned();
    let inst2_instance_id = std::fs::read_to_string(inst2_dir.join("instance_id"))
        .unwrap()
        .trim()
        .to_owned();
    assert_ne!(inst1_instance_id, inst2_instance_id);

    let inst1_tcp_port = find_mapping_public_port(&inst1_snap, "tcp-1").unwrap();
    let inst1_udp_port = find_mapping_public_port(&inst1_snap, "udp-1").unwrap();
    let inst2_tcp_port = find_mapping_public_port(&inst2_snap, "tcp-2").unwrap();
    let inst1_orig_expires_ms = inst1_snap.session.expires_at_ms.unwrap();
    assert_ne!(
        inst1_tcp_port, inst2_tcp_port,
        "concurrent instances must get non-conflicting public TCP ports"
    );

    // Verify server reports both sessions online simultaneously under the same identity
    let (st, auto_detail) = admin
        .api_json(Method::GET, &format!("/api/v1/identities/{auto_id}"), None)
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(auto_detail["data"]["online_session_count"], 2);

    // Real CLI `portgate status` (table), `portgate status --json`, and `portgate probe`
    let status_table_out = run_cli_sync(
        &auto_extracted_bin,
        &["status", "--socket", &inst1_sock.display().to_string()],
    );
    assert!(
        status_table_out.status.success(),
        "portgate status failed: {}",
        String::from_utf8_lossy(&status_table_out.stderr)
    );
    let status_table = String::from_utf8_lossy(&status_table_out.stdout);
    assert!(status_table.contains(&inst1_sid));
    assert!(status_table.contains("site-auto-e2e"));
    assert!(status_table.contains("listening"));

    let probe_out = run_cli_sync(
        &auto_extracted_bin,
        &["probe", "--socket", &inst1_sock.display().to_string()],
    );
    assert!(
        probe_out.status.success(),
        "portgate probe failed: {}",
        String::from_utf8_lossy(&probe_out.stderr)
    );
    let probe_text = String::from_utf8_lossy(&probe_out.stdout);
    assert!(
        probe_text.contains("tcp-1") && probe_text.contains("REACHABLE"),
        "probe output should confirm local TCP target is REACHABLE:\n{probe_text}"
    );

    // Abrupt crash via SIGKILL (no graceful close) -> restart with same --config-dir
    inst1_proc.sigkill_and_wait();
    tokio::time::sleep(Duration::from_millis(600)).await;

    inst1_proc = spawn_portgate_run(
        "auto-inst1-resumed",
        &auto_extracted_bin,
        &inst1_cfg,
        &inst1_dir,
        &inst1_sock,
        None,
    );

    let inst1_resumed = wait_for_cli_state(
        &auto_extracted_bin,
        &inst1_sock,
        &inst1_proc,
        Duration::from_secs(15),
        "inst1 resumed preserving session_id, sticky ports, and expires_at_ms",
        |s| {
            s.connection.phase == ConnectionPhase::Connected
                && s.session.status == Some(SessionStatus::Active)
                && s.mappings.len() == 2
                && s.mappings
                    .iter()
                    .all(|m| m.status == MappingStatus::Listening && m.public_addr.is_some())
        },
    )
    .await;

    assert_eq!(
        inst1_resumed.session.session_id.as_deref(),
        Some(inst1_sid.as_str()),
        "restarted instance 1 MUST resume original session_id"
    );
    assert_eq!(
        find_mapping_public_port(&inst1_resumed, "tcp-1"),
        Some(inst1_tcp_port),
        "restarted instance 1 MUST retain original sticky TCP public port"
    );
    assert_eq!(
        find_mapping_public_port(&inst1_resumed, "udp-1"),
        Some(inst1_udp_port),
        "restarted instance 1 MUST retain original sticky UDP public port"
    );
    assert_eq!(
        inst1_resumed.session.expires_at_ms,
        Some(inst1_orig_expires_ms),
        "restarted instance 1 MUST preserve original unified expires_at_ms countdown"
    );

    // Confirm instance 2 remained completely unaffected throughout inst1's crash & recovery
    let inst2_check = query_cli_status(&auto_extracted_bin, &inst2_sock)
        .await
        .expect("inst2 still healthy");
    assert_eq!(inst2_check.session.session_id.as_deref(), Some(inst2_sid.as_str()));
    assert_eq!(inst2_check.connection.phase, ConnectionPhase::Connected);

    // ========================================================================
    // CHECKLIST 3: Real TCP & UDP data-plane, zero-downtime reload (auto & manual),
    //              renew (auto & manual), second-level expiry fusing + cooling,
    //              and sanitized export-logs ZIP
    // ========================================================================

    // 3.1 Real TCP & UDP bidirectional payload forwarding & traffic counter check
    let mut big_tcp_payload = Vec::with_capacity(16 * 1024);
    for i in 0..(16 * 1024) {
        big_tcp_payload.push((i % 251) as u8);
    }
    let echoed_big = tcp_echo_once(inst1_tcp_port, &big_tcp_payload)
        .await
        .expect("16KiB TCP echo through real binaries");
    assert_eq!(echoed_big, big_tcp_payload);

    // Also verify instance 2 TCP forwarding works concurrently
    let echoed_i2 = tcp_echo_once(inst2_tcp_port, b"hello-from-instance-2")
        .await
        .expect("inst2 TCP echo");
    assert_eq!(echoed_i2, b"hello-from-instance-2");

    // Verify UDP forwarding through inst1's public UDP port (multiple datagrams)
    for idx in 0..4u8 {
        let msg = format!("portgate-udp-payload-{idx}-{}", "X".repeat(300));
        let mut ok = false;
        // Retry once in case UDP listener just re-attached after SIGKILL resume
        for _ in 0..4 {
            if let Ok(reply) =
                udp_echo_once(inst1_udp_port, msg.as_bytes(), Duration::from_secs(2)).await
            {
                assert_eq!(reply, msg.as_bytes(), "UDP echo payload must match 100%");
                ok = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        assert!(ok, "UDP datagram #{idx} echo failed on port {inst1_udp_port}");
    }

    // 3.2 Zero-downtime `portgate reload` in AUTO mode (keep long-lived TCP connection alive!)
    let mut auto_long_tcp = TcpStream::connect(("127.0.0.1", inst1_tcp_port))
        .await
        .expect("open long-lived TCP stream on auto inst1");
    tcp_echo_on_stream(&mut auto_long_tcp, b"before-auto-reload")
        .await
        .expect("echo before auto reload");

    // Wait >2.3s while auto_long_tcp is active so server's 2s traffic.tick captures active_conns & traffic!
    tokio::time::sleep(Duration::from_millis(2400)).await;
    let (st, inst1_detail_live) = admin
        .api_json(Method::GET, &format!("/api/v1/sessions/{inst1_sid}"), None)
        .await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        inst1_detail_live["data"]["bytes_in"].as_u64().unwrap_or(0) >= 16_000
            && inst1_detail_live["data"]["bytes_out"].as_u64().unwrap_or(0) >= 16_000,
        "server traffic stats must reflect forwarded TCP/UDP bytes: {inst1_detail_live}"
    );
    assert!(
        inst1_detail_live["data"]["active_conns"].as_u64().unwrap_or(0) >= 1,
        "server must track active TCP connection count >= 1: {inst1_detail_live}"
    );

    // Edit inst1 config.toml to add a 3rd mapping (`tcp-extra-auto`) and run `portgate reload`
    std::fs::write(
        &inst1_cfg,
        format!(
            "[session]\n\
             remark = \"auto-instance-1\"\n\
             default_duration = \"1h\"\n\n\
             [[mappings]]\n\
             id = \"tcp-1\"\n\
             protocol = \"tcp\"\n\
             target = \"127.0.0.1:{}\"\n\
             remark = \"echo tcp 1\"\n\n\
             [[mappings]]\n\
             id = \"udp-1\"\n\
             protocol = \"udp\"\n\
             target = \"127.0.0.1:{}\"\n\
             remark = \"echo udp 1\"\n\n\
             [[mappings]]\n\
             id = \"tcp-extra-auto\"\n\
             protocol = \"tcp\"\n\
             target = \"127.0.0.1:{}\"\n\
             remark = \"hot reloaded tcp\"\n",
            tcp_echo_1.port(),
            udp_echo_1.port(),
            tcp_echo_2.port()
        ),
    )
    .unwrap();

    let auto_reload_out = run_cli(
        &auto_extracted_bin,
        vec![
            "reload".to_owned(),
            "--socket".to_owned(),
            inst1_sock.display().to_string(),
        ],
    )
    .await;
    assert!(
        auto_reload_out.status.success(),
        "auto reload failed: {}",
        String::from_utf8_lossy(&auto_reload_out.stderr)
    );
    let auto_reload_txt = String::from_utf8_lossy(&auto_reload_out.stdout);
    assert!(
        auto_reload_txt.contains("added=1") && auto_reload_txt.contains("sync_result=applied"),
        "unexpected auto reload output:\n{auto_reload_txt}"
    );

    let inst1_after_reload = query_cli_status(&auto_extracted_bin, &inst1_sock)
        .await
        .unwrap();
    let auto_extra_port = find_mapping_public_port(&inst1_after_reload, "tcp-extra-auto")
        .expect("new auto mapping must immediately receive public port");
    assert_eq!(
        tcp_echo_once(auto_extra_port, b"hello-hot-added-auto")
            .await
            .expect("new hot-reloaded mapping must forward TCP"),
        b"hello-hot-added-auto"
    );

    // CRITICAL: pre-existing TCP connection on tcp-1 MUST survive auto reload with zero interruption!
    tcp_echo_on_stream(&mut auto_long_tcp, b"after-auto-reload-zero-downtime")
        .await
        .expect("existing TCP connection MUST stay alive across auto reload");
    drop(auto_long_tcp);

    // 3.3 AUTO mode `portgate renew --duration 1h`
    let before_auto_renew = inst1_after_reload.session.expires_at_ms.unwrap();
    let auto_renew_out = run_cli(
        &auto_extracted_bin,
        vec![
            "renew".to_owned(),
            "--duration".to_owned(),
            "1h".to_owned(),
            "--socket".to_owned(),
            inst1_sock.display().to_string(),
        ],
    )
    .await;
    assert!(
        auto_renew_out.status.success(),
        "auto renew failed: {}",
        String::from_utf8_lossy(&auto_renew_out.stderr)
    );
    let auto_renew_txt = String::from_utf8_lossy(&auto_renew_out.stdout);
    assert!(
        auto_renew_txt.contains("Renew result: approved"),
        "auto renew must be approved immediately:\n{auto_renew_txt}"
    );
    let inst1_after_renew = query_cli_status(&auto_extracted_bin, &inst1_sock)
        .await
        .unwrap();
    let after_auto_renew = inst1_after_renew.session.expires_at_ms.unwrap();
    assert!(
        after_auto_renew >= before_auto_renew + 3_590_000,
        "auto renew must extend expires_at_ms by ~1h (before={before_auto_renew}, after={after_auto_renew})"
    );

    // 3.4 MANUAL mode full lifecycle: new_session approval -> zero-downtime mapping_delta reload
    //     -> zero-downtime session_renew with admin-adjusted duration -> second-level expiry fusing!
    let manual_dir = root.path().join("m1");
    std::fs::create_dir_all(&manual_dir).unwrap();
    let manual_sock = root.path().join("m1.sock");
    let manual_cfg = manual_dir.join("config.toml");

    std::fs::write(
        &manual_cfg,
        format!(
            "[session]\n\
             remark = \"manual-field-site\"\n\
             default_duration = \"1h\"\n\n\
             [[mappings]]\n\
             id = \"manual-tcp-1\"\n\
             protocol = \"tcp\"\n\
             target = \"127.0.0.1:{}\"\n\
             remark = \"manual primary tcp\"\n",
            tcp_echo_1.port()
        ),
    )
    .unwrap();

    let manual_proc = spawn_portgate_run(
        "manual-inst",
        &manual_extracted_bin,
        &manual_cfg,
        &manual_dir,
        &manual_sock,
        None,
    );

    let manual_pending = wait_for_cli_state(
        &manual_extracted_bin,
        &manual_sock,
        &manual_proc,
        Duration::from_secs(15),
        "manual session waiting for new_session approval",
        |s| {
            s.connection.phase == ConnectionPhase::Connected
                && s.session.status == Some(SessionStatus::PendingApproval)
                && s.session.pending_approval.is_some()
        },
    )
    .await;
    let manual_sid = manual_pending.session.session_id.clone().unwrap();
    let new_sess_approval_id = manual_pending
        .session
        .pending_approval
        .as_ref()
        .unwrap()
        .approval_id
        .clone();

    // Verify new_session ticket via REST API & approve it
    let (st, approvals_list) = admin
        .api_json(
            Method::GET,
            "/api/v1/approvals?status=pending&request_type=new_session",
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert!(approvals_list["data"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .any(|a| a["id"] == new_sess_approval_id));

    let (st, approve_new_resp) = admin
        .api_json(
            Method::POST,
            &format!("/api/v1/approvals/{new_sess_approval_id}/approve"),
            Some(json!({ "decision_note": "批准新建手动审批会话" })),
        )
        .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "approve new_session failed: {approve_new_resp}"
    );

    let manual_active = wait_for_cli_state(
        &manual_extracted_bin,
        &manual_sock,
        &manual_proc,
        Duration::from_secs(10),
        "manual session active after approval",
        |s| {
            s.session.status == Some(SessionStatus::Active)
                && s.session.expires_at_ms.is_some()
                && find_mapping_public_port(s, "manual-tcp-1").is_some()
        },
    )
    .await;
    let manual_tcp1_port = find_mapping_public_port(&manual_active, "manual-tcp-1").unwrap();

    // Establish long-lived TCP stream on manual-tcp-1 BEFORE reload and renew!
    let mut manual_long_tcp = TcpStream::connect(("127.0.0.1", manual_tcp1_port))
        .await
        .expect("open long-lived TCP stream on manual-tcp-1");
    tcp_echo_on_stream(&mut manual_long_tcp, b"manual-before-reload")
        .await
        .expect("manual echo before reload");

    // Modify manual config.toml to add `manual-tcp-2` and run `portgate reload`
    std::fs::write(
        &manual_cfg,
        format!(
            "[session]\n\
             remark = \"manual-field-site\"\n\
             default_duration = \"1h\"\n\n\
             [[mappings]]\n\
             id = \"manual-tcp-1\"\n\
             protocol = \"tcp\"\n\
             target = \"127.0.0.1:{}\"\n\
             remark = \"manual primary tcp\"\n\n\
             [[mappings]]\n\
             id = \"manual-tcp-2\"\n\
             protocol = \"tcp\"\n\
             target = \"127.0.0.1:{}\"\n\
             remark = \"manual added tcp\"\n",
            tcp_echo_1.port(),
            tcp_echo_2.port()
        ),
    )
    .unwrap();

    let manual_reload_out = run_cli(
        &manual_extracted_bin,
        vec![
            "reload".to_owned(),
            "--socket".to_owned(),
            manual_sock.display().to_string(),
        ],
    )
    .await;
    assert!(
        manual_reload_out.status.success(),
        "manual reload failed: {}",
        String::from_utf8_lossy(&manual_reload_out.stderr)
    );
    let manual_reload_txt = String::from_utf8_lossy(&manual_reload_out.stdout);
    assert!(
        manual_reload_txt.contains("added=1")
            && manual_reload_txt.contains("sync_result=pending_approval"),
        "manual reload must enter pending_approval:\n{manual_reload_txt}"
    );

    // Pre-existing TCP connection MUST stay alive while mapping_delta is pending approval!
    tcp_echo_on_stream(&mut manual_long_tcp, b"manual-during-delta-pending")
        .await
        .expect("manual TCP stream must stay alive while mapping_delta is pending");

    // Fetch & approve mapping_delta ticket
    let (st, delta_list) = admin
        .api_json(
            Method::GET,
            &format!("/api/v1/approvals?status=pending&request_type=mapping_delta&identity_id={manual_id}"),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let delta_id = delta_list["data"]["items"][0]["id"]
        .as_str()
        .expect("mapping_delta pending approval must exist")
        .to_owned();

    let (st, delta_approve_resp) = admin
        .api_json(
            Method::POST,
            &format!("/api/v1/approvals/{delta_id}/approve"),
            Some(json!({ "decision_note": "批准新增映射" })),
        )
        .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "approve mapping_delta failed: {delta_approve_resp}"
    );

    let manual_after_delta = wait_for_cli_state(
        &manual_extracted_bin,
        &manual_sock,
        &manual_proc,
        Duration::from_secs(10),
        "manual-tcp-2 listening after mapping_delta approval",
        |s| {
            find_mapping_public_port(s, "manual-tcp-2").is_some()
                && s.mappings
                    .iter()
                    .find(|m| m.local_rule_id == "manual-tcp-2")
                    .is_some_and(|m| m.status == MappingStatus::Listening)
        },
    )
    .await;
    let manual_tcp2_port = find_mapping_public_port(&manual_after_delta, "manual-tcp-2").unwrap();
    assert_eq!(
        tcp_echo_once(manual_tcp2_port, b"hello-manual-tcp-2")
            .await
            .expect("manual-tcp-2 forwarding after approval"),
        b"hello-manual-tcp-2"
    );

    // Pre-existing TCP connection on manual-tcp-1 MUST STILL survive after delta approval!
    tcp_echo_on_stream(&mut manual_long_tcp, b"manual-after-delta-approved")
        .await
        .expect("manual TCP stream must stay alive after mapping_delta approval");

    // 3.5 MANUAL mode `portgate renew --duration 1h --reason "现场延长调试"`
    let before_manual_renew = manual_after_delta.session.expires_at_ms.unwrap();
    let manual_renew_out = run_cli(
        &manual_extracted_bin,
        vec![
            "renew".to_owned(),
            "--duration".to_owned(),
            "1h".to_owned(),
            "--reason".to_owned(),
            "现场延长调试".to_owned(),
            "--socket".to_owned(),
            manual_sock.display().to_string(),
        ],
    )
    .await;
    assert!(
        manual_renew_out.status.success(),
        "manual renew failed: {}",
        String::from_utf8_lossy(&manual_renew_out.stderr)
    );
    let manual_renew_txt = String::from_utf8_lossy(&manual_renew_out.stdout);
    assert!(
        manual_renew_txt.contains("Renew result: pending_approval"),
        "manual renew must enter pending_approval:\n{manual_renew_txt}"
    );

    // Tunnel MUST keep forwarding without interruption while renewal is pending!
    tcp_echo_on_stream(&mut manual_long_tcp, b"manual-during-renew-pending")
        .await
        .expect("manual TCP stream must stay alive while renew is pending");

    let (st, renew_list) = admin
        .api_json(
            Method::GET,
            &format!("/api/v1/approvals?status=pending&request_type=session_renew&identity_id={manual_id}"),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let renew_ticket = &renew_list["data"]["items"][0];
    let renew_id = renew_ticket["id"]
        .as_str()
        .expect("session_renew ticket must exist")
        .to_owned();
    assert_eq!(renew_ticket["payload"]["reason"], "现场延长调试");

    // Admin adjusts duration from requested 3600s -> 1800s and approves
    let (st, renew_approve_resp) = admin
        .api_json(
            Method::POST,
            &format!("/api/v1/approvals/{renew_id}/approve"),
            Some(json!({
                "granted_duration_sec": 1800,
                "decision_note": "批准延长30分钟"
            })),
        )
        .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "approve session_renew failed: {renew_approve_resp}"
    );

    let manual_after_renew = wait_for_cli_state(
        &manual_extracted_bin,
        &manual_sock,
        &manual_proc,
        Duration::from_secs(10),
        "manual session updated with admin-adjusted +1800s expiry",
        |s| {
            s.session.status == Some(SessionStatus::Active)
                && s.session.pending_approval.is_none()
                && s.session
                    .expires_at_ms
                    .is_some_and(|exp| exp >= before_manual_renew + 1_790_000)
        },
    )
    .await;
    let after_manual_renew = manual_after_renew.session.expires_at_ms.unwrap();
    assert!(
        after_manual_renew <= before_manual_renew + 1_850_000,
        "admin-adjusted renew should grant ~1800s, not full 3600s (delta={}ms)",
        after_manual_renew - before_manual_renew
    );
    tcp_echo_on_stream(&mut manual_long_tcp, b"manual-after-renew-approved")
        .await
        .expect("manual TCP stream must stay alive after renew approval");

    // 3.6 Second-level expiration fusing & port cooldown isolation
    let target_exp_ms = now_unix_ms() + 2_200;
    let (st, ttl_resp) = admin
        .api_json(
            Method::POST,
            &format!("/api/v1/sessions/{manual_sid}/adjust-ttl"),
            Some(json!({
                "mode": "set_expires_at_ms",
                "value": target_exp_ms,
                "note": "E2E秒级到期熔断测试"
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "adjust-ttl failed: {ttl_resp}");

    // Wait up to 5.2s total (2.2s until expiry + <=3.0s fuse SLA) for active TCP connection to be cut!
    let fuse_deadline = tokio::time::Instant::now() + Duration::from_millis(5_200);
    let mut tcp_cut = false;
    let mut read_buf = [0u8; 64];
    while tokio::time::Instant::now() < fuse_deadline {
        let remaining = fuse_deadline.saturating_duration_since(tokio::time::Instant::now());
        match tokio::time::timeout(
            remaining.min(Duration::from_millis(500)),
            manual_long_tcp.read(&mut read_buf),
        )
        .await
        {
            Ok(Ok(0)) | Ok(Err(_)) => {
                tcp_cut = true;
                break;
            }
            Ok(Ok(_)) => {}
            Err(_) => {
                // Probe write to detect half-closed peer faster if needed
                if now_unix_ms() > target_exp_ms + 500
                    && manual_long_tcp.write_all(b"ping").await.is_err()
                {
                    tcp_cut = true;
                    break;
                }
            }
        }
    }
    let cut_delta_ms = now_unix_ms() - target_exp_ms;
    assert!(
        tcp_cut && cut_delta_ms <= 3_000,
        "active TCP connection MUST be forcefully cut within 3s of expiry (tcp_cut={tcp_cut}, delta_ms={cut_delta_ms})"
    );
    drop(manual_long_tcp);

    // Public port MUST stop listening (connection refused) within the 3-second expiry fuse SLA
    let port_closed_deadline = tokio::time::Instant::now() + Duration::from_millis(1_500);
    let mut port_stopped = false;
    while tokio::time::Instant::now() < port_closed_deadline {
        if TcpStream::connect(("127.0.0.1", manual_tcp1_port)).await.is_err() {
            port_stopped = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let stop_delta_ms = now_unix_ms() - target_exp_ms;
    assert!(
        port_stopped && stop_delta_ms <= 3_000,
        "expired public TCP port {manual_tcp1_port} must stop listening within 3s of expiry (stopped={port_stopped}, delta_ms={stop_delta_ms})"
    );

    // Port pool leases MUST show `manual_tcp1_port` in `cooling` status
    let (st, leases_resp) = admin
        .api_json(
            Method::GET,
            "/api/v1/port-pool/leases?status=cooling&protocol=tcp",
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let cooling_found = leases_resp["data"]["items"].as_array().unwrap().iter().any(|l| {
        l["port"].as_u64() == Some(u64::from(manual_tcp1_port))
            && l["status"] == "cooling"
            && l["cooldown_until_ms"].as_i64().unwrap_or(0) > now_unix_ms()
    });
    assert!(
        cooling_found,
        "expired port {manual_tcp1_port} must enter cooling state in /port-pool/leases: {leases_resp}"
    );

    // Manual client MUST receive `expired` termination notice and STOP reconnecting
    let manual_expired = wait_for_cli_state(
        &manual_extracted_bin,
        &manual_sock,
        &manual_proc,
        Duration::from_secs(5),
        "manual client terminated with expired reason",
        |s| {
            s.connection.phase == ConnectionPhase::Terminated
                && s.session.terminate_reason == Some(TerminateReason::Expired)
                && s.session.status == Some(SessionStatus::Expired)
        },
    )
    .await;
    assert!(manual_expired.connection.reconnect_in_sec.is_none());

    // Confirm client does NOT reconnect after waiting 1.5s
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let manual_still_expired = query_cli_status(&manual_extracted_bin, &manual_sock)
        .await
        .unwrap();
    assert_eq!(
        manual_still_expired.connection.phase,
        ConnectionPhase::Terminated
    );
    assert_eq!(
        manual_still_expired.session.terminate_reason,
        Some(TerminateReason::Expired)
    );
    drop(manual_proc);

    // 3.7 `portgate export-logs` sanitized diagnostic archive (ZERO plaintext identity_secret!)
    let export_zip_path = root.path().join("inst1-diag.zip");
    let export_out = run_cli(
        &auto_extracted_bin,
        vec![
            "export-logs".to_owned(),
            "--out".to_owned(),
            export_zip_path.display().to_string(),
            "--socket".to_owned(),
            inst1_sock.display().to_string(),
        ],
    )
    .await;
    assert!(
        export_out.status.success(),
        "export-logs failed: {}",
        String::from_utf8_lossy(&export_out.stderr)
    );
    let diag_bytes = std::fs::read(&export_zip_path).expect("read exported diag ZIP");
    let mut diag_archive = ZipArchive::new(Cursor::new(diag_bytes)).expect("valid diag ZIP");
    assert!(
        diag_archive.len() >= 2,
        "diagnostic ZIP must contain logs and state snapshot"
    );
    let mut found_log_entry = false;
    for i in 0..diag_archive.len() {
        let mut entry = diag_archive.by_index(i).unwrap();
        let name = entry.name().to_owned();
        if name.contains("log") {
            found_log_entry = true;
        }
        let mut content = Vec::new();
        entry.read_to_end(&mut content).unwrap();
        let text = String::from_utf8_lossy(&content);
        assert!(
            !text.contains(&auto_bootstrap.identity_secret),
            "SECURITY VIOLATION: export-logs entry '{name}' leaked plaintext auto identity_secret!"
        );
        assert!(
            !text.contains(&manual_bootstrap.identity_secret),
            "SECURITY VIOLATION: export-logs entry '{name}' leaked plaintext manual identity_secret!"
        );
    }
    assert!(found_log_entry, "diagnostic ZIP must include log files");

    // ========================================================================
    // CHECKLIST 4: 3-tier source IP CIDR whitelist (global/session/mapping),
    //              /api/v1/overview offline map (geo_source=lan) & KPIs,
    //              secret rotation kicking active sessions & rejecting old bootstrap
    //              with IDENTITY_SECRET_ROTATED, and full 6-event SSE audit
    // ========================================================================

    let inst1_tcp_mid = find_mapping_id(&inst1_after_renew, "tcp-1").unwrap();

    // 4.1 Global whitelist restricting to 203.0.113.0/24 -> blocks 127.0.0.1 on BOTH TCP & UDP
    let (st, global_rule) = admin
        .api_json(
            Method::POST,
            "/api/v1/access-rules",
            Some(json!({
                "scope_type": "global",
                "cidr": "203.0.113.0/24",
                "remark": "global deny loopback test"
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "create global rule failed: {global_rule}");
    let global_rule_id = global_rule["data"]["id"].as_str().unwrap().to_owned();

    assert!(
        tcp_echo_once(inst1_tcp_port, b"blocked-by-global")
            .await
            .is_err(),
        "127.0.0.1 TCP must be immediately rejected when global whitelist only allows 203.0.113.0/24"
    );
    assert!(
        udp_echo_once(
            inst1_udp_port,
            b"blocked-udp-global",
            Duration::from_millis(600)
        )
        .await
        .is_err(),
        "127.0.0.1 UDP must be immediately dropped when global whitelist only allows 203.0.113.0/24"
    );

    // Session-level whitelist overrides global -> allow 127.0.0.1/32 for inst1_sid
    let (st, session_rule) = admin
        .api_json(
            Method::POST,
            "/api/v1/access-rules",
            Some(json!({
                "scope_type": "session",
                "scope_id": inst1_sid,
                "cidr": "127.0.0.1/32",
                "remark": "session allow loopback"
            })),
        )
        .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "create session rule failed: {session_rule}"
    );
    let session_rule_id = session_rule["data"]["id"].as_str().unwrap().to_owned();

    assert_eq!(
        tcp_echo_once(inst1_tcp_port, b"allowed-by-session")
            .await
            .expect("session whitelist 127.0.0.1/32 must immediately restore TCP access"),
        b"allowed-by-session"
    );
    assert_eq!(
        udp_echo_once(
            inst1_udp_port,
            b"allowed-udp-session",
            Duration::from_secs(2)
        )
        .await
        .expect("session whitelist 127.0.0.1/32 must immediately restore UDP access"),
        b"allowed-udp-session"
    );

    // Mapping-level whitelist overrides session -> restrict tcp-1 to 198.51.100.0/24 (udp-1 still allowed!)
    let (st, mapping_deny_rule) = admin
        .api_json(
            Method::POST,
            "/api/v1/access-rules",
            Some(json!({
                "scope_type": "mapping",
                "scope_id": inst1_tcp_mid,
                "cidr": "198.51.100.0/24",
                "remark": "mapping deny loopback"
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let mapping_deny_id = mapping_deny_rule["data"]["id"].as_str().unwrap().to_owned();

    assert!(
        tcp_echo_once(inst1_tcp_port, b"blocked-by-mapping")
            .await
            .is_err(),
        "mapping-level rule must override session rule and reject 127.0.0.1 on tcp-1"
    );
    assert_eq!(
        udp_echo_once(
            inst1_udp_port,
            b"udp-still-allowed",
            Duration::from_secs(2)
        )
        .await
        .expect("udp-1 must remain allowed by session rule while tcp-1 is restricted"),
        b"udp-still-allowed"
    );

    // Add 127.0.0.1/32 to mapping-level rule -> tcp-1 immediately recovers!
    let (st, mapping_allow_rule) = admin
        .api_json(
            Method::POST,
            "/api/v1/access-rules",
            Some(json!({
                "scope_type": "mapping",
                "scope_id": inst1_tcp_mid,
                "cidr": "127.0.0.1/32",
                "remark": "mapping allow loopback"
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let mapping_allow_id = mapping_allow_rule["data"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        tcp_echo_once(inst1_tcp_port, b"recovered-by-mapping-allow")
            .await
            .expect("adding 127.0.0.1/32 at mapping tier must immediately recover tcp-1"),
        b"recovered-by-mapping-allow"
    );

    // Clean up test access rules
    for rid in [mapping_allow_id, mapping_deny_id, session_rule_id, global_rule_id] {
        let (st, _) = admin
            .api_json(Method::DELETE, &format!("/api/v1/access-rules/{rid}"), None)
            .await;
        assert_eq!(st, StatusCode::OK);
    }

    // 4.2 Verify /api/v1/overview (KPIs, server_node, and real map_nodes with geo_source=lan)
    let mut overview_conn = TcpStream::connect(("127.0.0.1", inst1_tcp_port))
        .await
        .expect("open live connection for overview check");
    tcp_echo_on_stream(&mut overview_conn, b"overview-active-conn")
        .await
        .unwrap();
    // Wait briefly so 250ms counter sync updates live active_conns
    tokio::time::sleep(Duration::from_millis(400)).await;

    let (st, overview) = admin.api_json(Method::GET, "/api/v1/overview", None).await;
    assert_eq!(st, StatusCode::OK);
    let summary = &overview["data"]["summary"];
    assert_eq!(summary["identity_total"], 2);
    assert_eq!(summary["online_sessions"], 2);
    assert!(summary["active_mappings"].as_u64().unwrap() >= 4);
    assert!(summary["active_conns"].as_u64().unwrap() >= 1);
    assert!(summary["port_pool_total"].as_u64().unwrap() > 0);
    assert!(summary["port_pool_used"].as_u64().unwrap() >= 4);
    assert!(summary["bytes_in_total"].as_u64().unwrap() > 0);
    assert!(summary["bytes_out_total"].as_u64().unwrap() > 0);
    assert_eq!(overview["data"]["server_node"]["public_host"], "127.0.0.1");

    let map_nodes = overview["data"]["map_nodes"]
        .as_array()
        .expect("overview.map_nodes array");
    let inst1_node = map_nodes
        .iter()
        .find(|n| n["session_id"] == inst1_sid)
        .expect("inst1 must appear in overview map_nodes");
    assert_eq!(inst1_node["geo_source"], "lan");
    assert_eq!(inst1_node["status"], "active");
    assert_eq!(inst1_node["active_mappings"], 3);
    assert!(inst1_node["active_conns"].as_u64().unwrap() >= 1);
    assert!(inst1_node["rtt_ms"].is_u64());
    assert!(inst1_node["expires_at_ms"].is_i64());
    drop(overview_conn);

    // 4.3 Credential rotation: immediately kicks BOTH online auto instances & rejects old bootstrap with IDENTITY_SECRET_ROTATED
    let (st, rotate_resp) = admin
        .api_json(
            Method::POST,
            &format!("/api/v1/identities/{auto_id}/rotate-secret"),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK, "rotate-secret failed: {rotate_resp}");
    assert_eq!(rotate_resp["data"]["secret_version"], 2);
    assert_eq!(rotate_resp["data"]["disconnected_sessions"], 2);

    // Both running instances must be kicked immediately and stop reconnecting
    let inst1_kicked = wait_for_cli_state(
        &auto_extracted_bin,
        &inst1_sock,
        &inst1_proc,
        Duration::from_secs(5),
        "inst1 kicked after secret rotation",
        |s| {
            s.connection.phase == ConnectionPhase::Terminated
                && s.session.terminate_reason == Some(TerminateReason::SecretRotated)
        },
    )
    .await;
    assert!(inst1_kicked.connection.reconnect_in_sec.is_none());

    let inst2_kicked = wait_for_cli_state(
        &auto_extracted_bin,
        &inst2_sock,
        &inst2_proc,
        Duration::from_secs(5),
        "inst2 kicked after secret rotation",
        |s| {
            s.connection.phase == ConnectionPhase::Terminated
                && s.session.terminate_reason == Some(TerminateReason::SecretRotated)
        },
    )
    .await;
    assert!(inst2_kicked.connection.reconnect_in_sec.is_none());

    // Public port must be closed
    assert!(TcpStream::connect(("127.0.0.1", inst1_tcp_port)).await.is_err());

    // Launch a fresh real `portgate run` using the OLD v1 `portgate-bootstrap.json` -> MUST be rejected with IDENTITY_SECRET_ROTATED!
    let inst3_dir = root.path().join("i3");
    std::fs::create_dir_all(&inst3_dir).unwrap();
    let inst3_sock = root.path().join("i3.sock");
    let inst3_cfg = inst3_dir.join("config.toml");
    std::fs::write(
        &inst3_cfg,
        format!(
            "[session]\nremark = \"old-pkg-retry\"\n\n[[mappings]]\nid = \"old-1\"\nprotocol = \"tcp\"\ntarget = \"127.0.0.1:{}\"\n",
            tcp_echo_1.port()
        ),
    )
    .unwrap();

    let inst3_proc = spawn_portgate_run(
        "auto-inst3-old-secret",
        &auto_extracted_bin,
        &inst3_cfg,
        &inst3_dir,
        &inst3_sock,
        None,
    );

    let inst3_rejected = wait_for_cli_state(
        &auto_extracted_bin,
        &inst3_sock,
        &inst3_proc,
        Duration::from_secs(10),
        "old bootstrap rejected with IDENTITY_SECRET_ROTATED",
        |s| {
            s.connection.phase == ConnectionPhase::Terminated
                && s.connection.last_error_code == Some(ErrorCode::IdentitySecretRotated)
        },
    )
    .await;
    assert_eq!(
        inst3_rejected.session.terminate_reason,
        Some(TerminateReason::SecretRotated)
    );
    assert!(inst3_rejected.connection.reconnect_in_sec.is_none());

    // Verify 0 online sessions remain for rotated identity
    let (st, auto_after_rot) = admin
        .api_json(Method::GET, &format!("/api/v1/identities/{auto_id}"), None)
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(auto_after_rot["data"]["online_session_count"], 0);

    // 4.4 Audit all 6 canonical SSE event types captured during real cross-binary execution
    tokio::time::sleep(Duration::from_millis(300)).await;
    let captured = sse_events.lock().unwrap().clone();
    let mut prev_id = 0u64;
    let mut seen_events: HashSet<String> = HashSet::new();
    let mut by_type: HashMap<String, Vec<Value>> = HashMap::new();
    for ev in &captured {
        assert!(
            ev.id > prev_id,
            "SSE event IDs must be strictly monotonic (prev={prev_id}, cur={})",
            ev.id
        );
        prev_id = ev.id;
        seen_events.insert(ev.event.clone());
        by_type
            .entry(ev.event.clone())
            .or_default()
            .push(ev.data.clone());
    }

    for required in [
        "connected",
        "approval.created",
        "approval.decided",
        "session.updated",
        "mapping.updated",
        "traffic.tick",
    ] {
        assert!(
            seen_events.contains(required),
            "SSE stream must have emitted '{required}'; observed events: {seen_events:?}"
        );
    }

    // Spot-check payload schemas align with Spec §3.9 & frontend `web/src/types/api.ts`
    assert!(by_type["connected"][0]["server_now_ms"].is_u64());
    assert!(by_type["approval.created"][0]["approval_id"].is_string());
    assert!(by_type["approval.created"][0]["identity_name"].is_string());
    assert!(by_type["approval.decided"][0]["status"].is_string());
    assert!(by_type["session.updated"][0]["map_node"]["session_id"].is_string());
    assert!(by_type["mapping.updated"][0]["mapping_id"].is_string());
    assert!(by_type["traffic.tick"][0]["sessions"].is_array());

    // Clean teardown
    sse_task.abort();
    echo_cancel.cancel();
    drop(inst3_proc);
    drop(inst2_proc);
    drop(inst1_proc);

    let exit = server
        .proc
        .terminate_gracefully(Duration::from_secs(5))
        .expect("portgate-server should exit cleanly on SIGTERM");
    assert!(
        exit.success(),
        "portgate-server should exit with status 0 on SIGTERM (got {exit:?}):\n{}",
        server.proc.dump_logs()
    );
}

/// Real cross-binary verification of the TCP TLS 1.3 + Yamux fallback path (`--enable-quic false`),
/// UDP-over-TLS (`0x20` substream), and explicit `SIGKILL` -> server `reconnecting` -> sticky
/// port rebind & countdown preservation.
#[tokio::test]
async fn phase1_tls_fallback_and_sigkill_reconnecting_e2e() {
    init_crypto_provider();
    let (server_bin, cli_bin) = locate_real_binaries();

    let root: TempDir = tempfile::Builder::new()
        .prefix("pg-tls-")
        .tempdir_in("/tmp")
        .expect("create /tmp tempdir");
    let server_data_dir = root.path().join("srv");

    // Start real `portgate-server` with QUIC disabled so the real `portgate` CLI exercises
    // automatic QUIC -> TCP TLS 1.3 ALPN + Yamux fallback + `0x20` UDP multiplexing stream.
    let mut server = RealServerHandle::start(&server_bin, &server_data_dir, false).await;
    assert!(
        server.quic_addr.is_none(),
        "QUIC UDP ingress must be disabled when --enable-quic false"
    );

    let mut admin = AdminHttp::new(server.tls_addr);
    let setup_resp = admin
        .http
        .post(admin.url("/api/v1/auth/setup"))
        .header("X-Requested-With", "XMLHttpRequest")
        .json(&json!({ "username": "tlsadmin", "password": "PortGate#TLS!2026" }))
        .send()
        .await
        .unwrap();
    assert_eq!(setup_resp.status(), StatusCode::OK);
    let setup_body: Value = setup_resp.json().await.unwrap();
    admin.csrf_token = setup_body["data"]["csrf_token"].as_str().map(str::to_owned);

    // Upload real `portgate` binary & download signed delivery ZIP
    let cli_bytes = std::fs::read(&cli_bin).unwrap();
    let form = Form::new()
        .text("platform", "linux")
        .text("arch", "amd64")
        .text("version", env!("CARGO_PKG_VERSION").to_owned())
        .part("file", Part::bytes(cli_bytes).file_name("portgate"));
    let upload = admin
        .http
        .post(admin.url("/api/v1/system/artifacts"))
        .headers(admin.csrf_headers())
        .multipart(form)
        .send()
        .await
        .unwrap();
    assert_eq!(upload.status(), StatusCode::OK);

    // Configure a disjoint port pool range (26000..=27999) so parallel tests never collide on OS ports
    let (st, pool_resp) = admin
        .api_json(
            Method::PUT,
            "/api/v1/port-pool/config",
            Some(json!({
                "ranges": [{ "start": 26000, "end": 27999 }],
                "reserved_ports": [22, 80, 443],
                "cooldown_sec": 600
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "configure TLS test port pool failed: {pool_resp}");

    let auto_id = admin.create_identity("tls-fallback-auto", "auto", 2).await;
    let pkg_bytes = admin
        .http
        .get(admin.url(&format!(
            "/api/v1/identities/{auto_id}/package?platform=linux&arch=amd64"
        )))
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap()
        .to_vec();

    let pkg_dir = root.path().join("pkg");
    let (extracted_bin, _boot) = extract_delivery_zip(&pkg_bytes, &pkg_dir);

    let echo_cancel = CancellationToken::new();
    let tcp_echo_1 = spawn_tcp_echo_server(echo_cancel.clone()).await;
    let tcp_echo_2 = spawn_tcp_echo_server(echo_cancel.clone()).await;
    let udp_echo_1 = spawn_udp_echo_server(echo_cancel.clone()).await;

    let inst_dir = root.path().join("c1");
    std::fs::create_dir_all(&inst_dir).unwrap();
    let sock = root.path().join("c1.sock");
    let cfg_path = inst_dir.join("config.toml");

    std::fs::write(
        &cfg_path,
        format!(
            "[session]\n\
             remark = \"tls-fallback-client\"\n\
             default_duration = \"1h\"\n\n\
             [[mappings]]\n\
             id = \"tls-tcp-1\"\n\
             protocol = \"tcp\"\n\
             target = \"127.0.0.1:{}\"\n\n\
             [[mappings]]\n\
             id = \"tls-udp-1\"\n\
             protocol = \"udp\"\n\
             target = \"127.0.0.1:{}\"\n",
            tcp_echo_1.port(),
            udp_echo_1.port()
        ),
    )
    .unwrap();

    let mut proc = spawn_portgate_run("tls-cli", &extracted_bin, &cfg_path, &inst_dir, &sock, None);
    let snap = wait_for_cli_state(
        &extracted_bin,
        &sock,
        &proc,
        Duration::from_secs(15),
        "TLS fallback client connected with tcp & udp listening",
        |s| {
            s.connection.phase == ConnectionPhase::Connected
                && s.session.status == Some(SessionStatus::Active)
                && s.mappings.len() == 2
                && s.mappings
                    .iter()
                    .all(|m| m.status == MappingStatus::Listening && m.public_addr.is_some())
        },
    )
    .await;

    assert_eq!(
        snap.connection.transport,
        TransportKind::Tls,
        "client must automatically fall back to TCP TLS 1.3 + Yamux when QUIC is unavailable"
    );
    let orig_sid = snap.session.session_id.clone().unwrap();
    let orig_tcp_port = find_mapping_public_port(&snap, "tls-tcp-1").unwrap();
    let orig_udp_port = find_mapping_public_port(&snap, "tls-udp-1").unwrap();
    let orig_exp = snap.session.expires_at_ms.unwrap();

    // Verify TCP & UDP-over-TLS (`0x20` substream) forwarding before crash
    assert_eq!(
        tcp_echo_once(orig_tcp_port, b"tls-tcp-before-crash")
            .await
            .expect("TLS TCP echo before crash"),
        b"tls-tcp-before-crash"
    );
    assert_eq!(
        udp_echo_once(orig_udp_port, b"tls-udp-0x20-before-crash", Duration::from_secs(3))
            .await
            .expect("TLS 0x20 UDP echo before crash"),
        b"tls-udp-0x20-before-crash"
    );

    // SIGKILL -> explicitly wait until server transitions session to `reconnecting` (OS listeners released!)
    proc.sigkill_and_wait();

    let recon_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut saw_reconnecting = false;
    while tokio::time::Instant::now() < recon_deadline {
        let (st, detail) = admin
            .api_json(Method::GET, &format!("/api/v1/sessions/{orig_sid}"), None)
            .await;
        if st == StatusCode::OK && detail["data"]["status"] == "reconnecting" {
            saw_reconnecting = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        saw_reconnecting,
        "server must transition TCP TLS session to 'reconnecting' after SIGKILL"
    );

    // Restart with the exact same `--config-dir` & `--socket` -> verify sticky rebind!
    proc = spawn_portgate_run(
        "tls-cli-resumed",
        &extracted_bin,
        &cfg_path,
        &inst_dir,
        &sock,
        None,
    );
    let resumed = wait_for_cli_state(
        &extracted_bin,
        &sock,
        &proc,
        Duration::from_secs(15),
        "TLS fallback client resumed from reconnecting state",
        |s| {
            s.connection.phase == ConnectionPhase::Connected
                && s.session.status == Some(SessionStatus::Active)
                && s.mappings.len() == 2
                && s.mappings
                    .iter()
                    .all(|m| m.status == MappingStatus::Listening && m.public_addr.is_some())
        },
    )
    .await;

    assert_eq!(resumed.connection.transport, TransportKind::Tls);
    assert_eq!(resumed.session.session_id.as_deref(), Some(orig_sid.as_str()));
    assert_eq!(find_mapping_public_port(&resumed, "tls-tcp-1"), Some(orig_tcp_port));
    assert_eq!(find_mapping_public_port(&resumed, "tls-udp-1"), Some(orig_udp_port));
    assert_eq!(resumed.session.expires_at_ms, Some(orig_exp));

    // Verify TCP & UDP-over-TLS (`0x20`) BOTH work immediately after sticky port rebind!
    let mut live_tcp = TcpStream::connect(("127.0.0.1", orig_tcp_port))
        .await
        .expect("connect TCP on rebound sticky port");
    tcp_echo_on_stream(&mut live_tcp, b"tls-tcp-after-rebind")
        .await
        .expect("TCP echo on rebound sticky port");
    assert_eq!(
        udp_echo_once(orig_udp_port, b"tls-udp-0x20-after-rebind", Duration::from_secs(3))
            .await
            .expect("TLS 0x20 UDP echo on rebound sticky port"),
        b"tls-udp-0x20-after-rebind"
    );

    // Also verify zero-downtime `portgate reload` over TLS/Yamux
    std::fs::write(
        &cfg_path,
        format!(
            "[session]\n\
             remark = \"tls-fallback-client\"\n\
             default_duration = \"1h\"\n\n\
             [[mappings]]\n\
             id = \"tls-tcp-1\"\n\
             protocol = \"tcp\"\n\
             target = \"127.0.0.1:{}\"\n\n\
             [[mappings]]\n\
             id = \"tls-udp-1\"\n\
             protocol = \"udp\"\n\
             target = \"127.0.0.1:{}\"\n\n\
             [[mappings]]\n\
             id = \"tls-tcp-2\"\n\
             protocol = \"tcp\"\n\
             target = \"127.0.0.1:{}\"\n",
            tcp_echo_1.port(),
            udp_echo_1.port(),
            tcp_echo_2.port()
        ),
    )
    .unwrap();
    let reload_out = run_cli(
        &extracted_bin,
        vec!["reload".to_owned(), "--socket".to_owned(), sock.display().to_string()],
    )
    .await;
    assert!(reload_out.status.success());
    tcp_echo_on_stream(&mut live_tcp, b"tls-tcp-survived-reload")
        .await
        .expect("TCP stream must survive hot reload over TLS/Yamux");
    drop(live_tcp);

    echo_cancel.cancel();
    drop(proc);
    let exit = server
        .proc
        .terminate_gracefully(Duration::from_secs(5))
        .expect("server clean SIGTERM exit");
    assert!(exit.success());
}
