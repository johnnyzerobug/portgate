//! Comprehensive end-to-end integration tests for PortGate server assembly:
//! 1. Single-port TLS 1.3 ALPN dual-protocol demux (HTTPS + embedded Web UI + `portgate-tunnel/1`) & QUIC
//! 2. Full `/api/v1` REST API contract loop (auth, CSRF, lockout, rate-limit, identities, zero-tamper ZIP,
//!    burn-after-reading Linux bootstrap, port pool, 3-tier CIDR whitelist, settings, GeoIP upload, audit logs)
//! 3. Live SSE event stream (`connected`, `approval.created`, `approval.decided`, `session.updated`,
//!    `mapping.updated`, `traffic.tick`)
//! 4. Real TCP & UDP data-plane forwarding (TLS & QUIC), `auto` & `manual` approval lifecycles,
//!    non-disruptive incremental mapping delta, renewal, mapping pause/resume sticky port, TTL adjust,
//!    live CIDR whitelist blocking, secret rotation kick, expiration fusing, graceful shutdown,
//!    graceful close, and 60-second restart grace recovery.

use std::collections::HashMap;
use std::io::{Cursor, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use parking_lot::RwLock;
use portgate_protocol::{
    Arch, BootstrapConfig, ControlFrame, ControlMessage, ErrorCode, GracefulCloseReq, HelloReq,
    HelloResp, MappingProtocol, MappingRuleInput, MappingStatus, Ping, Platform, RenewSessionReq,
    RenewSessionResult, SessionStatus, StateSnapshot, SyncMappingsReq, SyncMappingsResult,
    TargetHealth, TargetHealthReport, TcpOpenAck, TerminateReason,
};
use portgate_server::domain::sha256_hex;
use portgate_server::gateway::{ServerConfig, ServerRuntime};
use portgate_server::services::{read_zip_entry_bytes, MmdbBuilder, MmdbValue};
use portgate_transport::{
    connect_quic, connect_tls_yamux, dial_tcp_target_and_ack, init_crypto_provider,
    relay_tcp_stream, respond_tcp_open_ack, ClientUdpPool, ControlChannel, IncomingDataStream,
    TcpDialOutcome, TunnelSession, YamuxOptions,
};
use reqwest::header::{HeaderMap, HeaderValue};
use reqwest::multipart::{Form, Part};
use reqwest::{Client, Method, StatusCode};
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use zip::write::SimpleFileOptions;
use zip::ZipWriter;

// ============================================================================
// Test Harness Helpers
// ============================================================================

async fn start_test_server(data_dir: &Path) -> ServerRuntime {
    start_test_server_with(data_dir, |_| {}).await
}

async fn start_test_server_with<F>(data_dir: &Path, customize: F) -> ServerRuntime
where
    F: FnOnce(&mut ServerConfig),
{
    init_crypto_provider();
    let mut cfg = ServerConfig {
        listen_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        quic_listen_addr: None,
        plain_http_listen_addr: None,
        data_dir: data_dir.to_path_buf(),
        tls_cert_path: None,
        tls_key_path: None,
        public_host: Some("127.0.0.1".to_owned()),
        enable_quic: true,
        port_pool_bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        control_idle_timeout: Duration::from_secs(35),
        traffic_tick_interval: Duration::from_millis(300),
        login_rate_limit_max: 50,
        login_rate_limit_window: Duration::from_secs(60),
        pin_cert_in_bootstrap: Some(true),
    };
    customize(&mut cfg);
    ServerRuntime::start(cfg)
        .await
        .expect("test ServerRuntime should start cleanly")
}

struct AdminClient {
    http: Client,
    base_url: String,
    csrf_token: Option<String>,
}

impl AdminClient {
    fn new(tls_addr: SocketAddr) -> Self {
        init_crypto_provider();
        let http = Client::builder()
            .danger_accept_invalid_certs(true)
            .cookie_store(true)
            .timeout(Duration::from_secs(15))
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

    async fn setup_and_login(&mut self, username: &str, password: &str) -> Value {
        let resp = self
            .http
            .post(self.url("/api/v1/auth/setup"))
            .header("X-Requested-With", "XMLHttpRequest")
            .json(&json!({ "username": username, "password": password }))
            .send()
            .await
            .expect("setup request");
        assert_eq!(resp.status(), StatusCode::OK);
        let body: Value = resp.json().await.expect("setup json");
        self.csrf_token = body["data"]["csrf_token"].as_str().map(str::to_owned);
        assert!(self.csrf_token.is_some(), "setup must return csrf_token");
        body
    }

    async fn api_json(&self, method: Method, path: &str, payload: Option<Value>) -> (StatusCode, Value) {
        let mut req = self.http.request(method.clone(), self.url(path));
        if method != Method::GET && method != Method::HEAD {
            req = req.headers(self.csrf_headers());
        }
        if let Some(body) = payload {
            req = req.json(&body);
        }
        let resp = req.send().await.expect("api request");
        let status = resp.status();
        let text = resp.text().await.expect("api text");
        let json = serde_json::from_str(&text).unwrap_or_else(|_| json!({ "raw": text }));
        (status, json)
    }

    async fn create_identity(&self, name: &str, approval_mode: &str) -> String {
        let (status, body) = self
            .api_json(
                Method::POST,
                "/api/v1/identities",
                Some(json!({
                    "name": name,
                    "group_tag": "qa",
                    "remark": "integration test identity",
                    "approval_mode": approval_mode,
                    "max_concurrent_sessions": 4,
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

/// Spawns a real local TCP echo server on `127.0.0.1:0` and returns its bound address.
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
                let mut buf = [0u8; 4096];
                loop {
                    let read_res = tokio::select! {
                        _ = c.cancelled() => break,
                        r = stream.read(&mut buf) => r,
                    };
                    match read_res {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if stream.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    addr
}

/// Spawns a real local UDP echo server on `127.0.0.1:0` and returns its bound address.
async fn spawn_udp_echo_server(cancel: CancellationToken) -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        loop {
            let recv_res = tokio::select! {
                _ = cancel.cancelled() => break,
                r = socket.recv_from(&mut buf) => r,
            };
            let Ok((n, peer)) = recv_res else {
                break;
            };
            let _ = socket.send_to(&buf[..n], peer).await;
        }
    });
    addr
}

/// Lightweight real PortGate tunnel client simulator handling both control plane and
/// TCP (`0x10`) + UDP (`0x20` / QUIC Datagram) data-plane forwarding.
struct SimulatedClient {
    tunnel: TunnelSession,
    control: ControlChannel,
    next_req_id: u32,
    slot_targets: Arc<RwLock<HashMap<u16, (MappingProtocol, SocketAddr)>>>,
    cancel: CancellationToken,
}

impl SimulatedClient {
    async fn connect_tls(addr: SocketAddr, cert_sha256: &str) -> Self {
        let tunnel = connect_tls_yamux(
            addr,
            "127.0.0.1",
            Some(cert_sha256),
            Duration::from_secs(5),
            &YamuxOptions::default(),
        )
        .await
        .expect("connect_tls_yamux should succeed");
        Self::from_tunnel(tunnel).await
    }

    async fn connect_quic(addr: SocketAddr, cert_sha256: &str) -> Self {
        let tunnel = connect_quic(addr, "127.0.0.1", Some(cert_sha256), Duration::from_secs(5))
            .await
            .expect("connect_quic should succeed");
        Self::from_tunnel(tunnel).await
    }

    async fn from_tunnel(tunnel: TunnelSession) -> Self {
        let control = tunnel
            .open_control_channel()
            .await
            .expect("open_control_channel should succeed");
        let slot_targets = Arc::new(RwLock::new(HashMap::new()));
        let cancel = CancellationToken::new();

        // Spawn data-plane TCP (`0x10`) + UDP (`0x20` attach) accept loop.
        let t_tcp = tunnel.clone();
        let targets_tcp = Arc::clone(&slot_targets);
        let c_tcp = cancel.clone();
        tokio::spawn(async move {
            loop {
                let incoming = tokio::select! {
                    _ = c_tcp.cancelled() => break,
                    res = t_tcp.accept_data_stream() => res,
                };
                match incoming {
                    Ok(IncomingDataStream::Tcp { header, mut stream }) => {
                        let target = targets_tcp
                            .read()
                            .get(&header.mapping_slot)
                            .filter(|(proto, _)| *proto == MappingProtocol::Tcp)
                            .map(|(_, addr)| *addr);
                        let c_conn = c_tcp.clone();
                        tokio::spawn(async move {
                            let Some(target_addr) = target else {
                                let _ = respond_tcp_open_ack(&mut stream, TcpOpenAck::InvalidMapping).await;
                                return;
                            };
                            if let Ok(TcpDialOutcome::Connected(lan_tcp)) = dial_tcp_target_and_ack(
                                &mut stream,
                                target_addr,
                                Duration::from_secs(3),
                                &c_conn,
                            )
                            .await
                            {
                                let _ = relay_tcp_stream(stream, lan_tcp, c_conn, None, None).await;
                            }
                        });
                    }
                    Ok(IncomingDataStream::Udp(stream)) => {
                        t_tcp.attach_udp_stream(stream);
                    }
                    Err(_) => break,
                }
            }
        });

        // Spawn data-plane UDP inbound loop (works identically for QUIC Datagrams and TLS 0x20).
        let t_udp = tunnel.clone();
        let targets_udp = Arc::clone(&slot_targets);
        let c_udp = cancel.clone();
        tokio::spawn(async move {
            let pool = ClientUdpPool::new();
            loop {
                let frame = tokio::select! {
                    _ = c_udp.cancelled() => break,
                    res = t_udp.recv_datagram() => match res {
                        Ok(f) => f,
                        Err(_) => break,
                    },
                };
                let target = targets_udp
                    .read()
                    .get(&frame.mapping_slot)
                    .filter(|(proto, _)| *proto == MappingProtocol::Udp)
                    .map(|(_, addr)| *addr);
                if let Some(target_addr) = target {
                    let _ = pool
                        .forward_datagram(
                            &t_udp,
                            frame.mapping_slot,
                            frame.virtual_flow_id,
                            target_addr,
                            &frame.payload,
                        )
                        .await;
                }
            }
            pool.close();
        });

        Self {
            tunnel,
            control,
            next_req_id: 1,
            slot_targets,
            cancel,
        }
    }

    fn apply_snapshot(&self, snapshot: &StateSnapshot) {
        let mut map = self.slot_targets.write();
        map.clear();
        for m in &snapshot.mappings {
            if m.status == MappingStatus::Listening {
                if let Ok(ip) = m.target_ip.parse::<IpAddr>() {
                    map.insert(m.mapping_slot, (m.protocol, SocketAddr::new(ip, m.target_port)));
                }
            }
        }
    }

    fn alloc_req_id(&mut self) -> u32 {
        let id = self.next_req_id;
        self.next_req_id += 1;
        id
    }

    async fn hello(&mut self, identity_id: &str, secret: &str, instance_id: &str) -> HelloResp {
        let req_id = self.alloc_req_id();
        self.control
            .send_frame(ControlFrame::new(
                req_id,
                ControlMessage::HelloReq(HelloReq {
                    identity_id: identity_id.to_owned(),
                    secret: secret.to_owned(),
                    instance_id: instance_id.to_owned(),
                    session_remark: Some("e2e-site-node".to_owned()),
                    hostname: "edge-box-01".to_owned(),
                    platform: Platform::Linux,
                    arch: Arch::Amd64,
                    client_version: "0.2.0".to_owned(),
                }),
            ))
            .await
            .unwrap();
        let frame = self.recv_next(Duration::from_secs(5)).await.unwrap();
        assert_eq!(frame.request_id, req_id);
        match frame.message {
            ControlMessage::HelloResp(resp) => {
                if let Some(ref snap) = resp.snapshot {
                    self.apply_snapshot(snap);
                }
                resp
            }
            other => panic!("expected HelloResp, got {other:?}"),
        }
    }

    async fn sync_mappings(
        &mut self,
        duration_sec: Option<u64>,
        mappings: Vec<MappingRuleInput>,
    ) -> portgate_protocol::SyncMappingsResp {
        let req_id = self.alloc_req_id();
        self.control
            .send_frame(ControlFrame::new(
                req_id,
                ControlMessage::SyncMappingsReq(SyncMappingsReq {
                    session_remark: Some("e2e-active".to_owned()),
                    requested_duration_sec: duration_sec,
                    mappings,
                }),
            ))
            .await
            .unwrap();

        loop {
            let frame = self.recv_next(Duration::from_secs(5)).await.unwrap();
            if frame.request_id == req_id {
                match frame.message {
                    ControlMessage::SyncMappingsResp(resp) => {
                        if let Some(ref snap) = resp.snapshot {
                            self.apply_snapshot(snap);
                        }
                        return resp;
                    }
                    other => panic!("expected SyncMappingsResp, got {other:?}"),
                }
            } else if let ControlMessage::StateSnapshotPush(snap) = frame.message {
                self.apply_snapshot(&snap);
            }
        }
    }

    async fn renew(
        &mut self,
        extend_sec: u64,
        reason: &str,
    ) -> portgate_protocol::RenewSessionResp {
        let req_id = self.alloc_req_id();
        self.control
            .send_frame(ControlFrame::new(
                req_id,
                ControlMessage::RenewSessionReq(RenewSessionReq {
                    extend_duration_sec: extend_sec,
                    reason: Some(reason.to_owned()),
                }),
            ))
            .await
            .unwrap();

        loop {
            let frame = self.recv_next(Duration::from_secs(5)).await.unwrap();
            if frame.request_id == req_id {
                match frame.message {
                    ControlMessage::RenewSessionResp(resp) => {
                        if let Some(ref snap) = resp.snapshot {
                            self.apply_snapshot(snap);
                        }
                        return resp;
                    }
                    other => panic!("expected RenewSessionResp, got {other:?}"),
                }
            } else if let ControlMessage::StateSnapshotPush(snap) = frame.message {
                self.apply_snapshot(&snap);
            }
        }
    }

    async fn ping(&mut self, ts: u64) -> portgate_protocol::Pong {
        let req_id = self.alloc_req_id();
        self.control
            .send_frame(ControlFrame::new(
                req_id,
                ControlMessage::Ping(Ping { client_ts_ms: ts }),
            ))
            .await
            .unwrap();
        loop {
            let frame = self.recv_next(Duration::from_secs(5)).await.unwrap();
            if frame.request_id == req_id {
                match frame.message {
                    ControlMessage::Pong(p) => return p,
                    other => panic!("expected Pong, got {other:?}"),
                }
            } else if let ControlMessage::StateSnapshotPush(snap) = frame.message {
                self.apply_snapshot(&snap);
            }
        }
    }

    async fn wait_snapshot(&mut self, timeout: Duration) -> StateSnapshot {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            let frame = self
                .recv_next(rem)
                .await
                .expect("timed out waiting for StateSnapshotPush");
            if let ControlMessage::StateSnapshotPush(snap) = frame.message {
                self.apply_snapshot(&snap);
                return snap;
            }
        }
    }

    async fn wait_terminate(&mut self, timeout: Duration) -> portgate_protocol::SessionTerminatePush {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            let frame = self
                .recv_next(rem)
                .await
                .expect("timed out waiting for SessionTerminatePush");
            if let ControlMessage::SessionTerminatePush(term) = frame.message {
                return term;
            }
        }
    }

    async fn recv_next(&mut self, timeout: Duration) -> Option<ControlFrame> {
        tokio::time::timeout(timeout, self.control.recv_frame())
            .await
            .ok()?
            .ok()?
    }

    async fn close(self) {
        self.cancel.cancel();
        let _ = self.tunnel.close().await;
    }
}

fn build_sample_city_mmdb() -> Vec<u8> {
    let mut builder = MmdbBuilder::new("PortGate-Test-City", "Integration test city DB");
    let rec = MmdbValue::city_record(
        "SG",
        "Singapore",
        "新加坡",
        "Singapore",
        "新加坡",
        1.3521,
        103.8198,
    );
    builder.insert_cidr("198.51.100.0/24", &rec);
    builder.build()
}

fn build_sample_macos_app_zip() -> Vec<u8> {
    let mut cursor = Cursor::new(Vec::new());
    {
        let mut w = ZipWriter::new(&mut cursor);
        let opts = SimpleFileOptions::default();
        w.start_file("PortGate.app/Contents/MacOS/PortGate", opts)
            .unwrap();
        w.write_all(b"SIGNED-MACOS-APP-BINARY-BYTES-UNTOUCHED")
            .unwrap();
        w.finish().unwrap();
    }
    cursor.into_inner()
}

async fn tcp_roundtrip(port: u16, msg: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut s = TcpStream::connect(("127.0.0.1", port)).await?;
    s.write_all(msg).await?;
    let mut buf = vec![0u8; msg.len()];
    tokio::time::timeout(Duration::from_secs(3), s.read_exact(&mut buf))
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "tcp read timeout"))??;
    Ok(buf)
}

async fn udp_roundtrip(port: u16, msg: &[u8]) -> std::io::Result<Vec<u8>> {
    let sock = UdpSocket::bind("127.0.0.1:0").await?;
    sock.send_to(msg, ("127.0.0.1", port)).await?;
    let mut buf = vec![0u8; 2048];
    let (n, _) = tokio::time::timeout(Duration::from_secs(3), sock.recv_from(&mut buf))
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "udp recv timeout"))??;
    buf.truncate(n);
    Ok(buf)
}

// ============================================================================
// Test 1: Single-Port TLS 1.3 ALPN Dual-Protocol Demux + Web UI + Auth/CSRF/Lockout/RateLimit + QUIC
// ============================================================================

#[tokio::test]
async fn single_port_tls_alpn_demux_static_web_auth_csrf_lockout_and_quic() {
    let tmp = TempDir::new().unwrap();
    let server = start_test_server_with(tmp.path(), |cfg| {
        cfg.login_rate_limit_max = 8;
        cfg.login_rate_limit_window = Duration::from_secs(60);
    })
    .await;

    let tls_addr = server.tls_addr();
    let quic_addr = server.quic_addr().expect("QUIC endpoint should be bound");
    let cert_fp = server.cert_sha256().to_owned();
    let mut admin = AdminClient::new(tls_addr);

    // 1. Embedded React Web UI served from same TLS port (root + SPA fallback + hashed asset + API 404).
    let root_resp = admin.http.get(admin.url("/")).send().await.unwrap();
    assert_eq!(root_resp.status(), StatusCode::OK);
    assert!(root_resp
        .headers()
        .get("content-type")
        .unwrap()
        .to_str()
        .unwrap()
        .contains("text/html"));
    let index_html = root_resp.text().await.unwrap();
    assert!(index_html.contains("<div id=\"root\">"));
    assert!(index_html.contains("/assets/"));

    // Extract actual hashed JS asset URL from index.html and verify MIME + immutable cache header.
    let asset_path = index_html
        .split("src=\"")
        .nth(1)
        .and_then(|s| s.split('"').next())
        .expect("index.html should contain script src");
    let asset_resp = admin.http.get(admin.url(asset_path)).send().await.unwrap();
    assert_eq!(asset_resp.status(), StatusCode::OK);
    assert!(asset_resp
        .headers()
        .get("cache-control")
        .unwrap()
        .to_str()
        .unwrap()
        .contains("immutable"));

    // SPA BrowserRouter route falls back to index.html.
    let spa_resp = admin
        .http
        .get(admin.url("/identities/some-deep-route"))
        .send()
        .await
        .unwrap();
    assert_eq!(spa_resp.status(), StatusCode::OK);
    assert!(spa_resp.text().await.unwrap().contains("<div id=\"root\">"));

    // Unknown `/api/*` path returns JSON 404 (never SPA HTML).
    let (api_404_status, api_404_body) = admin
        .api_json(Method::GET, "/api/v1/nonexistent-endpoint", None)
        .await;
    assert_eq!(api_404_status, StatusCode::NOT_FOUND);
    assert!(api_404_body["trace_id"].as_str().is_some());

    // 2. Auth lifecycle: status -> setup -> duplicate setup 409 -> CSRF enforcement -> password change revokes other session.
    let (st, status_before) = admin.api_json(Method::GET, "/api/v1/auth/status", None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(status_before["data"]["initialized"], false);
    assert_eq!(status_before["data"]["authenticated"], false);

    // Unauthenticated access to protected route -> 401 AUTH_UNAUTHORIZED.
    let (unauth_st, unauth_body) = admin.api_json(Method::GET, "/api/v1/overview", None).await;
    assert_eq!(unauth_st, StatusCode::UNAUTHORIZED);
    assert_eq!(unauth_body["code"], "AUTH_UNAUTHORIZED");

    // Setup initial admin & verify Secure + HttpOnly + SameSite=Lax cookie.
    let setup_resp = admin
        .http
        .post(admin.url("/api/v1/auth/setup"))
        .json(&json!({ "username": "rootadmin", "password": "SuperSecurePassword!1" }))
        .send()
        .await
        .unwrap();
    assert_eq!(setup_resp.status(), StatusCode::OK);
    let set_cookie = setup_resp
        .headers()
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert!(set_cookie.contains("pg_admin_session="));
    assert!(set_cookie.contains("HttpOnly"));
    assert!(set_cookie.contains("SameSite=Lax"));
    assert!(set_cookie.contains("Secure"));
    let setup_json: Value = setup_resp.json().await.unwrap();
    admin.csrf_token = setup_json["data"]["csrf_token"].as_str().map(str::to_owned);

    // Duplicate setup -> 409 AUTH_ALREADY_INITIALIZED.
    let (dup_st, dup_body) = admin
        .api_json(
            Method::POST,
            "/api/v1/auth/setup",
            Some(json!({ "username": "other", "password": "AnotherPassword!2" })),
        )
        .await;
    assert_eq!(dup_st, StatusCode::CONFLICT);
    assert_eq!(dup_body["code"], "AUTH_ALREADY_INITIALIZED");

    // Mutating request WITHOUT CSRF headers -> 403 AUTH_CSRF_INVALID.
    let no_csrf_resp = admin
        .http
        .post(admin.url("/api/v1/identities"))
        .json(&json!({ "name": "blocked-by-csrf" }))
        .send()
        .await
        .unwrap();
    assert_eq!(no_csrf_resp.status(), StatusCode::FORBIDDEN);
    let no_csrf_json: Value = no_csrf_resp.json().await.unwrap();
    assert_eq!(no_csrf_json["code"], "AUTH_CSRF_INVALID");

    // Mutating request with X-Requested-With but WRONG X-CSRF-Token -> 403 AUTH_CSRF_INVALID.
    let bad_csrf_resp = admin
        .http
        .post(admin.url("/api/v1/identities"))
        .header("X-Requested-With", "XMLHttpRequest")
        .header("X-CSRF-Token", "wrong-token")
        .json(&json!({ "name": "blocked-by-csrf" }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_csrf_resp.status(), StatusCode::FORBIDDEN);
    let bad_csrf_json: Value = bad_csrf_resp.json().await.unwrap();
    assert_eq!(bad_csrf_json["code"], "AUTH_CSRF_INVALID");

    // Second admin session logs in, then first session changes password -> second session revoked!
    let mut second_admin = AdminClient::new(tls_addr);
    let login2_resp = second_admin
        .http
        .post(second_admin.url("/api/v1/auth/login"))
        .json(&json!({ "username": "rootadmin", "password": "SuperSecurePassword!1" }))
        .send()
        .await
        .unwrap();
    assert_eq!(login2_resp.status(), StatusCode::OK);
    let login2_json: Value = login2_resp.json().await.unwrap();
    second_admin.csrf_token = login2_json["data"]["csrf_token"].as_str().map(str::to_owned);

    let (pwd_st, _) = admin
        .api_json(
            Method::PUT,
            "/api/v1/auth/password",
            Some(json!({
                "current_password": "SuperSecurePassword!1",
                "new_password": "NewRotatedPassword!2"
            })),
        )
        .await;
    assert_eq!(pwd_st, StatusCode::OK);

    // Second session must now be revoked (401), while first session remains valid (200).
    let (revoked_st, _) = second_admin
        .api_json(Method::GET, "/api/v1/overview", None)
        .await;
    assert_eq!(revoked_st, StatusCode::UNAUTHORIZED);
    let (still_ok, _) = admin.api_json(Method::GET, "/api/v1/overview", None).await;
    assert_eq!(still_ok, StatusCode::OK);

    // 3. Same TLS port concurrently accepts `ALPN = portgate-tunnel/1` AND UDP QUIC tunnel!
    let id_id = admin.create_identity("alpn-and-quic-node", "auto").await;
    let secret = server
        .state()
        .master_key
        .derive_identity_secret(&id_id, 1);

    let mut tls_client = SimulatedClient::connect_tls(tls_addr, &cert_fp).await;
    let hello_tls = tls_client.hello(&id_id, &secret, "inst-tls-1").await;
    assert!(hello_tls.accepted, "TLS ALPN tunnel handshake must succeed");
    let pong_tls = tls_client.ping(123456).await;
    assert_eq!(pong_tls.echo_client_ts_ms, 123456);
    assert!(pong_tls.server_now_ms > 0);

    let mut quic_client = SimulatedClient::connect_quic(quic_addr, &cert_fp).await;
    let hello_quic = quic_client.hello(&id_id, &secret, "inst-quic-2").await;
    assert!(hello_quic.accepted, "QUIC tunnel handshake must succeed");
    assert_ne!(hello_tls.session_id, hello_quic.session_id);
    let pong_quic = quic_client.ping(654321).await;
    assert_eq!(pong_quic.echo_client_ts_ms, 654321);

    // 4. Account lockout (5 wrong attempts -> 429 AUTH_ACCOUNT_LOCKED) + IP rate limit (429 RATE_LIMITED).
    let attacker = AdminClient::new(tls_addr);
    for attempt in 1..=5 {
        let resp = attacker
            .http
            .post(attacker.url("/api/v1/auth/login"))
            .json(&json!({ "username": "rootadmin", "password": "WrongPassword123!" }))
            .send()
            .await
            .unwrap();
        let status = resp.status();
        let body: Value = resp.json().await.unwrap();
        if attempt < 5 {
            assert_eq!(status, StatusCode::UNAUTHORIZED);
            assert_eq!(body["code"], "AUTH_INVALID_CREDENTIALS");
        } else {
            assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
            assert_eq!(body["code"], "AUTH_ACCOUNT_LOCKED");
        }
    }

    // Exceed IP rate limit (limit=8, we already made 1 login2 + 5 bad logins = 6).
    let mut saw_rate_limited = false;
    for _ in 0..5 {
        let resp = attacker
            .http
            .post(attacker.url("/api/v1/auth/login"))
            .json(&json!({ "username": "unknown-user", "password": "WrongPassword123!" }))
            .send()
            .await
            .unwrap();
        if resp.status() == StatusCode::TOO_MANY_REQUESTS {
            let body: Value = resp.json().await.unwrap();
            if body["code"] == "RATE_LIMITED" {
                saw_rate_limited = true;
                break;
            }
        }
    }
    assert!(saw_rate_limited, "IP sliding-window rate limiter must trigger RATE_LIMITED");

    // Logout clears session.
    let (logout_st, _) = admin.api_json(Method::POST, "/api/v1/auth/logout", None).await;
    assert_eq!(logout_st, StatusCode::OK);
    let (after_logout_st, _) = admin.api_json(Method::GET, "/api/v1/overview", None).await;
    assert_eq!(after_logout_st, StatusCode::UNAUTHORIZED);

    tls_client.close().await;
    quic_client.close().await;
    server.shutdown().await.unwrap();
}

// ============================================================================
// Test 2: Full REST API Contract Loop (Identities, Artifacts, Zero-Tamper ZIP,
// Linux Burn-After-Reading Bootstrap, Port Pool, Access Rules, Settings, GeoIP, Audit Logs)
// ============================================================================

#[tokio::test]
async fn full_rest_api_contract_delivery_zip_bootstrap_geoip_and_audit() {
    let tmp = TempDir::new().unwrap();
    let server = start_test_server(tmp.path()).await;
    let tls_addr = server.tls_addr();
    let cert_fp = server.cert_sha256().to_owned();
    let mut admin = AdminClient::new(tls_addr);
    admin.setup_and_login("admin", "AdminPass1234!").await;

    // 1. Identity CRUD + list + detail + update + toggle + rotate.
    let id_id = admin.create_identity("factory-alpha", "manual").await;
    let (st, list_body) = admin
        .api_json(Method::GET, "/api/v1/identities?page=1&page_size=10&keyword=factory", None)
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(list_body["data"]["total"], 1);
    assert_eq!(list_body["data"]["items"][0]["name"], "factory-alpha");
    assert!(list_body["data"]["items"][0].get("secret_hash").is_none());

    let (st, detail_body) = admin
        .api_json(Method::GET, &format!("/api/v1/identities/{id_id}"), None)
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(detail_body["data"]["online_session_count"], 0);
    assert_eq!(detail_body["data"]["active_mapping_count"], 0);

    let (st, updated_body) = admin
        .api_json(
            Method::PUT,
            &format!("/api/v1/identities/{id_id}"),
            Some(json!({
                "name": "factory-alpha-v2",
                "group_tag": "prod",
                "remark": "updated",
                "approval_mode": "auto",
                "max_concurrent_sessions": 5,
                "max_mappings_per_session": 12,
                "allowed_protocols": "both",
                "max_single_duration_sec": 3600,
                "max_total_duration_sec": 14400,
                "bandwidth_limit_kbps": 10000,
                "total_expires_at_ms": null
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(updated_body["data"]["name"], "factory-alpha-v2");
    assert_eq!(updated_body["data"]["approval_mode"], "auto");

    // 2. Upload presigned Linux binary & macOS .app.zip artifact via multipart.
    let linux_bin = b"\x7fELF-FAKE-PRESIGNED-LINUX-PORTGATE-BINARY-V0.2.0".to_vec();
    let linux_sha = sha256_hex(&linux_bin);
    let linux_form = Form::new()
        .text("platform", "linux")
        .text("arch", "amd64")
        .text("version", "0.2.0")
        .part(
            "file",
            Part::bytes(linux_bin.clone()).file_name("portgate"),
        );
    let upload_resp = admin
        .http
        .post(admin.url("/api/v1/system/artifacts"))
        .headers(admin.csrf_headers())
        .multipart(linux_form)
        .send()
        .await
        .unwrap();
    assert_eq!(upload_resp.status(), StatusCode::OK);
    let upload_json: Value = upload_resp.json().await.unwrap();
    assert_eq!(upload_json["data"]["sha256"], linux_sha);
    assert!(upload_json["data"].get("file_path").is_none());

    let macos_zip = build_sample_macos_app_zip();
    let macos_form = Form::new()
        .text("platform", "macos")
        .text("arch", "universal")
        .text("version", "0.2.0")
        .part(
            "file",
            Part::bytes(macos_zip).file_name("PortGate.app.zip"),
        );
    let mac_resp = admin
        .http
        .post(admin.url("/api/v1/system/artifacts"))
        .headers(admin.csrf_headers())
        .multipart(macos_form)
        .send()
        .await
        .unwrap();
    assert_eq!(mac_resp.status(), StatusCode::OK);

    let (st, artifacts_body) = admin
        .api_json(Method::GET, "/api/v1/system/artifacts", None)
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(artifacts_body["data"].as_array().unwrap().len(), 2);

    // 3. Download dynamic signed ZIP for Linux -> verify X-Package-SHA256, zero-tamper binary,
    //    and working `portgate-bootstrap.json` credentials!
    let pkg_resp = admin
        .http
        .get(admin.url(&format!(
            "/api/v1/identities/{id_id}/package?platform=linux&arch=amd64"
        )))
        .send()
        .await
        .unwrap();
    assert_eq!(pkg_resp.status(), StatusCode::OK);
    assert_eq!(
        pkg_resp.headers().get("content-type").unwrap().to_str().unwrap(),
        "application/zip"
    );
    assert!(pkg_resp
        .headers()
        .get("content-disposition")
        .unwrap()
        .to_str()
        .unwrap()
        .contains(".zip"));
    let hdr_sha = pkg_resp
        .headers()
        .get("x-package-sha256")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let zip_bytes = pkg_resp.bytes().await.unwrap().to_vec();
    assert_eq!(sha256_hex(&zip_bytes), hdr_sha);

    let extracted_bin = read_zip_entry_bytes(&zip_bytes, "portgate").expect("portgate binary in zip");
    assert_eq!(extracted_bin, linux_bin, "presigned binary must be byte-for-byte untouched");

    let bootstrap_raw =
        read_zip_entry_bytes(&zip_bytes, "portgate-bootstrap.json").expect("bootstrap json in zip");
    let bootstrap: BootstrapConfig = serde_json::from_slice(&bootstrap_raw).unwrap();
    assert_eq!(bootstrap.identity_id, id_id);
    assert_eq!(bootstrap.server_port, tls_addr.port());
    assert_eq!(bootstrap.server_cert_sha256.as_deref(), Some(cert_fp.as_str()));

    // Verify macOS ZIP preserves `.app` entry verbatim alongside `portgate-bootstrap.json`.
    let mac_pkg = admin
        .http
        .get(admin.url(&format!(
            "/api/v1/identities/{id_id}/package?platform=macos&arch=universal"
        )))
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let mac_app_bin = read_zip_entry_bytes(&mac_pkg, "PortGate.app/Contents/MacOS/PortGate")
        .expect("macOS .app binary must remain intact");
    assert_eq!(mac_app_bin, b"SIGNED-MACOS-APP-BINARY-BYTES-UNTOUCHED");
    assert!(read_zip_entry_bytes(&mac_pkg, "portgate-bootstrap.json").is_some());

    // Prove the secret inside `portgate-bootstrap.json` authenticates over real TLS tunnel!
    let mut client = SimulatedClient::connect_tls(tls_addr, &cert_fp).await;
    let hello = client
        .hello(&bootstrap.identity_id, &bootstrap.identity_secret, "inst-pkg-verify")
        .await;
    assert!(hello.accepted);
    client.close().await;

    // 4. Linux one-time bootstrap script (public fetch, burn-after-reading -> second fetch 410).
    let (st, bs_body) = admin
        .api_json(
            Method::POST,
            &format!("/api/v1/identities/{id_id}/linux-bootstrap"),
            Some(json!({ "arch": "amd64" })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let download_url = bs_body["data"]["download_url"].as_str().unwrap().to_owned();
    assert!(bs_body["data"]["command"].as_str().unwrap().contains(&download_url));

    let anon = Client::builder()
        .danger_accept_invalid_certs(true)
        .build()
        .unwrap();
    let script_resp = anon.get(&download_url).send().await.unwrap();
    assert_eq!(script_resp.status(), StatusCode::OK);
    let script_text = script_resp.text().await.unwrap();
    assert!(script_text.contains("#!/bin/sh"));
    assert!(script_text.contains(&bootstrap.identity_secret));

    // Second fetch MUST fail with 410 TOKEN_INVALID_OR_EXPIRED.
    let burned_resp = anon.get(&download_url).send().await.unwrap();
    assert_eq!(burned_resp.status(), StatusCode::GONE);
    let burned_json: Value = burned_resp.json().await.unwrap();
    assert_eq!(burned_json["code"], "TOKEN_INVALID_OR_EXPIRED");

    // 5. Port pool config & leases.
    let (st, pp_cfg) = admin
        .api_json(Method::GET, "/api/v1/port-pool/config", None)
        .await;
    assert_eq!(st, StatusCode::OK);
    assert!(pp_cfg["data"]["stats"]["total"].as_u64().unwrap() > 0);

    let (st, pp_updated) = admin
        .api_json(
            Method::PUT,
            "/api/v1/port-pool/config",
            Some(json!({
                "ranges": [{ "start": 31000, "end": 31100 }],
                "reserved_ports": [31000, 31001],
                "cooldown_sec": 120
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(pp_updated["data"]["cooldown_sec"], 120);
    assert_eq!(pp_updated["data"]["stats"]["total"], 99);

    let (st, leases_body) = admin
        .api_json(Method::GET, "/api/v1/port-pool/leases", None)
        .await;
    assert_eq!(st, StatusCode::OK);
    assert!(leases_body["data"]["items"].is_array());

    // 6. Access rules (create, duplicate 409, invalid CIDR 400, list, delete).
    let (st, bad_cidr) = admin
        .api_json(
            Method::POST,
            "/api/v1/access-rules",
            Some(json!({
                "scope_type": "global",
                "scope_id": "",
                "cidr": "not-a-cidr",
                "remark": "invalid"
            })),
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(bad_cidr["code"], "CIDR_INVALID");

    let (st, created_rule) = admin
        .api_json(
            Method::POST,
            "/api/v1/access-rules",
            Some(json!({
                "scope_type": "global",
                "scope_id": "",
                "cidr": "203.0.113.55/24",
                "remark": "HQ egress"
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(created_rule["data"]["cidr"], "203.0.113.0/24");
    let rule_id = created_rule["data"]["id"].as_str().unwrap().to_owned();

    let (st, dup_rule) = admin
        .api_json(
            Method::POST,
            "/api/v1/access-rules",
            Some(json!({
                "scope_type": "global",
                "scope_id": "",
                "cidr": "203.0.113.0/24",
                "remark": "dup"
            })),
        )
        .await;
    assert_eq!(st, StatusCode::CONFLICT);
    assert_eq!(dup_rule["code"], "RULE_ALREADY_EXISTS");

    let (st, rules_list) = admin
        .api_json(Method::GET, "/api/v1/access-rules?scope_type=global", None)
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(rules_list["data"].as_array().unwrap().len(), 1);

    let (st, _) = admin
        .api_json(Method::DELETE, &format!("/api/v1/access-rules/{rule_id}"), None)
        .await;
    assert_eq!(st, StatusCode::OK);

    // 7. System settings + GeoIP city DB upload (invalid rejected, valid hot-swapped).
    let (st, sys_get) = admin
        .api_json(Method::GET, "/api/v1/system/settings", None)
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(sys_get["data"]["geoip_city_status"], "embedded_only");

    let (st, sys_put) = admin
        .api_json(
            Method::PUT,
            "/api/v1/system/settings",
            Some(json!({
                "public_host": "tunnel.example.internal",
                "trusted_proxy_headers": ["X-Forwarded-For", "X-Real-IP"],
                "enable_quic": true
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(sys_put["data"]["public_host"], "tunnel.example.internal");

    let bad_geoip = Form::new().part("file", Part::bytes(b"corrupt-mmdb".to_vec()).file_name("bad.mmdb"));
    let bad_geo_resp = admin
        .http
        .post(admin.url("/api/v1/system/geoip/upload"))
        .headers(admin.csrf_headers())
        .multipart(bad_geoip)
        .send()
        .await
        .unwrap();
    assert_eq!(bad_geo_resp.status(), StatusCode::BAD_REQUEST);
    let bad_geo_json: Value = bad_geo_resp.json().await.unwrap();
    assert_eq!(bad_geo_json["code"], "GEOIP_INVALID_DATABASE");

    let valid_mmdb = build_sample_city_mmdb();
    let good_geoip = Form::new().part("file", Part::bytes(valid_mmdb).file_name("city.mmdb"));
    let good_geo_resp = admin
        .http
        .post(admin.url("/api/v1/system/geoip/upload"))
        .headers(admin.csrf_headers())
        .multipart(good_geoip)
        .send()
        .await
        .unwrap();
    assert_eq!(good_geo_resp.status(), StatusCode::OK);
    let good_geo_json: Value = good_geo_resp.json().await.unwrap();
    assert_eq!(good_geo_json["data"]["geoip_city_status"], "active");
    let loc = server.state().geoip.lookup(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42)));
    assert_eq!(loc.country_code, "SG");
    assert_eq!(loc.city, "新加坡");

    // 8. Audit logs query: verify events recorded & zero plaintext secret/password leakage!
    let (st, audit_body) = admin
        .api_json(Method::GET, "/api/v1/audit-logs?page=1&page_size=50", None)
        .await;
    assert_eq!(st, StatusCode::OK);
    let audit_str = serde_json::to_string(&audit_body).unwrap();
    assert!(audit_body["data"]["total"].as_u64().unwrap() >= 3);
    assert!(!audit_str.contains("AdminPass1234!"));
    assert!(!audit_str.contains(&bootstrap.identity_secret));

    // Delete identity cleanly.
    let (st, del_body) = admin
        .api_json(Method::DELETE, &format!("/api/v1/identities/{id_id}"), None)
        .await;
    assert_eq!(st, StatusCode::OK);
    assert!(del_body["data"]["disconnected_sessions"].as_u64().is_some());

    server.shutdown().await.unwrap();
}

// ============================================================================
// Test 3: Live SSE Real-Time Event Stream (All 6 Canonical Event Types)
// ============================================================================

#[tokio::test]
async fn sse_event_stream_emits_all_six_canonical_events() {
    let tmp = TempDir::new().unwrap();
    let server = start_test_server(tmp.path()).await;
    let tls_addr = server.tls_addr();
    let cert_fp = server.cert_sha256().to_owned();
    let mut admin = AdminClient::new(tls_addr);
    admin.setup_and_login("sseadmin", "SseAdminPass123!").await;

    let id_id = admin.create_identity("sse-manual-node", "manual").await;
    let secret = server
        .state()
        .master_key
        .derive_identity_secret(&id_id, 1);

    // Open SSE stream with a dedicated client (no global 15s request timeout on streaming response).
    let sse_http = Client::builder()
        .danger_accept_invalid_certs(true)
        .cookie_store(true)
        .build()
        .unwrap();
    let login_r = sse_http
        .post(admin.url("/api/v1/auth/login"))
        .json(&json!({ "username": "sseadmin", "password": "SseAdminPass123!" }))
        .send()
        .await
        .unwrap();
    assert_eq!(login_r.status(), StatusCode::OK);

    let mut sse_resp = sse_http
        .get(admin.url("/api/v1/events/stream"))
        .send()
        .await
        .unwrap();
    assert_eq!(sse_resp.status(), StatusCode::OK);
    assert!(sse_resp
        .headers()
        .get("content-type")
        .unwrap()
        .to_str()
        .unwrap()
        .contains("text/event-stream"));

    // Background SSE frame parser pushing `(event_name, id, parsed_json)`.
    let (ev_tx, mut ev_rx) = mpsc::unbounded_channel::<(String, u64, Value)>();
    let sse_task = tokio::spawn(async move {
        let mut buf = String::new();
        while let Ok(Some(chunk)) = sse_resp.chunk().await {
            buf.push_str(&String::from_utf8_lossy(&chunk));
            while let Some(pos) = buf.find("\n\n") {
                let raw_block = buf[..pos].to_owned();
                buf.drain(..pos + 2);
                let mut ev_name = String::new();
                let mut ev_id = 0u64;
                let mut data_lines = Vec::new();
                for line in raw_block.lines() {
                    if let Some(rest) = line.strip_prefix("event:") {
                        ev_name = rest.trim().to_owned();
                    } else if let Some(rest) = line.strip_prefix("id:") {
                        ev_id = rest.trim().parse().unwrap_or(0);
                    } else if let Some(rest) = line.strip_prefix("data:") {
                        data_lines.push(rest.trim());
                    }
                }
                if !ev_name.is_empty() && !data_lines.is_empty() {
                    let joined = data_lines.join("\n");
                    if let Ok(val) = serde_json::from_str::<Value>(&joined) {
                        let _ = ev_tx.send((ev_name, ev_id, val));
                    }
                }
            }
        }
    });

    async fn wait_for_event<F>(
        rx: &mut mpsc::UnboundedReceiver<(String, u64, Value)>,
        expected_name: &str,
        predicate: F,
    ) -> (u64, Value)
    where
        F: Fn(&Value) -> bool,
    {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
        loop {
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            let (name, id, data) = tokio::time::timeout(rem, rx.recv())
                .await
                .unwrap_or_else(|_| panic!("timed out waiting for SSE event '{expected_name}'"))
                .expect("SSE stream closed unexpectedly");
            if name == expected_name && predicate(&data) {
                return (id, data);
            }
        }
    }

    // 1. Expect `connected` immediately.
    let (id1, conn_data) = wait_for_event(&mut ev_rx, "connected", |_| true).await;
    assert!(id1 >= 1);
    assert_eq!(conn_data["pending_approval_count"], 0);

    // 2. Connect manual client + sync 1 TCP mapping -> expect `approval.created` & `session.updated`.
    let echo_cancel = CancellationToken::new();
    let tcp_backend = spawn_tcp_echo_server(echo_cancel.clone()).await;

    let mut client = SimulatedClient::connect_tls(tls_addr, &cert_fp).await;
    let hello = client.hello(&id_id, &secret, "inst-sse-1").await;
    assert!(hello.accepted);
    let session_id = hello.session_id.unwrap();

    let sync_resp = client
        .sync_mappings(
            Some(3600),
            vec![MappingRuleInput {
                local_rule_id: "r-tcp-sse".to_owned(),
                protocol: MappingProtocol::Tcp,
                target_ip: tcp_backend.ip().to_string(),
                target_port: tcp_backend.port(),
                remark: Some("sse tcp".to_owned()),
            }],
        )
        .await;
    assert_eq!(sync_resp.result, SyncMappingsResult::PendingApproval);
    let approval_id = sync_resp.approval_id.clone().unwrap();

    let (id2, created_ev) = wait_for_event(&mut ev_rx, "approval.created", |d| {
        d["approval_id"] == approval_id
    })
    .await;
    assert!(id2 > id1);
    assert_eq!(created_ev["pending_approval_count"], 1);

    // 3. Approve ticket -> expect `approval.decided`, `mapping.updated`, `session.updated`.
    let (st, approve_body) = admin
        .api_json(
            Method::POST,
            &format!("/api/v1/approvals/{approval_id}/approve"),
            Some(json!({ "decision_note": "approved for SSE check" })),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "approve failed: {approve_body}");
    let snap = client.wait_snapshot(Duration::from_secs(5)).await;
    let mapping = &snap.mappings[0];
    let public_port = mapping.public_port.expect("public port assigned");

    let (id3, decided_ev) = wait_for_event(&mut ev_rx, "approval.decided", |d| {
        d["approval_id"] == approval_id
    })
    .await;
    assert!(id3 > id2);
    assert_eq!(decided_ev["status"], "approved");
    assert_eq!(decided_ev["pending_approval_count"], 0);

    // 4. Client reports TargetHealthReport(ok) -> expect `mapping.updated` with `target_health: "ok"`.
    client
        .control
        .send_frame(ControlFrame::new(
            0,
            ControlMessage::TargetHealthReport(TargetHealthReport {
                mapping_id: mapping.mapping_id.clone(),
                health: TargetHealth::Ok,
                error_msg: None,
            }),
        ))
        .await
        .unwrap();

    let (_, map_ev) = wait_for_event(&mut ev_rx, "mapping.updated", |d| {
        d["mapping_id"] == mapping.mapping_id && d["target_health"] == "ok"
    })
    .await;
    assert_eq!(map_ev["public_port"], public_port);

    // 5. Push real TCP traffic through the public port -> expect `traffic.tick` with non-zero bytes!
    let echoed = tcp_roundtrip(public_port, b"hello-sse-traffic-tick-payload!").await.unwrap();
    assert_eq!(echoed, b"hello-sse-traffic-tick-payload!");

    let (_, tick_ev) = wait_for_event(&mut ev_rx, "traffic.tick", |d| {
        d["sessions"]
            .as_array()
            .is_some_and(|arr| arr.iter().any(|s| s["session_id"] == session_id))
    })
    .await;
    assert!(tick_ev["server_now_ms"].as_u64().unwrap() > 0);
    let sess_entry = tick_ev["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["session_id"] == session_id)
        .unwrap();
    assert!(sess_entry["mappings"][0]["bytes_in"].as_u64().unwrap() > 0);

    // Disconnect triggers `session.updated` with `force_closed`.
    let (st, _) = admin
        .api_json(
            Method::POST,
            &format!("/api/v1/sessions/{session_id}/disconnect"),
            Some(json!({ "reason": "done" })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let (_, sess_ev) = wait_for_event(&mut ev_rx, "session.updated", |d| {
        d["session_status"] == "force_closed"
    })
    .await;
    assert_eq!(sess_ev["terminate_reason"], "admin_force_close");

    sse_task.abort();
    echo_cancel.cancel();
    client.close().await;
    server.shutdown().await.unwrap();
}

// ============================================================================
// Test 4: Real TCP & UDP Forwarding (TLS & QUIC), Manual Non-Disruptive Delta,
// Renewal, Pause/Resume Sticky Port, CIDR Whitelist Block, Secret Rotation Kick,
// Expiration Fusing, Graceful Shutdown & 60s Restart Grace Recovery
// ============================================================================

#[tokio::test]
async fn end_to_end_tcp_udp_manual_delta_whitelist_rotate_expire_and_restart_recovery() {
    let tmp = TempDir::new().unwrap();
    let echo_cancel = CancellationToken::new();
    let tcp_backend_1 = spawn_tcp_echo_server(echo_cancel.clone()).await;
    let tcp_backend_2 = spawn_tcp_echo_server(echo_cancel.clone()).await;
    let udp_backend = spawn_udp_echo_server(echo_cancel.clone()).await;

    let server = start_test_server(tmp.path()).await;
    let tls_addr = server.tls_addr();
    let quic_addr = server.quic_addr().unwrap();
    let cert_fp = server.cert_sha256().to_owned();
    let mut admin = AdminClient::new(tls_addr);
    admin.setup_and_login("opsadmin", "OpsAdminPass123!").await;

    // ------------------------------------------------------------------------
    // Part A: `auto` mode TCP + UDP forwarding over TLS Yamux + QUIC UDP Datagrams
    // ------------------------------------------------------------------------
    let auto_id = admin.create_identity("auto-site", "auto").await;
    let auto_secret = server.state().master_key.derive_identity_secret(&auto_id, 1);

    let mut auto_tls = SimulatedClient::connect_tls(tls_addr, &cert_fp).await;
    let hello_auto = auto_tls.hello(&auto_id, &auto_secret, "inst-auto-tls").await;
    assert!(hello_auto.accepted);
    let sync_auto = auto_tls
        .sync_mappings(
            Some(3600),
            vec![
                MappingRuleInput {
                    local_rule_id: "auto-tcp".to_owned(),
                    protocol: MappingProtocol::Tcp,
                    target_ip: tcp_backend_1.ip().to_string(),
                    target_port: tcp_backend_1.port(),
                    remark: Some("auto tcp".to_owned()),
                },
                MappingRuleInput {
                    local_rule_id: "auto-udp".to_owned(),
                    protocol: MappingProtocol::Udp,
                    target_ip: udp_backend.ip().to_string(),
                    target_port: udp_backend.port(),
                    remark: Some("auto udp".to_owned()),
                },
            ],
        )
        .await;
    assert_eq!(sync_auto.result, SyncMappingsResult::Applied);
    let snap_auto = sync_auto.snapshot.unwrap();
    let auto_tcp_port = snap_auto
        .mappings
        .iter()
        .find(|m| m.local_rule_id == "auto-tcp")
        .unwrap()
        .public_port
        .unwrap();
    let auto_udp_port = snap_auto
        .mappings
        .iter()
        .find(|m| m.local_rule_id == "auto-udp")
        .unwrap()
        .public_port
        .unwrap();

    assert_eq!(
        tcp_roundtrip(auto_tcp_port, b"auto-tls-tcp-ok").await.unwrap(),
        b"auto-tls-tcp-ok"
    );
    assert_eq!(
        udp_roundtrip(auto_udp_port, b"auto-tls-udp-ok").await.unwrap(),
        b"auto-tls-udp-ok"
    );

    // QUIC client forwarding UDP via native QUIC Datagrams!
    let mut auto_quic = SimulatedClient::connect_quic(quic_addr, &cert_fp).await;
    let hello_q = auto_quic.hello(&auto_id, &auto_secret, "inst-auto-quic").await;
    assert!(hello_q.accepted);
    let sync_q = auto_quic
        .sync_mappings(
            Some(3600),
            vec![MappingRuleInput {
                local_rule_id: "quic-udp".to_owned(),
                protocol: MappingProtocol::Udp,
                target_ip: udp_backend.ip().to_string(),
                target_port: udp_backend.port(),
                remark: Some("native quic datagram".to_owned()),
            }],
        )
        .await;
    assert_eq!(sync_q.result, SyncMappingsResult::Applied);
    let quic_udp_port = sync_q.snapshot.unwrap().mappings[0].public_port.unwrap();
    assert_eq!(
        udp_roundtrip(quic_udp_port, b"quic-datagram-roundtrip").await.unwrap(),
        b"quic-datagram-roundtrip"
    );

    // Graceful close releases QUIC session port immediately -> `closed`.
    let close_req_id = auto_quic.alloc_req_id();
    auto_quic
        .control
        .send_frame(ControlFrame::new(
            close_req_id,
            ControlMessage::GracefulCloseReq(GracefulCloseReq {
                reason: Some("user exit".to_owned()),
            }),
        ))
        .await
        .unwrap();
    let ack_frame = auto_quic.recv_next(Duration::from_secs(5)).await.unwrap();
    match ack_frame.message {
        ControlMessage::GracefulCloseAck(ack) => assert_eq!(ack.released_ports_count, 1),
        other => panic!("expected GracefulCloseAck, got {other:?}"),
    }
    auto_quic.close().await;

    // ------------------------------------------------------------------------
    // Part B: `manual` mode + non-disruptive incremental delta + renewal + whitelist + rotate
    // ------------------------------------------------------------------------
    let manual_id = admin.create_identity("manual-site", "manual").await;
    let manual_secret = server
        .state()
        .master_key
        .derive_identity_secret(&manual_id, 1);

    let mut manual_client = SimulatedClient::connect_tls(tls_addr, &cert_fp).await;
    let hello_m = manual_client
        .hello(&manual_id, &manual_secret, "inst-manual-1")
        .await;
    assert!(hello_m.accepted);
    let manual_session_id = hello_m.session_id.unwrap();

    // Initial declaration -> pending_approval.
    let rule1 = MappingRuleInput {
        local_rule_id: "m-rule-1".to_owned(),
        protocol: MappingProtocol::Tcp,
        target_ip: tcp_backend_1.ip().to_string(),
        target_port: tcp_backend_1.port(),
        remark: Some("primary tcp".to_owned()),
    };
    let sync1 = manual_client
        .sync_mappings(Some(3600), vec![rule1.clone()])
        .await;
    assert_eq!(sync1.result, SyncMappingsResult::PendingApproval);
    let new_sess_approval = sync1.approval_id.unwrap();

    // Admin inspects approvals & approves.
    let (st, approvals_list) = admin
        .api_json(Method::GET, "/api/v1/approvals?status=pending", None)
        .await;
    assert_eq!(st, StatusCode::OK);
    assert!(approvals_list["data"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .any(|a| a["id"] == new_sess_approval));

    let (st, approve1_body) = admin
        .api_json(
            Method::POST,
            &format!("/api/v1/approvals/{new_sess_approval}/approve"),
            Some(json!({ "granted_duration_sec": 3600, "decision_note": "ok" })),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "approve1 failed: {approve1_body}");
    let snap1 = manual_client.wait_snapshot(Duration::from_secs(5)).await;
    assert_eq!(snap1.session_status, SessionStatus::Active);
    let map1 = snap1.mappings.iter().find(|m| m.local_rule_id == "m-rule-1").unwrap();
    let map1_id = map1.mapping_id.clone();
    let map1_port = map1.public_port.unwrap();
    let orig_expires_at = snap1.expires_at_ms.unwrap();

    // Open a LONG-LIVED TCP stream through mapping #1 BEFORE submitting incremental delta!
    let mut persistent_conn = TcpStream::connect(("127.0.0.1", map1_port)).await.unwrap();
    persistent_conn.write_all(b"phase-1-before").await.unwrap();
    let mut echo_buf = [0u8; 14];
    persistent_conn.read_exact(&mut echo_buf).await.unwrap();
    assert_eq!(&echo_buf, b"phase-1-before");

    // Submit incremental mapping #2 while mapping #1 is carrying active TCP traffic!
    let rule2 = MappingRuleInput {
        local_rule_id: "m-rule-2".to_owned(),
        protocol: MappingProtocol::Tcp,
        target_ip: tcp_backend_2.ip().to_string(),
        target_port: tcp_backend_2.port(),
        remark: Some("secondary tcp".to_owned()),
    };
    let sync2 = manual_client
        .sync_mappings(None, vec![rule1.clone(), rule2.clone()])
        .await;
    assert_eq!(sync2.result, SyncMappingsResult::PendingApproval);
    let delta_approval_id = sync2.approval_id.unwrap();

    // Original TCP connection MUST remain uninterrupted while delta is pending!
    persistent_conn.write_all(b"phase-2-during").await.unwrap();
    persistent_conn.read_exact(&mut echo_buf).await.unwrap();
    assert_eq!(&echo_buf, b"phase-2-during");

    // Approve mapping_delta -> client receives snapshot with BOTH mappings listening!
    let (st, _) = admin
        .api_json(
            Method::POST,
            &format!("/api/v1/approvals/{delta_approval_id}/approve"),
            Some(json!({ "decision_note": "delta approved" })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let snap2 = manual_client.wait_snapshot(Duration::from_secs(5)).await;
    let map2 = snap2.mappings.iter().find(|m| m.local_rule_id == "m-rule-2").unwrap();
    let map2_id = map2.mapping_id.clone();
    let map2_port = map2.public_port.unwrap();

    // Original TCP connection MUST STILL work after delta approval!
    persistent_conn.write_all(b"phase-3-after!").await.unwrap();
    persistent_conn.read_exact(&mut echo_buf).await.unwrap();
    assert_eq!(&echo_buf, b"phase-3-after!");
    drop(persistent_conn);

    // New mapping #2 also forwards traffic!
    assert_eq!(
        tcp_roundtrip(map2_port, b"mapping-2-works").await.unwrap(),
        b"mapping-2-works"
    );

    // Pause mapping #2 -> preserves sticky port; resume -> rebinds same sticky port!
    let (st, paused_m) = admin
        .api_json(
            Method::POST,
            &format!("/api/v1/mappings/{map2_id}/toggle"),
            Some(json!({ "paused": true })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(paused_m["data"]["status"], "paused_by_admin");
    assert_eq!(paused_m["data"]["public_port"], map2_port);
    let _ = manual_client.wait_snapshot(Duration::from_secs(5)).await;

    let (st, resumed_m) = admin
        .api_json(
            Method::POST,
            &format!("/api/v1/mappings/{map2_id}/toggle"),
            Some(json!({ "paused": false })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(resumed_m["data"]["status"], "listening");
    assert_eq!(resumed_m["data"]["public_port"], map2_port);
    let _ = manual_client.wait_snapshot(Duration::from_secs(5)).await;
    assert_eq!(
        tcp_roundtrip(map2_port, b"sticky-resumed").await.unwrap(),
        b"sticky-resumed"
    );

    // Manual renewal -> pending_approval -> admin approves -> expires_at extended!
    let renew_resp = manual_client.renew(1800, "need 30m more").await;
    assert_eq!(renew_resp.result, RenewSessionResult::PendingApproval);
    let renew_approval_id = renew_resp.approval_id.unwrap();
    let (st, _) = admin
        .api_json(
            Method::POST,
            &format!("/api/v1/approvals/{renew_approval_id}/approve"),
            Some(json!({ "granted_duration_sec": 1800 })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let snap_renewed = manual_client.wait_snapshot(Duration::from_secs(5)).await;
    assert!(snap_renewed.expires_at_ms.unwrap() > orig_expires_at);

    // Session detail & list & overview endpoints align with frontend contracts!
    let (st, sess_list) = admin
        .api_json(Method::GET, "/api/v1/sessions?page=1&page_size=20", None)
        .await;
    assert_eq!(st, StatusCode::OK);
    assert!(sess_list["data"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .any(|s| s["id"] == manual_session_id && s["active_mappings"] == 2));

    let (st, overview_body) = admin
        .api_json(Method::GET, "/api/v1/overview", None)
        .await;
    assert_eq!(st, StatusCode::OK);
    assert!(overview_body["data"]["summary"]["online_sessions"].as_u64().unwrap() >= 2);
    assert!(overview_body["data"]["map_nodes"]
        .as_array()
        .unwrap()
        .iter()
        .any(|n| n["session_id"] == manual_session_id));

    let (st, detail_sess) = admin
        .api_json(Method::GET, &format!("/api/v1/sessions/{manual_session_id}"), None)
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(detail_sess["data"]["active_mappings"], 2);
    assert_eq!(detail_sess["data"]["mappings"].as_array().unwrap().len(), 2);

    // Adjust TTL manually -> client immediately receives updated `expires_at_ms`!
    let (st, ttl_body) = admin
        .api_json(
            Method::POST,
            &format!("/api/v1/sessions/{manual_session_id}/adjust-ttl"),
            Some(json!({ "mode": "extend_sec", "value": 600, "note": "extra 10m" })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let adjusted_exp = ttl_body["data"]["expires_at_ms"].as_u64().unwrap();
    let snap_ttl = manual_client.wait_snapshot(Duration::from_secs(5)).await;
    assert_eq!(snap_ttl.expires_at_ms, Some(adjusted_exp));

    // Manual target_changed delta -> verify `payload.modified` UI diff enrichment & admin reject!
    let mut rule2_changed = rule2.clone();
    rule2_changed.target_port = tcp_backend_1.port();
    let sync_target_change = manual_client
        .sync_mappings(None, vec![rule1.clone(), rule2_changed])
        .await;
    assert_eq!(sync_target_change.result, SyncMappingsResult::PendingApproval);
    let reject_approval_id = sync_target_change.approval_id.unwrap();

    let (st, pending_list) = admin
        .api_json(Method::GET, "/api/v1/approvals?status=pending", None)
        .await;
    assert_eq!(st, StatusCode::OK);
    let delta_item = pending_list["data"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["id"] == reject_approval_id)
        .expect("pending target_changed approval");
    assert_eq!(
        delta_item["payload"]["modified"].as_array().unwrap().len(),
        1,
        "API must synthesize `payload.modified` for frontend ApprovalDiffView"
    );

    let (st, rejected_item) = admin
        .api_json(
            Method::POST,
            &format!("/api/v1/approvals/{reject_approval_id}/reject"),
            Some(json!({ "decision_note": "target change rejected" })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(rejected_item["data"]["status"], "rejected");
    let _ = manual_client.wait_snapshot(Duration::from_secs(5)).await;
    // Original mapping #2 continues working uninterrupted after rejection!
    assert_eq!(
        tcp_roundtrip(map2_port, b"still-alive-after-reject").await.unwrap(),
        b"still-alive-after-reject"
    );

    // Admin deletes mapping #2 -> stops listener & moves port into `cooling` lease!
    let (st, _) = admin
        .api_json(Method::DELETE, &format!("/api/v1/mappings/{map2_id}"), None)
        .await;
    assert_eq!(st, StatusCode::OK);
    let _ = manual_client.wait_snapshot(Duration::from_secs(5)).await;
    let (st, cooling_leases) = admin
        .api_json(Method::GET, "/api/v1/port-pool/leases?status=cooling", None)
        .await;
    assert_eq!(st, StatusCode::OK);
    assert!(cooling_leases["data"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .any(|l| l["port"] == map2_port && l["status"] == "cooling"));

    // ------------------------------------------------------------------------
    // Part C: Live CIDR Whitelist Blocking & Unblocking on TCP & UDP Mappings
    // ------------------------------------------------------------------------
    let auto_udp_id = snap_auto
        .mappings
        .iter()
        .find(|m| m.local_rule_id == "auto-udp")
        .unwrap()
        .mapping_id
        .clone();
    let (st, udp_wl) = admin
        .api_json(
            Method::POST,
            "/api/v1/access-rules",
            Some(json!({
                "scope_type": "mapping",
                "scope_id": auto_udp_id,
                "cidr": "198.51.100.0/24",
                "remark": "block localhost udp"
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let udp_wl_id = udp_wl["data"]["id"].as_str().unwrap().to_owned();
    assert!(
        udp_roundtrip(auto_udp_port, b"blocked-udp").await.is_err(),
        "unauthorized source IP 127.0.0.1 must be dropped by UDP mapping whitelist"
    );
    let (st, _) = admin
        .api_json(Method::DELETE, &format!("/api/v1/access-rules/{udp_wl_id}"), None)
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        udp_roundtrip(auto_udp_port, b"udp-allowed-again").await.unwrap(),
        b"udp-allowed-again"
    );

    let (st, wl_rule) = admin
        .api_json(
            Method::POST,
            "/api/v1/access-rules",
            Some(json!({
                "scope_type": "mapping",
                "scope_id": map1_id,
                "cidr": "198.51.100.0/24",
                "remark": "block localhost"
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let wl_rule_id = wl_rule["data"]["id"].as_str().unwrap().to_owned();

    // Now 127.0.0.1 is NOT in 198.51.100.0/24 -> server drops connection immediately!
    assert!(
        tcp_roundtrip(map1_port, b"should-be-blocked").await.is_err(),
        "unauthorized source IP 127.0.0.1 must be rejected by mapping whitelist"
    );

    // Removing the rule immediately restores traffic without reconnecting tunnel!
    let (st, _) = admin
        .api_json(Method::DELETE, &format!("/api/v1/access-rules/{wl_rule_id}"), None)
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        tcp_roundtrip(map1_port, b"allowed-again!").await.unwrap(),
        b"allowed-again!"
    );

    // Identity toggle disabled -> kicks a live session with `IdentityDisabled`!
    let toggle_id = admin.create_identity("toggle-kick-site", "auto").await;
    let toggle_secret = server
        .state()
        .master_key
        .derive_identity_secret(&toggle_id, 1);
    let mut toggle_client = SimulatedClient::connect_tls(tls_addr, &cert_fp).await;
    assert!(toggle_client.hello(&toggle_id, &toggle_secret, "inst-toggle-1").await.accepted);
    let (st, toggle_resp) = admin
        .api_json(
            Method::POST,
            &format!("/api/v1/identities/{toggle_id}/toggle"),
            Some(json!({ "status": "disabled" })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(toggle_resp["data"]["status"], "disabled");
    assert_eq!(toggle_resp["data"]["disconnected_sessions"], 1);
    let toggle_term = toggle_client.wait_terminate(Duration::from_secs(5)).await;
    assert_eq!(toggle_term.reason_code, TerminateReason::IdentityDisabled);
    assert!(!toggle_term.allow_reconnect);
    toggle_client.close().await;

    // ------------------------------------------------------------------------
    // Part D: Secret Rotation Instantly Kicks Active Session & Rejects Old Package
    // ------------------------------------------------------------------------
    let (st, rot_body) = admin
        .api_json(
            Method::POST,
            &format!("/api/v1/identities/{manual_id}/rotate-secret"),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(rot_body["data"]["secret_version"], 2);
    assert_eq!(rot_body["data"]["disconnected_sessions"], 1);

    let term = manual_client.wait_terminate(Duration::from_secs(5)).await;
    assert_eq!(term.reason_code, TerminateReason::SecretRotated);
    assert!(!term.allow_reconnect);
    manual_client.close().await;

    // Reconnecting with old secret MUST fail with `IDENTITY_SECRET_ROTATED`.
    let mut old_pkg_client = SimulatedClient::connect_tls(tls_addr, &cert_fp).await;
    let rejected = old_pkg_client
        .hello(&manual_id, &manual_secret, "inst-manual-old")
        .await;
    assert!(!rejected.accepted);
    assert_eq!(rejected.error_code, Some(ErrorCode::IdentitySecretRotated));
    old_pkg_client.close().await;

    // ------------------------------------------------------------------------
    // Part E: Second-Level Expiration Fuser Cuts Live Stream & Sends `Expired`
    // ------------------------------------------------------------------------
    let exp_id = admin.create_identity("short-lived-site", "auto").await;
    let exp_secret = server.state().master_key.derive_identity_secret(&exp_id, 1);
    let mut exp_client = SimulatedClient::connect_tls(tls_addr, &cert_fp).await;
    let exp_hello = exp_client.hello(&exp_id, &exp_secret, "inst-short-exp").await;
    assert!(exp_hello.accepted);
    let exp_sync = exp_client
        .sync_mappings(
            Some(2), // 2 seconds!
            vec![MappingRuleInput {
                local_rule_id: "exp-tcp".to_owned(),
                protocol: MappingProtocol::Tcp,
                target_ip: tcp_backend_1.ip().to_string(),
                target_port: tcp_backend_1.port(),
                remark: None,
            }],
        )
        .await;
    assert_eq!(exp_sync.result, SyncMappingsResult::Applied);
    let exp_port = exp_sync.snapshot.unwrap().mappings[0].public_port.unwrap();

    // Open active TCP connection before expiration.
    let mut exp_stream = TcpStream::connect(("127.0.0.1", exp_port)).await.unwrap();
    exp_stream.write_all(b"alive").await.unwrap();
    let mut small = [0u8; 5];
    exp_stream.read_exact(&mut small).await.unwrap();
    assert_eq!(&small, b"alive");

    // ExpirationFuser fires within ~2-3s and sends `SessionTerminatePush(Expired)`.
    let exp_term = exp_client.wait_terminate(Duration::from_secs(6)).await;
    assert_eq!(exp_term.reason_code, TerminateReason::Expired);
    assert!(!exp_term.allow_reconnect);

    // Active forwarded stream must be severed promptly (EOF/error).
    let mut drain = [0u8; 16];
    let read_after = tokio::time::timeout(Duration::from_secs(2), exp_stream.read(&mut drain)).await;
    assert!(
        matches!(read_after, Ok(Ok(0)) | Ok(Err(_))),
        "active stream should be cut upon session expiration, got {read_after:?}"
    );
    exp_client.close().await;

    // ------------------------------------------------------------------------
    // Part F: Graceful Shutdown (`ServerShutdown, allow_reconnect=true`) +
    //         Restart 60-Second Grace Recovery + Sticky Port Reclaim
    // ------------------------------------------------------------------------
    let auto_session_id = hello_auto.session_id.unwrap();

    // Spawn shutdown while `auto_tls` is actively connected.
    let shutdown_task = tokio::spawn(async move {
        server.shutdown().await.unwrap();
    });

    let shut_term = auto_tls.wait_terminate(Duration::from_secs(5)).await;
    assert_eq!(shut_term.reason_code, TerminateReason::ServerShutdown);
    assert!(
        shut_term.allow_reconnect,
        "graceful server shutdown must set allow_reconnect=true"
    );
    auto_tls.close().await;
    shutdown_task.await.unwrap();

    // Restart a BRAND NEW ServerRuntime against the EXACT SAME `data_dir`!
    let server2 = start_test_server(tmp.path()).await;
    assert!(
        server2.recovery_report().reconnecting_sessions >= 1,
        "startup recovery must mark surviving auto_tls session as reconnecting with 60s grace"
    );

    // Persisted self-signed TLS cert fingerprint must remain identical across restarts!
    assert_eq!(server2.cert_sha256(), cert_fp);

    // Client reconnects with same `(identity_id, secret, instance_id)` -> seamless resume with SAME session_id & SAME sticky port!
    let mut resumed_client = SimulatedClient::connect_tls(server2.tls_addr(), &cert_fp).await;
    let resumed_hello = resumed_client
        .hello(&auto_id, &auto_secret, "inst-auto-tls")
        .await;
    assert!(resumed_hello.accepted);
    assert!(resumed_hello.resumed, "reconnecting client must resume existing session");
    assert_eq!(resumed_hello.session_id.as_deref(), Some(auto_session_id.as_str()));

    let resumed_snap = resumed_hello.snapshot.unwrap();
    let resumed_tcp_port = resumed_snap
        .mappings
        .iter()
        .find(|m| m.local_rule_id == "auto-tcp")
        .unwrap()
        .public_port
        .unwrap();
    assert_eq!(
        resumed_tcp_port, auto_tcp_port,
        "resumed session must preserve its original sticky public TCP port"
    );

    // Real TCP forwarding resumes immediately on the sticky public port!
    assert_eq!(
        tcp_roundtrip(resumed_tcp_port, b"after-server-restart!").await.unwrap(),
        b"after-server-restart!"
    );

    echo_cancel.cancel();
    resumed_client.close().await;
    server2.shutdown().await.unwrap();
}

// ============================================================================
// Test 5 (DEF-001 Regression): QUIC Control Drain Prevents Losing Rejection &
// Termination Control Frames Across Repeated Rotations & 20x Hello Rejections
// ============================================================================

#[tokio::test]
async fn def001_quic_terminal_and_rejection_control_frames_never_dropped() {
    let tmp = TempDir::new().unwrap();
    let server = start_test_server(tmp.path()).await;
    let tls_addr = server.tls_addr();
    let quic_addr = server.quic_addr().expect("QUIC endpoint must be bound");
    let cert_fp = server.cert_sha256().to_owned();

    let mut admin = AdminClient::new(tls_addr);
    admin.setup_and_login("quicadmin", "QuicAdminPass123!").await;
    let id_id = admin.create_identity("quic-drain-node", "auto").await;

    // 1. Online QUIC sessions repeatedly kicked by `rotate-secret`: EVERY SINGLE session
    //    must receive `SessionTerminatePush(SecretRotated, allow_reconnect=false)` with zero loss!
    let mut current_version = 1u32;
    let mut first_secret = String::new();
    for round in 0..5u32 {
        let secret = server
            .state()
            .master_key
            .derive_identity_secret(&id_id, current_version);
        if round == 0 {
            first_secret = secret.clone();
        }

        let mut client = SimulatedClient::connect_quic(quic_addr, &cert_fp).await;
        let hello = client
            .hello(&id_id, &secret, &format!("inst-quic-rot-{round}"))
            .await;
        assert!(hello.accepted, "round {round}: QUIC hello must be accepted");

        let (st, rot_body) = admin
            .api_json(
                Method::POST,
                &format!("/api/v1/identities/{id_id}/rotate-secret"),
                None,
            )
            .await;
        assert_eq!(st, StatusCode::OK, "round {round}: rotate-secret failed");
        current_version = rot_body["data"]["secret_version"].as_u64().unwrap() as u32;
        assert_eq!(rot_body["data"]["disconnected_sessions"], 1);

        let term = client.wait_terminate(Duration::from_secs(5)).await;
        assert_eq!(
            term.reason_code,
            TerminateReason::SecretRotated,
            "round {round}: expected SecretRotated terminate push"
        );
        assert!(
            !term.allow_reconnect,
            "round {round}: SecretRotated must set allow_reconnect=false"
        );
        client.close().await;
    }

    // 2. 20 consecutive QUIC connections presenting the rotated old secret MUST 100%
    //    deterministically receive `HelloResp(accepted=false, IDENTITY_SECRET_ROTATED)`!
    for attempt in 0..20u32 {
        let mut client = SimulatedClient::connect_quic(quic_addr, &cert_fp).await;
        let req_id = client.alloc_req_id();
        client
            .control
            .send_frame(ControlFrame::new(
                req_id,
                ControlMessage::HelloReq(HelloReq {
                    identity_id: id_id.clone(),
                    secret: first_secret.clone(),
                    instance_id: format!("inst-quic-old-{attempt}"),
                    session_remark: Some("old-secret-check".to_owned()),
                    hostname: "edge-quic".to_owned(),
                    platform: Platform::Linux,
                    arch: Arch::Amd64,
                    client_version: "0.3.0".to_owned(),
                }),
            ))
            .await
            .unwrap();

        let frame = tokio::time::timeout(Duration::from_secs(5), client.control.recv_frame())
            .await
            .unwrap_or_else(|_| panic!("attempt {attempt}: timed out waiting for HelloResp"))
            .unwrap_or_else(|e| panic!("attempt {attempt}: QUIC recv_frame error before HelloResp: {e}"))
            .unwrap_or_else(|| panic!("attempt {attempt}: premature EOF before HelloResp"));

        assert_eq!(frame.request_id, req_id);
        match frame.message {
            ControlMessage::HelloResp(resp) => {
                assert!(
                    !resp.accepted,
                    "attempt {attempt}: rotated secret must be rejected"
                );
                assert_eq!(
                    resp.error_code,
                    Some(ErrorCode::IdentitySecretRotated),
                    "attempt {attempt}: exact error code IDENTITY_SECRET_ROTATED must be preserved"
                );
            }
            other => panic!("attempt {attempt}: expected HelloResp, got {other:?}"),
        }
        client.close().await;
    }

    // 3. Invalid pre-auth first frame over QUIC must reliably receive `ProtocolError(ValidationFailed)`
    //    before connection teardown.
    {
        let mut bad_client = SimulatedClient::connect_quic(quic_addr, &cert_fp).await;
        bad_client
            .control
            .send_frame(ControlFrame::new(
                77,
                ControlMessage::Ping(Ping { client_ts_ms: 1 }),
            ))
            .await
            .unwrap();
        let frame = tokio::time::timeout(Duration::from_secs(5), bad_client.control.recv_frame())
            .await
            .expect("timed out waiting for ProtocolError")
            .expect("QUIC recv_frame must not drop ProtocolError")
            .expect("must not EOF before ProtocolError");
        assert_eq!(frame.request_id, 77);
        match frame.message {
            ControlMessage::ProtocolError(err) => {
                assert_eq!(err.error_code, ErrorCode::ValidationFailed);
            }
            other => panic!("expected ProtocolError(ValidationFailed), got {other:?}"),
        }
        bad_client.close().await;
    }

    // 4. `GracefulCloseReq` over QUIC must reliably deliver `GracefulCloseAck` before close.
    {
        let latest_secret = server
            .state()
            .master_key
            .derive_identity_secret(&id_id, current_version);
        let mut client = SimulatedClient::connect_quic(quic_addr, &cert_fp).await;
        let hello = client
            .hello(&id_id, &latest_secret, "inst-quic-graceful")
            .await;
        assert!(hello.accepted);

        let close_req_id = client.alloc_req_id();
        client
            .control
            .send_frame(ControlFrame::new(
                close_req_id,
                ControlMessage::GracefulCloseReq(GracefulCloseReq {
                    reason: Some("def001 graceful check".to_owned()),
                }),
            ))
            .await
            .unwrap();
        let frame = tokio::time::timeout(Duration::from_secs(5), client.control.recv_frame())
            .await
            .expect("timed out waiting for GracefulCloseAck")
            .expect("QUIC recv_frame must not drop GracefulCloseAck")
            .expect("must not EOF before GracefulCloseAck");
        assert_eq!(frame.request_id, close_req_id);
        assert!(matches!(frame.message, ControlMessage::GracefulCloseAck(_)));
        client.close().await;
    }

    server.shutdown().await.unwrap();
}

// ============================================================================
// Test 6 (DEF-005 Regression): `--enable-quic false` Syncs `system_settings`
// and Generated `portgate-bootstrap.json` (ZIP & Linux Bootstrap Script)
// ============================================================================

#[tokio::test]
async fn def005_disable_quic_syncs_settings_and_bootstrap_packages() {
    let tmp = TempDir::new().unwrap();
    let server = start_test_server_with(tmp.path(), |cfg| {
        cfg.enable_quic = false;
    })
    .await;

    assert!(server.quic_addr().is_none());
    assert!(!server.state().quic_endpoint_bound);
    assert!(!server.state().is_quic_effectively_enabled());

    let tls_addr = server.tls_addr();
    let mut admin = AdminClient::new(tls_addr);
    admin.setup_and_login("noquicadmin", "NoQuicPass123!").await;

    // 1. `GET /api/v1/system/settings` MUST report `enable_quic: false`.
    let (st, sys_get) = admin
        .api_json(Method::GET, "/api/v1/system/settings", None)
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        sys_get["data"]["enable_quic"], false,
        "system_settings.enable_quic must sync with config.enable_quic=false"
    );

    // 2. Upload Linux artifact & download identity ZIP -> `portgate-bootstrap.json` MUST have `enable_quic: false`.
    let id_id = admin.create_identity("no-quic-node", "auto").await;
    let linux_bin = b"\x7fELF-NO-QUIC-TEST-BINARY".to_vec();
    let form = Form::new()
        .text("platform", "linux")
        .text("arch", "amd64")
        .text("version", "0.3.0")
        .part("file", Part::bytes(linux_bin).file_name("portgate"));
    let upload_resp = admin
        .http
        .post(admin.url("/api/v1/system/artifacts"))
        .headers(admin.csrf_headers())
        .multipart(form)
        .send()
        .await
        .unwrap();
    assert_eq!(upload_resp.status(), StatusCode::OK);

    let zip_bytes = admin
        .http
        .get(admin.url(&format!(
            "/api/v1/identities/{id_id}/package?platform=linux&arch=amd64"
        )))
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let bootstrap_raw =
        read_zip_entry_bytes(&zip_bytes, "portgate-bootstrap.json").expect("bootstrap json in zip");
    let bootstrap: BootstrapConfig = serde_json::from_slice(&bootstrap_raw).unwrap();
    assert!(
        !bootstrap.enable_quic,
        "downloaded portgate-bootstrap.json must set enable_quic=false when QUIC is disabled"
    );

    // 3. One-time Linux bootstrap script must also embed `"enable_quic": false`.
    let (st, bs_body) = admin
        .api_json(
            Method::POST,
            &format!("/api/v1/identities/{id_id}/linux-bootstrap"),
            Some(json!({ "arch": "amd64" })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let download_url = bs_body["data"]["download_url"].as_str().unwrap().to_owned();
    let anon = Client::builder()
        .danger_accept_invalid_certs(true)
        .build()
        .unwrap();
    let script_text = anon
        .get(&download_url)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        script_text.contains("\"enable_quic\": false"),
        "Linux bootstrap script must embed enable_quic=false"
    );

    // 4. Attempting `PUT /api/v1/system/settings` with `enable_quic: true` when no QUIC
    //    endpoint is bound must NOT advertise a nonexistent QUIC listener!
    let (st, sys_put) = admin
        .api_json(
            Method::PUT,
            "/api/v1/system/settings",
            Some(json!({
                "public_host": "127.0.0.1",
                "trusted_proxy_headers": [],
                "enable_quic": true
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(sys_put["data"]["enable_quic"], false);

    let zip_bytes2 = admin
        .http
        .get(admin.url(&format!(
            "/api/v1/identities/{id_id}/package?platform=linux&arch=amd64"
        )))
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let bootstrap2: BootstrapConfig = serde_json::from_slice(
        &read_zip_entry_bytes(&zip_bytes2, "portgate-bootstrap.json").unwrap(),
    )
    .unwrap();
    assert!(
        !bootstrap2.enable_quic,
        "bootstrap must stay enable_quic=false when quic_endpoint is None"
    );

    server.shutdown().await.unwrap();
}
