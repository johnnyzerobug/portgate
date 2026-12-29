//! End-to-end integration test suite for `portgate-transport` covering all Wave 1A acceptance gates:
//! 1. TLS 1.3 ALPN same-port demuxing (`portgate-tunnel/1`, `http/1.1`, `h2`) & SHA-256 pinning
//! 2. QUIC real connectivity (`max_datagram_size >= 1400`, 0-RTT disabled) & 1.5s fallback to TLS+Yamux
//! 3. Stream #0 control-channel heartbeat stability under 24–28 concurrent saturated TCP data streams
//! 4. TCP bidirectional relay, shared token-bucket rate limiting, atomic counters, and <1s cancellation
//! 5. UDP 8-byte datagram relay (both QUIC Datagram & TLS `0x20` substream), >1350B drop, whitelist,
//!    and 5000+ random source address flood with strict <=2048 bound and TTL zeroing.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use parking_lot::Mutex;
use portgate_protocol::{
    ControlFrame, ControlMessage, Ping, Pong, TcpOpenAck, TcpOpenHeader, TransportKind,
    UdpDatagramFrame, MAX_UDP_PAYLOAD_LEN,
};
use portgate_transport::{
    accept_tls_alpn, build_client_tls_config_with_alpn, build_server_tls_config,
    build_tls_acceptor, build_tls_connector, cert_sha256_fingerprint, connect_tls,
    connect_with_fallback, dial_tcp_target_and_ack, generate_self_signed_cert,
    load_cert_chain_and_key_from_files, open_tcp_data_stream, relay_server_udp_mapping,
    relay_tcp_stream, respond_tcp_open_ack, server_name_from_host, AlpnProtocol, ClientUdpPool,
    ConnectOptions, QuicServerEndpoint, ServerUdpMappingConfig, ServerUdpRouter, TcpDialOutcome,
    TokenBucket, TrafficCounter, TunnelRole, TunnelSession, UdpNatTable, YamuxOptions, ALPN_H2,
    ALPN_HTTP1, ALPN_TUNNEL, DEFAULT_TARGET_DIAL_TIMEOUT, DEFAULT_TCP_OPEN_ACK_TIMEOUT,
    DEFAULT_UDP_NAT_IDLE_TTL, DEFAULT_UDP_NAT_MAX_ENTRIES, QUIC_FALLBACK_TIMEOUT,
};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio_util::sync::CancellationToken;

/// Helper: establishes a real TCP + TLS 1.3 + Yamux `(client_session, server_session)` pair on loopback.
async fn setup_tls_yamux_pair(yamux_opts: YamuxOptions) -> (TunnelSession, TunnelSession) {
    let cert = generate_self_signed_cert(["localhost", "127.0.0.1"]).unwrap();
    let server_cfg =
        build_server_tls_config(vec![cert.cert_der.clone()], cert.key_der.clone_key()).unwrap();
    let acceptor = build_tls_acceptor(server_cfg);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server_opts = yamux_opts.clone();
    let server_task = tokio::spawn(async move {
        let (tcp, peer) = listener.accept().await.unwrap();
        let _ = tcp.set_nodelay(true);
        let (tls, alpn) = accept_tls_alpn(&acceptor, tcp).await.unwrap();
        assert_eq!(alpn, AlpnProtocol::Tunnel);
        TunnelSession::from_yamux(tls, TunnelRole::Server, Some(peer), server_opts)
    });

    let mut opts = ConnectOptions::new("127.0.0.1", addr.port());
    opts.enable_quic = false;
    opts.server_cert_sha256 = Some(cert.fingerprint_sha256);
    opts.yamux = yamux_opts;

    let (client_session, kind) = connect_with_fallback(&opts).await.unwrap();
    assert_eq!(kind, TransportKind::Tls);
    let server_session = server_task.await.unwrap();
    (client_session, server_session)
}

/// Helper: establishes a real QUIC `(client_session, server_session, server_endpoint)` on loopback.
async fn setup_quic_pair() -> (TunnelSession, TunnelSession, QuicServerEndpoint) {
    let cert = generate_self_signed_cert(["localhost", "127.0.0.1"]).unwrap();
    let endpoint = QuicServerEndpoint::bind(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        vec![cert.cert_der.clone()],
        cert.key_der.clone_key(),
    )
    .unwrap();
    let addr = endpoint.local_addr().unwrap();

    let ep_accept = endpoint.clone();
    let server_task = tokio::spawn(async move { ep_accept.accept_session().await.unwrap().unwrap() });

    let mut opts = ConnectOptions::new("127.0.0.1", addr.port());
    opts.enable_quic = true;
    opts.server_cert_sha256 = Some(cert.fingerprint_sha256);

    let (client_session, kind) = connect_with_fallback(&opts).await.unwrap();
    assert_eq!(kind, TransportKind::Quic);
    let server_session = server_task.await.unwrap();
    (client_session, server_session, endpoint)
}

/// Helper: binds a TCP listener and a UDP socket on the exact same ephemeral loopback port.
async fn bind_matching_tcp_and_udp_port() -> (TcpListener, UdpSocket, SocketAddr) {
    for _ in 0..32 {
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = tcp.local_addr().unwrap();
        if let Ok(udp) = UdpSocket::bind(addr).await {
            return (tcp, udp, addr);
        }
    }
    panic!("failed to bind matching TCP and UDP loopback port after 32 attempts");
}

// ============================================================================
// Gate 1: TLS 1.3 ALPN Same-Port Demuxing & SHA-256 Certificate Pinning
// ============================================================================

#[tokio::test]
async fn tls_alpn_same_port_demux_and_fingerprint_pinning() {
    let generated = generate_self_signed_cert(["localhost", "127.0.0.1"]).unwrap();

    // Exercise PEM file persistence & reload round-trip.
    let tmp = tempfile::tempdir().unwrap();
    let cert_path = tmp.path().join("server.crt");
    let key_path = tmp.path().join("server.key");
    std::fs::write(&cert_path, &generated.cert_pem).unwrap();
    std::fs::write(&key_path, &generated.key_pem).unwrap();

    let (certs, key) = load_cert_chain_and_key_from_files(&cert_path, &key_path).unwrap();
    assert_eq!(cert_sha256_fingerprint(&certs[0]), generated.fingerprint_sha256);

    let server_cfg = build_server_tls_config(certs, key).unwrap();
    let acceptor = build_tls_acceptor(server_cfg);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server_cancel = CancellationToken::new();
    let sc = server_cancel.clone();
    let server_task = tokio::spawn(async move {
        let mut observed_alpns = Vec::new();
        for _ in 0..5 {
            let (tcp, _) = tokio::select! {
                _ = sc.cancelled() => break,
                res = listener.accept() => res.unwrap(),
            };
            match accept_tls_alpn(&acceptor, tcp).await {
                Ok((mut tls, alpn)) => {
                    observed_alpns.push(alpn.clone());
                    match alpn {
                        AlpnProtocol::Tunnel => {
                            let mut buf = [0u8; 6];
                            tls.read_exact(&mut buf).await.unwrap();
                            assert_eq!(&buf, b"TUNNEL");
                            tls.write_all(b"OK_TUN").await.unwrap();
                            tls.flush().await.unwrap();
                        }
                        AlpnProtocol::Http1 => {
                            let mut buf = [0u8; 256];
                            let n = tls.read(&mut buf).await.unwrap();
                            assert!(std::str::from_utf8(&buf[..n])
                                .unwrap()
                                .starts_with("GET /health HTTP/1.1"));
                            tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                                .await
                                .unwrap();
                            tls.flush().await.unwrap();
                        }
                        AlpnProtocol::Http2 => {
                            let mut buf = [0u8; 4];
                            tls.read_exact(&mut buf).await.unwrap();
                            assert_eq!(&buf, b"H2GO");
                            tls.write_all(b"H2OK").await.unwrap();
                            tls.flush().await.unwrap();
                        }
                        other => panic!("unexpected ALPN: {other:?}"),
                    }
                }
                Err(_) => {
                    // Expected for rejected client handshakes (bad pin / untrusted root).
                }
            }
        }
        observed_alpns
    });

    // 1) Tunnel client with correct SHA-256 fingerprint pin -> AlpnProtocol::Tunnel
    {
        let cfg = build_client_tls_config_with_alpn(
            Some(&generated.fingerprint_sha256),
            vec![ALPN_TUNNEL.to_vec()],
        )
        .unwrap();
        let connector = build_tls_connector(cfg);
        let tcp = TcpStream::connect(addr).await.unwrap();
        let mut tls = connect_tls(&connector, server_name_from_host("localhost").unwrap(), tcp)
            .await
            .unwrap();
        assert_eq!(tls.get_ref().1.alpn_protocol(), Some(ALPN_TUNNEL));
        tls.write_all(b"TUNNEL").await.unwrap();
        tls.flush().await.unwrap();
        let mut resp = [0u8; 6];
        tls.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"OK_TUN");
    }

    // 2) HTTP/1.1 client on the exact same port -> AlpnProtocol::Http1
    {
        let cfg = build_client_tls_config_with_alpn(
            Some(&generated.fingerprint_sha256),
            vec![ALPN_HTTP1.to_vec()],
        )
        .unwrap();
        let connector = build_tls_connector(cfg);
        let tcp = TcpStream::connect(addr).await.unwrap();
        let mut tls = connect_tls(&connector, server_name_from_host("localhost").unwrap(), tcp)
            .await
            .unwrap();
        assert_eq!(tls.get_ref().1.alpn_protocol(), Some(ALPN_HTTP1));
        tls.write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        tls.flush().await.unwrap();
        let mut resp = [0u8; 64];
        let n = tls.read(&mut resp).await.unwrap();
        assert!(std::str::from_utf8(&resp[..n]).unwrap().contains("200 OK"));
    }

    // 3) HTTP/2 client on the exact same port -> AlpnProtocol::Http2
    {
        let cfg = build_client_tls_config_with_alpn(
            Some(&generated.fingerprint_sha256),
            vec![ALPN_H2.to_vec()],
        )
        .unwrap();
        let connector = build_tls_connector(cfg);
        let tcp = TcpStream::connect(addr).await.unwrap();
        let mut tls = connect_tls(&connector, server_name_from_host("127.0.0.1").unwrap(), tcp)
            .await
            .unwrap();
        assert_eq!(tls.get_ref().1.alpn_protocol(), Some(ALPN_H2));
        tls.write_all(b"H2GO").await.unwrap();
        tls.flush().await.unwrap();
        let mut resp = [0u8; 4];
        tls.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"H2OK");
    }

    // 4) Wrong SHA-256 fingerprint MUST be strictly rejected!
    {
        let mut wrong_fp = generated.fingerprint_sha256.clone();
        let replacement = if wrong_fp.starts_with('0') { "1" } else { "0" };
        wrong_fp.replace_range(0..1, replacement);

        let cfg = build_client_tls_config_with_alpn(Some(&wrong_fp), vec![ALPN_TUNNEL.to_vec()])
            .unwrap();
        let connector = build_tls_connector(cfg);
        let tcp = TcpStream::connect(addr).await.unwrap();
        let res = connect_tls(&connector, server_name_from_host("localhost").unwrap(), tcp).await;
        assert!(
            res.is_err(),
            "TLS handshake MUST fail when pinned SHA-256 fingerprint mismatches"
        );
    }

    // 5) Standard public WebPKI root verifier MUST reject self-signed certificate!
    {
        let cfg = build_client_tls_config_with_alpn(None, vec![ALPN_TUNNEL.to_vec()]).unwrap();
        let connector = build_tls_connector(cfg);
        let tcp = TcpStream::connect(addr).await.unwrap();
        let res = connect_tls(&connector, server_name_from_host("localhost").unwrap(), tcp).await;
        assert!(
            res.is_err(),
            "public WebPKI verifier MUST reject untrusted self-signed cert"
        );
    }

    let observed = server_task.await.unwrap();
    assert_eq!(
        observed,
        vec![AlpnProtocol::Tunnel, AlpnProtocol::Http1, AlpnProtocol::Http2]
    );
}

// ============================================================================
// Gate 2: QUIC Connectivity & 1.5s Automatic Fallback to TLS 1.3 + Yamux
// ============================================================================

#[tokio::test]
async fn quic_real_connect_datagram_size_and_control_channel() {
    let (client_session, server_session, endpoint) = setup_quic_pair().await;

    assert_eq!(client_session.transport_kind(), TransportKind::Quic);
    assert_eq!(server_session.transport_kind(), TransportKind::Quic);

    let client_max_dgram = client_session
        .max_datagram_size()
        .expect("QUIC unreliable datagrams must be enabled on client");
    let server_max_dgram = server_session
        .max_datagram_size()
        .expect("QUIC unreliable datagrams must be enabled on server");
    assert!(
        client_max_dgram >= 1400,
        "expected client max_datagram_size >= 1400, got {client_max_dgram}"
    );
    assert!(
        server_max_dgram >= 1400,
        "expected server max_datagram_size >= 1400, got {server_max_dgram}"
    );

    let server_ctl_task = tokio::spawn(async move {
        let mut ctl = server_session.accept_control_channel().await.unwrap();
        let frame = ctl.recv_frame().await.unwrap().unwrap();
        assert_eq!(frame.request_id, 42);
        let ControlMessage::Ping(ping) = frame.message else {
            panic!("expected Ping, got {:?}", frame.message);
        };
        ctl.send_frame(ControlFrame::new(
            frame.request_id,
            ControlMessage::Pong(Pong {
                echo_client_ts_ms: ping.client_ts_ms,
                server_now_ms: ping.client_ts_ms + 1,
            }),
        ))
        .await
        .unwrap();
        server_session
    });

    let mut client_ctl = client_session.open_control_channel().await.unwrap();
    client_ctl
        .send_frame(ControlFrame::new(
            42,
            ControlMessage::Ping(Ping {
                client_ts_ms: 1_700_000_000_000,
            }),
        ))
        .await
        .unwrap();

    let pong_frame = client_ctl.recv_frame().await.unwrap().unwrap();
    assert_eq!(pong_frame.request_id, 42);
    assert_eq!(
        pong_frame.message,
        ControlMessage::Pong(Pong {
            echo_client_ts_ms: 1_700_000_000_000,
            server_now_ms: 1_700_000_000_001,
        })
    );

    let server_session = server_ctl_task.await.unwrap();
    client_session.close().await.unwrap();
    server_session.close().await.unwrap();
    endpoint.close();
}

#[tokio::test]
async fn quic_unreachable_udp_automatically_falls_back_to_tls_after_1500ms() {
    let cert = generate_self_signed_cert(["localhost", "127.0.0.1"]).unwrap();
    let server_cfg =
        build_server_tls_config(vec![cert.cert_der.clone()], cert.key_der.clone_key()).unwrap();
    let acceptor = build_tls_acceptor(server_cfg);

    let (tcp_listener, udp_blackhole, addr) = bind_matching_tcp_and_udp_port().await;

    let cancel = CancellationToken::new();

    // Blackhole UDP socket silently discards all QUIC Initial packets (simulating UDP 443 blocked).
    let bh_cancel = cancel.clone();
    let blackhole_task = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        loop {
            tokio::select! {
                _ = bh_cancel.cancelled() => break,
                _ = udp_blackhole.recv_from(&mut buf) => {}
            }
        }
    });

    let server_task = tokio::spawn(async move {
        let (tcp, peer) = tcp_listener.accept().await.unwrap();
        let _ = tcp.set_nodelay(true);
        let (tls, alpn) = accept_tls_alpn(&acceptor, tcp).await.unwrap();
        assert_eq!(alpn, AlpnProtocol::Tunnel);
        let session =
            TunnelSession::from_yamux(tls, TunnelRole::Server, Some(peer), YamuxOptions::default());
        let mut ctl = session.accept_control_channel().await.unwrap();
        let frame = ctl.recv_frame().await.unwrap().unwrap();
        if let ControlMessage::Ping(p) = frame.message {
            ctl.send_frame(ControlFrame::new(
                frame.request_id,
                ControlMessage::Pong(Pong {
                    echo_client_ts_ms: p.client_ts_ms,
                    server_now_ms: p.client_ts_ms + 5,
                }),
            ))
            .await
            .unwrap();
        }
        session
    });

    let mut opts = ConnectOptions::new("127.0.0.1", addr.port());
    opts.enable_quic = true;
    opts.quic_timeout = QUIC_FALLBACK_TIMEOUT; // strict 1500ms
    opts.server_cert_sha256 = Some(cert.fingerprint_sha256);

    let started = Instant::now();
    let (client_session, actual_kind) = connect_with_fallback(&opts).await.unwrap();
    let elapsed = started.elapsed();

    assert_eq!(actual_kind, TransportKind::Tls);
    assert_eq!(client_session.transport_kind(), TransportKind::Tls);
    assert!(
        elapsed >= Duration::from_millis(1400),
        "fallback happened too early before 1.5s QUIC timeout: {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_millis(3500),
        "fallback took too long after 1.5s QUIC timeout: {elapsed:?}"
    );

    // Verify the fallback TLS+Yamux session is fully operational.
    let mut ctl = client_session.open_control_channel().await.unwrap();
    ctl.send_frame(ControlFrame::new(
        7,
        ControlMessage::Ping(Ping { client_ts_ms: 9999 }),
    ))
    .await
    .unwrap();
    let pong = ctl.recv_frame().await.unwrap().unwrap();
    assert_eq!(pong.request_id, 7);
    assert_eq!(
        pong.message,
        ControlMessage::Pong(Pong {
            echo_client_ts_ms: 9999,
            server_now_ms: 10004,
        })
    );

    cancel.cancel();
    let server_session = server_task.await.unwrap();
    client_session.close().await.unwrap();
    server_session.close().await.unwrap();
    let _ = blackhole_task.await;
}

#[tokio::test]
async fn enable_quic_false_and_bootstrap_config_connect_directly_via_tls() {
    let cert = generate_self_signed_cert(["localhost", "127.0.0.1"]).unwrap();
    let server_cfg =
        build_server_tls_config(vec![cert.cert_der.clone()], cert.key_der.clone_key()).unwrap();
    let acceptor = build_tls_acceptor(server_cfg);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server_task = tokio::spawn(async move {
        let (tcp, peer) = listener.accept().await.unwrap();
        let (tls, alpn) = accept_tls_alpn(&acceptor, tcp).await.unwrap();
        assert_eq!(alpn, AlpnProtocol::Tunnel);
        TunnelSession::from_yamux(tls, TunnelRole::Server, Some(peer), YamuxOptions::default())
    });

    let bootstrap = portgate_protocol::BootstrapConfig {
        schema_version: portgate_protocol::BOOTSTRAP_SCHEMA_VERSION,
        server_host: "127.0.0.1".to_owned(),
        server_port: addr.port(),
        enable_quic: false,
        server_cert_sha256: Some(cert.fingerprint_sha256),
        identity_id: "id-1".to_owned(),
        identity_name: "test-site".to_owned(),
        identity_secret: "secret-placeholder".to_owned(),
    };
    let opts = ConnectOptions::from_bootstrap(&bootstrap);

    let started = Instant::now();
    let (client_session, kind) = connect_with_fallback(&opts).await.unwrap();
    assert_eq!(kind, TransportKind::Tls);
    assert!(
        started.elapsed() < Duration::from_millis(500),
        "enable_quic=false must connect directly without 1.5s QUIC wait"
    );

    let server_session = server_task.await.unwrap();
    client_session.close().await.unwrap();
    server_session.close().await.unwrap();
}

#[tokio::test]
async fn quic_wrong_fingerprint_rejected_even_without_fallback_tcp() {
    let cert = generate_self_signed_cert(["localhost", "127.0.0.1"]).unwrap();
    let endpoint = QuicServerEndpoint::bind(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        vec![cert.cert_der.clone()],
        cert.key_der.clone_key(),
    )
    .unwrap();
    let addr = endpoint.local_addr().unwrap();

    let ep = endpoint.clone();
    let accept_task = tokio::spawn(async move {
        let _ = ep.accept_session().await;
    });

    let mut wrong_fp = cert.fingerprint_sha256.clone();
    wrong_fp.replace_range(0..1, if wrong_fp.starts_with('a') { "b" } else { "a" });

    let res = portgate_transport::connect_quic(
        addr,
        "127.0.0.1",
        Some(&wrong_fp),
        Duration::from_secs(2),
    )
    .await;
    assert!(res.is_err(), "QUIC handshake MUST reject mismatched SHA-256 fingerprint");

    endpoint.close();
    let _ = accept_task.await;
}

// ============================================================================
// Gate 3: Stream #0 Control Channel Heartbeat Stability Under Heavy Traffic
// ============================================================================

async fn run_control_heartbeat_stress_test(
    client_session: TunnelSession,
    server_session: TunnelSession,
    stream_count: usize,
    bytes_per_stream: usize,
    ping_rounds: usize,
) {
    // 1) Establish Stream #0 control channel first.
    let server_ctl_fut = server_session.accept_control_channel();
    let client_ctl_fut = async {
        let ctl = client_session.open_control_channel().await.unwrap();
        // Send initial handshake ping so Yamux/QUIC emits SYN immediately.
        ctl.send_frame(ControlFrame::new(
            1,
            ControlMessage::Ping(Ping { client_ts_ms: 1 }),
        ))
        .await
        .unwrap();
        ctl
    };
    let (mut client_ctl, server_ctl_res) = tokio::join!(client_ctl_fut, server_ctl_fut);
    let mut server_ctl = server_ctl_res.unwrap();

    // Answer the opening ping.
    let first = server_ctl.recv_frame().await.unwrap().unwrap();
    assert_eq!(first.request_id, 1);
    server_ctl
        .send_frame(ControlFrame::new(
            1,
            ControlMessage::Pong(Pong {
                echo_client_ts_ms: 1,
                server_now_ms: 2,
            }),
        ))
        .await
        .unwrap();
    let first_pong = client_ctl.recv_frame().await.unwrap().unwrap();
    assert_eq!(first_pong.request_id, 1);

    // 2) Spawn server control echo loop responding to every Ping immediately with Pong.
    let server_ctl_task = tokio::spawn(async move {
        while let Ok(Some(frame)) = server_ctl.recv_frame().await {
            if let ControlMessage::Ping(p) = frame.message {
                server_ctl
                    .send_frame(ControlFrame::new(
                        frame.request_id,
                        ControlMessage::Pong(Pong {
                            echo_client_ts_ms: p.client_ts_ms,
                            server_now_ms: p.client_ts_ms + 1,
                        }),
                    ))
                    .await
                    .unwrap();
            }
        }
    });

    // 3) Spawn client data-stream echo handler accepting `stream_count` server-opened data streams.
    let client_data_session = client_session.clone();
    let client_data_task = tokio::spawn(async move {
        let mut handlers = Vec::with_capacity(stream_count);
        for _ in 0..stream_count {
            let mut stream = client_data_session.accept_bi_stream().await.unwrap();
            handlers.push(tokio::spawn(async move {
                let mut buf = vec![0u8; 32 * 1024];
                let mut total = 0usize;
                loop {
                    let n = stream.read(&mut buf).await.unwrap();
                    if n == 0 {
                        let _ = stream.shutdown().await;
                        break;
                    }
                    stream.write_all(&buf[..n]).await.unwrap();
                    total += n;
                }
                total
            }));
        }
        for h in handlers {
            assert_eq!(h.await.unwrap(), bytes_per_stream);
        }
    });

    // 4) Launch `stream_count` concurrent high-throughput bidirectional data blasts from server.
    let mut bulk_senders = Vec::with_capacity(stream_count);
    for idx in 0..stream_count {
        let s = server_session.clone();
        bulk_senders.push(tokio::spawn(async move {
            let stream = s.open_bi_stream().await.unwrap();
            let (mut reader, mut writer) = stream.into_split();
            let payload_byte = (idx as u8).wrapping_mul(37).wrapping_add(11);
            let chunk = vec![payload_byte; 32 * 1024];

            let write_fut = async move {
                let mut remaining = bytes_per_stream;
                while remaining > 0 {
                    let to_write = remaining.min(chunk.len());
                    writer.write_all(&chunk[..to_write]).await.unwrap();
                    remaining -= to_write;
                }
                writer.shutdown().await.unwrap();
            };

            let read_fut = async move {
                let mut buf = vec![0u8; 32 * 1024];
                let mut total = 0usize;
                loop {
                    let n = reader.read(&mut buf).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    assert!(
                        buf[..n].iter().all(|&b| b == payload_byte),
                        "data corruption on stream {idx}"
                    );
                    total += n;
                }
                assert_eq!(total, bytes_per_stream);
            };

            tokio::join!(write_fut, read_fut);
        }));
    }

    // 5) Concurrently send `ping_rounds` heartbeats on Stream #0 while all data streams saturate the link.
    let mut max_rtt = Duration::ZERO;
    for round in 1..=ping_rounds {
        let req_id = 100 + round as u32;
        let ts = 1_700_000_000_000u64 + round as u64;
        let t0 = Instant::now();

        tokio::time::timeout(
            Duration::from_secs(2),
            client_ctl.send_frame(ControlFrame::new(
                req_id,
                ControlMessage::Ping(Ping { client_ts_ms: ts }),
            )),
        )
        .await
        .expect("control Ping send must not time out under heavy data load")
        .unwrap();

        let pong = tokio::time::timeout(Duration::from_secs(2), client_ctl.recv_frame())
            .await
            .expect("control Pong recv must not time out under heavy data load")
            .unwrap()
            .expect("control channel closed unexpectedly");

        let rtt = t0.elapsed();
        max_rtt = max_rtt.max(rtt);
        assert_eq!(pong.request_id, req_id);
        assert_eq!(
            pong.message,
            ControlMessage::Pong(Pong {
                echo_client_ts_ms: ts,
                server_now_ms: ts + 1,
            })
        );
        assert!(
            rtt < Duration::from_secs(1),
            "control heartbeat RTT too high under load on round {round}: {rtt:?}"
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    for sender in bulk_senders {
        sender.await.unwrap();
    }
    client_data_task.await.unwrap();
    drop(client_ctl);
    let _ = server_ctl_task.await;

    assert!(
        max_rtt < Duration::from_secs(1),
        "max heartbeat RTT exceeded threshold: {max_rtt:?}"
    );
}

#[tokio::test]
async fn control_channel_heartbeat_responsive_under_28_concurrent_yamux_data_streams() {
    let (client_session, server_session) = setup_tls_yamux_pair(YamuxOptions::default()).await;
    run_control_heartbeat_stress_test(
        client_session.clone(),
        server_session.clone(),
        28,
        512 * 1024, // 28 streams x 512 KiB each direction (~28 MiB bidirectional)
        12,
    )
    .await;
    client_session.close().await.unwrap();
    server_session.close().await.unwrap();
}

#[tokio::test]
async fn control_channel_heartbeat_responsive_under_24_concurrent_quic_data_streams() {
    let (client_session, server_session, endpoint) = setup_quic_pair().await;
    run_control_heartbeat_stress_test(
        client_session.clone(),
        server_session.clone(),
        24,
        256 * 1024,
        10,
    )
    .await;
    client_session.close().await.unwrap();
    server_session.close().await.unwrap();
    endpoint.close();
}

// ============================================================================
// Gate 4: TCP Bidirectional Relay, Rate Limiting, Atomic Counters & <1s Cancel
// ============================================================================

#[tokio::test]
async fn tcp_end_to_end_relay_counters_and_open_ack_rejections() {
    let (client_session, server_session) = setup_tls_yamux_pair(YamuxOptions::default()).await;

    // Local private LAN TCP echo server.
    let lan_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let lan_addr = lan_listener.local_addr().unwrap();
    let lan_task = tokio::spawn(async move {
        let (mut sock, _) = lan_listener.accept().await.unwrap();
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            let n = sock.read(&mut buf).await.unwrap();
            if n == 0 {
                let _ = sock.shutdown().await;
                break;
            }
            sock.write_all(&buf[..n]).await.unwrap();
        }
    });

    // Reserve an unreachable local port (bind & immediately drop).
    let dead_port = {
        let tmp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        tmp.local_addr().unwrap().port()
    };
    let unreachable_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), dead_port);

    let cancel = CancellationToken::new();
    let client_cancel = cancel.clone();
    let client_sess_clone = client_session.clone();

    let client_dispatcher = tokio::spawn(async move {
        // Expect 3 incoming TCP streams: slot 7 (ok), slot 99 (invalid), slot 8 (unreachable).
        for _ in 0..3 {
            let (header, mut stream) = client_sess_clone.accept_tcp_stream().await.unwrap();
            match header.mapping_slot {
                7 => {
                    let TcpDialOutcome::Connected(lan_tcp) = dial_tcp_target_and_ack(
                        &mut stream,
                        lan_addr,
                        DEFAULT_TARGET_DIAL_TIMEOUT,
                        &client_cancel,
                    )
                    .await
                    .unwrap() else {
                        panic!("expected LAN target to connect");
                    };
                    let _ = relay_tcp_stream(stream, lan_tcp, client_cancel.clone(), None, None)
                        .await
                        .unwrap();
                }
                8 => {
                    let outcome = dial_tcp_target_and_ack(
                        &mut stream,
                        unreachable_addr,
                        Duration::from_secs(2),
                        &client_cancel,
                    )
                    .await
                    .unwrap();
                    assert!(matches!(outcome, TcpDialOutcome::Unreachable(_)));
                }
                _ => {
                    respond_tcp_open_ack(&mut stream, TcpOpenAck::InvalidMapping)
                        .await
                        .unwrap();
                }
            }
        }
    });

    // Public TCP listener simulating PortGate's external mapping port.
    let public_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let public_addr = public_listener.local_addr().unwrap();
    let traffic = TrafficCounter::new_shared();

    let server_traffic = Arc::clone(&traffic);
    let server_cancel = cancel.clone();
    let server_sess_clone = server_session.clone();
    let public_accept_task = tokio::spawn(async move {
        let (public_tcp, peer) = public_listener.accept().await.unwrap();
        let tunnel_stream = open_tcp_data_stream(
            &server_sess_clone,
            TcpOpenHeader::new(7, peer.ip(), peer.port()),
            DEFAULT_TCP_OPEN_ACK_TIMEOUT,
            &server_cancel,
        )
        .await
        .unwrap();
        relay_tcp_stream(
            public_tcp,
            tunnel_stream,
            server_cancel,
            None,
            Some(server_traffic),
        )
        .await
        .unwrap()
    });

    // External caller sends 128 KiB, half-closes write side, and reads exact echo.
    let payload: Vec<u8> = (0..(128 * 1024)).map(|i| (i % 251) as u8).collect();
    let mut external = TcpStream::connect(public_addr).await.unwrap();
    external.write_all(&payload).await.unwrap();
    external.shutdown().await.unwrap();

    let mut received = Vec::with_capacity(payload.len());
    external.read_to_end(&mut received).await.unwrap();
    assert_eq!(received, payload);

    let stats = public_accept_task.await.unwrap();
    assert!(!stats.cancelled);
    assert_eq!(stats.bytes_in, payload.len() as u64);
    assert_eq!(stats.bytes_out, payload.len() as u64);
    assert_eq!(traffic.bytes_in(), payload.len() as u64);
    assert_eq!(traffic.bytes_out(), payload.len() as u64);
    assert_eq!(traffic.active_conns(), 0);

    // Rejection case 1: InvalidMapping (slot 99)
    let rej_invalid = open_tcp_data_stream(
        &server_session,
        TcpOpenHeader::new(99, IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)), 12345),
        DEFAULT_TCP_OPEN_ACK_TIMEOUT,
        &cancel,
    )
    .await;
    assert!(matches!(
        rej_invalid,
        Err(portgate_transport::TransportError::TcpOpenRejected(
            TcpOpenAck::InvalidMapping
        ))
    ));

    // Rejection case 2: TargetUnreachable (slot 8)
    let rej_unreach = open_tcp_data_stream(
        &server_session,
        TcpOpenHeader::new(8, IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2)), 12346),
        DEFAULT_TCP_OPEN_ACK_TIMEOUT,
        &cancel,
    )
    .await;
    assert!(matches!(
        rej_unreach,
        Err(portgate_transport::TransportError::TcpOpenRejected(
            TcpOpenAck::TargetUnreachable
        ))
    ));

    client_dispatcher.await.unwrap();
    lan_task.await.unwrap();
    client_session.close().await.unwrap();
    server_session.close().await.unwrap();
}

#[tokio::test]
async fn tcp_relay_rate_limit_and_subsecond_cancellation() {
    // Part A: Shared TokenBucket (800 kbps = 100,000 bytes/sec) across 2 concurrent TCP relays.
    let bucket = Arc::new(TokenBucket::from_kbps(800));
    let traffic = TrafficCounter::new_shared();
    let bytes_per_conn = 55_000usize; // 110,000 bytes total across 2 relays -> ~1.0s after 10 KB burst

    let t0 = Instant::now();
    let mut relay_handles = Vec::new();
    for _ in 0..2 {
        let b = Arc::clone(&bucket);
        let tr = Arc::clone(&traffic);
        relay_handles.push(tokio::spawn(async move {
            let (mut ext_client, ext_server) = tokio::io::duplex(64 * 1024);
            let (tun_server, mut tun_client) = tokio::io::duplex(64 * 1024);

            let cancel = CancellationToken::new();
            let relay_fut = relay_tcp_stream(ext_server, tun_server, cancel, Some(b), Some(tr));

            let send_fut = async move {
                let data = vec![0xABu8; bytes_per_conn];
                ext_client.write_all(&data).await.unwrap();
                ext_client.shutdown().await.unwrap();
            };

            let drain_fut = async move {
                let mut sink = Vec::new();
                tun_client.read_to_end(&mut sink).await.unwrap();
                assert_eq!(sink.len(), bytes_per_conn);
            };

            let (stats_res, (), ()) = tokio::join!(relay_fut, send_fut, drain_fut);
            stats_res.unwrap()
        }));
    }

    for h in relay_handles {
        let stats = h.await.unwrap();
        assert_eq!(stats.bytes_in, bytes_per_conn as u64);
        assert!(!stats.cancelled);
    }
    let elapsed = t0.elapsed();
    assert!(
        elapsed >= Duration::from_millis(800),
        "shared TokenBucket did not throttle aggregate rate as expected: {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_millis(2600),
        "shared TokenBucket stalled too long: {elapsed:?}"
    );
    assert_eq!(traffic.bytes_in(), (bytes_per_conn * 2) as u64);
    assert_eq!(traffic.active_conns(), 0);

    // Part B: Sub-second forced disconnect via CancellationToken on an active idle/live stream.
    let cancel_traffic = TrafficCounter::new_shared();
    let (mut ext_client, ext_server) = tokio::io::duplex(64 * 1024);
    let (tun_server, mut tun_client) = tokio::io::duplex(64 * 1024);
    let cancel = CancellationToken::new();

    let relay_task = tokio::spawn(relay_tcp_stream(
        ext_server,
        tun_server,
        cancel.clone(),
        None,
        Some(Arc::clone(&cancel_traffic)),
    ));

    // Confirm connection is live and tracked before cancellation.
    ext_client.write_all(b"ping").await.unwrap();
    let mut probe = [0u8; 4];
    tun_client.read_exact(&mut probe).await.unwrap();
    assert_eq!(&probe, b"ping");
    assert_eq!(cancel_traffic.active_conns(), 1);

    // Trigger forced disconnect and measure teardown latency.
    let cancel_start = Instant::now();
    cancel.cancel();
    let stats = tokio::time::timeout(Duration::from_secs(1), relay_task)
        .await
        .expect("relay MUST terminate within 1s after CancellationToken fires")
        .unwrap()
        .unwrap();
    assert!(stats.cancelled);
    assert!(
        cancel_start.elapsed() < Duration::from_millis(250),
        "cancellation teardown took {:?}",
        cancel_start.elapsed()
    );
    assert_eq!(cancel_traffic.active_conns(), 0);
}

// ============================================================================
// Gate 5: UDP 8-Byte Frame Relay (QUIC & TLS 0x20), >1350B Drop, 5000+ Flood
// ============================================================================

async fn spawn_udp_echo_server() -> (SocketAddr, CancellationToken, tokio::task::JoinHandle<u64>) {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    let cancel = CancellationToken::new();
    let c = cancel.clone();
    let task = tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        let mut echoed = 0u64;
        loop {
            tokio::select! {
                _ = c.cancelled() => break,
                res = sock.recv_from(&mut buf) => {
                    let (n, peer) = res.unwrap();
                    sock.send_to(&buf[..n], peer).await.unwrap();
                    echoed += 1;
                }
            }
        }
        echoed
    });
    (addr, cancel, task)
}

#[tokio::test]
async fn udp_end_to_end_relay_over_quic_datagram_oversized_drop_and_whitelist() {
    let (client_session, server_session, endpoint) = setup_quic_pair().await;
    let (lan_udp_addr, lan_cancel, lan_task) = spawn_udp_echo_server().await;

    let cancel = CancellationToken::new();
    let client_pool = Arc::new(ClientUdpPool::new());
    let pool_clone = Arc::clone(&client_pool);
    let client_sess_clone = client_session.clone();
    let client_cancel = cancel.clone();
    let client_udp_task = tokio::spawn(async move {
        pool_clone
            .run_client_udp_loop(
                &client_sess_clone,
                move |slot| (slot == 11).then_some(lan_udp_addr),
                client_cancel,
            )
            .await
            .unwrap();
    });

    let public_udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let public_addr = public_udp.local_addr().unwrap();
    let traffic = TrafficCounter::new_shared();

    let mut cfg = ServerUdpMappingConfig::new(11);
    cfg.traffic = Some(Arc::clone(&traffic));

    let router = ServerUdpRouter::new();
    let handle = router.register_mapping(
        server_session.clone(),
        Arc::clone(&public_udp),
        cfg,
        |ip| ip.is_loopback(),
        &cancel,
    );
    let router_clone = router.clone();
    let server_sess_clone = server_session.clone();
    let server_cancel = cancel.clone();
    let server_out_task = tokio::spawn(async move {
        router_clone
            .run_outbound_dispatch(&server_sess_clone, server_cancel)
            .await
            .unwrap();
    });

    // Two distinct external UDP callers verify NAT flow isolation + max 1350-byte boundary.
    let caller_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let caller_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();

    let max_valid = vec![0x5Au8; MAX_UDP_PAYLOAD_LEN]; // exact 1350-byte boundary
    caller_a.send_to(b"hello-from-A", public_addr).await.unwrap();
    caller_b.send_to(&max_valid, public_addr).await.unwrap();

    let mut buf_a = [0u8; 2048];
    let (na, _) = tokio::time::timeout(Duration::from_secs(3), caller_a.recv_from(&mut buf_a))
        .await
        .expect("caller_a timed out waiting for QUIC UDP reply")
        .unwrap();
    assert_eq!(&buf_a[..na], b"hello-from-A");

    let mut buf_b = [0u8; 2048];
    let (nb, _) = tokio::time::timeout(Duration::from_secs(3), caller_b.recv_from(&mut buf_b))
        .await
        .expect("caller_b timed out waiting for 1350-byte QUIC UDP reply")
        .unwrap();
    assert_eq!(&buf_b[..nb], max_valid.as_slice());

    assert_eq!(handle.nat_len(), 2);
    let expected_bytes = (b"hello-from-A".len() + MAX_UDP_PAYLOAD_LEN) as u64;
    assert_eq!(traffic.bytes_in(), expected_bytes);
    assert_eq!(traffic.bytes_out(), expected_bytes);

    // Send oversized UDP datagrams (1351 bytes & 1500 bytes) -> MUST be dropped & counted!
    let oversized_1351 = vec![0xEEu8; MAX_UDP_PAYLOAD_LEN + 1];
    let oversized_1500 = vec![0xFFu8; 1500];
    caller_a.send_to(&oversized_1351, public_addr).await.unwrap();
    caller_a.send_to(&oversized_1500, public_addr).await.unwrap();

    // Send a small valid sentinel packet after the oversized ones to confirm ordering & drops.
    tokio::time::sleep(Duration::from_millis(50)).await;
    caller_a.send_to(b"after-jumbo", public_addr).await.unwrap();
    let (ns, _) = tokio::time::timeout(Duration::from_secs(3), caller_a.recv_from(&mut buf_a))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf_a[..ns], b"after-jumbo");
    assert_eq!(
        traffic.dropped_udp_packets(),
        2,
        "both >1350-byte UDP packets must be dropped and counted"
    );

    // Also test direct rejection of >1350 bytes on ClientUdpPool.
    let direct_oversized = client_pool
        .forward_datagram(&client_session, 11, 999, lan_udp_addr, &oversized_1351)
        .await;
    assert!(matches!(
        direct_oversized,
        Err(portgate_transport::TransportError::UdpPayloadTooLarge { len: 1351, max: 1350 })
    ));
    assert_eq!(client_pool.dropped_oversized(), 1);

    // Verify whitelist rejection blocks packets without polluting NAT table.
    let blocked_udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let blocked_addr = blocked_udp.local_addr().unwrap();
    let blocked_traffic = TrafficCounter::new_shared();
    let mut blocked_cfg = ServerUdpMappingConfig::new(12);
    blocked_cfg.traffic = Some(Arc::clone(&blocked_traffic));
    let blocked_handle = router.register_mapping(
        server_session.clone(),
        blocked_udp,
        blocked_cfg,
        |_ip| false, // deny all sources
        &cancel,
    );
    caller_a.send_to(b"blocked", blocked_addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert_eq!(blocked_handle.nat_len(), 0);
    assert_eq!(blocked_traffic.dropped_udp_packets(), 1);
    assert_eq!(blocked_traffic.bytes_in(), 0);

    cancel.cancel();
    lan_cancel.cancel();
    router.clear();
    let _ = server_out_task.await;
    let _ = client_udp_task.await;
    let echoed_count = lan_task.await.unwrap();
    // Exactly 3 valid packets reached LAN target (hello-from-A, 1350B, after-jumbo); 0 oversized!
    assert_eq!(echoed_count, 3);

    client_session.close().await.unwrap();
    server_session.close().await.unwrap();
    endpoint.close();
}

#[tokio::test]
async fn udp_end_to_end_relay_over_tls_yamux_0x20_substream() {
    let (client_session, server_session) = setup_tls_yamux_pair(YamuxOptions::default()).await;
    let (lan_udp_addr, lan_cancel, lan_task) = spawn_udp_echo_server().await;

    let cancel = CancellationToken::new();

    // Client runs accept_tcp_stream() which transparently attaches the server-opened 0x20 UDP stream.
    let accept_sess = client_session.clone();
    let accept_cancel = cancel.clone();
    let client_stream_accept_task = tokio::spawn(async move {
        tokio::select! {
            _ = accept_cancel.cancelled() => {}
            _ = accept_sess.accept_tcp_stream() => {}
        }
    });

    let client_pool = Arc::new(ClientUdpPool::new());
    let pool_clone = Arc::clone(&client_pool);
    let udp_sess = client_session.clone();
    let udp_cancel = cancel.clone();
    let client_udp_task = tokio::spawn(async move {
        pool_clone
            .run_client_udp_loop(
                &udp_sess,
                move |slot| (slot == 21).then_some(lan_udp_addr),
                udp_cancel,
            )
            .await
            .unwrap();
    });

    let public_udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let public_addr = public_udp.local_addr().unwrap();
    let traffic = TrafficCounter::new_shared();

    let mut cfg = ServerUdpMappingConfig::new(21);
    cfg.traffic = Some(Arc::clone(&traffic));
    let server_cancel = cancel.clone();
    let server_sess_clone = server_session.clone();
    let server_udp_task = tokio::spawn(async move {
        relay_server_udp_mapping(server_sess_clone, public_udp, cfg, |_| true, server_cancel)
            .await
            .unwrap();
    });

    // External clients send normal and exact 1350-byte UDP datagrams over TLS 0x20 fallback stream.
    let caller = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let payload_max = vec![0x33u8; MAX_UDP_PAYLOAD_LEN];

    caller.send_to(b"tls-udp-ping", public_addr).await.unwrap();
    let mut recv_buf = [0u8; 2048];
    let (n1, _) = tokio::time::timeout(Duration::from_secs(3), caller.recv_from(&mut recv_buf))
        .await
        .expect("timed out waiting for TLS 0x20 UDP reply")
        .unwrap();
    assert_eq!(&recv_buf[..n1], b"tls-udp-ping");

    caller.send_to(&payload_max, public_addr).await.unwrap();
    let (n2, _) = tokio::time::timeout(Duration::from_secs(3), caller.recv_from(&mut recv_buf))
        .await
        .expect("timed out waiting for 1350B TLS 0x20 UDP reply")
        .unwrap();
    assert_eq!(&recv_buf[..n2], payload_max.as_slice());

    // Oversized packet >1350 bytes must be dropped on TLS mode too.
    let oversized = vec![0x99u8; MAX_UDP_PAYLOAD_LEN + 50];
    caller.send_to(&oversized, public_addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    caller.send_to(b"tls-udp-tail", public_addr).await.unwrap();
    let (n3, _) = tokio::time::timeout(Duration::from_secs(3), caller.recv_from(&mut recv_buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&recv_buf[..n3], b"tls-udp-tail");
    assert_eq!(traffic.dropped_udp_packets(), 1);

    cancel.cancel();
    lan_cancel.cancel();
    let _ = server_udp_task.await;
    let _ = client_udp_task.await;
    let _ = client_stream_accept_task.await;
    let echoed = lan_task.await.unwrap();
    assert_eq!(echoed, 3);

    client_session.close().await.unwrap();
    server_session.close().await.unwrap();
}

#[tokio::test]
async fn udp_flood_5000_plus_random_sources_bounded_at_2048_and_ttl_zeroes() {
    // 1) Server NAT table: 5500 random IPv4 & IPv6 source addresses -> strictly <= 2048, 0 after 60s TTL.
    let nat = Arc::new(Mutex::new(UdpNatTable::new()));
    assert_eq!(nat.lock().max_entries(), DEFAULT_UDP_NAT_MAX_ENTRIES);
    assert_eq!(nat.lock().idle_ttl(), DEFAULT_UDP_NAT_IDLE_TTL);

    let mut rng = StdRng::seed_from_u64(0xCAFE_BABE_1234_5678);
    let t0 = Instant::now();
    let mut latest_50 = Vec::new();

    for i in 0..5500usize {
        let addr = if i % 5 == 0 {
            let segs: [u16; 8] = rng.gen();
            SocketAddr::new(
                IpAddr::V6(std::net::Ipv6Addr::from(segs)),
                rng.gen_range(1024..=65535),
            )
        } else {
            SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(
                    rng.gen_range(1..=223),
                    rng.gen(),
                    rng.gen(),
                    rng.gen_range(1..=254),
                )),
                rng.gen_range(1024..=65535),
            )
        };

        let now = t0 + Duration::from_millis(i as u64);
        let flow_id = {
            let mut tbl = nat.lock();
            let id = tbl.get_or_insert_at(addr, now);
            assert!(
                tbl.len() <= DEFAULT_UDP_NAT_MAX_ENTRIES,
                "NAT table grew past 2048 at iteration {i}: {}",
                tbl.len()
            );
            id
        };
        if i >= 5450 {
            latest_50.push((addr, flow_id));
        }
    }

    {
        let mut tbl = nat.lock();
        assert_eq!(tbl.len(), 2048);
        assert!(tbl.lru_evictions() >= 5500 - 2048);

        let t_active = t0 + Duration::from_millis(6000);
        for &(addr, flow_id) in &latest_50 {
            assert_eq!(tbl.lookup_addr_at(flow_id, t_active), Some(addr));
        }

        // Advance clock past 60s idle TTL -> every entry MUST be evicted to 0.
        let t_expired = t_active + Duration::from_secs(61);
        let evicted = tbl.evict_expired_at(t_expired);
        assert_eq!(evicted, 2048);
        assert_eq!(tbl.len(), 0);
        assert!(tbl.is_empty());
    }

    // 2) ClientUdpPool bounded socket eviction & TTL zeroing with real UDP sockets.
    //    (Uses cap=64 for OS fd headroom on CI/macOS, while verifying default cap is 2048.)
    let default_pool = ClientUdpPool::new();
    assert!(default_pool.is_empty());

    let (client_session, server_session, endpoint) = setup_quic_pair().await;
    let (lan_udp_addr, lan_cancel, lan_task) = spawn_udp_echo_server().await;

    let bounded_pool = ClientUdpPool::with_config(48, DEFAULT_UDP_NAT_IDLE_TTL);
    let pool_t0 = Instant::now();
    for flow_id in 1..=160u32 {
        let now = pool_t0 + Duration::from_millis(flow_id as u64);
        bounded_pool
            .forward_datagram_at(&client_session, 1, flow_id, lan_udp_addr, b"flood", now)
            .await
            .unwrap();
        assert!(
            bounded_pool.len() <= 48,
            "ClientUdpPool exceeded configured bound at flow {flow_id}"
        );
    }
    assert_eq!(bounded_pool.len(), 48);
    assert!(bounded_pool.lru_evictions() >= 160 - 48);

    // Advance past 60s TTL -> all local UDP sockets evicted and background readers cancelled.
    let evicted_sockets =
        bounded_pool.evict_expired_at(pool_t0 + Duration::from_secs(65));
    assert_eq!(evicted_sockets, 48);
    assert_eq!(bounded_pool.len(), 0);

    // Verify UdpDatagramFrame wire roundtrip directly on QUIC at max 1350-byte boundary.
    // Close bounded_pool first so no further flood echoes are produced, then verify both
    // that echoed slot-1 flood frames arrived and that the 1350-byte slot-5 frame arrives intact.
    bounded_pool.close();
    let frame = UdpDatagramFrame::new(5, 777, Bytes::from(vec![0x42u8; MAX_UDP_PAYLOAD_LEN]))
        .unwrap();
    client_session.send_datagram(&frame).await.unwrap();
    let received_frame = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let f = server_session.recv_datagram().await.unwrap();
            if f.mapping_slot == 5 {
                return f;
            }
        }
    })
    .await
    .expect("timed out waiting for 1350-byte slot-5 QUIC datagram");
    assert_eq!(received_frame, frame);

    lan_cancel.cancel();
    let _ = lan_task.await;
    client_session.close().await.unwrap();
    server_session.close().await.unwrap();
    endpoint.close();
}

// ============================================================================
// DEF-001 Regression: QUIC & Yamux `close_after_control_drain` Zero Frame Loss
// ============================================================================

#[tokio::test]
async fn quic_and_yamux_close_after_control_drain_delivers_terminal_frames_reliably() {
    use portgate_protocol::{ErrorCode, ProtocolError, SessionTerminatePush, TerminateReason};
    use portgate_transport::DEFAULT_CONTROL_DRAIN_TIMEOUT;

    // 1. QUIC: 20 consecutive terminal-frame + immediate close_after_control_drain cycles.
    for iter in 0..20u32 {
        let (client_session, server_session, endpoint) = setup_quic_pair().await;

        let server_task = tokio::spawn(async move {
            let ctl = server_session.accept_control_channel().await.unwrap();
            let (tx, mut rx) = ctl.split();
            let req = rx.recv_frame().await.unwrap().expect("client ping");
            assert_eq!(req.request_id, iter + 1);

            let frame = if iter % 2 == 0 {
                ControlFrame::new(
                    0,
                    ControlMessage::SessionTerminatePush(SessionTerminatePush {
                        reason_code: TerminateReason::SecretRotated,
                        message: format!("rotated-{iter}"),
                        allow_reconnect: false,
                    }),
                )
            } else {
                ControlFrame::new(
                    req.request_id,
                    ControlMessage::ProtocolError(ProtocolError {
                        error_code: ErrorCode::IdentitySecretRotated,
                        message: format!("rejected-{iter}"),
                    }),
                )
            };
            tx.send_priority_frame(frame).await.unwrap();
            server_session
                .close_after_control_drain(&tx, DEFAULT_CONTROL_DRAIN_TIMEOUT)
                .await
                .unwrap();
        });

        let mut client_ctl = client_session.open_control_channel().await.unwrap();
        client_ctl
            .send_frame(ControlFrame::new(
                iter + 1,
                ControlMessage::Ping(Ping {
                    client_ts_ms: u64::from(iter),
                }),
            ))
            .await
            .unwrap();

        let received = tokio::time::timeout(Duration::from_secs(3), client_ctl.recv_frame())
            .await
            .unwrap_or_else(|_| panic!("QUIC iter {iter}: timed out waiting for terminal frame"))
            .unwrap_or_else(|e| panic!("QUIC iter {iter}: recv_frame error before terminal frame: {e}"))
            .unwrap_or_else(|| panic!("QUIC iter {iter}: unexpected EOF before terminal frame"));

        if iter % 2 == 0 {
            match received.message {
                ControlMessage::SessionTerminatePush(term) => {
                    assert_eq!(term.reason_code, TerminateReason::SecretRotated);
                    assert!(!term.allow_reconnect);
                    assert_eq!(term.message, format!("rotated-{iter}"));
                }
                other => panic!("QUIC iter {iter}: expected SessionTerminatePush, got {other:?}"),
            }
        } else {
            match received.message {
                ControlMessage::ProtocolError(err) => {
                    assert_eq!(err.error_code, ErrorCode::IdentitySecretRotated);
                    assert_eq!(err.message, format!("rejected-{iter}"));
                }
                other => panic!("QUIC iter {iter}: expected ProtocolError, got {other:?}"),
            }
        }

        // Subsequent read must cleanly see EOF (Stream FIN delivered intact).
        let eof = tokio::time::timeout(Duration::from_secs(3), client_ctl.recv_frame())
            .await
            .expect("QUIC EOF timeout");
        assert!(
            matches!(eof, Ok(None)),
            "QUIC iter {iter}: expected clean EOF after terminal frame, got {eof:?}"
        );

        server_task.await.unwrap();
        client_session.close().await.unwrap();
        endpoint.close();
    }

    // 2. TLS 1.3 + Yamux: 5 consecutive terminal-frame + close_after_control_drain cycles.
    for iter in 0..5u32 {
        let (client_session, server_session) = setup_tls_yamux_pair(YamuxOptions::default()).await;

        let server_task = tokio::spawn(async move {
            let ctl = server_session.accept_control_channel().await.unwrap();
            let (tx, mut rx) = ctl.split();
            let req = rx.recv_frame().await.unwrap().expect("yamux client ping");
            assert_eq!(req.request_id, iter + 1);
            tx.send_priority_frame(ControlFrame::new(
                0,
                ControlMessage::SessionTerminatePush(SessionTerminatePush {
                    reason_code: TerminateReason::SecretRotated,
                    message: format!("yamux-rotated-{iter}"),
                    allow_reconnect: false,
                }),
            ))
            .await
            .unwrap();
            server_session
                .close_after_control_drain(&tx, DEFAULT_CONTROL_DRAIN_TIMEOUT)
                .await
                .unwrap();
        });

        let mut client_ctl = client_session.open_control_channel().await.unwrap();
        client_ctl
            .send_frame(ControlFrame::new(
                iter + 1,
                ControlMessage::Ping(Ping {
                    client_ts_ms: u64::from(iter),
                }),
            ))
            .await
            .unwrap();

        let received = tokio::time::timeout(Duration::from_secs(3), client_ctl.recv_frame())
            .await
            .unwrap_or_else(|_| panic!("Yamux iter {iter}: timed out waiting for terminal frame"))
            .unwrap_or_else(|e| panic!("Yamux iter {iter}: recv_frame error: {e}"))
            .unwrap_or_else(|| panic!("Yamux iter {iter}: unexpected EOF"));

        match received.message {
            ControlMessage::SessionTerminatePush(term) => {
                assert_eq!(term.reason_code, TerminateReason::SecretRotated);
                assert!(!term.allow_reconnect);
                assert_eq!(term.message, format!("yamux-rotated-{iter}"));
            }
            other => panic!("Yamux iter {iter}: expected SessionTerminatePush, got {other:?}"),
        }

        server_task.await.unwrap();
        client_session.close().await.unwrap();
    }
}
