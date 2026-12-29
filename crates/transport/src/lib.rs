//! Tunnel transport engine for PortGate:
//! - Pure-Rust `ring` TLS 1.3 & TCP 443 ALPN demultiplexing (`tls`)
//! - Yamux-over-TLS & QUIC unified multiplexing with high-priority Stream #0 control channel (`mux`)
//! - QUIC server/client transport with 0-RTT disabled and Datagram support (`quic`)
//! - Client connector with strict 1.5s QUIC probe and seamless TLS fallback (`connect`)
//! - Asynchronous shared token-bucket rate limiter (`rate_limit`)
//! - Lock-free atomic traffic accounting with RAII active connection guards (`metrics`)
//! - TCP 32 KiB bidirectional relay & `TcpOpenHeader`/`TcpOpenAck` helpers (`tcp_relay`)
//! - UDP 8-byte compact datagram relay & bounded 2048-entry LRU/TTL NAT flow table (`udp_relay`)

pub mod connect;
pub mod error;
pub mod metrics;
pub mod mux;
pub mod quic;
pub mod rate_limit;
pub mod tcp_relay;
pub mod tls;
pub mod udp_relay;

pub use connect::{
    connect_tls_yamux, connect_with_fallback, connect_with_fallback_cancel, ConnectOptions,
    DEFAULT_TCP_CONNECT_TIMEOUT,
};
pub use error::TransportError;
pub use metrics::{ActiveConnGuard, TrafficCounter, TrafficSnapshot};
pub use mux::{
    classify_incoming_data_stream, ControlChannel, ControlPriorityGate, ControlReceiver,
    ControlSender, ControlWriteGuard, IncomingDataStream, TunnelReadHalf, TunnelRole,
    TunnelSession, TunnelStream, TunnelWriteHalf, YamuxOptions, DEFAULT_CONNECTION_RECEIVE_WINDOW,
    DEFAULT_CONTROL_DRAIN_TIMEOUT, DEFAULT_STREAM_RECEIVE_WINDOW, DEFAULT_YAMUX_MAX_STREAMS,
    DEFAULT_YAMUX_SPLIT_SEND_SIZE,
};
pub use quic::{
    build_quic_client_config, build_quic_server_config, build_quic_transport_config, connect_quic,
    QuicServerEndpoint, QUIC_DATAGRAM_BUFFER_SIZE, QUIC_FALLBACK_TIMEOUT, QUIC_INITIAL_MTU,
    QUIC_KEEP_ALIVE_INTERVAL, QUIC_MAX_IDLE_TIMEOUT,
};
pub use rate_limit::{TokenBucket, BYTES_PER_SEC_PER_KBPS};
pub use tcp_relay::{
    accept_tcp_open_header, dial_tcp_target_and_ack, open_tcp_data_stream, relay_tcp_stream,
    respond_tcp_open_ack, RelayStats, TcpDialOutcome, DEFAULT_TARGET_DIAL_TIMEOUT,
    DEFAULT_TCP_OPEN_ACK_TIMEOUT, TCP_RELAY_BUFFER_SIZE,
};
pub use tls::{
    accept_tls_alpn, build_client_tls_config, build_client_tls_config_with_alpn,
    build_server_tls_config, build_server_tls_config_with_alpn, build_tls_acceptor,
    build_tls_connector, cert_sha256_fingerprint, connect_tls, generate_self_signed_cert,
    init_crypto_provider, load_cert_chain_and_key_from_files, load_certs_from_pem,
    load_private_key_from_pem, parse_sha256_fingerprint, server_name_from_host, AlpnProtocol,
    GeneratedCert, ALPN_H2, ALPN_HTTP1, ALPN_TUNNEL, SERVER_ALPN_PROTOCOLS,
};
pub use udp_relay::{
    relay_server_udp_mapping, relay_server_udp_mapping_with_nat, ClientUdpFlowKey, ClientUdpPool,
    ServerUdpMappingConfig, ServerUdpMappingHandle, ServerUdpRouter, UdpNatTable,
    DEFAULT_UDP_NAT_IDLE_TTL, DEFAULT_UDP_NAT_MAX_ENTRIES,
};
