//! QUIC server endpoint and client connector built on `quinn` + pure-Rust `ring`.
//!
//! Enforces ALPN `["portgate-tunnel/1"]` exclusively, disables 0-RTT, enables
//! unreliable Datagrams (`max_datagram_size >= 1400`), 10s keepalive, and 30s idle timeout.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{IdleTimeout, TransportConfig, VarInt};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

use crate::error::TransportError;
use crate::mux::{
    TunnelRole, TunnelSession, DEFAULT_CONNECTION_RECEIVE_WINDOW, DEFAULT_STREAM_RECEIVE_WINDOW,
};
use crate::tls::{
    build_client_tls_config, build_server_tls_config_with_alpn, init_crypto_provider, ALPN_TUNNEL,
};

/// QUIC transport keepalive interval (`10s`, LLD §3.1).
pub const QUIC_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(10);

/// QUIC transport max idle timeout (`30s`, LLD §3.1).
pub const QUIC_MAX_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// Default QUIC probe timeout before falling back to TCP TLS 1.3 (`1500ms`, Spec §2.1).
pub const QUIC_FALLBACK_TIMEOUT: Duration = Duration::from_millis(1500);

/// Initial UDP payload MTU (`1452` bytes = 1500 Ethernet - 40 IPv6 - 8 UDP) so QUIC
/// unreliable datagrams support `>= 1400` bytes immediately without waiting for PMTUD.
pub const QUIC_INITIAL_MTU: u16 = 1452;

/// Buffer capacity for QUIC unreliable datagrams (`2 MiB`).
pub const QUIC_DATAGRAM_BUFFER_SIZE: usize = 2 * 1024 * 1024;

/// Builds the canonical PortGate QUIC [`TransportConfig`] shared by client and server.
pub fn build_quic_transport_config() -> Result<Arc<TransportConfig>, TransportError> {
    let mut transport = TransportConfig::default();

    let idle_timeout = IdleTimeout::try_from(QUIC_MAX_IDLE_TIMEOUT)
        .map_err(|e| TransportError::QuicConfig(format!("invalid idle timeout: {e}")))?;

    transport
        .keep_alive_interval(Some(QUIC_KEEP_ALIVE_INTERVAL))
        .max_idle_timeout(Some(idle_timeout))
        .initial_mtu(QUIC_INITIAL_MTU)
        .datagram_receive_buffer_size(Some(QUIC_DATAGRAM_BUFFER_SIZE))
        .datagram_send_buffer_size(QUIC_DATAGRAM_BUFFER_SIZE)
        .stream_receive_window(VarInt::from_u32(DEFAULT_STREAM_RECEIVE_WINDOW as u32))
        .receive_window(VarInt::from_u32(DEFAULT_CONNECTION_RECEIVE_WINDOW as u32))
        .send_window(DEFAULT_CONNECTION_RECEIVE_WINDOW as u64);

    Ok(Arc::new(transport))
}

/// Builds a QUIC server configuration advertising ONLY `ALPN = ["portgate-tunnel/1"]`,
/// with 0-RTT disabled (`max_early_data_size = 0`) and unreliable Datagrams enabled.
pub fn build_quic_server_config(
    cert_chain: Vec<CertificateDer<'static>>,
    private_key: PrivateKeyDer<'static>,
) -> Result<quinn::ServerConfig, TransportError> {
    init_crypto_provider();
    let tls_config =
        build_server_tls_config_with_alpn(cert_chain, private_key, vec![ALPN_TUNNEL.to_vec()])?;
    let quic_crypto = QuicServerConfig::try_from(tls_config)
        .map_err(|e| TransportError::QuicConfig(format!("failed to create QUIC TLS config: {e}")))?;

    let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(quic_crypto));
    server_config.transport_config(build_quic_transport_config()?);
    Ok(server_config)
}

/// Builds a QUIC client configuration supporting both standard WebPKI roots and
/// strict `server_cert_sha256` certificate pinning, with 0-RTT disabled and Datagrams enabled.
pub fn build_quic_client_config(
    server_cert_sha256: Option<&str>,
) -> Result<quinn::ClientConfig, TransportError> {
    init_crypto_provider();
    let tls_config = build_client_tls_config(server_cert_sha256)?;
    let quic_crypto = QuicClientConfig::try_from(tls_config)
        .map_err(|e| TransportError::QuicConfig(format!("failed to create QUIC client TLS config: {e}")))?;

    let mut client_config = quinn::ClientConfig::new(Arc::new(quic_crypto));
    client_config.transport_config(build_quic_transport_config()?);
    Ok(client_config)
}

/// Bound server-side QUIC listener wrapping [`quinn::Endpoint`].
#[derive(Debug, Clone)]
pub struct QuicServerEndpoint {
    endpoint: quinn::Endpoint,
}

impl QuicServerEndpoint {
    /// Binds a QUIC server endpoint on `bind_addr` using the supplied certificate chain and key.
    pub fn bind(
        bind_addr: SocketAddr,
        cert_chain: Vec<CertificateDer<'static>>,
        private_key: PrivateKeyDer<'static>,
    ) -> Result<Self, TransportError> {
        let server_config = build_quic_server_config(cert_chain, private_key)?;
        Self::bind_with_config(bind_addr, server_config)
    }

    /// Binds a QUIC server endpoint on `bind_addr` from a pre-built [`quinn::ServerConfig`].
    pub fn bind_with_config(
        bind_addr: SocketAddr,
        server_config: quinn::ServerConfig,
    ) -> Result<Self, TransportError> {
        let endpoint = quinn::Endpoint::server(server_config, bind_addr)
            .map_err(|e| TransportError::QuicConfig(format!("failed to bind QUIC endpoint on {bind_addr}: {e}")))?;
        Ok(Self { endpoint })
    }

    /// Returns the actual bound local socket address.
    pub fn local_addr(&self) -> Result<SocketAddr, TransportError> {
        self.endpoint.local_addr().map_err(TransportError::Io)
    }

    /// Returns a reference to the underlying [`quinn::Endpoint`].
    pub fn endpoint(&self) -> &quinn::Endpoint {
        &self.endpoint
    }

    /// Accepts the next fully-handshaken (1-RTT, no 0-RTT) QUIC client connection and
    /// wraps it into a unified [`TunnelSession`].
    ///
    /// Returns `Ok(None)` when the endpoint has been closed.
    pub async fn accept_session(&self) -> Result<Option<TunnelSession>, TransportError> {
        let Some(incoming) = self.endpoint.accept().await else {
            return Ok(None);
        };
        let connecting = incoming
            .accept()
            .map_err(|e| TransportError::QuicConnect(format!("failed to accept incoming QUIC: {e}")))?;
        let conn = connecting
            .await
            .map_err(|e| TransportError::QuicConnect(format!("QUIC server handshake failed: {e}")))?;
        Ok(Some(TunnelSession::from_quic(conn, TunnelRole::Server, None)))
    }

    /// Closes the QUIC server endpoint and rejects further connections.
    pub fn close(&self) {
        self.endpoint.close(0u32.into(), b"server_shutdown");
    }
}

/// Connects to a PortGate QUIC server at `addr` with a strict handshake `timeout`.
///
/// On timeout or error, the ephemeral client UDP endpoint is closed immediately so
/// no socket or background task leaks.
pub async fn connect_quic(
    addr: SocketAddr,
    server_name: &str,
    server_cert_sha256: Option<&str>,
    timeout: Duration,
) -> Result<TunnelSession, TransportError> {
    let client_config = build_quic_client_config(server_cert_sha256)?;
    let bind_addr = match addr.ip() {
        IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    };

    let mut endpoint = quinn::Endpoint::client(bind_addr)
        .map_err(|e| TransportError::QuicConnect(format!("failed to create QUIC client socket: {e}")))?;
    endpoint.set_default_client_config(client_config);

    let clean_sni = server_name
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']');

    let connecting = endpoint.connect(addr, clean_sni).map_err(|e| {
        endpoint.close(0u32.into(), b"connect_init_error");
        TransportError::QuicConnect(format!("QUIC connect init failed: {e}"))
    })?;

    match tokio::time::timeout(timeout, connecting).await {
        Ok(Ok(conn)) => Ok(TunnelSession::from_quic(
            conn,
            TunnelRole::Client,
            Some(endpoint),
        )),
        Ok(Err(err)) => {
            endpoint.close(0u32.into(), b"handshake_failed");
            Err(TransportError::QuicConnect(format!(
                "QUIC handshake failed: {err}"
            )))
        }
        Err(_) => {
            endpoint.close(0u32.into(), b"quic_probe_timeout");
            Err(TransportError::Timeout(timeout))
        }
    }
}
