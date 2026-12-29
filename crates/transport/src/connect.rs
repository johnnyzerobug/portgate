//! Client tunnel connector with QUIC probe and automatic 1.5s fallback to TCP TLS 1.3 + Yamux.

use std::net::SocketAddr;
use std::time::Duration;

use portgate_protocol::{BootstrapConfig, TransportKind};
use tokio::net::{lookup_host, TcpStream};
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use crate::error::TransportError;
use crate::mux::{TunnelRole, TunnelSession, YamuxOptions};
use crate::quic::{connect_quic, QUIC_FALLBACK_TIMEOUT};
use crate::tls::{
    build_client_tls_config, build_tls_connector, connect_tls, server_name_from_host, AlpnProtocol,
};

/// Default TCP + TLS 1.3 connect timeout (`10s`).
pub const DEFAULT_TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Client connection options driving [`connect_with_fallback`].
#[derive(Debug, Clone)]
pub struct ConnectOptions {
    /// Server hostname or IP literal (also used for TLS SNI).
    pub server_host: String,
    /// Server port (default `443`).
    pub server_port: u16,
    /// When `true`, probes QUIC first and falls back to TCP TLS 1.3 + Yamux after `quic_timeout`.
    pub enable_quic: bool,
    /// Optional 64-char hex SHA-256 certificate fingerprint pin (for self-signed deployments).
    pub server_cert_sha256: Option<String>,
    /// Strict timeout for the QUIC probe (`1500ms` default per Spec §2.1).
    pub quic_timeout: Duration,
    /// Timeout for TCP dial + TLS 1.3 handshake (`10s` default).
    pub tcp_timeout: Duration,
    /// Yamux tuning options applied when connecting over TCP TLS 1.3.
    pub yamux: YamuxOptions,
}

impl ConnectOptions {
    /// Creates connection options targeting `server_host:server_port` with PortGate defaults.
    pub fn new(server_host: impl Into<String>, server_port: u16) -> Self {
        Self {
            server_host: server_host.into(),
            server_port,
            enable_quic: true,
            server_cert_sha256: None,
            quic_timeout: QUIC_FALLBACK_TIMEOUT,
            tcp_timeout: DEFAULT_TCP_CONNECT_TIMEOUT,
            yamux: YamuxOptions::default(),
        }
    }

    /// Constructs [`ConnectOptions`] directly from a [`BootstrapConfig`].
    pub fn from_bootstrap(cfg: &BootstrapConfig) -> Self {
        Self {
            server_host: cfg.server_host.clone(),
            server_port: cfg.server_port,
            enable_quic: cfg.enable_quic,
            server_cert_sha256: cfg.server_cert_sha256.clone(),
            quic_timeout: QUIC_FALLBACK_TIMEOUT,
            tcp_timeout: DEFAULT_TCP_CONNECT_TIMEOUT,
            yamux: YamuxOptions::default(),
        }
    }
}

/// Connects to the PortGate server, probing QUIC first when `options.enable_quic` is `true`
/// with a strict 1.5s (`options.quic_timeout`) cutoff and seamlessly falling back to
/// TCP TLS 1.3 + Yamux on timeout or UDP failure.
///
/// Returns both the unified [`TunnelSession`] and the actual [`TransportKind`] (`Quic` or `Tls`).
pub async fn connect_with_fallback(
    options: &ConnectOptions,
) -> Result<(TunnelSession, TransportKind), TransportError> {
    let cancel = CancellationToken::new();
    connect_with_fallback_cancel(options, &cancel).await
}

/// Cancellable variant of [`connect_with_fallback`].
pub async fn connect_with_fallback_cancel(
    options: &ConnectOptions,
    cancel: &CancellationToken,
) -> Result<(TunnelSession, TransportKind), TransportError> {
    if cancel.is_cancelled() {
        return Err(TransportError::Cancelled);
    }

    let addrs = resolve_target_addrs(&options.server_host, options.server_port, options.tcp_timeout, cancel).await?;
    let primary_addr = addrs[0];

    if options.enable_quic {
        debug!(
            addr = %primary_addr,
            timeout_ms = options.quic_timeout.as_millis() as u64,
            "probing QUIC tunnel transport"
        );
        let quic_res = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err(TransportError::Cancelled),
            res = connect_quic(
                primary_addr,
                &options.server_host,
                options.server_cert_sha256.as_deref(),
                options.quic_timeout,
            ) => res,
        };
        match quic_res {
            Ok(session) => {
                debug!(addr = %primary_addr, "connected via QUIC transport");
                return Ok((session, TransportKind::Quic));
            }
            Err(err) => {
                warn!(
                    addr = %primary_addr,
                    reason = %err,
                    "QUIC probe failed or timed out; falling back to TCP TLS 1.3 + Yamux"
                );
            }
        }
    }

    let session = connect_tls_yamux_addrs(
        &addrs,
        &options.server_host,
        options.server_cert_sha256.as_deref(),
        options.tcp_timeout,
        &options.yamux,
        cancel,
    )
    .await?;

    Ok((session, TransportKind::Tls))
}

/// Directly establishes a TCP TLS 1.3 + Yamux tunnel session to a resolved `SocketAddr`.
pub async fn connect_tls_yamux(
    addr: SocketAddr,
    server_host: &str,
    server_cert_sha256: Option<&str>,
    timeout: Duration,
    yamux_options: &YamuxOptions,
) -> Result<TunnelSession, TransportError> {
    let cancel = CancellationToken::new();
    connect_tls_yamux_addrs(
        &[addr],
        server_host,
        server_cert_sha256,
        timeout,
        yamux_options,
        &cancel,
    )
    .await
}

async fn connect_tls_yamux_addrs(
    addrs: &[SocketAddr],
    server_host: &str,
    server_cert_sha256: Option<&str>,
    timeout: Duration,
    yamux_options: &YamuxOptions,
    cancel: &CancellationToken,
) -> Result<TunnelSession, TransportError> {
    let tls_cfg = build_client_tls_config(server_cert_sha256)?;
    let connector = build_tls_connector(tls_cfg);
    let server_name = server_name_from_host(server_host)?;

    let mut last_err: Option<TransportError> = None;
    for &addr in addrs {
        if cancel.is_cancelled() {
            return Err(TransportError::Cancelled);
        }

        let attempt = async {
            let tcp = TcpStream::connect(addr).await.map_err(TransportError::Io)?;
            let _ = tcp.set_nodelay(true);
            let tls_stream = connect_tls(&connector, server_name.clone(), tcp).await?;

            let negotiated = AlpnProtocol::from_bytes(tls_stream.get_ref().1.alpn_protocol());
            if !negotiated.is_tunnel() {
                return Err(TransportError::TlsHandshake(format!(
                    "server did not negotiate portgate-tunnel/1 ALPN (got {:?})",
                    negotiated
                )));
            }

            Ok::<TunnelSession, TransportError>(TunnelSession::from_yamux(
                tls_stream,
                TunnelRole::Client,
                Some(addr),
                yamux_options.clone(),
            ))
        };

        let result = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err(TransportError::Cancelled),
            timed = tokio::time::timeout(timeout, attempt) => match timed {
                Ok(inner) => inner,
                Err(_) => Err(TransportError::Timeout(timeout)),
            },
        };

        match result {
            Ok(session) => return Ok(session),
            Err(err) => {
                // Do not retry other addresses on an explicit TLS/fingerprint failure?
                // Keep last_err and try remaining A/AAAA records only for network/connect issues.
                let is_tls_rejection = matches!(
                    err,
                    TransportError::TlsHandshake(_) | TransportError::InvalidFingerprint(_)
                );
                last_err = Some(err);
                if is_tls_rejection {
                    break;
                }
            }
        }
    }

    Err(last_err.unwrap_or_else(|| {
        TransportError::Io(std::io::Error::new(
            std::io::ErrorKind::AddrNotAvailable,
            "no resolved addresses available",
        ))
    }))
}

async fn resolve_target_addrs(
    host: &str,
    port: u16,
    timeout: Duration,
    cancel: &CancellationToken,
) -> Result<Vec<SocketAddr>, TransportError> {
    let clean = host.trim().trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = clean.parse::<std::net::IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }

    let resolved = tokio::select! {
        biased;
        _ = cancel.cancelled() => return Err(TransportError::Cancelled),
        timed = tokio::time::timeout(timeout, lookup_host((clean, port))) => match timed {
            Ok(Ok(iter)) => iter.collect::<Vec<_>>(),
            Ok(Err(err)) => return Err(TransportError::Io(err)),
            Err(_) => return Err(TransportError::Timeout(timeout)),
        },
    };

    if resolved.is_empty() {
        return Err(TransportError::Io(std::io::Error::new(
            std::io::ErrorKind::AddrNotAvailable,
            format!("DNS lookup for '{clean}:{port}' returned no addresses"),
        )));
    }
    Ok(resolved)
}
