//! Unified transport error types for `portgate-transport`.

use std::time::Duration;

use portgate_protocol::{ProtocolCodecError, TcpOpenAck};
use thiserror::Error;

/// Unified error type returned by all TLS, QUIC, Yamux, and TCP/UDP relay operations.
#[derive(Debug, Error)]
pub enum TransportError {
    #[error("TLS configuration error: {0}")]
    TlsConfig(String),

    #[error("TLS handshake failed: {0}")]
    TlsHandshake(String),

    #[error("certificate error: {0}")]
    Certificate(String),

    #[error("invalid server name '{0}': {1}")]
    InvalidServerName(String, String),

    #[error("invalid certificate SHA-256 fingerprint: {0}")]
    InvalidFingerprint(String),

    #[error("QUIC configuration error: {0}")]
    QuicConfig(String),

    #[error("QUIC connection failed: {0}")]
    QuicConnect(String),

    #[error("QUIC transport error: {0}")]
    QuicTransport(String),

    #[error("Yamux multiplexing error: {0}")]
    Yamux(String),

    #[error("tunnel session is closed")]
    SessionClosed,

    #[error("control channel error: {0}")]
    ControlChannel(String),

    #[error("operation timed out after {0:?}")]
    Timeout(Duration),

    #[error("operation cancelled")]
    Cancelled,

    #[error("UDP payload length {len} exceeds maximum {max} bytes")]
    UdpPayloadTooLarge { len: usize, max: usize },

    #[error("UDP datagram transport unavailable: {0}")]
    UdpUnavailable(String),

    #[error("TCP target rejected by peer: {0:?}")]
    TcpOpenRejected(TcpOpenAck),

    #[error("protocol codec error: {0}")]
    Protocol(#[from] ProtocolCodecError),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
