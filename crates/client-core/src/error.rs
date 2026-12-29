//! Unified error types for `portgate-client-core`, mapped to canonical [`ErrorCode`].

use std::path::PathBuf;

use portgate_protocol::{ErrorCode, ProtocolCodecError, ValidationError};
use portgate_transport::TransportError;
use thiserror::Error;

/// Unified error returned by `portgate-client-core` operations.
#[derive(Debug, Error)]
pub enum ClientError {
    #[error("configuration validation failed: {0}")]
    Validation(#[from] ValidationError),

    #[error("invalid argument: {0}")]
    InvalidArgument(String),

    #[error("bootstrap configuration is not loaded; import portgate-bootstrap.json first")]
    BootstrapNotLoaded,

    #[error("failed to read configuration file '{path}': {source}")]
    ConfigRead {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("failed to write configuration file '{path}': {source}")]
    ConfigWrite {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("failed to parse JSON file '{path}': {source}")]
    JsonParse {
        path: PathBuf,
        #[source]
        source: serde_json::Error,
    },

    #[error("client is not currently connected to the tunnel server")]
    NotConnected,

    #[error("client core has been shut down")]
    Shutdown,

    #[error("tunnel connection lost: {0}")]
    ConnectionLost(String),

    #[error("request timed out: {0}")]
    Timeout(String),

    #[error("server rejected request ({code}): {message}")]
    Remote { code: ErrorCode, message: String },

    #[error("transport error: {0}")]
    Transport(#[from] TransportError),

    #[error("protocol error: {0}")]
    Protocol(#[from] ProtocolCodecError),

    #[error("failed to export diagnostic archive: {0}")]
    ExportLogs(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl ClientError {
    /// Maps this error to the closest canonical PortGate [`ErrorCode`] for IPC and FFI envelopes.
    pub fn error_code(&self) -> ErrorCode {
        match self {
            Self::Validation(v) => v.error_code(),
            Self::InvalidArgument(_) | Self::BootstrapNotLoaded | Self::JsonParse { .. } => {
                ErrorCode::ValidationFailed
            }
            Self::NotConnected | Self::Shutdown | Self::ConnectionLost(_) => {
                ErrorCode::SessionNotActive
            }
            Self::Remote { code, .. } => *code,
            Self::ConfigRead { .. }
            | Self::ConfigWrite { .. }
            | Self::Timeout(_)
            | Self::Transport(_)
            | Self::Protocol(_)
            | Self::ExportLogs(_)
            | Self::Io(_) => ErrorCode::InternalError,
        }
    }
}
