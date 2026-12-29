//! Shared pure-Rust client core engine for PortGate.
//!
//! Directly reusable across Linux CLI (`portgate-client-cli`), C-ABI FFI (`portgate-client-ffi`),
//! and Windows native UI (`apps/windows`).

pub mod config;
pub mod engine;
pub mod error;
pub mod forwarder;
pub mod logging;
pub mod probe;

use std::time::{SystemTime, UNIX_EPOCH};

use portgate_protocol::{Arch, Platform};

pub use config::{
    default_bootstrap_hint_dir, default_config_dir, derive_local_rule_id,
    redacted_summary_from_dir, BootstrapLoadOutcome, ConfigStore, BOOTSTRAP_HINT_FILENAME,
    INSTANCE_ID_FILENAME, LOGS_SUBDIR, MAPPINGS_DRAFT_FILENAME, STORED_BOOTSTRAP_FILENAME,
};
pub use engine::{
    diff_mapping_rules, validate_mapping_list, ClientCore, ClientCoreOptions,
    ReconnectBackoffConfig, RenewOutcome, StateCallback, SyncMappingsOutcome,
    DEFAULT_CONTROL_REQUEST_TIMEOUT, DEFAULT_GRACEFUL_CLOSE_TIMEOUT, DEFAULT_HEARTBEAT_TIMEOUT,
    DEFAULT_PING_INTERVAL, RECONNECT_BACKOFF_SECS,
};
pub use error::ClientError;
pub use forwarder::{DataForwarder, HealthReportThrottle, DEFAULT_HEALTH_REPORT_THROTTLE};
pub use logging::{
    export_offline_logs_zip, LogCallback, LogSanitizer, RingLogBuffer,
    DEFAULT_LOG_BUFFER_CAPACITY, PERSISTED_LOG_FILENAME,
};
pub use probe::{
    probe_single_target, probe_targets_concurrent, validate_probe_target, DEFAULT_PROBE_TIMEOUT,
};

/// Current client semantic version compiled into `portgate-client-core`.
pub const CLIENT_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Returns the current runtime UTC timestamp in milliseconds.
pub fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Returns the canonical PortGate [`Platform`] for the current compile target.
pub const fn current_platform() -> Platform {
    #[cfg(target_os = "macos")]
    {
        Platform::Macos
    }
    #[cfg(target_os = "windows")]
    {
        Platform::Windows
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        Platform::Linux
    }
}

/// Returns the canonical PortGate [`Arch`] for the current compile target.
pub const fn current_arch() -> Arch {
    #[cfg(target_arch = "aarch64")]
    {
        Arch::Arm64
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        Arch::Amd64
    }
}
