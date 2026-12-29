//! Global enums and audit event codes shared across all PortGate components.
//!
//! All enums serialize using canonical lowercase `snake_case` strings (or dotted
//! event codes for [`AuditEventType`]) matching `docs/api-and-protocol.md` §1.1
//! and `docs/detailed-design.md` §4.5.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::error::EnumParseError;

macro_rules! impl_string_enum {
    (
        $(#[$meta:meta])*
        pub enum $name:ident {
            $(
                $(#[$vmeta:meta])*
                $variant:ident => $wire:literal,
            )+
        }
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
        pub enum $name {
            $(
                $(#[$vmeta])*
                #[serde(rename = $wire)]
                $variant,
            )+
        }

        impl $name {
            /// Every variant of this enum in canonical definition order.
            pub const ALL: &'static [Self] = &[
                $(Self::$variant,)+
            ];

            /// Canonical wire string representation.
            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $wire,)+
                }
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.as_str())
            }
        }

        impl FromStr for $name {
            type Err = EnumParseError;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                match s {
                    $($wire => Ok(Self::$variant),)+
                    other => Err(EnumParseError {
                        enum_name: stringify!($name),
                        value: other.to_owned(),
                    }),
                }
            }
        }
    };
}

// ============================================================================
// 14 Global Enums (Protocol & API Spec §1.1)
// ============================================================================

impl_string_enum! {
    /// 1. Approval mode configured per identity (`approval_mode`).
    pub enum ApprovalMode {
        Auto => "auto",
        Manual => "manual",
    }
}

impl_string_enum! {
    /// 2. Transport protocol of a single socket mapping (`protocol`).
    pub enum MappingProtocol {
        Tcp => "tcp",
        Udp => "udp",
    }
}

impl_string_enum! {
    /// 3. Protocols permitted by an identity policy (`allowed_protocols`).
    pub enum AllowedProtocols {
        Tcp => "tcp",
        Udp => "udp",
        Both => "both",
    }
}

impl AllowedProtocols {
    /// Returns whether this identity policy permits the given mapping protocol.
    pub const fn allows(self, protocol: MappingProtocol) -> bool {
        matches!(
            (self, protocol),
            (Self::Both, _)
                | (Self::Tcp, MappingProtocol::Tcp)
                | (Self::Udp, MappingProtocol::Udp)
        )
    }
}

impl_string_enum! {
    /// 4. Administrative status of an identity (`identity_status`).
    pub enum IdentityStatus {
        Enabled => "enabled",
        Disabled => "disabled",
    }
}

impl IdentityStatus {
    /// Returns `true` when the identity is enabled.
    pub const fn is_enabled(self) -> bool {
        matches!(self, Self::Enabled)
    }
}

impl_string_enum! {
    /// 5. Lifecycle status of a client session (`session_status`).
    pub enum SessionStatus {
        PendingApproval => "pending_approval",
        Active => "active",
        PendingRenewal => "pending_renewal",
        Reconnecting => "reconnecting",
        Expired => "expired",
        Rejected => "rejected",
        ForceClosed => "force_closed",
        Closed => "closed",
    }
}

impl SessionStatus {
    /// Returns `true` if the session has reached a terminal state and cannot be resumed.
    pub const fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Expired | Self::Rejected | Self::ForceClosed | Self::Closed
        )
    }

    /// Returns `true` if the session occupies the `(identity_id, instance_id)` active slot.
    pub const fn is_non_terminal(self) -> bool {
        !self.is_terminal()
    }

    /// Returns `true` if the session can currently forward traffic (active or awaiting renewal).
    pub const fn is_forwarding_eligible(self) -> bool {
        matches!(self, Self::Active | Self::PendingRenewal)
    }
}

impl_string_enum! {
    /// 6. Lifecycle status of a socket mapping (`mapping_status`).
    pub enum MappingStatus {
        PendingApproval => "pending_approval",
        Listening => "listening",
        PausedByAdmin => "paused_by_admin",
        Rejected => "rejected",
        Released => "released",
    }
}

impl MappingStatus {
    /// Returns `true` when this mapping occupies `(session_id, local_rule_id)` uniqueness.
    pub const fn is_active_rule(self) -> bool {
        !matches!(self, Self::Rejected | Self::Released)
    }

    /// Returns `true` when the mapping is actively listening on a public port.
    pub const fn is_listening(self) -> bool {
        matches!(self, Self::Listening)
    }
}

impl_string_enum! {
    /// 7. Reachability state of the private LAN target (`target_health`).
    #[derive(Default)]
    pub enum TargetHealth {
        #[default]
        Unknown => "unknown",
        Ok => "ok",
        Unreachable => "unreachable",
    }
}

impl_string_enum! {
    /// 8. Category of an approval ticket (`approval_type`).
    pub enum ApprovalType {
        NewSession => "new_session",
        MappingDelta => "mapping_delta",
        SessionRenew => "session_renew",
    }
}

impl_string_enum! {
    /// 9. Processing status of an approval ticket (`approval_status`).
    pub enum ApprovalStatus {
        Pending => "pending",
        Approved => "approved",
        Rejected => "rejected",
        Cancelled => "cancelled",
    }
}

impl ApprovalStatus {
    /// Returns `true` once the approval request is no longer pending.
    pub const fn is_decided(self) -> bool {
        !matches!(self, Self::Pending)
    }
}

impl_string_enum! {
    /// 10. Status of a public port pool lease (`lease_status`).
    pub enum LeaseStatus {
        Allocated => "allocated",
        Cooling => "cooling",
    }
}

impl_string_enum! {
    /// 11. Scope level of a source IP CIDR access rule (`scope_type`).
    pub enum ScopeType {
        Global => "global",
        Session => "session",
        Mapping => "mapping",
    }
}

impl_string_enum! {
    /// 12. Geolocation resolution source (`geo_source`).
    #[derive(Default)]
    pub enum GeoSource {
        Geoip => "geoip",
        Lan => "lan",
        #[default]
        Unknown => "unknown",
    }
}

impl_string_enum! {
    /// 13. Session termination reason code (`terminate_reason`).
    pub enum TerminateReason {
        Expired => "expired",
        AdminForceClose => "admin_force_close",
        IdentityDisabled => "identity_disabled",
        SecretRotated => "secret_rotated",
        ServerShutdown => "server_shutdown",
        ClientClosed => "client_closed",
    }
}

impl TerminateReason {
    /// Only `server_shutdown` allows automatic client reconnection.
    pub const fn allows_reconnect(self) -> bool {
        matches!(self, Self::ServerShutdown)
    }
}

impl_string_enum! {
    /// 14a. Client operating system platform (`platform`).
    pub enum Platform {
        Linux => "linux",
        Macos => "macos",
        Windows => "windows",
    }
}

impl_string_enum! {
    /// 14b. Client CPU architecture or universal package target (`arch`).
    pub enum Arch {
        Amd64 => "amd64",
        Arm64 => "arm64",
        Universal => "universal",
    }
}

impl Arch {
    /// `universal` is only valid for macOS delivery artifacts.
    pub const fn is_valid_for_platform(self, platform: Platform) -> bool {
        match self {
            Self::Universal => matches!(platform, Platform::Macos),
            Self::Amd64 | Self::Arm64 => true,
        }
    }

    /// Runtime handshakes report a concrete CPU architecture (`amd64` or `arm64`).
    pub const fn is_runtime_arch(self) -> bool {
        matches!(self, Self::Amd64 | Self::Arm64)
    }
}

// ============================================================================
// Auxiliary Control, Runtime & Audit Enums
// ============================================================================

impl_string_enum! {
    /// Result code of `SyncMappingsResp` (`0x04`).
    pub enum SyncMappingsResult {
        Applied => "applied",
        PendingApproval => "pending_approval",
        Rejected => "rejected",
    }
}

impl_string_enum! {
    /// Result code of `RenewSessionResp` (`0x06`).
    pub enum RenewSessionResult {
        Approved => "approved",
        PendingApproval => "pending_approval",
        Rejected => "rejected",
    }
}

impl_string_enum! {
    /// Client connection lifecycle phase reported in `ClientStateSnapshot`.
    #[derive(Default)]
    pub enum ConnectionPhase {
        #[default]
        Disconnected => "disconnected",
        Connecting => "connecting",
        Connected => "connected",
        Reconnecting => "reconnecting",
        Terminated => "terminated",
    }
}

impl_string_enum! {
    /// Active tunnel transport reported in `ClientStateSnapshot`.
    #[derive(Default)]
    pub enum TransportKind {
        Quic => "quic",
        Tls => "tls",
        #[default]
        None => "none",
    }
}

impl_string_enum! {
    /// Client diagnostic log severity reported via `LogEvent`.
    pub enum LogLevel {
        Info => "info",
        Warn => "warn",
        Error => "error",
    }
}

impl_string_enum! {
    /// Actor category recorded in `audit_logs`.
    pub enum ActorType {
        Admin => "admin",
        Identity => "identity",
        System => "system",
    }
}

impl_string_enum! {
    /// Status of the optional uploaded MaxMindDB City database.
    pub enum GeoipCityStatus {
        EmbeddedOnly => "embedded_only",
        Active => "active",
        Failed => "failed",
    }
}

impl_string_enum! {
    /// Mode used by `POST /api/v1/sessions/:id/adjust-ttl`.
    pub enum AdjustTtlMode {
        ExtendSec => "extend_sec",
        SetExpiresAtMs => "set_expires_at_ms",
    }
}

impl_string_enum! {
    /// All 16 canonical audit log event codes (`docs/detailed-design.md` §4.5).
    pub enum AuditEventType {
        AdminLoginSuccess => "admin.login_success",
        AdminLoginFailed => "admin.login_failed",
        AdminPasswordChanged => "admin.password_changed",
        IdentityCreated => "identity.created",
        IdentityUpdated => "identity.updated",
        IdentityDisabled => "identity.disabled",
        IdentitySecretRotated => "identity.secret_rotated",
        IdentityPackageDownloaded => "identity.package_downloaded",
        SessionConnected => "session.connected",
        SessionResumed => "session.resumed",
        SessionExpired => "session.expired",
        SessionForceClosed => "session.force_closed",
        SessionClosed => "session.closed",
        ApprovalApproved => "approval.approved",
        ApprovalRejected => "approval.rejected",
        MappingChanged => "mapping.changed",
    }
}
