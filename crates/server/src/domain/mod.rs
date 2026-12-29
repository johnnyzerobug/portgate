//! Core domain engines: errors, cryptography, admin authentication, identity lifecycle,
//! race-free port pool, lock-free 3-tier CIDR whitelist, real-time event bus, active runtime
//! registry, tunnel orchestrator, and second-level expiration fuser.

pub mod auth;
pub mod crypto;
pub mod error;
pub mod events;
pub mod fuser;
pub mod identity;
pub mod orchestrator;
pub mod port_pool;
pub mod runtime;
pub mod whitelist;

#[cfg(test)]
mod tests;

pub use auth::{
    AdminLoginOutcome, AuthService, AuthStatusData, AuthenticatedAdmin,
    ACCOUNT_LOCKOUT_DURATION_MS, DEFAULT_ADMIN_SESSION_TTL_MS, MAX_FAILED_LOGIN_ATTEMPTS,
};
pub use crypto::{
    constant_time_str_eq, generate_random_token_hex, sha256_bytes, sha256_hex, MasterKey,
    SecretVerifyResult,
};
pub use error::{DomainError, DomainResult};
pub use events::{EventBus, ServerEvent, ServerEventKind, TrafficTickMapping, TrafficTickSession};
pub use fuser::{ExpirationFuser, FuserSweepReport};
pub use identity::{
    IdentityDetailView, IdentityRotateResult, IdentityService, IdentityToggleResult,
    IdentityUpsertInput,
};
pub use orchestrator::{
    ApprovalDecisionOutcome, SessionDetailView, StartupRecoveryReport, TunnelOrchestrator,
    SERVER_RESTART_GRACE_MS,
};
pub use port_pool::{
    expand_pool_ports, validate_port_pool_config, AllocatedPort, BoundSocket, PortAllocationGuard,
    PortPool, MAX_COOLDOWN_SEC, MIN_COOLDOWN_SEC,
};
pub use runtime::{
    HoldSocketListenerSpawner, ListenerActivation, ListenerSpawner, MappingRuntimeState,
    RuntimeRegistry, SessionRuntimeHandle,
};
pub use whitelist::{normalize_ip, CreateAccessRuleInput, WhitelistEngine, WhitelistSnapshot};
