//! Shared PortGate protocol, contract models, error codes, and binary codecs.
//!
//! This crate is the single source of truth across server, transport, client-core,
//! client-cli, client-ffi, and native desktop wrappers, strictly aligned with
//! `docs/api-and-protocol.md` and `docs/detailed-design.md`.

pub mod control;
pub mod data;
pub mod enums;
pub mod error;
pub mod models;
pub mod validation;

pub use control::{
    read_control_frame, read_control_frame_opt, write_control_frame, ControlFrame, ControlMessage,
    ControlMessageType, FrameHeader, GracefulCloseAck, GracefulCloseReq, HelloReq, HelloResp,
    Ping, Pong, ProtocolError, RenewSessionReq, RenewSessionResp, SessionTerminatePush,
    SyncMappingsReq, SyncMappingsResp, TargetHealthReport, ALPN_TUNNEL, FRAME_HEADER_LEN,
    MAX_CONTROL_PAYLOAD_LEN, PROTOCOL_VERSION,
};
pub use data::{
    TcpOpenAck, TcpOpenHeader, UdpDatagramFrame, ADDR_FAMILY_IPV4, ADDR_FAMILY_IPV6,
    DATA_STREAM_VERSION, MAX_UDP_PAYLOAD_LEN, TCP_OPEN_HEADER_IPV4_LEN, TCP_OPEN_HEADER_IPV6_LEN,
    TCP_STREAM_KIND, UDP_FRAME_HEADER_LEN, UDP_STREAM_KIND,
};
pub use enums::{
    ActorType, AdjustTtlMode, AllowedProtocols, ApprovalMode, ApprovalStatus, ApprovalType, Arch,
    AuditEventType, ConnectionPhase, GeoSource, GeoipCityStatus, IdentityStatus, LeaseStatus,
    LogLevel, MappingProtocol, MappingStatus, Platform, RenewSessionResult, ScopeType,
    SessionStatus, SyncMappingsResult, TargetHealth, TerminateReason, TransportKind,
};
pub use error::{EnumParseError, ErrorCode, ProtocolCodecError, ValidationError};
pub use models::{
    ApiErrorBody, ApiResponse, BootstrapConfig, ClientConnectionSnapshot, ClientIdentitySnapshot,
    ClientMappingSnapshot, ClientSessionSnapshot, ClientStateSnapshot, FfiResponse,
    FieldErrorDetail, IdentityQuota, IpcEmptyParams, IpcExportLogsData, IpcExportLogsParams,
    IpcProbeData, IpcProbeParams, IpcProbeResult, IpcProbeTarget, IpcReloadData, IpcReloadParams,
    IpcRenewData, IpcRenewParams, IpcRequest, IpcResponse, LogEvent, MappingRuleInput,
    MappingSnapshot, Paginated, PaginationQuery, PendingApprovalSummary, StateSnapshot,
    BOOTSTRAP_SCHEMA_VERSION, DEFAULT_SERVER_PORT, EXPIRING_SOON_THRESHOLD_SEC,
};
pub use validation::{
    normalize_cidr, validate_admin_password, validate_admin_username, validate_bootstrap_config,
    validate_cidr, validate_decision_note, validate_group_tag, validate_identity_name,
    validate_local_rule_id, validate_mapping_rule_input, validate_port, validate_remark,
    validate_session_remark, validate_sha256_hex, validate_target_ip,
};
