//! Unified PortGate error codes, codec errors, and validation errors.
//!
//! Covers all 29 canonical error codes in `docs/api-and-protocol.md` §6 plus
//! the 5 refined HTTP API error codes in §3.6–§3.8.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::models::FieldErrorDetail;

/// Error returned when parsing a string into a protocol enum fails.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("invalid value '{value}' for enum {enum_name}")]
pub struct EnumParseError {
    pub enum_name: &'static str,
    pub value: String,
}

/// Global unified error code shared by the tunnel control plane, HTTP REST API,
/// Linux local IPC, and C-ABI bridge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ErrorCode {
    // --- Spec §6 canonical 29 error codes ---
    ValidationFailed,
    AuthUnauthorized,
    AuthInvalidCredentials,
    AuthAccountLocked,
    AuthAlreadyInitialized,
    AuthCsrfInvalid,
    IdentityNotFound,
    IdentityNameExists,
    IdentityDisabled,
    IdentityExpired,
    IdentitySecretRotated,
    QuotaMaxSessionsExceeded,
    QuotaMaxMappingsExceeded,
    QuotaProtocolNotAllowed,
    QuotaDurationExceeded,
    ApprovalNotFound,
    ApprovalAlreadyDecided,
    SessionNotFound,
    SessionNotActive,
    SessionExpired,
    MappingNotFound,
    PortPoolExhausted,
    CidrInvalid,
    ArtifactNotAvailable,
    GeoipInvalidDatabase,
    TokenInvalidOrExpired,
    ProtocolVersionUnsupported,
    RateLimited,
    InternalError,

    // --- Spec §3.6–§3.8 refined HTTP API error codes ---
    SessionAlreadyClosed,
    RuleAlreadyExists,
    AccessRuleNotFound,
    PayloadTooLarge,
    ArtifactInvalidPackage,
}

impl ErrorCode {
    /// Complete slice of all 34 unified error codes.
    pub const ALL: &'static [Self] = &[
        Self::ValidationFailed,
        Self::AuthUnauthorized,
        Self::AuthInvalidCredentials,
        Self::AuthAccountLocked,
        Self::AuthAlreadyInitialized,
        Self::AuthCsrfInvalid,
        Self::IdentityNotFound,
        Self::IdentityNameExists,
        Self::IdentityDisabled,
        Self::IdentityExpired,
        Self::IdentitySecretRotated,
        Self::QuotaMaxSessionsExceeded,
        Self::QuotaMaxMappingsExceeded,
        Self::QuotaProtocolNotAllowed,
        Self::QuotaDurationExceeded,
        Self::ApprovalNotFound,
        Self::ApprovalAlreadyDecided,
        Self::SessionNotFound,
        Self::SessionNotActive,
        Self::SessionExpired,
        Self::MappingNotFound,
        Self::PortPoolExhausted,
        Self::CidrInvalid,
        Self::ArtifactNotAvailable,
        Self::GeoipInvalidDatabase,
        Self::TokenInvalidOrExpired,
        Self::ProtocolVersionUnsupported,
        Self::RateLimited,
        Self::InternalError,
        Self::SessionAlreadyClosed,
        Self::RuleAlreadyExists,
        Self::AccessRuleNotFound,
        Self::PayloadTooLarge,
        Self::ArtifactInvalidPackage,
    ];

    /// Canonical `SCREAMING_SNAKE_CASE` wire code.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ValidationFailed => "VALIDATION_FAILED",
            Self::AuthUnauthorized => "AUTH_UNAUTHORIZED",
            Self::AuthInvalidCredentials => "AUTH_INVALID_CREDENTIALS",
            Self::AuthAccountLocked => "AUTH_ACCOUNT_LOCKED",
            Self::AuthAlreadyInitialized => "AUTH_ALREADY_INITIALIZED",
            Self::AuthCsrfInvalid => "AUTH_CSRF_INVALID",
            Self::IdentityNotFound => "IDENTITY_NOT_FOUND",
            Self::IdentityNameExists => "IDENTITY_NAME_EXISTS",
            Self::IdentityDisabled => "IDENTITY_DISABLED",
            Self::IdentityExpired => "IDENTITY_EXPIRED",
            Self::IdentitySecretRotated => "IDENTITY_SECRET_ROTATED",
            Self::QuotaMaxSessionsExceeded => "QUOTA_MAX_SESSIONS_EXCEEDED",
            Self::QuotaMaxMappingsExceeded => "QUOTA_MAX_MAPPINGS_EXCEEDED",
            Self::QuotaProtocolNotAllowed => "QUOTA_PROTOCOL_NOT_ALLOWED",
            Self::QuotaDurationExceeded => "QUOTA_DURATION_EXCEEDED",
            Self::ApprovalNotFound => "APPROVAL_NOT_FOUND",
            Self::ApprovalAlreadyDecided => "APPROVAL_ALREADY_DECIDED",
            Self::SessionNotFound => "SESSION_NOT_FOUND",
            Self::SessionNotActive => "SESSION_NOT_ACTIVE",
            Self::SessionExpired => "SESSION_EXPIRED",
            Self::MappingNotFound => "MAPPING_NOT_FOUND",
            Self::PortPoolExhausted => "PORT_POOL_EXHAUSTED",
            Self::CidrInvalid => "CIDR_INVALID",
            Self::ArtifactNotAvailable => "ARTIFACT_NOT_AVAILABLE",
            Self::GeoipInvalidDatabase => "GEOIP_INVALID_DATABASE",
            Self::TokenInvalidOrExpired => "TOKEN_INVALID_OR_EXPIRED",
            Self::ProtocolVersionUnsupported => "PROTOCOL_VERSION_UNSUPPORTED",
            Self::RateLimited => "RATE_LIMITED",
            Self::InternalError => "INTERNAL_ERROR",
            Self::SessionAlreadyClosed => "SESSION_ALREADY_CLOSED",
            Self::RuleAlreadyExists => "RULE_ALREADY_EXISTS",
            Self::AccessRuleNotFound => "ACCESS_RULE_NOT_FOUND",
            Self::PayloadTooLarge => "PAYLOAD_TOO_LARGE",
            Self::ArtifactInvalidPackage => "ARTIFACT_INVALID_PACKAGE",
        }
    }

    /// Semantic HTTP status code associated with this error code.
    pub const fn http_status(self) -> u16 {
        match self {
            Self::ValidationFailed
            | Self::CidrInvalid
            | Self::GeoipInvalidDatabase
            | Self::ProtocolVersionUnsupported
            | Self::ArtifactInvalidPackage => 400,

            Self::AuthUnauthorized
            | Self::AuthInvalidCredentials
            | Self::IdentitySecretRotated => 401,

            Self::AuthCsrfInvalid
            | Self::IdentityDisabled
            | Self::IdentityExpired
            | Self::QuotaProtocolNotAllowed => 403,

            Self::IdentityNotFound
            | Self::ApprovalNotFound
            | Self::SessionNotFound
            | Self::MappingNotFound
            | Self::ArtifactNotAvailable
            | Self::AccessRuleNotFound => 404,

            Self::AuthAlreadyInitialized
            | Self::IdentityNameExists
            | Self::ApprovalAlreadyDecided
            | Self::SessionNotActive
            | Self::SessionAlreadyClosed
            | Self::RuleAlreadyExists => 409,

            Self::SessionExpired | Self::TokenInvalidOrExpired => 410,

            Self::PayloadTooLarge => 413,

            Self::QuotaMaxMappingsExceeded | Self::QuotaDurationExceeded => 422,

            Self::AuthAccountLocked
            | Self::QuotaMaxSessionsExceeded
            | Self::RateLimited => 429,

            Self::InternalError => 500,

            Self::PortPoolExhausted => 503,
        }
    }

    /// Default human-readable Chinese message matching the specification guidance.
    pub const fn default_message(self) -> &'static str {
        match self {
            Self::ValidationFailed => "请求参数校验失败，请检查输入格式与范围",
            Self::AuthUnauthorized => "未登录或管理会话已过期，请重新登录",
            Self::AuthInvalidCredentials => "用户名/密码错误或标识凭证无效",
            Self::AuthAccountLocked => "连续登录失败次数过多，账户已临时锁定",
            Self::AuthAlreadyInitialized => "系统已完成管理员初始化，禁止重复创建",
            Self::AuthCsrfInvalid => "缺少或无效的防 CSRF 校验令牌",
            Self::IdentityNotFound => "指定标识不存在或已被删除",
            Self::IdentityNameExists => "标识名称已存在，请更换名称",
            Self::IdentityDisabled => "该标识已被管理员禁用，请联系管理员",
            Self::IdentityExpired => "该标识已超过总有效期",
            Self::IdentitySecretRotated => "该标识凭证已轮换，请重新下载最新交付包",
            Self::QuotaMaxSessionsExceeded => "该标识当前并行在线会话数已达上限",
            Self::QuotaMaxMappingsExceeded => "单会话 Socket 映射条数超出配额上限",
            Self::QuotaProtocolNotAllowed => "该标识策略不允许使用所选传输协议",
            Self::QuotaDurationExceeded => "申请或续期时长超出单次或累计最长上限",
            Self::ApprovalNotFound => "审批工单不存在",
            Self::ApprovalAlreadyDecided => "该审批工单已被处理或自动取消",
            Self::SessionNotFound => "指定会话不存在",
            Self::SessionNotActive => "会话当前非活跃状态，无法执行此操作",
            Self::SessionExpired => "会话已到达统一到期时间",
            Self::MappingNotFound => "指定 Socket 映射不存在",
            Self::PortPoolExhausted => "公网端口池已耗尽，暂无可用非冷却端口",
            Self::CidrInvalid => "来源白名单 CIDR 格式非法",
            Self::ArtifactNotAvailable => "尚未上传对应平台架构的预签名客户端制品",
            Self::GeoipInvalidDatabase => "离线 GeoIP 数据库文件损坏或不符合 MaxMindDB 格式",
            Self::TokenInvalidOrExpired => "一次性引导下载令牌无效或已过期",
            Self::ProtocolVersionUnsupported => "客户端隧道协议版本与服务端不兼容，请升级客户端",
            Self::RateLimited => "请求过于频繁，触发限流保护，请稍后重试",
            Self::InternalError => "服务端内部异常，请根据追踪号排查日志",
            Self::SessionAlreadyClosed => "会话已经关闭，无需重复断开",
            Self::RuleAlreadyExists => "相同作用域下已存在该 CIDR 白名单规则",
            Self::AccessRuleNotFound => "指定来源白名单规则不存在",
            Self::PayloadTooLarge => "上传载荷超过允许的最大体积限制",
            Self::ArtifactInvalidPackage => "上传的客户端制品包格式非法或校验失败",
        }
    }

    /// Returns `true` when a client receiving this handshake/control error must stop
    /// automatic reconnection rather than retrying in a loop.
    pub const fn stops_client_reconnect(self) -> bool {
        matches!(
            self,
            Self::AuthInvalidCredentials
                | Self::IdentityDisabled
                | Self::IdentityExpired
                | Self::IdentitySecretRotated
                | Self::ProtocolVersionUnsupported
                | Self::SessionExpired
        )
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ErrorCode {
    type Err = EnumParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        for &variant in Self::ALL {
            if variant.as_str() == s {
                return Ok(variant);
            }
        }
        Err(EnumParseError {
            enum_name: "ErrorCode",
            value: s.to_owned(),
        })
    }
}

/// Binary frame and CBOR codec error for control and data planes.
#[derive(Debug, Error)]
pub enum ProtocolCodecError {
    #[error("unsupported protocol version: {0}")]
    UnsupportedVersion(u8),

    #[error("unknown control message type: 0x{0:02x}")]
    UnknownMessageType(u8),

    #[error("control payload length {len} exceeds maximum {max} bytes")]
    PayloadTooLarge { len: usize, max: usize },

    #[error("truncated frame or unexpected end of stream")]
    TruncatedFrame,

    #[error("invalid data stream kind: 0x{0:02x}")]
    InvalidStreamKind(u8),

    #[error("invalid IP address family marker: 0x{0:02x}")]
    InvalidAddressFamily(u8),

    #[error("invalid TCP open ack status code: 0x{0:02x}")]
    InvalidTcpOpenAck(u8),

    #[error("UDP payload length {len} exceeds maximum {max} bytes")]
    UdpPayloadTooLarge { len: usize, max: usize },

    #[error("UDP datagram frame length mismatch: expected {expected} bytes, got {actual}")]
    InvalidUdpFrameLength { expected: usize, actual: usize },

    #[error("failed to encode CBOR payload: {0}")]
    CborEncode(String),

    #[error("failed to decode CBOR payload: {0}")]
    CborDecode(String),

    #[error("missing required field '{field}' (key {key}) in {message}")]
    MissingField {
        message: &'static str,
        field: &'static str,
        key: i64,
    },

    #[error("invalid field '{field}' in {message}: {detail}")]
    InvalidField {
        message: &'static str,
        field: &'static str,
        detail: String,
    },

    #[error("I/O error while reading or writing frame: {0}")]
    Io(#[from] std::io::Error),
}

/// Input and configuration validation error.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ValidationError {
    #[error("invalid field '{field}': {message}")]
    InvalidField { field: String, message: String },

    #[error("invalid CIDR '{value}': {reason}")]
    InvalidCidr { value: String, reason: String },

    #[error("multiple validation errors ({} fields)", .0.len())]
    Multiple(Vec<FieldErrorDetail>),
}

impl ValidationError {
    pub fn field(field: impl Into<String>, message: impl Into<String>) -> Self {
        Self::InvalidField {
            field: field.into(),
            message: message.into(),
        }
    }

    /// Maps this validation failure to the corresponding unified [`ErrorCode`].
    pub fn error_code(&self) -> ErrorCode {
        match self {
            Self::InvalidCidr { .. } => ErrorCode::CidrInvalid,
            Self::InvalidField { .. } | Self::Multiple(_) => ErrorCode::ValidationFailed,
        }
    }

    /// Converts the validation error into API-ready field error details.
    pub fn into_details(self) -> Vec<FieldErrorDetail> {
        match self {
            Self::InvalidField { field, message } => vec![FieldErrorDetail { field, message }],
            Self::InvalidCidr { value, reason } => vec![FieldErrorDetail {
                field: "cidr".to_owned(),
                message: format!("'{value}': {reason}"),
            }],
            Self::Multiple(details) => details,
        }
    }
}
