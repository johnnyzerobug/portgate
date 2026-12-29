//! Unified domain error type mapping directly to [`portgate_protocol::ErrorCode`].

use std::fmt;

use portgate_protocol::{ApiErrorBody, ErrorCode, FieldErrorDetail, ValidationError};

/// Domain-level error carrying a canonical [`ErrorCode`], human-readable Chinese message,
/// and optional field-level validation details.
#[derive(Debug, Clone)]
pub struct DomainError {
    pub code: ErrorCode,
    pub message: String,
    pub details: Option<Vec<FieldErrorDetail>>,
}

impl DomainError {
    /// Creates an error with the canonical default Chinese message for `code`.
    pub fn from_code(code: ErrorCode) -> Self {
        Self {
            code,
            message: code.default_message().to_owned(),
            details: None,
        }
    }

    /// Creates an error with an explicit human-readable message.
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            details: None,
        }
    }

    /// Attaches structured field-level validation details.
    pub fn with_details(mut self, details: Vec<FieldErrorDetail>) -> Self {
        if !details.is_empty() {
            self.details = Some(details);
        }
        self
    }

    /// Convenience constructor for single-field validation failure.
    pub fn validation(field: impl Into<String>, message: impl Into<String>) -> Self {
        let msg = message.into();
        Self {
            code: ErrorCode::ValidationFailed,
            message: msg.clone(),
            details: Some(vec![FieldErrorDetail {
                field: field.into(),
                message: msg,
            }]),
        }
    }

    /// Convenience constructor for internal server errors.
    pub fn internal(message: impl Into<String>) -> Self {
        Self {
            code: ErrorCode::InternalError,
            message: message.into(),
            details: None,
        }
    }

    /// Returns the semantic HTTP status code for this error.
    pub const fn http_status(&self) -> u16 {
        self.code.http_status()
    }

    /// Converts this domain error into a REST [`ApiErrorBody`].
    pub fn to_api_error(&self, trace_id: impl Into<String>) -> ApiErrorBody {
        let mut body = ApiErrorBody::new(self.code, self.message.clone(), trace_id);
        if let Some(ref details) = self.details {
            body = body.with_details(details.clone());
        }
        body
    }
}

impl fmt::Display for DomainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for DomainError {}

impl From<ValidationError> for DomainError {
    fn from(err: ValidationError) -> Self {
        let code = err.error_code();
        let message = err.to_string();
        let details = err.into_details();
        Self {
            code,
            message,
            details: if details.is_empty() {
                None
            } else {
                Some(details)
            },
        }
    }
}

impl From<rusqlite::Error> for DomainError {
    fn from(err: rusqlite::Error) -> Self {
        tracing::error!(error = %err, "database operation failed");
        Self::new(ErrorCode::InternalError, format!("数据库操作失败: {err}"))
    }
}

impl From<crate::db::MigrationError> for DomainError {
    fn from(err: crate::db::MigrationError) -> Self {
        tracing::error!(error = %err, "database migration failed");
        Self::new(ErrorCode::InternalError, format!("数据库迁移失败: {err}"))
    }
}

impl From<serde_json::Error> for DomainError {
    fn from(err: serde_json::Error) -> Self {
        tracing::error!(error = %err, "JSON serialization error");
        Self::new(ErrorCode::InternalError, format!("JSON 序列化失败: {err}"))
    }
}

/// Alias for domain results.
pub type DomainResult<T> = Result<T, DomainError>;
