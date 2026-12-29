//! Strict input and configuration validation helpers (`docs/api-and-protocol.md` §1.2 & §5.1).

use std::net::IpAddr;

use ipnet::IpNet;

use crate::error::ValidationError;
use crate::models::{
    BootstrapConfig, FieldErrorDetail, MappingRuleInput, BOOTSTRAP_SCHEMA_VERSION,
};

pub const IDENTITY_NAME_MIN_LEN: usize = 1;
pub const IDENTITY_NAME_MAX_LEN: usize = 64;
pub const GROUP_TAG_MAX_LEN: usize = 32;
pub const REMARK_MAX_LEN: usize = 255;
pub const SESSION_REMARK_MAX_LEN: usize = 128;
pub const DECISION_NOTE_MAX_LEN: usize = 255;
pub const LOCAL_RULE_ID_MIN_LEN: usize = 1;
pub const LOCAL_RULE_ID_MAX_LEN: usize = 64;
pub const ADMIN_USERNAME_MIN_LEN: usize = 3;
pub const ADMIN_USERNAME_MAX_LEN: usize = 32;
pub const ADMIN_PASSWORD_MIN_LEN: usize = 10;
pub const PORT_MIN: u16 = 1;
pub const PORT_MAX: u16 = 65535;
pub const SHA256_HEX_LEN: usize = 64;

/// Strictly validates a target IP literal (IPv4 or IPv6 only).
///
/// Rejects domain names (`localhost`, `db.internal`), surrounding whitespace,
/// brackets, port suffixes, and IPv6 scope zone IDs to eliminate DNS hijacking
/// and SSRF ambiguity.
pub fn validate_target_ip(ip: &str) -> Result<IpAddr, ValidationError> {
    if ip.is_empty() || ip != ip.trim() {
        return Err(ValidationError::field(
            "target_ip",
            "target_ip must be a valid IPv4 or IPv6 literal without surrounding whitespace",
        ));
    }
    ip.parse::<IpAddr>().map_err(|_| {
        ValidationError::field(
            "target_ip",
            format!("'{ip}' is not a valid IPv4 or IPv6 literal (hostnames are forbidden)"),
        )
    })
}

/// Validates a TCP/UDP port number (`1..=65535`).
pub fn validate_port(port: u16) -> Result<u16, ValidationError> {
    if port < PORT_MIN {
        return Err(ValidationError::field(
            "port",
            format!("port must be between {PORT_MIN} and {PORT_MAX}"),
        ));
    }
    Ok(port)
}

/// Parses and normalizes an IPv4/IPv6 CIDR string (e.g., `192.168.1.5/24` -> `192.168.1.0/24`).
pub fn validate_cidr(cidr: &str) -> Result<IpNet, ValidationError> {
    if cidr.is_empty() || cidr != cidr.trim() {
        return Err(ValidationError::InvalidCidr {
            value: cidr.to_owned(),
            reason: "CIDR must not be empty or contain surrounding whitespace".to_owned(),
        });
    }
    let net = cidr.parse::<IpNet>().map_err(|e| ValidationError::InvalidCidr {
        value: cidr.to_owned(),
        reason: e.to_string(),
    })?;
    Ok(net.trunc())
}

/// Validates and returns the canonical normalized CIDR string.
pub fn normalize_cidr(cidr: &str) -> Result<String, ValidationError> {
    Ok(validate_cidr(cidr)?.to_string())
}

/// Validates an identity name (`1..=64` chars, non-blank, no control chars).
pub fn validate_identity_name(name: &str) -> Result<(), ValidationError> {
    validate_bounded_text(
        "name",
        name,
        IDENTITY_NAME_MIN_LEN,
        IDENTITY_NAME_MAX_LEN,
        true,
    )
}

/// Validates an optional group tag (`0..=32` chars, no control chars).
pub fn validate_group_tag(tag: &str) -> Result<(), ValidationError> {
    validate_bounded_text("group_tag", tag, 0, GROUP_TAG_MAX_LEN, false)
}

/// Validates a remark string (`0..=255` chars, no control chars).
pub fn validate_remark(remark: &str) -> Result<(), ValidationError> {
    validate_bounded_text("remark", remark, 0, REMARK_MAX_LEN, false)
}

/// Validates a session remark string (`0..=128` chars per `HelloReq` §2.3.1).
pub fn validate_session_remark(remark: &str) -> Result<(), ValidationError> {
    validate_bounded_text("session_remark", remark, 0, SESSION_REMARK_MAX_LEN, false)
}

/// Validates an approval decision note (`0..=255` chars).
pub fn validate_decision_note(note: &str) -> Result<(), ValidationError> {
    validate_bounded_text("decision_note", note, 0, DECISION_NOTE_MAX_LEN, false)
}

/// Validates a client local rule identifier (`1..=64` chars, non-blank, no whitespace/control chars).
pub fn validate_local_rule_id(rule_id: &str) -> Result<(), ValidationError> {
    let char_len = rule_id.chars().count();
    if !(LOCAL_RULE_ID_MIN_LEN..=LOCAL_RULE_ID_MAX_LEN).contains(&char_len) {
        return Err(ValidationError::field(
            "local_rule_id",
            format!(
                "local_rule_id length must be between {LOCAL_RULE_ID_MIN_LEN} and {LOCAL_RULE_ID_MAX_LEN} characters"
            ),
        ));
    }
    if rule_id
        .chars()
        .any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(ValidationError::field(
            "local_rule_id",
            "local_rule_id must not contain whitespace or control characters",
        ));
    }
    Ok(())
}

/// Validates an administrator username (`3..=32` chars).
pub fn validate_admin_username(username: &str) -> Result<(), ValidationError> {
    let len = username.chars().count();
    if !(ADMIN_USERNAME_MIN_LEN..=ADMIN_USERNAME_MAX_LEN).contains(&len) {
        return Err(ValidationError::field(
            "username",
            format!(
                "username length must be between {ADMIN_USERNAME_MIN_LEN} and {ADMIN_USERNAME_MAX_LEN} characters"
            ),
        ));
    }
    if username != username.trim()
        || !username
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        return Err(ValidationError::field(
            "username",
            "username may only contain ASCII letters, digits, '_', '-', and '.'",
        ));
    }
    Ok(())
}

/// Validates an administrator password (at least 10 characters).
pub fn validate_admin_password(password: &str) -> Result<(), ValidationError> {
    if password.chars().count() < ADMIN_PASSWORD_MIN_LEN {
        return Err(ValidationError::field(
            "password",
            format!("password must be at least {ADMIN_PASSWORD_MIN_LEN} characters"),
        ));
    }
    Ok(())
}

/// Validates a 64-character hex SHA-256 fingerprint and returns it normalized to lowercase.
pub fn validate_sha256_hex(fingerprint: &str) -> Result<String, ValidationError> {
    if fingerprint.len() != SHA256_HEX_LEN {
        return Err(ValidationError::field(
            "server_cert_sha256",
            format!("SHA-256 fingerprint must be exactly {SHA256_HEX_LEN} hex characters"),
        ));
    }
    let decoded = hex::decode(fingerprint).map_err(|_| {
        ValidationError::field(
            "server_cert_sha256",
            "SHA-256 fingerprint must contain only valid hexadecimal characters",
        )
    })?;
    if decoded.len() != 32 {
        return Err(ValidationError::field(
            "server_cert_sha256",
            "SHA-256 fingerprint must decode to 32 bytes",
        ));
    }
    Ok(hex::encode(decoded))
}

/// Validates a [`MappingRuleInput`] item submitted by a client.
pub fn validate_mapping_rule_input(rule: &MappingRuleInput) -> Result<(), ValidationError> {
    let mut errors = Vec::new();

    if let Err(err) = validate_local_rule_id(&rule.local_rule_id) {
        errors.extend(err.into_details());
    }
    if let Err(err) = validate_target_ip(&rule.target_ip) {
        errors.extend(err.into_details());
    }
    if let Err(err) = validate_port(rule.target_port) {
        errors.push(FieldErrorDetail {
            field: "target_port".to_owned(),
            message: err.to_string(),
        });
    }
    if let Some(ref remark) = rule.remark {
        if let Err(err) = validate_remark(remark) {
            errors.extend(err.into_details());
        }
    }

    finish_validation(errors)
}

/// Validates a [`BootstrapConfig`] loaded from `portgate-bootstrap.json`.
pub fn validate_bootstrap_config(cfg: &BootstrapConfig) -> Result<(), ValidationError> {
    let mut errors = Vec::new();

    if cfg.schema_version != BOOTSTRAP_SCHEMA_VERSION {
        errors.push(FieldErrorDetail {
            field: "schema_version".to_owned(),
            message: format!(
                "unsupported schema_version {}, expected {BOOTSTRAP_SCHEMA_VERSION}",
                cfg.schema_version
            ),
        });
    }

    if cfg.server_host.trim().is_empty()
        || cfg.server_host != cfg.server_host.trim()
        || cfg.server_host.contains("://")
        || cfg.server_host.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        errors.push(FieldErrorDetail {
            field: "server_host".to_owned(),
            message: "server_host must be a non-empty hostname or IP literal without scheme or whitespace".to_owned(),
        });
    }

    if let Err(err) = validate_port(cfg.server_port) {
        errors.push(FieldErrorDetail {
            field: "server_port".to_owned(),
            message: err.to_string(),
        });
    }

    if let Some(ref fp) = cfg.server_cert_sha256 {
        if !fp.is_empty() {
            if let Err(err) = validate_sha256_hex(fp) {
                errors.extend(err.into_details());
            }
        }
    }

    if cfg.identity_id.trim().is_empty()
        || cfg.identity_id != cfg.identity_id.trim()
        || cfg.identity_id.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        errors.push(FieldErrorDetail {
            field: "identity_id".to_owned(),
            message: "identity_id must be a non-empty identifier without whitespace".to_owned(),
        });
    }

    if let Err(err) = validate_identity_name(&cfg.identity_name) {
        for mut detail in err.into_details() {
            detail.field = "identity_name".to_owned();
            errors.push(detail);
        }
    }

    if cfg.identity_secret.trim().is_empty()
        || cfg.identity_secret != cfg.identity_secret.trim()
        || cfg.identity_secret.chars().any(|c| c.is_control())
    {
        errors.push(FieldErrorDetail {
            field: "identity_secret".to_owned(),
            message: "identity_secret must be a non-empty secret string".to_owned(),
        });
    }

    finish_validation(errors)
}

fn validate_bounded_text(
    field: &'static str,
    value: &str,
    min_len: usize,
    max_len: usize,
    require_non_blank: bool,
) -> Result<(), ValidationError> {
    if require_non_blank && value.trim().is_empty() {
        return Err(ValidationError::field(
            field,
            format!("{field} must not be empty or whitespace-only"),
        ));
    }
    let char_len = value.chars().count();
    if !(min_len..=max_len).contains(&char_len) {
        return Err(ValidationError::field(
            field,
            format!("{field} length must be between {min_len} and {max_len} characters"),
        ));
    }
    if value.chars().any(|c| c.is_control()) {
        return Err(ValidationError::field(
            field,
            format!("{field} must not contain control characters"),
        ));
    }
    Ok(())
}

fn finish_validation(errors: Vec<FieldErrorDetail>) -> Result<(), ValidationError> {
    match errors.len() {
        0 => Ok(()),
        1 => {
            let detail = errors.into_iter().next().expect("checked len == 1");
            Err(ValidationError::InvalidField {
                field: detail.field,
                message: detail.message,
            })
        }
        _ => Err(ValidationError::Multiple(errors)),
    }
}
