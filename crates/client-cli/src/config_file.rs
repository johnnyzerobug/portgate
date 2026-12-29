//! Declarative Linux `config.toml` parser, human-readable duration parser,
//! and strict IPv4/IPv6 target address validation (`docs/api-and-protocol.md` §5.1.2).

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use portgate_client_core::derive_local_rule_id;
use portgate_protocol::{
    validate_local_rule_id, validate_port, validate_remark, validate_session_remark,
    validate_target_ip, IpcProbeTarget, MappingProtocol, MappingRuleInput,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Default session duration when `[session].default_duration` is omitted (`4h`).
pub const DEFAULT_SESSION_DURATION_STR: &str = "4h";
pub const DEFAULT_SESSION_DURATION_SEC: u64 = 4 * 3600;

/// Default filename of the declarative Linux client configuration inside `config_dir`.
pub const CONFIG_TOML_FILENAME: &str = "config.toml";

/// Errors returned while reading, parsing, or validating `config.toml`.
#[derive(Debug, Error)]
pub enum ConfigFileError {
    #[error("failed to read config file '{path}': {source}")]
    Read {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("failed to parse TOML config '{path}': {source}")]
    Parse {
        path: PathBuf,
        #[source]
        source: toml::de::Error,
    },

    #[error("invalid duration '{input}': {reason}")]
    InvalidDuration { input: String, reason: String },

    #[error("invalid target '{target}': {reason}")]
    InvalidTarget { target: String, reason: String },

    #[error("invalid config field '{field}': {reason}")]
    InvalidField { field: String, reason: String },
}

/// `[session]` section of `config.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionSection {
    #[serde(default)]
    pub remark: Option<String>,
    #[serde(default)]
    pub default_duration: Option<String>,
}

/// Single `[[mappings]]` entry of `config.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MappingEntry {
    #[serde(default)]
    pub id: Option<String>,
    pub protocol: String,
    pub target: String,
    #[serde(default)]
    pub remark: Option<String>,
}

/// Raw deserialized representation of `config.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CliConfigFile {
    #[serde(default)]
    pub session: SessionSection,
    #[serde(default)]
    pub mappings: Vec<MappingEntry>,
}

/// Validated and resolved Linux CLI runtime configuration ready for `ClientCore`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedCliConfig {
    pub session_remark: Option<String>,
    pub default_duration_sec: u64,
    pub mappings: Vec<MappingRuleInput>,
}

impl ResolvedCliConfig {
    /// Converts all configured mappings into [`IpcProbeTarget`] entries for local probing.
    pub fn to_probe_targets(&self) -> Vec<IpcProbeTarget> {
        self.mappings
            .iter()
            .map(|m| IpcProbeTarget {
                local_rule_id: m.local_rule_id.clone(),
                protocol: m.protocol,
                target_ip: m.target_ip.clone(),
                target_port: m.target_port,
            })
            .collect()
    }
}

impl Default for ResolvedCliConfig {
    fn default() -> Self {
        Self {
            session_remark: None,
            default_duration_sec: DEFAULT_SESSION_DURATION_SEC,
            mappings: Vec::new(),
        }
    }
}

impl CliConfigFile {
    /// Reads and parses `config.toml` from disk.
    pub fn load(path: impl AsRef<Path>) -> Result<ResolvedCliConfig, ConfigFileError> {
        let path = path.as_ref();
        let raw = fs::read_to_string(path).map_err(|source| ConfigFileError::Read {
            path: path.to_path_buf(),
            source,
        })?;
        Self::parse_str_with_path(&raw, path)
    }

    /// Parses and validates a `config.toml` string directly (handy for unit tests).
    pub fn parse_str(toml_str: &str) -> Result<ResolvedCliConfig, ConfigFileError> {
        Self::parse_str_with_path(toml_str, Path::new("<inline>"))
    }

    fn parse_str_with_path(
        toml_str: &str,
        path: &Path,
    ) -> Result<ResolvedCliConfig, ConfigFileError> {
        let parsed: CliConfigFile =
            toml::from_str(toml_str).map_err(|source| ConfigFileError::Parse {
                path: path.to_path_buf(),
                source,
            })?;
        parsed.resolve()
    }

    /// Validates every field and resolves stable `local_rule_id`s, durations, and target IP/ports.
    pub fn resolve(self) -> Result<ResolvedCliConfig, ConfigFileError> {
        let session_remark = self
            .session
            .remark
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        if let Some(ref remark) = session_remark {
            validate_session_remark(remark).map_err(|e| ConfigFileError::InvalidField {
                field: "session.remark".to_owned(),
                reason: e.to_string(),
            })?;
        }

        let default_duration_sec = match self.session.default_duration {
            Some(ref raw) if !raw.trim().is_empty() => parse_human_duration(raw)?,
            _ => DEFAULT_SESSION_DURATION_SEC,
        };

        let mut seen_ids = HashSet::with_capacity(self.mappings.len());
        let mut mappings = Vec::with_capacity(self.mappings.len());

        for (idx, entry) in self.mappings.into_iter().enumerate() {
            let protocol: MappingProtocol = entry
                .protocol
                .trim()
                .to_ascii_lowercase()
                .parse()
                .map_err(|_| ConfigFileError::InvalidField {
                    field: format!("mappings[{idx}].protocol"),
                    reason: format!(
                        "unsupported protocol '{}' (expected 'tcp' or 'udp')",
                        entry.protocol
                    ),
                })?;

            let (target_ip, target_port) = parse_target_addr(&entry.target)?;

            let local_rule_id = match entry.id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                Some(explicit) => {
                    validate_local_rule_id(explicit).map_err(|e| {
                        ConfigFileError::InvalidField {
                            field: format!("mappings[{idx}].id"),
                            reason: e.to_string(),
                        }
                    })?;
                    explicit.to_owned()
                }
                None => derive_local_rule_id(protocol, &target_ip, target_port),
            };

            if !seen_ids.insert(local_rule_id.clone()) {
                return Err(ConfigFileError::InvalidField {
                    field: format!("mappings[{idx}].id"),
                    reason: format!("duplicate mapping rule id '{local_rule_id}'"),
                });
            }

            let remark = entry
                .remark
                .map(|r| r.trim().to_owned())
                .filter(|r| !r.is_empty());
            if let Some(ref r) = remark {
                validate_remark(r).map_err(|e| ConfigFileError::InvalidField {
                    field: format!("mappings[{idx}].remark"),
                    reason: e.to_string(),
                })?;
            }

            mappings.push(MappingRuleInput {
                local_rule_id,
                protocol,
                target_ip,
                target_port,
                remark,
            });
        }

        Ok(ResolvedCliConfig {
            session_remark,
            default_duration_sec,
            mappings,
        })
    }
}

/// Returns the default `config.toml` path inside `config_dir`.
pub fn default_config_file_path(config_dir: &Path) -> PathBuf {
    config_dir.join(CONFIG_TOML_FILENAME)
}

/// Parses a human-readable duration string into positive seconds.
///
/// Supports single and compound units: `s`, `m`, `h`, `d` (case-insensitive),
/// e.g. `30s`, `15m`, `2h`, `1d`, `1h30m`, `1d2h30m15s`.
pub fn parse_human_duration(input: &str) -> Result<u64, ConfigFileError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(ConfigFileError::InvalidDuration {
            input: input.to_owned(),
            reason: "duration must not be empty".to_owned(),
        });
    }

    let bytes = trimmed.as_bytes();
    let mut idx = 0usize;
    let mut total_sec: u64 = 0;
    let mut seen_units = [false; 4]; // d, h, m, s

    while idx < bytes.len() {
        let num_start = idx;
        while idx < bytes.len() && bytes[idx].is_ascii_digit() {
            idx += 1;
        }
        if idx == num_start {
            return Err(ConfigFileError::InvalidDuration {
                input: input.to_owned(),
                reason: format!(
                    "expected numeric value at '{}'",
                    &trimmed[num_start..]
                ),
            });
        }
        let value: u64 = trimmed[num_start..idx].parse().map_err(|_| {
            ConfigFileError::InvalidDuration {
                input: input.to_owned(),
                reason: "numeric value overflow".to_owned(),
            }
        })?;

        if idx >= bytes.len() {
            return Err(ConfigFileError::InvalidDuration {
                input: input.to_owned(),
                reason: "missing unit suffix (expected 's', 'm', 'h', or 'd')".to_owned(),
            });
        }

        let unit = (bytes[idx] as char).to_ascii_lowercase();
        idx += 1;
        let (unit_idx, multiplier) = match unit {
            'd' => (0usize, 86_400u64),
            'h' => (1usize, 3_600u64),
            'm' => (2usize, 60u64),
            's' => (3usize, 1u64),
            other => {
                return Err(ConfigFileError::InvalidDuration {
                    input: input.to_owned(),
                    reason: format!(
                        "unsupported unit '{other}' (expected 's', 'm', 'h', or 'd')"
                    ),
                });
            }
        };

        if seen_units[unit_idx] {
            return Err(ConfigFileError::InvalidDuration {
                input: input.to_owned(),
                reason: format!("duplicate unit '{unit}'"),
            });
        }
        seen_units[unit_idx] = true;

        let part = value
            .checked_mul(multiplier)
            .ok_or_else(|| ConfigFileError::InvalidDuration {
                input: input.to_owned(),
                reason: "duration overflow".to_owned(),
            })?;
        total_sec = total_sec
            .checked_add(part)
            .ok_or_else(|| ConfigFileError::InvalidDuration {
                input: input.to_owned(),
                reason: "duration overflow".to_owned(),
            })?;
    }

    if total_sec == 0 {
        return Err(ConfigFileError::InvalidDuration {
            input: input.to_owned(),
            reason: "duration must be greater than zero".to_owned(),
        });
    }

    Ok(total_sec)
}

/// Formats seconds into a compact human-readable countdown string (e.g. `1d 02h 30m 05s` or `12m 05s`).
pub fn format_duration_human(total_sec: u64) -> String {
    let days = total_sec / 86_400;
    let hours = (total_sec % 86_400) / 3_600;
    let mins = (total_sec % 3_600) / 60;
    let secs = total_sec % 60;

    if days > 0 {
        format!("{days}d {hours:02}h {mins:02}m {secs:02}s")
    } else if hours > 0 {
        format!("{hours:02}h {mins:02}m {secs:02}s")
    } else if mins > 0 {
        format!("{mins:02}m {secs:02}s")
    } else {
        format!("{secs}s")
    }
}

/// Strictly parses a LAN target string (`192.168.1.50:22` or `[::1]:8080`),
/// rejecting domain names, unbracketed IPv6, whitespace, and invalid ports (`0`).
pub fn parse_target_addr(target: &str) -> Result<(String, u16), ConfigFileError> {
    if target.is_empty() || target != target.trim() {
        return Err(ConfigFileError::InvalidTarget {
            target: target.to_owned(),
            reason: "target must not be empty or have surrounding whitespace".to_owned(),
        });
    }

    let (ip_str, port_str) = if let Some(rest) = target.strip_prefix('[') {
        let Some(close_idx) = rest.find(']') else {
            return Err(ConfigFileError::InvalidTarget {
                target: target.to_owned(),
                reason: "unclosed '[' in IPv6 target (expected '[addr]:port')".to_owned(),
            });
        };
        let ip_part = &rest[..close_idx];
        let after = &rest[close_idx + 1..];
        let Some(port_part) = after.strip_prefix(':') else {
            return Err(ConfigFileError::InvalidTarget {
                target: target.to_owned(),
                reason: "missing ':port' suffix after IPv6 address".to_owned(),
            });
        };
        (ip_part, port_part)
    } else {
        let colon_count = target.bytes().filter(|&b| b == b':').count();
        if colon_count == 0 {
            return Err(ConfigFileError::InvalidTarget {
                target: target.to_owned(),
                reason: "missing ':port' suffix".to_owned(),
            });
        }
        if colon_count > 1 {
            return Err(ConfigFileError::InvalidTarget {
                target: target.to_owned(),
                reason: "IPv6 targets must use bracketed '[addr]:port' syntax".to_owned(),
            });
        }
        let (ip_part, port_part) = target.split_once(':').expect("checked colon_count == 1");
        (ip_part, port_part)
    };

    let ip = validate_target_ip(ip_str).map_err(|e| ConfigFileError::InvalidTarget {
        target: target.to_owned(),
        reason: e.to_string(),
    })?;

    let port: u16 = port_str.parse().map_err(|_| ConfigFileError::InvalidTarget {
        target: target.to_owned(),
        reason: format!("invalid port '{port_str}' (expected 1..=65535)"),
    })?;
    validate_port(port).map_err(|e| ConfigFileError::InvalidTarget {
        target: target.to_owned(),
        reason: e.to_string(),
    })?;

    Ok((ip.to_string(), port))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_human_durations_and_rejects_invalid_formats() {
        assert_eq!(parse_human_duration("30s").unwrap(), 30);
        assert_eq!(parse_human_duration("30m").unwrap(), 1800);
        assert_eq!(parse_human_duration("2h").unwrap(), 7200);
        assert_eq!(parse_human_duration("1d").unwrap(), 86_400);
        assert_eq!(parse_human_duration("1h30m").unwrap(), 5400);
        assert_eq!(parse_human_duration("1d2h30m15s").unwrap(), 95_415);
        assert_eq!(parse_human_duration(" 4H ").unwrap(), 14_400);

        assert!(parse_human_duration("").is_err());
        assert!(parse_human_duration("0s").is_err());
        assert!(parse_human_duration("120").is_err());
        assert!(parse_human_duration("-2h").is_err());
        assert!(parse_human_duration("2w").is_err());
        assert!(parse_human_duration("1h1h").is_err());
    }

    #[test]
    fn parses_valid_ipv4_ipv6_config_and_derives_stable_ids() {
        let raw = r#"
[session]
remark = "产线工控机-02"
default_duration = "1h30m"

[[mappings]]
id = "plc-ssh"
protocol = "tcp"
target = "192.168.1.50:22"
remark = "PLC SSH"

[[mappings]]
protocol = "udp"
target = "[::1]:5353"
remark = "Local mDNS"
"#;
        let resolved1 = CliConfigFile::parse_str(raw).unwrap();
        let resolved2 = CliConfigFile::parse_str(raw).unwrap();
        assert_eq!(resolved1, resolved2);
        assert_eq!(resolved1.session_remark.as_deref(), Some("产线工控机-02"));
        assert_eq!(resolved1.default_duration_sec, 5400);
        assert_eq!(resolved1.mappings.len(), 2);

        assert_eq!(resolved1.mappings[0].local_rule_id, "plc-ssh");
        assert_eq!(resolved1.mappings[0].protocol, MappingProtocol::Tcp);
        assert_eq!(resolved1.mappings[0].target_ip, "192.168.1.50");
        assert_eq!(resolved1.mappings[0].target_port, 22);

        assert!(resolved1.mappings[1].local_rule_id.starts_with("auto-"));
        assert_eq!(resolved1.mappings[1].protocol, MappingProtocol::Udp);
        assert_eq!(resolved1.mappings[1].target_ip, "::1");
        assert_eq!(resolved1.mappings[1].target_port, 5353);
    }

    #[test]
    fn rejects_domain_names_unbracketed_ipv6_and_zero_ports() {
        for bad in [
            "localhost:22",
            "db.internal:5432",
            "example.com:443",
            "::1:8080",
            "192.168.1.1:0",
            "192.168.1.1",
            "[::1]",
            " 127.0.0.1:80",
        ] {
            assert!(
                parse_target_addr(bad).is_err(),
                "expected target '{bad}' to be rejected"
            );
        }

        let bad_toml = r#"
[[mappings]]
protocol = "tcp"
target = "localhost:22"
"#;
        assert!(CliConfigFile::parse_str(bad_toml).is_err());
    }
}
