//! Linux `systemd` service unit generation and lifecycle management (`portgate service ...`).
//!
//! Unit generation is pure and platform-independent so it can be unit-tested on any OS;
//! actual `systemctl` invocations check platform & tool availability and return clear errors
//! on non-Linux or non-systemd environments.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use thiserror::Error;

/// Canonical systemd service unit filename.
pub const SYSTEMD_UNIT_NAME: &str = "portgate.service";

/// Errors returned by `portgate service` subcommands.
#[derive(Debug, Error)]
pub enum ServiceError {
    #[error("systemd service management is only supported on Linux (current OS: {0})")]
    UnsupportedOs(&'static str),

    #[error("systemctl executable was not found in PATH; systemd does not appear to be available")]
    SystemctlNotFound,

    #[error("failed to resolve path '{path}': {source}")]
    PathResolve {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("failed to write or remove systemd unit file '{path}': {source}")]
    UnitFileIo {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("systemctl {args} failed (exit {code:?}): {stderr}")]
    SystemctlFailed {
        args: String,
        code: Option<i32>,
        stderr: String,
    },
}

/// Parameters controlling generated systemd unit content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemdUnitSpec {
    pub binary_path: PathBuf,
    pub config_path: PathBuf,
    pub config_dir: Option<PathBuf>,
    pub socket_path: Option<PathBuf>,
    pub user_mode: bool,
}

/// Resolves the target systemd unit path for either user (`--user`) or system scope.
pub fn systemd_unit_path(user_mode: bool) -> PathBuf {
    if user_mode {
        if let Some(cfg_dir) = dirs::config_dir() {
            return cfg_dir.join("systemd").join("user").join(SYSTEMD_UNIT_NAME);
        }
        return dirs::home_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join(".config")
            .join("systemd")
            .join("user")
            .join(SYSTEMD_UNIT_NAME);
    }
    PathBuf::from("/etc/systemd/system").join(SYSTEMD_UNIT_NAME)
}

/// Generates a complete, canonical systemd unit file with absolute paths, restart policy,
/// graceful `SIGTERM` stop handling, and auto-start target.
pub fn render_systemd_unit(spec: &SystemdUnitSpec) -> String {
    let mut exec_parts = vec![
        quote_systemd_arg(&spec.binary_path.display().to_string()),
        "run".to_owned(),
        "--config".to_owned(),
        quote_systemd_arg(&spec.config_path.display().to_string()),
    ];

    if let Some(ref cfg_dir) = spec.config_dir {
        exec_parts.push("--config-dir".to_owned());
        exec_parts.push(quote_systemd_arg(&cfg_dir.display().to_string()));
    }
    if let Some(ref sock) = spec.socket_path {
        exec_parts.push("--socket".to_owned());
        exec_parts.push(quote_systemd_arg(&sock.display().to_string()));
    }

    let exec_start = exec_parts.join(" ");
    let wanted_by = if spec.user_mode {
        "default.target"
    } else {
        "multi-user.target"
    };

    format!(
        "[Unit]\n\
Description=PortGate Tunnel Client\n\
After=network-online.target\n\
Wants=network-online.target\n\
\n\
[Service]\n\
Type=simple\n\
ExecStart={exec_start}\n\
Restart=on-failure\n\
RestartSec=5\n\
KillSignal=SIGTERM\n\
TimeoutStopSec=10\n\
NoNewPrivileges=true\n\
\n\
[Install]\n\
WantedBy={wanted_by}\n"
    )
}

fn quote_systemd_arg(arg: &str) -> String {
    if arg
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-' | ':' | '@'))
    {
        arg.to_owned()
    } else {
        let escaped = arg.replace('\\', "\\\\").replace('"', "\\\"");
        format!("\"{escaped}\"")
    }
}

/// Resolves an absolute path (using `canonicalize` if the path exists, or joining with `cwd`).
pub fn absolutize_path(path: &Path) -> Result<PathBuf, ServiceError> {
    if path.is_absolute() {
        Ok(path.to_path_buf())
    } else {
        let cwd = std::env::current_dir().map_err(|source| ServiceError::PathResolve {
            path: path.to_path_buf(),
            source,
        })?;
        Ok(cwd.join(path))
    }
}

/// Installs and enables the PortGate systemd service unit (Linux + systemd only).
pub fn install_service(spec: &SystemdUnitSpec) -> Result<PathBuf, ServiceError> {
    ensure_linux_systemd()?;
    let unit_path = systemd_unit_path(spec.user_mode);
    if let Some(parent) = unit_path.parent() {
        fs::create_dir_all(parent).map_err(|source| ServiceError::UnitFileIo {
            path: parent.to_path_buf(),
            source,
        })?;
    }
    let content = render_systemd_unit(spec);
    fs::write(&unit_path, content).map_err(|source| ServiceError::UnitFileIo {
        path: unit_path.clone(),
        source,
    })?;

    run_systemctl(spec.user_mode, &["daemon-reload"])?;
    run_systemctl(spec.user_mode, &["enable", SYSTEMD_UNIT_NAME])?;
    Ok(unit_path)
}

/// Disables, stops, and removes the PortGate systemd service unit (Linux + systemd only).
pub fn uninstall_service(user_mode: bool) -> Result<PathBuf, ServiceError> {
    ensure_linux_systemd()?;
    let _ = run_systemctl(user_mode, &["stop", SYSTEMD_UNIT_NAME]);
    let _ = run_systemctl(user_mode, &["disable", SYSTEMD_UNIT_NAME]);

    let unit_path = systemd_unit_path(user_mode);
    if unit_path.exists() {
        fs::remove_file(&unit_path).map_err(|source| ServiceError::UnitFileIo {
            path: unit_path.clone(),
            source,
        })?;
    }
    run_systemctl(user_mode, &["daemon-reload"])?;
    Ok(unit_path)
}

/// Starts the installed PortGate systemd service.
pub fn start_service(user_mode: bool) -> Result<(), ServiceError> {
    ensure_linux_systemd()?;
    run_systemctl(user_mode, &["start", SYSTEMD_UNIT_NAME])
}

/// Stops the installed PortGate systemd service.
pub fn stop_service(user_mode: bool) -> Result<(), ServiceError> {
    ensure_linux_systemd()?;
    run_systemctl(user_mode, &["stop", SYSTEMD_UNIT_NAME])
}

fn ensure_linux_systemd() -> Result<(), ServiceError> {
    if !cfg!(target_os = "linux") {
        return Err(ServiceError::UnsupportedOs(std::env::consts::OS));
    }
    match Command::new("systemctl").arg("--version").output() {
        Ok(out) if out.status.success() => Ok(()),
        _ => Err(ServiceError::SystemctlNotFound),
    }
}

fn run_systemctl(user_mode: bool, args: &[&str]) -> Result<(), ServiceError> {
    let mut cmd = Command::new("systemctl");
    let mut full_args = Vec::with_capacity(args.len() + 1);
    if user_mode {
        cmd.arg("--user");
        full_args.push("--user");
    }
    for &arg in args {
        cmd.arg(arg);
        full_args.push(arg);
    }
    let output = cmd.output().map_err(|_| ServiceError::SystemctlNotFound)?;
    if output.status.success() {
        Ok(())
    } else {
        Err(ServiceError::SystemctlFailed {
            args: full_args.join(" "),
            code: output.status.code(),
            stderr: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_system_and_user_systemd_units_correctly() {
        let sys_spec = SystemdUnitSpec {
            binary_path: PathBuf::from("/usr/local/bin/portgate"),
            config_path: PathBuf::from("/etc/portgate/config.toml"),
            config_dir: None,
            socket_path: None,
            user_mode: false,
        };
        let sys_unit = render_systemd_unit(&sys_spec);
        assert!(sys_unit.contains("Description=PortGate Tunnel Client"));
        assert!(sys_unit.contains("After=network-online.target"));
        assert!(sys_unit.contains("ExecStart=/usr/local/bin/portgate run --config /etc/portgate/config.toml"));
        assert!(sys_unit.contains("Restart=on-failure"));
        assert!(sys_unit.contains("KillSignal=SIGTERM"));
        assert!(sys_unit.contains("WantedBy=multi-user.target"));
        assert_eq!(
            systemd_unit_path(false),
            PathBuf::from("/etc/systemd/system/portgate.service")
        );

        let user_spec = SystemdUnitSpec {
            binary_path: PathBuf::from("/opt/my tools/portgate"),
            config_path: PathBuf::from("/home/ops/.config/portgate/config.toml"),
            config_dir: Some(PathBuf::from("/home/ops/.config/portgate")),
            socket_path: Some(PathBuf::from("/run/user/1000/portgate.sock")),
            user_mode: true,
        };
        let user_unit = render_systemd_unit(&user_spec);
        assert!(user_unit.contains("ExecStart=\"/opt/my tools/portgate\" run --config /home/ops/.config/portgate/config.toml --config-dir /home/ops/.config/portgate --socket /run/user/1000/portgate.sock"));
        assert!(user_unit.contains("WantedBy=default.target"));
        assert!(systemd_unit_path(true).ends_with("systemd/user/portgate.service"));
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn non_linux_service_commands_fail_gracefully() {
        let err = start_service(true).unwrap_err();
        assert!(matches!(err, ServiceError::UnsupportedOs(_)));
    }
}
