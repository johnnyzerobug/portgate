//! Platform configuration directory resolution, read-only bootstrap auto-import,
//! persistent `instance_id` management, and mapping draft storage.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use portgate_protocol::{
    validate_mapping_rule_input, BootstrapConfig, MappingProtocol, MappingRuleInput,
};
use serde_json::json;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::error::ClientError;

/// Delivery bootstrap configuration file name placed alongside signed executables / `.app`.
pub const BOOTSTRAP_HINT_FILENAME: &str = "portgate-bootstrap.json";

/// Persisted bootstrap file name inside the user configuration directory.
pub const STORED_BOOTSTRAP_FILENAME: &str = "bootstrap.json";

/// Persisted hint SHA-256 marker inside the user configuration directory so manual
/// imports are not silently overwritten on subsequent restarts by an unchanged hint file.
const HINT_HASH_FILENAME: &str = ".bootstrap-hint.sha256";

/// Persisted unique device instance ID file name.
pub const INSTANCE_ID_FILENAME: &str = "instance_id";

/// Persisted socket mapping draft list file name.
pub const MAPPINGS_DRAFT_FILENAME: &str = "mappings.json";

/// Subdirectory under `config_dir` used for sanitized local diagnostic logs.
pub const LOGS_SUBDIR: &str = "logs";

/// Outcome reported when scanning `bootstrap_hint_dir` on startup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BootstrapLoadOutcome {
    /// No local bootstrap and no hint file existed.
    NotConfigured,
    /// Loaded previously persisted bootstrap from `config_dir`.
    LoadedExisting,
    /// Imported bootstrap from `bootstrap_hint_dir/portgate-bootstrap.json` into `config_dir`.
    ImportedFromHint { source: PathBuf, updated: bool },
}

/// Manages all client-side persistent state strictly inside the writable user config directory,
/// never mutating the signed executable or `.app` bundle directory.
#[derive(Debug, Clone)]
pub struct ConfigStore {
    config_dir: PathBuf,
    bootstrap_hint_dir: Option<PathBuf>,
    instance_id: String,
    bootstrap: Option<BootstrapConfig>,
    draft_mappings: Vec<MappingRuleInput>,
}

impl ConfigStore {
    /// Resolves platform directories, ensures `instance_id` exists, performs read-only
    /// auto-import of `portgate-bootstrap.json` from `bootstrap_hint_dir` when needed,
    /// and loads any saved mapping drafts.
    pub fn load_or_init(
        config_dir_override: Option<PathBuf>,
        bootstrap_hint_dir: Option<PathBuf>,
    ) -> Result<(Self, BootstrapLoadOutcome), ClientError> {
        let config_dir = config_dir_override.unwrap_or_else(default_config_dir);
        ensure_private_dir(&config_dir)?;
        ensure_private_dir(&config_dir.join(LOGS_SUBDIR))?;

        let instance_id = load_or_create_instance_id(&config_dir)?;
        let mut bootstrap = load_stored_bootstrap(&config_dir)?;

        let effective_hint_dir = bootstrap_hint_dir.or_else(default_bootstrap_hint_dir);
        let mut outcome = if bootstrap.is_some() {
            BootstrapLoadOutcome::LoadedExisting
        } else {
            BootstrapLoadOutcome::NotConfigured
        };

        if let Some(ref hint_dir) = effective_hint_dir {
            let hint_path = hint_dir.join(BOOTSTRAP_HINT_FILENAME);
            if hint_path.is_file() {
                let raw_bytes = fs::read(&hint_path).map_err(|source| ClientError::ConfigRead {
                    path: hint_path.clone(),
                    source,
                })?;
                let hint_cfg: BootstrapConfig =
                    serde_json::from_slice(&raw_bytes).map_err(|source| {
                        ClientError::JsonParse {
                            path: hint_path.clone(),
                            source,
                        }
                    })?;
                hint_cfg.validate()?;

                let hint_hash = sha256_hex(&raw_bytes);
                let recorded_hash = read_optional_trimmed(&config_dir.join(HINT_HASH_FILENAME))?;

                let should_import = match &bootstrap {
                    None => true,
                    Some(existing) => {
                        let creds_changed = existing.identity_id != hint_cfg.identity_id
                            || existing.identity_secret != hint_cfg.identity_secret;
                        let hint_changed = recorded_hash.as_deref() != Some(hint_hash.as_str());
                        if recorded_hash.is_none() {
                            // First time seeing this hint alongside an existing local config:
                            // import if identity/secret changed, otherwise just record hash.
                            creds_changed
                        } else {
                            // Import only when the hint file itself changed AND differs from local.
                            hint_changed && (creds_changed || existing != &hint_cfg)
                        }
                    }
                };

                if should_import {
                    let was_existing = bootstrap.is_some();
                    persist_bootstrap(&config_dir, &hint_cfg)?;
                    write_atomic_private(
                        &config_dir.join(HINT_HASH_FILENAME),
                        hint_hash.as_bytes(),
                    )?;
                    bootstrap = Some(hint_cfg);
                    outcome = BootstrapLoadOutcome::ImportedFromHint {
                        source: hint_path,
                        updated: was_existing,
                    };
                } else if recorded_hash.is_none() {
                    let _ = write_atomic_private(
                        &config_dir.join(HINT_HASH_FILENAME),
                        hint_hash.as_bytes(),
                    );
                }
            }
        }

        let draft_mappings = load_mappings_draft(&config_dir).unwrap_or_default();

        Ok((
            Self {
                config_dir,
                bootstrap_hint_dir: effective_hint_dir,
                instance_id,
                bootstrap,
                draft_mappings,
            },
            outcome,
        ))
    }

    /// Manually validates and imports a `portgate-bootstrap.json` file from `file_path`
    /// into the user configuration directory (atomic write with `0600` permissions on Unix).
    pub fn import_bootstrap(
        &mut self,
        file_path: impl AsRef<Path>,
    ) -> Result<BootstrapConfig, ClientError> {
        let cfg = parse_and_validate_bootstrap_file(file_path.as_ref())?;
        persist_bootstrap(&self.config_dir, &cfg)?;
        self.bootstrap = Some(cfg.clone());
        Ok(cfg)
    }

    /// Validates a bootstrap file without mutating persisted state.
    pub fn validate_bootstrap_file(
        file_path: impl AsRef<Path>,
    ) -> Result<BootstrapConfig, ClientError> {
        parse_and_validate_bootstrap_file(file_path.as_ref())
    }

    /// Persists the latest socket mapping draft list atomically into `config_dir/mappings.json`.
    pub fn save_mappings(&mut self, mappings: &[MappingRuleInput]) -> Result<(), ClientError> {
        for rule in mappings {
            validate_mapping_rule_input(rule)?;
        }
        let bytes = serde_json::to_vec_pretty(mappings).map_err(|source| {
            ClientError::JsonParse {
                path: self.config_dir.join(MAPPINGS_DRAFT_FILENAME),
                source,
            }
        })?;
        write_atomic_private(&self.config_dir.join(MAPPINGS_DRAFT_FILENAME), &bytes)?;
        self.draft_mappings = mappings.to_vec();
        Ok(())
    }

    /// Returns the resolved user configuration directory.
    pub fn config_dir(&self) -> &Path {
        &self.config_dir
    }

    /// Returns the diagnostic logs directory inside `config_dir`.
    pub fn logs_dir(&self) -> PathBuf {
        self.config_dir.join(LOGS_SUBDIR)
    }

    /// Returns the bootstrap hint directory scanned on startup, if any.
    pub fn bootstrap_hint_dir(&self) -> Option<&Path> {
        self.bootstrap_hint_dir.as_deref()
    }

    /// Returns the persistent device `instance_id` (UUID v4).
    pub fn instance_id(&self) -> &str {
        &self.instance_id
    }

    /// Returns the currently loaded [`BootstrapConfig`], if configured.
    pub fn bootstrap(&self) -> Option<&BootstrapConfig> {
        self.bootstrap.as_ref()
    }

    /// Returns the locally persisted draft mappings.
    pub fn draft_mappings(&self) -> &[MappingRuleInput] {
        &self.draft_mappings
    }

    /// Produces a strictly redacted JSON diagnostic summary (never exposes `identity_secret`).
    pub fn redacted_summary(&self) -> serde_json::Value {
        redacted_config_json(
            &self.config_dir,
            Some(&self.instance_id),
            self.bootstrap.as_ref(),
            self.draft_mappings.len(),
        )
    }
}

/// Builds a redacted configuration summary from disk without needing a live [`ConfigStore`].
pub fn redacted_summary_from_dir(config_dir: &Path) -> serde_json::Value {
    let instance_id = read_optional_trimmed(&config_dir.join(INSTANCE_ID_FILENAME))
        .ok()
        .flatten();
    let bootstrap = load_stored_bootstrap(config_dir).ok().flatten();
    let draft_count = load_mappings_draft(config_dir).map(|m| m.len()).unwrap_or(0);
    redacted_config_json(
        config_dir,
        instance_id.as_deref(),
        bootstrap.as_ref(),
        draft_count,
    )
}

fn redacted_config_json(
    config_dir: &Path,
    instance_id: Option<&str>,
    bootstrap: Option<&BootstrapConfig>,
    draft_mappings_count: usize,
) -> serde_json::Value {
    let bootstrap_summary = bootstrap.map(|cfg| {
        json!({
            "schema_version": cfg.schema_version,
            "server_host": cfg.server_host,
            "server_port": cfg.server_port,
            "server_addr": cfg.server_addr(),
            "enable_quic": cfg.enable_quic,
            "pinned_cert": cfg.server_cert_sha256.as_ref().is_some_and(|s| !s.is_empty()),
            "identity_id": cfg.identity_id,
            "identity_name": cfg.identity_name,
            "identity_secret": "[REDACTED]",
        })
    });
    json!({
        "config_dir": config_dir.display().to_string(),
        "instance_id": instance_id,
        "bootstrap": bootstrap_summary,
        "draft_mappings_count": draft_mappings_count,
    })
}

/// Resolves the platform-standard user configuration directory per LLD §6.1.2:
/// - Linux: `/etc/portgate/` when running as root (uid 0), otherwise `~/.config/portgate/`
/// - macOS: `~/Library/Application Support/PortGate/`
/// - Windows: `%LOCALAPPDATA%\PortGate\`
pub fn default_config_dir() -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        if let Some(base) = dirs::data_dir() {
            return base.join("PortGate");
        }
        dirs::home_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join("Library")
            .join("Application Support")
            .join("PortGate")
    }

    #[cfg(target_os = "windows")]
    {
        if let Some(base) = dirs::data_local_dir() {
            return base.join("PortGate");
        }
        PathBuf::from("PortGate")
    }

    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        if is_linux_root() {
            return PathBuf::from("/etc/portgate");
        }
        if let Some(base) = dirs::config_dir() {
            return base.join("portgate");
        }
        dirs::home_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join(".config")
            .join("portgate")
    }
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn is_linux_root() -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let Ok(meta) = fs::metadata("/proc/self") {
            return meta.uid() == 0;
        }
    }
    matches!(std::env::var("EUID").as_deref(), Ok("0"))
        || matches!(std::env::var("USER").as_deref(), Ok("root"))
}

/// Returns the parent directory of the running executable as the default hint directory
/// for `portgate-bootstrap.json` auto-import.
pub fn default_bootstrap_hint_dir() -> Option<PathBuf> {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf))
}

/// Deterministically derives a canonical `local_rule_id` (`auto-<16 hex chars>`) from
/// `(protocol, target_ip, target_port)` when a user omits an explicit rule ID.
pub fn derive_local_rule_id(
    protocol: MappingProtocol,
    target_ip: &str,
    target_port: u16,
) -> String {
    let canonical_ip = target_ip
        .parse::<std::net::IpAddr>()
        .map(|ip| ip.to_string())
        .unwrap_or_else(|_| target_ip.trim().to_owned());
    let material = format!("{}:[{}]:{}", protocol.as_str(), canonical_ip, target_port);
    let digest = Sha256::digest(material.as_bytes());
    let hex_full = hex::encode(digest);
    format!("auto-{}", &hex_full[..16])
}

fn parse_and_validate_bootstrap_file(path: &Path) -> Result<BootstrapConfig, ClientError> {
    let raw = fs::read(path).map_err(|source| ClientError::ConfigRead {
        path: path.to_path_buf(),
        source,
    })?;
    let cfg: BootstrapConfig = serde_json::from_slice(&raw).map_err(|source| {
        ClientError::JsonParse {
            path: path.to_path_buf(),
            source,
        }
    })?;
    cfg.validate()?;
    Ok(cfg)
}

fn load_stored_bootstrap(config_dir: &Path) -> Result<Option<BootstrapConfig>, ClientError> {
    let path = config_dir.join(STORED_BOOTSTRAP_FILENAME);
    if !path.is_file() {
        return Ok(None);
    }
    parse_and_validate_bootstrap_file(&path).map(Some)
}

fn persist_bootstrap(config_dir: &Path, cfg: &BootstrapConfig) -> Result<(), ClientError> {
    let path = config_dir.join(STORED_BOOTSTRAP_FILENAME);
    let bytes = serde_json::to_vec_pretty(cfg).map_err(|source| ClientError::JsonParse {
        path: path.clone(),
        source,
    })?;
    write_atomic_private(&path, &bytes)
}

fn load_or_create_instance_id(config_dir: &Path) -> Result<String, ClientError> {
    let path = config_dir.join(INSTANCE_ID_FILENAME);
    if let Some(existing) = read_optional_trimmed(&path)? {
        if Uuid::parse_str(&existing).is_ok() {
            return Ok(existing);
        }
    }
    let id = Uuid::new_v4().to_string();
    write_atomic_private(&path, format!("{id}\n").as_bytes())?;
    Ok(id)
}

fn load_mappings_draft(config_dir: &Path) -> Result<Vec<MappingRuleInput>, ClientError> {
    let path = config_dir.join(MAPPINGS_DRAFT_FILENAME);
    if !path.is_file() {
        return Ok(Vec::new());
    }
    let raw = fs::read(&path).map_err(|source| ClientError::ConfigRead {
        path: path.clone(),
        source,
    })?;
    let rules: Vec<MappingRuleInput> =
        serde_json::from_slice(&raw).map_err(|source| ClientError::JsonParse { path, source })?;
    for rule in &rules {
        validate_mapping_rule_input(rule)?;
    }
    Ok(rules)
}

fn read_optional_trimmed(path: &Path) -> Result<Option<String>, ClientError> {
    if !path.is_file() {
        return Ok(None);
    }
    let text = fs::read_to_string(path).map_err(|source| ClientError::ConfigRead {
        path: path.to_path_buf(),
        source,
    })?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        Ok(None)
    } else {
        Ok(Some(trimmed.to_owned()))
    }
}

fn ensure_private_dir(dir: &Path) -> Result<(), ClientError> {
    if !dir.exists() {
        fs::create_dir_all(dir).map_err(|source| ClientError::ConfigWrite {
            path: dir.to_path_buf(),
            source,
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
        }
    }
    Ok(())
}

/// Atomically writes `contents` to `target` with strict `0600` permissions on Unix.
pub(crate) fn write_atomic_private(target: &Path, contents: &[u8]) -> Result<(), ClientError> {
    let parent = target.parent().unwrap_or_else(|| Path::new("."));
    ensure_private_dir(parent)?;

    let tmp_name = format!(
        ".{}.{}.tmp",
        target
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("portgate"),
        Uuid::new_v4()
    );
    let tmp_path = parent.join(tmp_name);

    let write_res = (|| -> std::io::Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp_path)?;
        file.write_all(contents)?;
        file.sync_all()?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600))?;
        }
        fs::rename(&tmp_path, target)?;
        Ok(())
    })();

    if let Err(source) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(ClientError::ConfigWrite {
            path: target.to_path_buf(),
            source,
        });
    }
    Ok(())
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use portgate_protocol::BOOTSTRAP_SCHEMA_VERSION;
    use tempfile::TempDir;

    fn sample_bootstrap(id: &str, secret: &str) -> BootstrapConfig {
        BootstrapConfig {
            schema_version: BOOTSTRAP_SCHEMA_VERSION,
            server_host: "tunnel.example.com".to_owned(),
            server_port: 443,
            enable_quic: true,
            server_cert_sha256: None,
            identity_id: id.to_owned(),
            identity_name: "Plant-A-Field".to_owned(),
            identity_secret: secret.to_owned(),
        }
    }

    #[test]
    fn auto_imports_bootstrap_preserves_readonly_hint_and_persists_instance_id() {
        let config_tmp = TempDir::new().unwrap();
        let hint_tmp = TempDir::new().unwrap();
        let hint_file = hint_tmp.path().join(BOOTSTRAP_HINT_FILENAME);
        let cfg_v1 = sample_bootstrap("id-001", "super-secret-token-v1");
        fs::write(&hint_file, serde_json::to_vec_pretty(&cfg_v1).unwrap()).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // Make hint file and directory strictly read-only to prove we never write to it.
            fs::set_permissions(&hint_file, fs::Permissions::from_mode(0o444)).unwrap();
            fs::set_permissions(hint_tmp.path(), fs::Permissions::from_mode(0o555)).unwrap();
        }

        let (store1, outcome1) = ConfigStore::load_or_init(
            Some(config_tmp.path().to_path_buf()),
            Some(hint_tmp.path().to_path_buf()),
        )
        .unwrap();

        assert!(matches!(
            outcome1,
            BootstrapLoadOutcome::ImportedFromHint { updated: false, .. }
        ));
        assert_eq!(store1.bootstrap(), Some(&cfg_v1));
        assert!(Uuid::parse_str(store1.instance_id()).is_ok());

        // Verify strict 0600 permissions on stored bootstrap and instance_id on Unix.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let stored_mode = fs::metadata(config_tmp.path().join(STORED_BOOTSTRAP_FILENAME))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(stored_mode, 0o600);
            let id_mode = fs::metadata(config_tmp.path().join(INSTANCE_ID_FILENAME))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(id_mode, 0o600);
        }

        // Second start with same config_dir reuses exact same instance_id and does not re-import.
        let (mut store2, outcome2) = ConfigStore::load_or_init(
            Some(config_tmp.path().to_path_buf()),
            Some(hint_tmp.path().to_path_buf()),
        )
        .unwrap();
        assert_eq!(outcome2, BootstrapLoadOutcome::LoadedExisting);
        assert_eq!(store2.instance_id(), store1.instance_id());
        assert_eq!(store2.bootstrap(), Some(&cfg_v1));

        // Manual import of a new bootstrap file switches identity while keeping instance_id.
        let manual_tmp = TempDir::new().unwrap();
        let manual_file = manual_tmp.path().join("new-bootstrap.json");
        let cfg_manual = sample_bootstrap("id-002", "manual-secret-v2");
        fs::write(&manual_file, serde_json::to_vec_pretty(&cfg_manual).unwrap()).unwrap();
        let imported = store2.import_bootstrap(&manual_file).unwrap();
        assert_eq!(imported, cfg_manual);

        // Restarting with the untouched old hint file must NOT overwrite the manual import.
        let (store3, outcome3) = ConfigStore::load_or_init(
            Some(config_tmp.path().to_path_buf()),
            Some(hint_tmp.path().to_path_buf()),
        )
        .unwrap();
        assert_eq!(outcome3, BootstrapLoadOutcome::LoadedExisting);
        assert_eq!(store3.bootstrap(), Some(&cfg_manual));
        assert_eq!(store3.instance_id(), store1.instance_id());

        // Restore write permissions on hint_tmp so we can update the hint and drop TempDir cleanly.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(hint_tmp.path(), fs::Permissions::from_mode(0o755)).unwrap();
            fs::set_permissions(&hint_file, fs::Permissions::from_mode(0o644)).unwrap();
        }

        // Updating hint file with rotated secret triggers automatic re-import.
        let cfg_rotated = sample_bootstrap("id-002", "rotated-secret-v3");
        fs::write(&hint_file, serde_json::to_vec_pretty(&cfg_rotated).unwrap()).unwrap();
        let (store4, outcome4) = ConfigStore::load_or_init(
            Some(config_tmp.path().to_path_buf()),
            Some(hint_tmp.path().to_path_buf()),
        )
        .unwrap();
        assert!(matches!(
            outcome4,
            BootstrapLoadOutcome::ImportedFromHint { updated: true, .. }
        ));
        assert_eq!(store4.bootstrap(), Some(&cfg_rotated));
        assert_eq!(store4.instance_id(), store1.instance_id());

        // Redacted summary must never leak the plaintext secret.
        let summary_str = store4.redacted_summary().to_string();
        assert!(!summary_str.contains("rotated-secret-v3"));
        assert!(summary_str.contains("[REDACTED]"));
    }

    #[test]
    fn derive_local_rule_id_is_stable_and_valid() {
        let a = derive_local_rule_id(MappingProtocol::Tcp, "192.168.1.50", 22);
        let b = derive_local_rule_id(MappingProtocol::Tcp, "192.168.1.50", 22);
        let c = derive_local_rule_id(MappingProtocol::Udp, "192.168.1.50", 22);
        let v6a = derive_local_rule_id(MappingProtocol::Tcp, "0:0:0:0:0:0:0:1", 8080);
        let v6b = derive_local_rule_id(MappingProtocol::Tcp, "::1", 8080);

        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_eq!(v6a, v6b);
        portgate_protocol::validate_local_rule_id(&a).unwrap();
        portgate_protocol::validate_local_rule_id(&v6a).unwrap();
    }
}
