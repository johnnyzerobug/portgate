//! Zero-tamper signed client ZIP dynamic packer, presigned artifact manager, and
//! 10-minute burn-after-reading Linux bootstrap token store.
//!
//! Security invariants:
//! - Presigned client binaries / `.app` archives are NEVER modified (byte-for-byte intact).
//! - Derived plaintext identity secrets are computed solely in memory, verified against
//!   `identities.secret_hash`, and written directly into the in-memory ZIP stream — never to disk.

use std::io::{Cursor, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use dashmap::DashMap;
use portgate_protocol::{
    Arch, BootstrapConfig, ErrorCode, Platform, BOOTSTRAP_SCHEMA_VERSION,
};
use serde::{Deserialize, Serialize};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

use crate::db::{new_id, repo, ClientArtifactRecord, Database, IdentityRecord};
use crate::domain::crypto::{
    constant_time_str_eq, generate_random_token_hex, sha256_hex, MasterKey,
};
use crate::domain::error::{DomainError, DomainResult};

/// Linux one-time bootstrap token TTL (10 minutes per API Spec §3.4).
pub const LINUX_BOOTSTRAP_TOKEN_TTL_MS: i64 = 10 * 60 * 1000;

/// In-memory dynamically assembled delivery ZIP ready to stream to the admin browser.
#[derive(Debug, Clone)]
pub struct PackagedArtifact {
    pub filename: String,
    pub zip_bytes: Vec<u8>,
    pub package_sha256: String,
    pub artifact_sha256: String,
    pub artifact_version: String,
}

/// Result returned when generating a one-time Linux bootstrap command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinuxBootstrapTokenResult {
    pub token: String,
    pub command: String,
    pub download_url: String,
    pub expires_at_ms: i64,
}

/// Generated POSIX shell script returned upon consuming a valid one-time Linux bootstrap token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsumedBootstrapScript {
    pub script: String,
    pub identity_id: String,
    pub identity_name: String,
    pub arch: Arch,
}

#[derive(Debug, Clone)]
struct LinuxBootstrapEntry {
    identity_id: String,
    secret_version: u32,
    arch: Arch,
    expires_at_ms: i64,
}

/// Manages presigned client artifacts, dynamic in-memory identity ZIP packaging, and
/// burn-after-reading Linux bootstrap tokens.
#[derive(Clone)]
pub struct PackageService {
    db: Database,
    master_key: MasterKey,
    artifacts_dir: PathBuf,
    linux_tokens: Arc<DashMap<String, LinuxBootstrapEntry>>,
}

impl std::fmt::Debug for PackageService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PackageService")
            .field("artifacts_dir", &self.artifacts_dir)
            .field("pending_linux_tokens", &self.linux_tokens.len())
            .finish()
    }
}

impl PackageService {
    pub fn new(
        db: Database,
        master_key: MasterKey,
        artifacts_dir: impl AsRef<Path>,
    ) -> Self {
        Self {
            db,
            master_key,
            artifacts_dir: artifacts_dir.as_ref().to_path_buf(),
            linux_tokens: Arc::new(DashMap::new()),
        }
    }

    /// Validates, stores byte-for-byte verbatim, computes SHA-256, and activates a presigned
    /// client artifact for `(platform, arch)`.
    pub fn register_artifact(
        &self,
        platform: Platform,
        arch: Arch,
        version: &str,
        original_filename: &str,
        bytes: &[u8],
        now_ms: i64,
    ) -> DomainResult<ClientArtifactRecord> {
        if !arch.is_valid_for_platform(platform) {
            return Err(DomainError::validation(
                "arch",
                format!("平台 {platform} 不支持架构 {arch}"),
            ));
        }
        let version = version.trim();
        if version.is_empty() || version.len() > 64 || version.chars().any(char::is_control) {
            return Err(DomainError::validation("version", "版本号不能为空且长度不超过 64 字符"));
        }
        if bytes.is_empty() {
            return Err(DomainError::from_code(ErrorCode::ArtifactInvalidPackage));
        }

        // If the uploaded package claims to be a ZIP bundle (e.g., macOS `.app.zip`), validate ZIP integrity.
        let clean_name = sanitize_filename(original_filename, platform);
        if clean_name.to_ascii_lowercase().ends_with(".zip") {
            let mut archive = ZipArchive::new(Cursor::new(bytes))
                .map_err(|_| DomainError::from_code(ErrorCode::ArtifactInvalidPackage))?;
            if archive.is_empty() {
                return Err(DomainError::from_code(ErrorCode::ArtifactInvalidPackage));
            }
            // Touch first entry to ensure directory header is readable.
            let _ = archive
                .by_index(0)
                .map_err(|_| DomainError::from_code(ErrorCode::ArtifactInvalidPackage))?;
        }

        let sha256 = sha256_hex(bytes);
        let id = new_id();

        std::fs::create_dir_all(&self.artifacts_dir)
            .map_err(|e| DomainError::internal(format!("创建制品目录失败: {e}")))?;
        let stored_name = format!("{platform}-{arch}-{id}-{clean_name}");
        let file_path = self.artifacts_dir.join(stored_name);
        std::fs::write(&file_path, bytes)
            .map_err(|e| DomainError::internal(format!("保存预签名客户端制品失败: {e}")))?;

        let record = ClientArtifactRecord {
            id,
            platform,
            arch,
            version: version.to_owned(),
            file_path: file_path.to_string_lossy().into_owned(),
            file_size: bytes.len() as u64,
            sha256,
            is_active: true,
            uploaded_at_ms: now_ms,
        };

        self.db.tx(|tx| repo::insert_and_activate_artifact(tx, &record))?;
        Ok(record)
    }

    /// Lists all active and historical artifacts.
    pub fn list_artifacts(&self) -> DomainResult<Vec<ClientArtifactRecord>> {
        self.db.with_conn(repo::list_artifacts)
    }

    /// Lists only currently active artifacts (one per `(platform, arch)`).
    pub fn list_active_artifacts(&self) -> DomainResult<Vec<ClientArtifactRecord>> {
        self.db.with_conn(repo::list_active_artifacts)
    }

    /// Builds an in-memory delivery ZIP combining the byte-for-byte untouched presigned
    /// client artifact and a freshly derived sibling `portgate-bootstrap.json`.
    pub fn build_identity_package(
        &self,
        identity_id: &str,
        platform: Platform,
        arch: Arch,
        server_cert_sha256: Option<String>,
    ) -> DomainResult<PackagedArtifact> {
        self.build_identity_package_with_quic(
            identity_id,
            platform,
            arch,
            server_cert_sha256,
            true,
        )
    }

    /// Builds an in-memory delivery ZIP, gating `enable_quic` in `portgate-bootstrap.json`
    /// on both `system_settings.enable_quic` and whether the runtime QUIC endpoint is active.
    pub fn build_identity_package_with_quic(
        &self,
        identity_id: &str,
        platform: Platform,
        arch: Arch,
        server_cert_sha256: Option<String>,
        quic_available: bool,
    ) -> DomainResult<PackagedArtifact> {
        if !arch.is_valid_for_platform(platform) {
            return Err(DomainError::validation(
                "arch",
                format!("平台 {platform} 不支持架构 {arch}"),
            ));
        }

        let (identity, artifact, settings) = self.db.with_conn(|conn| {
            let identity = repo::get_identity(conn, identity_id)?
                .ok_or_else(|| DomainError::from_code(ErrorCode::IdentityNotFound))?;
            if !identity.status.is_enabled() {
                return Err(DomainError::from_code(ErrorCode::IdentityDisabled));
            }
            let artifact = repo::get_active_artifact(conn, platform, arch)?
                .ok_or_else(|| DomainError::from_code(ErrorCode::ArtifactNotAvailable))?;
            let settings = repo::get_system_settings(conn)?;
            Ok((identity, artifact, settings))
        })?;

        let artifact_bytes = std::fs::read(&artifact.file_path)
            .map_err(|e| DomainError::internal(format!("读取预签名制品文件失败: {e}")))?;
        let actual_sha = sha256_hex(&artifact_bytes);
        if !constant_time_str_eq(&actual_sha, &artifact.sha256) {
            return Err(DomainError::internal(
                "预签名客户端制品 SHA-256 完整性校验不匹配",
            ));
        }

        let bootstrap = self.build_bootstrap_config(
            &identity,
            &settings.public_host,
            settings.server_port,
            settings.enable_quic && quic_available,
            server_cert_sha256,
        )?;
        let bootstrap_json = serde_json::to_vec_pretty(&bootstrap)?;

        let zip_bytes = assemble_zero_tamper_zip(
            platform,
            &artifact.file_path,
            &artifact_bytes,
            &bootstrap_json,
        )?;
        let package_sha256 = sha256_hex(&zip_bytes);

        let safe_name = sanitize_download_slug(&identity.name);
        let filename = format!("portgate-{safe_name}-{platform}-{arch}.zip");

        Ok(PackagedArtifact {
            filename,
            zip_bytes,
            package_sha256,
            artifact_sha256: artifact.sha256,
            artifact_version: artifact.version,
        })
    }

    /// Creates a 10-minute burn-after-reading Linux bootstrap token and one-line install command.
    pub fn create_linux_bootstrap_token(
        &self,
        identity_id: &str,
        arch: Arch,
        base_url: &str,
        now_ms: i64,
    ) -> DomainResult<LinuxBootstrapTokenResult> {
        if !arch.is_runtime_arch() {
            return Err(DomainError::validation(
                "arch",
                "Linux 引导命令仅支持 amd64 或 arm64 架构",
            ));
        }

        let identity = self.db.with_conn(|conn| {
            let identity = repo::get_identity(conn, identity_id)?
                .ok_or_else(|| DomainError::from_code(ErrorCode::IdentityNotFound))?;
            if !identity.status.is_enabled() {
                return Err(DomainError::from_code(ErrorCode::IdentityDisabled));
            }
            if repo::get_active_artifact(conn, Platform::Linux, arch)?.is_none() {
                return Err(DomainError::from_code(ErrorCode::ArtifactNotAvailable));
            }
            Ok(identity)
        })?;

        // Opportunistically sweep expired tokens.
        self.linux_tokens
            .retain(|_, entry| entry.expires_at_ms > now_ms);

        let token = generate_random_token_hex();
        let expires_at_ms = now_ms + LINUX_BOOTSTRAP_TOKEN_TTL_MS;
        self.linux_tokens.insert(
            token.clone(),
            LinuxBootstrapEntry {
                identity_id: identity.id,
                secret_version: identity.secret_version,
                arch,
                expires_at_ms,
            },
        );

        let trimmed_base = base_url.trim_end_matches('/');
        let download_url = format!("{trimmed_base}/api/v1/bootstrap/linux/{token}");
        let command = format!("curl -fsSL '{download_url}' | sh");

        Ok(LinuxBootstrapTokenResult {
            token,
            command,
            download_url,
            expires_at_ms,
        })
    }

    /// Atomically consumes a one-time Linux bootstrap token (burn-after-reading) and renders
    /// a `chmod 600` POSIX shell script containing the in-memory derived `portgate-bootstrap.json`.
    pub fn consume_linux_bootstrap_token(
        &self,
        token: &str,
        server_cert_sha256: Option<String>,
        now_ms: i64,
    ) -> DomainResult<ConsumedBootstrapScript> {
        self.consume_linux_bootstrap_token_with_quic(token, server_cert_sha256, true, now_ms)
    }

    /// Atomically consumes a one-time Linux bootstrap token, gating `enable_quic` in the
    /// embedded `portgate-bootstrap.json` on both `system_settings.enable_quic` and runtime QUIC state.
    pub fn consume_linux_bootstrap_token_with_quic(
        &self,
        token: &str,
        server_cert_sha256: Option<String>,
        quic_available: bool,
        now_ms: i64,
    ) -> DomainResult<ConsumedBootstrapScript> {
        let Some((_, entry)) = self.linux_tokens.remove(token) else {
            return Err(DomainError::from_code(ErrorCode::TokenInvalidOrExpired));
        };

        if entry.expires_at_ms <= now_ms {
            return Err(DomainError::from_code(ErrorCode::TokenInvalidOrExpired));
        }

        let (identity, artifact, settings) = self.db.with_conn(|conn| {
            let identity = repo::get_identity(conn, &entry.identity_id)?
                .ok_or_else(|| DomainError::from_code(ErrorCode::TokenInvalidOrExpired))?;
            if !identity.status.is_enabled() || identity.secret_version != entry.secret_version {
                return Err(DomainError::from_code(ErrorCode::TokenInvalidOrExpired));
            }
            let artifact = repo::get_active_artifact(conn, Platform::Linux, entry.arch)?
                .ok_or_else(|| DomainError::from_code(ErrorCode::ArtifactNotAvailable))?;
            let settings = repo::get_system_settings(conn)?;
            Ok((identity, artifact, settings))
        })?;

        let bootstrap = self.build_bootstrap_config(
            &identity,
            &settings.public_host,
            settings.server_port,
            settings.enable_quic && quic_available,
            server_cert_sha256,
        )?;
        let bootstrap_json = serde_json::to_string_pretty(&bootstrap)?;

        let script = render_linux_bootstrap_script(
            &bootstrap_json,
            &artifact.version,
            entry.arch,
            &artifact.sha256,
        );

        Ok(ConsumedBootstrapScript {
            script,
            identity_id: identity.id,
            identity_name: identity.name,
            arch: entry.arch,
        })
    }

    fn build_bootstrap_config(
        &self,
        identity: &IdentityRecord,
        public_host: &str,
        server_port: u16,
        enable_quic: bool,
        server_cert_sha256: Option<String>,
    ) -> DomainResult<BootstrapConfig> {
        let secret = self
            .master_key
            .derive_identity_secret(&identity.id, identity.secret_version);
        let derived_hash = sha256_hex(secret.as_bytes());
        if !constant_time_str_eq(&derived_hash, &identity.secret_hash) {
            return Err(DomainError::internal(
                "标识密钥派生校验失败：主密钥与数据库记录不一致",
            ));
        }

        let cfg = BootstrapConfig {
            schema_version: BOOTSTRAP_SCHEMA_VERSION,
            server_host: public_host.to_owned(),
            server_port,
            enable_quic,
            server_cert_sha256,
            identity_id: identity.id.clone(),
            identity_name: identity.name.clone(),
            identity_secret: secret,
        };
        cfg.validate()?;
        Ok(cfg)
    }
}

fn assemble_zero_tamper_zip(
    platform: Platform,
    stored_path: &str,
    artifact_bytes: &[u8],
    bootstrap_json: &[u8],
) -> DomainResult<Vec<u8>> {
    let mut cursor = Cursor::new(Vec::with_capacity(artifact_bytes.len() + bootstrap_json.len() + 1024));
    {
        let mut writer = ZipWriter::new(&mut cursor);

        if stored_path.to_ascii_lowercase().ends_with(".zip") {
            // Preserve every entry inside the presigned archive (e.g., macOS `.app`) verbatim.
            let mut src_archive = ZipArchive::new(Cursor::new(artifact_bytes))
                .map_err(|_| DomainError::from_code(ErrorCode::ArtifactInvalidPackage))?;
            for idx in 0..src_archive.len() {
                let entry = src_archive
                    .by_index(idx)
                    .map_err(|e| DomainError::internal(format!("读取预签名归档条目失败: {e}")))?;
                if entry.name() == "portgate-bootstrap.json" {
                    continue;
                }
                if entry.is_dir() {
                    let opts = SimpleFileOptions::default()
                        .compression_method(CompressionMethod::Stored)
                        .unix_permissions(entry.unix_mode().unwrap_or(0o755));
                    writer
                        .add_directory(entry.name(), opts)
                        .map_err(|e| DomainError::internal(format!("写入 ZIP 目录失败: {e}")))?;
                } else {
                    writer
                        .raw_copy_file(entry)
                        .map_err(|e| DomainError::internal(format!("无损复制预签名条目失败: {e}")))?;
                }
            }
        } else {
            let entry_name = match platform {
                Platform::Linux => "portgate",
                Platform::Windows => "portgate.exe",
                Platform::Macos => "portgate",
            };
            let opts = SimpleFileOptions::default()
                .compression_method(CompressionMethod::Deflated)
                .unix_permissions(0o755);
            writer
                .start_file(entry_name, opts)
                .map_err(|e| DomainError::internal(format!("写入 ZIP 制品条目失败: {e}")))?;
            writer
                .write_all(artifact_bytes)
                .map_err(|e| DomainError::internal(format!("写入 ZIP 制品数据失败: {e}")))?;
        }

        // Inject sibling `portgate-bootstrap.json` directly from memory (never touches disk).
        let cfg_opts = SimpleFileOptions::default()
            .compression_method(CompressionMethod::Deflated)
            .unix_permissions(0o600);
        writer
            .start_file("portgate-bootstrap.json", cfg_opts)
            .map_err(|e| DomainError::internal(format!("写入 ZIP 引导配置条目失败: {e}")))?;
        writer
            .write_all(bootstrap_json)
            .map_err(|e| DomainError::internal(format!("写入 ZIP 引导配置数据失败: {e}")))?;

        writer
            .finish()
            .map_err(|e| DomainError::internal(format!("封装交付 ZIP 失败: {e}")))?;
    }
    Ok(cursor.into_inner())
}

fn render_linux_bootstrap_script(
    bootstrap_json: &str,
    artifact_version: &str,
    arch: Arch,
    artifact_sha256: &str,
) -> String {
    format!(
        "#!/bin/sh\n\
         set -eu\n\
         umask 077\n\
         if [ \"$(id -u)\" = \"0\" ]; then\n\
           CONFIG_DIR=\"/etc/portgate\"\n\
         else\n\
           CONFIG_DIR=\"${{XDG_CONFIG_HOME:-$HOME/.config}}/portgate\"\n\
         fi\n\
         mkdir -p \"$CONFIG_DIR\"\n\
         chmod 700 \"$CONFIG_DIR\"\n\
         BOOTSTRAP_FILE=\"$CONFIG_DIR/portgate-bootstrap.json\"\n\
         cat <<'PORTGATE_BOOTSTRAP_EOF' > \"$BOOTSTRAP_FILE\"\n\
         {bootstrap_json}\n\
         PORTGATE_BOOTSTRAP_EOF\n\
         chmod 600 \"$BOOTSTRAP_FILE\"\n\
         echo \"[PortGate] Bootstrap config written to $BOOTSTRAP_FILE (mode 0600)\"\n\
         echo \"[PortGate] Target Linux binary: version={artifact_version} arch={arch} sha256={artifact_sha256}\"\n"
    )
}

fn sanitize_filename(raw: &str, platform: Platform) -> String {
    let base = Path::new(raw)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("");
    let cleaned: String = base
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        .collect();
    if cleaned.is_empty() {
        match platform {
            Platform::Windows => "portgate.exe".to_owned(),
            Platform::Macos => "PortGate.app.zip".to_owned(),
            Platform::Linux => "portgate".to_owned(),
        }
    } else {
        cleaned
    }
}

fn sanitize_download_slug(name: &str) -> String {
    let slug: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = slug.trim_matches('_');
    if trimmed.is_empty() {
        "client".to_owned()
    } else {
        trimmed.chars().take(32).collect()
    }
}

/// Reads an entry from an in-memory ZIP archive by exact name (helper for verification/tests).
pub fn read_zip_entry_bytes(zip_bytes: &[u8], entry_name: &str) -> Option<Vec<u8>> {
    let mut archive = ZipArchive::new(Cursor::new(zip_bytes)).ok()?;
    let mut file = archive.by_name(entry_name).ok()?;
    let mut buf = Vec::new();
    file.read_to_end(&mut buf).ok()?;
    Some(buf)
}
