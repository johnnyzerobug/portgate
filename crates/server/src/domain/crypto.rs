//! Cryptographic helpers: 256-bit `MasterKey`, deterministic HMAC-SHA256 identity secret
//! derivation, SHA-256 hashing, constant-time verification (`subtle`), and CSRF token derivation.
//!
//! Security invariant: `MasterKey` and derived plaintext secrets are NEVER stored in SQLite
//! and NEVER printed in logs or `Debug` output.

use std::fmt;
use std::path::Path;

use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::db::IdentityRecord;
use crate::domain::error::{DomainError, DomainResult};

type HmacSha256 = Hmac<Sha256>;

/// Maximum number of previous secret versions checked to distinguish rotated credentials
/// (`IDENTITY_SECRET_ROTATED`) from completely invalid credentials.
const MAX_ROTATED_VERSION_LOOKBACK: u32 = 128;

/// Verification outcome for an identity credential presented in `HelloReq`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretVerifyResult {
    /// Matches the identity's current `secret_hash`.
    Valid,
    /// Matches a superseded secret version (`1..identity.secret_version`).
    Rotated,
    /// Does not match current or any prior version.
    Invalid,
}

/// 256-bit server master key held in memory and loaded from a `0600` local key file
/// (never persisted in SQLite).
#[derive(Clone)]
pub struct MasterKey {
    bytes: [u8; 32],
}

impl fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MasterKey([REDACTED])")
    }
}

impl MasterKey {
    /// Generates a fresh 256-bit cryptographically random master key.
    pub fn generate() -> Self {
        let mut bytes = [0u8; 32];
        OsRng.fill_bytes(&mut bytes);
        Self { bytes }
    }

    /// Constructs a master key from raw 32 bytes.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self { bytes }
    }

    /// Parses a 64-character hex-encoded 256-bit master key.
    pub fn from_hex(hex_str: &str) -> DomainResult<Self> {
        let trimmed = hex_str.trim();
        let decoded = hex::decode(trimmed)
            .map_err(|e| DomainError::internal(format!("主密钥 Hex 解析失败: {e}")))?;
        if decoded.len() != 32 {
            return Err(DomainError::internal(format!(
                "主密钥长度必须为 32 字节，当前为 {} 字节",
                decoded.len()
            )));
        }
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(&decoded);
        Ok(Self { bytes })
    }

    /// Loads an existing master key from `path` (expecting 64-char hex), or generates and
    /// persists a new key with `0600` permissions on Unix.
    pub fn load_or_create(path: impl AsRef<Path>) -> DomainResult<Self> {
        let path = path.as_ref();
        if path.exists() {
            let content = std::fs::read_to_string(path)
                .map_err(|e| DomainError::internal(format!("读取主密钥文件失败: {e}")))?;
            return Self::from_hex(&content);
        }

        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| DomainError::internal(format!("创建主密钥目录失败: {e}")))?;
            }
        }

        let key = Self::generate();
        let encoded = hex::encode(key.bytes);

        #[cfg(unix)]
        {
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            let mut file = std::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(path)
                .map_err(|e| DomainError::internal(format!("创建主密钥文件失败: {e}")))?;
            file.write_all(encoded.as_bytes())
                .map_err(|e| DomainError::internal(format!("写入主密钥文件失败: {e}")))?;
            file.sync_all()
                .map_err(|e| DomainError::internal(format!("落盘主密钥文件失败: {e}")))?;
        }

        #[cfg(not(unix))]
        {
            std::fs::write(path, encoded.as_bytes())
                .map_err(|e| DomainError::internal(format!("写入主密钥文件失败: {e}")))?;
        }

        Ok(key)
    }

    /// Derives the 256-bit identity device credential for `(identity_id, secret_version)`:
    /// `HMAC-SHA256(master_key, "portgate:identity:v1:" || identity_id || ":" || secret_version)`.
    pub fn derive_identity_secret(&self, identity_id: &str, secret_version: u32) -> String {
        let mut mac =
            HmacSha256::new_from_slice(&self.bytes).expect("HMAC-SHA256 accepts 32-byte key");
        mac.update(b"portgate:identity:v1:");
        mac.update(identity_id.as_bytes());
        mac.update(b":");
        mac.update(secret_version.to_string().as_bytes());
        let tag = mac.finalize().into_bytes();
        hex::encode(tag)
    }

    /// Derives both the ephemeral plaintext credential and its persistent SHA-256 hash.
    pub fn derive_identity_secret_and_hash(
        &self,
        identity_id: &str,
        secret_version: u32,
    ) -> (String, String) {
        let secret = self.derive_identity_secret(identity_id, secret_version);
        let hash = sha256_hex(secret.as_bytes());
        (secret, hash)
    }

    /// Verifies a client-supplied secret against `identity.secret_hash` in constant time.
    ///
    /// When `identity.secret_version > 1` and the current hash does not match, checks prior
    /// derived versions so rotated packages receive `SecretVerifyResult::Rotated`
    /// (`IDENTITY_SECRET_ROTATED`).
    pub fn verify_identity_secret(
        &self,
        identity: &IdentityRecord,
        provided_secret: &str,
    ) -> SecretVerifyResult {
        let provided_hash = sha256_bytes(provided_secret.as_bytes());

        if let Ok(stored_hash) = hex::decode(&identity.secret_hash) {
            if stored_hash.len() == 32 && bool::from(provided_hash.ct_eq(&stored_hash)) {
                return SecretVerifyResult::Valid;
            }
        }

        if identity.secret_version > 1 {
            let lowest = identity
                .secret_version
                .saturating_sub(MAX_ROTATED_VERSION_LOOKBACK)
                .max(1);
            let mut matched_old = false;
            for version in lowest..identity.secret_version {
                let candidate_secret = self.derive_identity_secret(&identity.id, version);
                let candidate_hash = sha256_bytes(candidate_secret.as_bytes());
                if bool::from(provided_hash.ct_eq(&candidate_hash)) {
                    matched_old = true;
                }
            }
            if matched_old {
                return SecretVerifyResult::Rotated;
            }
        }

        SecretVerifyResult::Invalid
    }

    /// Derives a session-bound CSRF token:
    /// `HMAC-SHA256(master_key, "portgate:csrf:v1:" || admin_session_id)`.
    pub fn derive_csrf_token(&self, admin_session_id: &str) -> String {
        let mut mac =
            HmacSha256::new_from_slice(&self.bytes).expect("HMAC-SHA256 accepts 32-byte key");
        mac.update(b"portgate:csrf:v1:");
        mac.update(admin_session_id.as_bytes());
        hex::encode(mac.finalize().into_bytes())
    }

    /// Constant-time check for a session-bound CSRF token.
    pub fn verify_csrf_token(&self, admin_session_id: &str, provided: &str) -> bool {
        let expected = self.derive_csrf_token(admin_session_id);
        constant_time_str_eq(&expected, provided)
    }
}

/// Computes raw 32-byte SHA-256 digest.
pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Computes lowercase 64-character hex SHA-256 digest.
pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(sha256_bytes(data))
}

/// Generates a 256-bit random lowercase hex token (64 characters).
pub fn generate_random_token_hex() -> String {
    let mut buf = [0u8; 32];
    OsRng.fill_bytes(&mut buf);
    hex::encode(buf)
}

/// Constant-time equality comparison for ASCII/UTF-8 secret strings.
pub fn constant_time_str_eq(a: &str, b: &str) -> bool {
    let a_bytes = a.as_bytes();
    let b_bytes = b.as_bytes();
    if a_bytes.len() != b_bytes.len() {
        return false;
    }
    bool::from(a_bytes.ct_eq(b_bytes))
}
