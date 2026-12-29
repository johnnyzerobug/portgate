//! Server infrastructure services: lock-free offline GeoIP, async batched sanitized audit
//! logger, zero-tamper signed ZIP packer, and one-time Linux bootstrap token store.

pub mod audit;
pub mod geoip;
pub mod mmdb_builder;
pub mod packer;

#[cfg(test)]
mod tests;

pub use audit::{sanitize_audit_value, AuditEntry, AuditLogger};
pub use geoip::{
    extract_client_ip, is_lan_or_non_public, parse_and_normalize_ip, GeoIpService, GeoLocation,
    GeoipUploadResult, MAX_GEOIP_UPLOAD_BYTES,
};
pub use mmdb_builder::{country_centroid, MmdbBuilder, MmdbValue};
pub use packer::{
    read_zip_entry_bytes, ConsumedBootstrapScript, LinuxBootstrapTokenResult, PackageService,
    PackagedArtifact, LINUX_BOOTSTRAP_TOKEN_TTL_MS,
};
