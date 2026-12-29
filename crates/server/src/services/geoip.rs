//! Lock-free offline GeoIP resolver (`ArcSwap`) with embedded compressed country MMDB fallback,
//! hot-swappable uploaded city MMDB (`.mmdb` / `.mmdb.gz`, max 128 MiB), IP normalization,
//! trusted reverse-proxy IP extraction, and LAN/private network detection.

use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use arc_swap::ArcSwap;
use flate2::read::GzDecoder;
use maxminddb::{geoip2, Reader};
use portgate_protocol::{ErrorCode, GeoSource, GeoipCityStatus};
use serde::{Deserialize, Serialize};

use crate::db::{now_unix_ms, repo, Database};
use crate::domain::error::{DomainError, DomainResult};
use crate::domain::whitelist::normalize_ip;
use crate::services::mmdb_builder::{build_embedded_country_mmdb_gz, country_centroid};

/// Maximum permitted raw uploaded GeoIP database size (128 MiB per API Spec §3.8).
pub const MAX_GEOIP_UPLOAD_BYTES: usize = 128 * 1024 * 1024;

/// Maximum permitted decompressed size to guard against gzip zip-bombs (256 MiB).
const MAX_GEOIP_DECOMPRESSED_BYTES: usize = 256 * 1024 * 1024;

/// Resolved offline geolocation metadata for an IP address.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GeoLocation {
    pub source: GeoSource,
    pub country_code: String,
    pub country: String,
    pub city: String,
    pub lat: Option<f64>,
    pub lng: Option<f64>,
}

impl GeoLocation {
    pub fn lan() -> Self {
        Self {
            source: GeoSource::Lan,
            country_code: String::new(),
            country: String::new(),
            city: String::new(),
            lat: None,
            lng: None,
        }
    }

    pub fn unknown() -> Self {
        Self {
            source: GeoSource::Unknown,
            country_code: String::new(),
            country: String::new(),
            city: String::new(),
            lat: None,
            lng: None,
        }
    }
}

/// Metadata summary returned after uploading and hot-swapping an offline city MMDB.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeoipUploadResult {
    pub database_type: String,
    pub node_count: u32,
    pub build_epoch: u64,
    pub file_size: u64,
    pub status: GeoipCityStatus,
    pub updated_at_ms: i64,
}

struct CityReaderState {
    reader: Reader<Vec<u8>>,
    database_type: String,
    node_count: u32,
    build_epoch: u64,
}

/// Lock-free offline GeoIP service backed by an embedded `.mmdb.gz` country database and an
/// optional hot-swappable city-level `.mmdb` / `.mmdb.gz` database.
#[derive(Clone)]
pub struct GeoIpService {
    country_reader: Arc<Reader<Vec<u8>>>,
    city_reader: Arc<ArcSwap<Option<CityReaderState>>>,
    storage_dir: Option<PathBuf>,
    db: Option<Database>,
}

impl std::fmt::Debug for GeoIpService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GeoIpService")
            .field("has_city_db", &self.city_reader.load().is_some())
            .finish()
    }
}

impl GeoIpService {
    /// Initializes the service with the embedded compressed offline country MaxMindDB.
    pub fn new_embedded_only() -> DomainResult<Self> {
        let compressed = build_embedded_country_mmdb_gz();
        let raw = decompress_maybe_gzip(&compressed)?;
        let country_reader = Reader::from_source(raw).map_err(|e| {
            DomainError::internal(format!("加载内嵌离线 GeoIP 国家库失败: {e}"))
        })?;
        Ok(Self {
            country_reader: Arc::new(country_reader),
            city_reader: Arc::new(ArcSwap::from_pointee(None)),
            storage_dir: None,
            db: None,
        })
    }

    /// Initializes the service with persistence support, automatically loading any previously
    /// configured city MMDB from `system_settings`.
    pub fn new_with_persistence(
        db: Database,
        storage_dir: impl AsRef<Path>,
    ) -> DomainResult<Self> {
        let mut svc = Self::new_embedded_only()?;
        svc.storage_dir = Some(storage_dir.as_ref().to_path_buf());
        svc.db = Some(db.clone());

        if let Ok(settings) = db.with_conn(repo::get_system_settings) {
            if let Some(ref path) = settings.geoip_city_path {
                if Path::new(path).exists() {
                    if let Ok(bytes) = std::fs::read(path) {
                        if let Ok(state) = parse_and_validate_mmdb(&bytes) {
                            svc.city_reader.store(Arc::new(Some(state)));
                        } else {
                            tracing::warn!(path = %path, "stored GeoIP city database failed validation; falling back to embedded country DB");
                        }
                    }
                }
            }
        }
        Ok(svc)
    }

    /// Returns whether a custom city-level database is currently active.
    pub fn has_city_db(&self) -> bool {
        self.city_reader.load().is_some()
    }

    /// Returns metadata of the embedded country reader (useful for diagnostics & tests).
    pub fn embedded_metadata(&self) -> &maxminddb::Metadata {
        &self.country_reader.metadata
    }

    /// Validates and atomically hot-swaps an uploaded `.mmdb` or `.mmdb.gz` city database.
    ///
    /// - Rejects payloads larger than 128 MiB with `ErrorCode::PayloadTooLarge`.
    /// - On parse/validation failure, preserves the existing city reader untouched and returns
    ///   `ErrorCode::GeoipInvalidDatabase`.
    pub fn upload_city_database(&self, raw_bytes: &[u8]) -> DomainResult<GeoipUploadResult> {
        if raw_bytes.len() > MAX_GEOIP_UPLOAD_BYTES {
            return Err(DomainError::from_code(ErrorCode::PayloadTooLarge));
        }
        if raw_bytes.is_empty() {
            return Err(DomainError::from_code(ErrorCode::GeoipInvalidDatabase));
        }

        let state = parse_and_validate_mmdb(raw_bytes)?;
        let now_ms = now_unix_ms();

        let saved_path = if let Some(ref dir) = self.storage_dir {
            std::fs::create_dir_all(dir)
                .map_err(|e| DomainError::internal(format!("创建 GeoIP 存储目录失败: {e}")))?;
            let filename = if is_gzip(raw_bytes) {
                "city.mmdb.gz"
            } else {
                "city.mmdb"
            };
            let target = dir.join(filename);
            let tmp = dir.join(format!("{filename}.tmp"));
            std::fs::write(&tmp, raw_bytes)
                .map_err(|e| DomainError::internal(format!("写入临时 GeoIP 文件失败: {e}")))?;
            std::fs::rename(&tmp, &target)
                .map_err(|e| DomainError::internal(format!("替换 GeoIP 文件失败: {e}")))?;
            Some(target.to_string_lossy().into_owned())
        } else {
            None
        };

        let result = GeoipUploadResult {
            database_type: state.database_type.clone(),
            node_count: state.node_count,
            build_epoch: state.build_epoch,
            file_size: raw_bytes.len() as u64,
            status: GeoipCityStatus::Active,
            updated_at_ms: now_ms,
        };

        // Atomic lock-free swap.
        self.city_reader.store(Arc::new(Some(state)));

        if let Some(ref db) = self.db {
            db.tx(|tx| {
                let mut settings = repo::get_system_settings(tx)?;
                settings.geoip_city_status = GeoipCityStatus::Active;
                settings.geoip_city_path = saved_path;
                settings.geoip_updated_at_ms = Some(now_ms);
                repo::set_system_settings(tx, &settings, now_ms)
            })?;
        }

        Ok(result)
    }

    /// Lock-free GeoIP lookup:
    /// 1. Normalizes IP (unmapping IPv4-mapped IPv6).
    /// 2. Detects private / loopback / CGNAT / link-local -> `GeoSource::Lan`.
    /// 3. Queries hot-swappable city reader first (if loaded), then falls back to embedded country MMDB.
    /// 4. Fills missing coordinates from the built-in ISO-3166 centroid table.
    pub fn lookup(&self, ip: IpAddr) -> GeoLocation {
        let norm = normalize_ip(ip);
        if is_lan_or_non_public(norm) {
            return GeoLocation::lan();
        }

        if let Some(ref city_state) = **self.city_reader.load() {
            if let Some(loc) = query_reader_city(&city_state.reader, norm) {
                return loc;
            }
        }

        if let Some(loc) = query_reader_city(&self.country_reader, norm) {
            return loc;
        }

        GeoLocation::unknown()
    }
}

fn parse_and_validate_mmdb(raw_bytes: &[u8]) -> DomainResult<CityReaderState> {
    let decompressed = decompress_maybe_gzip(raw_bytes)?;
    let reader = Reader::from_source(decompressed)
        .map_err(|_| DomainError::from_code(ErrorCode::GeoipInvalidDatabase))?;

    // Smoke-probe lookup to verify tree structure is readable (NotFound is fine; corrupt errors fail).
    let probe_ip = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
    match reader.lookup::<geoip2::City<'_>>(probe_ip) {
        Ok(_) | Err(maxminddb::MaxMindDBError::AddressNotFoundError(_)) => {}
        Err(_) => {
            return Err(DomainError::from_code(ErrorCode::GeoipInvalidDatabase));
        }
    }

    let database_type = reader.metadata.database_type.clone();
    let node_count = reader.metadata.node_count;
    let build_epoch = reader.metadata.build_epoch;
    Ok(CityReaderState {
        reader,
        database_type,
        node_count,
        build_epoch,
    })
}

fn query_reader_city(reader: &Reader<Vec<u8>>, ip: IpAddr) -> Option<GeoLocation> {
    let city_rec: geoip2::City<'_> = reader.lookup(ip).ok()?;
    let country_code = city_rec
        .country
        .as_ref()
        .and_then(|c| c.iso_code)
        .unwrap_or("")
        .to_owned();
    let country = city_rec
        .country
        .as_ref()
        .and_then(|c| c.names.as_ref())
        .and_then(|names| pick_localized_name(names))
        .unwrap_or_default();
    let city = city_rec
        .city
        .as_ref()
        .and_then(|c| c.names.as_ref())
        .and_then(|names| pick_localized_name(names))
        .unwrap_or_default();

    let mut lat = city_rec.location.as_ref().and_then(|l| l.latitude);
    let mut lng = city_rec.location.as_ref().and_then(|l| l.longitude);

    if (lat.is_none() || lng.is_none()) && !country_code.is_empty() {
        if let Some((clat, clng)) = country_centroid(&country_code) {
            lat = Some(clat);
            lng = Some(clng);
        }
    }

    if country_code.is_empty() && country.is_empty() && city.is_empty() && lat.is_none() {
        return None;
    }

    Some(GeoLocation {
        source: GeoSource::Geoip,
        country_code,
        country,
        city,
        lat,
        lng,
    })
}

fn pick_localized_name(names: &std::collections::BTreeMap<&str, &str>) -> Option<String> {
    names
        .get("zh-CN")
        .or_else(|| names.get("en"))
        .or_else(|| names.values().next())
        .map(|s| (*s).to_owned())
}

fn is_gzip(bytes: &[u8]) -> bool {
    bytes.len() >= 2 && bytes[0] == 0x1f && bytes[1] == 0x8b
}

fn decompress_maybe_gzip(bytes: &[u8]) -> DomainResult<Vec<u8>> {
    if !is_gzip(bytes) {
        return Ok(bytes.to_vec());
    }
    let decoder = GzDecoder::new(bytes);
    let mut limited = decoder.take((MAX_GEOIP_DECOMPRESSED_BYTES + 1) as u64);
    let mut out = Vec::new();
    limited
        .read_to_end(&mut out)
        .map_err(|_| DomainError::from_code(ErrorCode::GeoipInvalidDatabase))?;
    if out.len() > MAX_GEOIP_DECOMPRESSED_BYTES {
        return Err(DomainError::from_code(ErrorCode::PayloadTooLarge));
    }
    Ok(out)
}

// ============================================================================
// IP Parsing, Normalization, Trusted Proxy Extraction & LAN Detection
// ============================================================================

/// Parses an IP string (stripping optional surrounding whitespace, brackets, and `:port` suffix)
/// and normalizes IPv4-mapped IPv6 (`::ffff:a.b.c.d`) to IPv4.
pub fn parse_and_normalize_ip(raw: &str) -> Option<IpAddr> {
    let trimmed = raw.trim().trim_matches('"').trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Some(normalize_ip(ip));
    }
    if let Ok(sock) = trimmed.parse::<SocketAddr>() {
        return Some(normalize_ip(sock.ip()));
    }
    // Handle bracketed IPv6 without port: `[2001:db8::1]`
    if let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        if let Ok(ip) = inner.parse::<IpAddr>() {
            return Some(normalize_ip(ip));
        }
    }
    None
}

/// Extracts the real client IP using configured trusted reverse-proxy headers in priority order
/// (e.g., `X-Forwarded-For`, `X-Real-IP`), falling back to the normalized direct peer IP.
pub fn extract_client_ip(
    peer_ip: IpAddr,
    headers: &[(String, String)],
    trusted_proxy_headers: &[String],
) -> IpAddr {
    for trusted in trusted_proxy_headers {
        let trusted_trimmed = trusted.trim();
        if trusted_trimmed.is_empty() {
            continue;
        }
        for (name, value) in headers {
            if name.eq_ignore_ascii_case(trusted_trimmed) {
                // For comma-separated chains like X-Forwarded-For, take the leftmost client entry.
                for candidate in value.split(',') {
                    if let Some(ip) = parse_and_normalize_ip(candidate) {
                        return ip;
                    }
                }
            }
        }
    }
    normalize_ip(peer_ip)
}

/// Returns `true` for RFC1918 private, loopback, link-local, RFC6598 CGNAT (`100.64.0.0/10`),
/// unspecified, IPv6 ULA (`fc00::/7`), and IPv6 link-local (`fe80::/10`) addresses.
pub fn is_lan_or_non_public(ip: IpAddr) -> bool {
    match normalize_ip(ip) {
        IpAddr::V4(v4) => is_ipv4_lan(v4),
        IpAddr::V6(v6) => is_ipv6_lan(v6),
    }
}

fn is_ipv4_lan(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    v4.is_private()
        || v4.is_loopback()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_broadcast()
        // RFC 6598 Shared Address Space / CGNAT: 100.64.0.0/10
        || (o[0] == 100 && (o[1] & 0b1100_0000) == 64)
        // Current network: 0.0.0.0/8
        || o[0] == 0
}

fn is_ipv6_lan(v6: Ipv6Addr) -> bool {
    let seg0 = v6.segments()[0];
    v6.is_loopback()
        || v6.is_unspecified()
        // Unique Local Addresses (ULA): fc00::/7
        || (seg0 & 0xfe00) == 0xfc00
        // Link-local unicast: fe80::/10
        || (seg0 & 0xffc0) == 0xfe80
}
