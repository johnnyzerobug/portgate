//! Comprehensive unit tests for Wave 1B infrastructure services:
//! - Lock-free offline GeoIP (LAN detection, embedded `.mmdb.gz` country lookup via real
//!   `maxminddb::Reader::from_source` + centroid coordinates, trusted proxy IP extraction,
//!   city `.mmdb.gz` hot-swap, corrupt upload rejection retaining prior database).
//! - Asynchronous batched SQLite audit logger (`flush()`, recursive sensitive-key redaction).
//! - Zero-tamper signed ZIP dynamic packer (byte-for-byte intact binary & `.app.zip` preservation,
//!   in-memory `portgate-bootstrap.json` verification, `X-Package-SHA256`, zero disk leakage)
//!   & Linux 10-minute burn-after-reading bootstrap token store (`chmod 600` script).

use std::io::{Cursor, Write};
use std::net::{IpAddr, Ipv4Addr};

use portgate_protocol::{
    ActorType, AllowedProtocols, ApprovalMode, Arch, AuditEventType, BootstrapConfig, ErrorCode,
    GeoSource, IdentityStatus, PaginationQuery, Platform,
};
use serde_json::json;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

use crate::db::models::AuditLogFilter;
use crate::db::Database;
use crate::domain::crypto::{sha256_hex, MasterKey, SecretVerifyResult};
use crate::domain::events::EventBus;
use crate::domain::identity::{IdentityService, IdentityUpsertInput};
use crate::domain::runtime::RuntimeRegistry;
use crate::services::audit::{sanitize_audit_value, AuditEntry, AuditLogger};
use crate::services::geoip::{extract_client_ip, GeoIpService};
use crate::services::mmdb_builder::{MmdbBuilder, MmdbValue};
use crate::services::packer::{
    read_zip_entry_bytes, PackageService, LINUX_BOOTSTRAP_TOKEN_TTL_MS,
};

const NOW_MS: i64 = 1_750_000_000_000;

// ============================================================================
// 1. Offline GeoIP: LAN, Embedded Country MMDB, Proxy Headers & City Hot-Swap
// ============================================================================

#[test]
fn geoip_lan_embedded_country_mmdb_and_city_hot_swap() {
    let tmp = tempfile::tempdir().unwrap();
    let db = Database::open_in_memory().unwrap();
    let geoip = GeoIpService::new_with_persistence(db, tmp.path()).unwrap();

    // Verify embedded database is genuine MaxMindDB v2 loaded via maxminddb::Reader.
    let meta = geoip.embedded_metadata();
    assert_eq!(meta.database_type, "GeoLite2-Country");
    assert_eq!(meta.binary_format_major_version, 2);
    assert!(meta.node_count > 100);
    assert!(!geoip.has_city_db());

    // Private / loopback / link-local / CGNAT / ULA / IPv4-mapped LAN addresses -> GeoSource::Lan.
    for raw in [
        "127.0.0.1",
        "10.20.30.40",
        "172.16.5.9",
        "192.168.100.1",
        "169.254.12.34",
        "100.64.55.66",
        "::1",
        "fc00::1234",
        "fe80::1",
        "::ffff:192.168.1.50",
    ] {
        let ip: IpAddr = raw.parse().unwrap();
        let loc = geoip.lookup(ip);
        assert_eq!(loc.source, GeoSource::Lan, "expected LAN for {raw}");
        assert!(loc.lat.is_none());
    }

    // Embedded country MMDB resolves major global IPs + populates centroid coordinates!
    let cn = geoip.lookup("114.114.114.114".parse().unwrap());
    assert_eq!(cn.source, GeoSource::Geoip);
    assert_eq!(cn.country_code, "CN");
    assert_eq!(cn.country, "中国");
    assert!(cn.lat.is_some() && cn.lng.is_some());

    let us = geoip.lookup("8.8.8.8".parse().unwrap());
    assert_eq!(us.source, GeoSource::Geoip);
    assert_eq!(us.country_code, "US");
    assert!(us.lat.is_some() && us.lng.is_some());

    // IPv4-mapped IPv6 and native IPv6 both work seamlessly.
    let us_mapped = geoip.lookup("::ffff:8.8.8.8".parse().unwrap());
    assert_eq!(us_mapped.country_code, "US");

    let us_v6 = geoip.lookup("2001:4860:4860::8888".parse().unwrap());
    assert_eq!(us_v6.country_code, "US");

    // Trusted proxy header extraction & normalization (strips port & maps IPv6->IPv4).
    let headers = vec![
        ("X-Forwarded-For".to_owned(), "114.114.114.114:54321, 10.0.0.1".to_owned()),
        ("X-Real-IP".to_owned(), "8.8.8.8".to_owned()),
    ];
    let extracted = extract_client_ip(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        &headers,
        &["X-Forwarded-For".to_owned()],
    );
    assert_eq!(extracted, IpAddr::V4(Ipv4Addr::new(114, 114, 114, 114)));

    // Untrusted headers ignored -> falls back to direct peer IP.
    let fallback = extract_client_ip(
        "::ffff:203.0.113.9".parse().unwrap(),
        &headers,
        &[],
    );
    assert_eq!(fallback, IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)));

    // Build a genuine City-level `.mmdb.gz` and hot-swap it!
    let mut city_builder = MmdbBuilder::new("GeoLite2-City", "Test City Database");
    city_builder.insert_cidr(
        "114.114.114.0/24",
        &MmdbValue::city_record("CN", "China", "中国", "Shanghai", "上海", 31.2304, 121.4737),
    );
    let city_gz = city_builder.build_gzipped();

    let upload_res = geoip.upload_city_database(&city_gz).unwrap();
    assert_eq!(upload_res.database_type, "GeoLite2-City");
    assert!(geoip.has_city_db());

    let sh = geoip.lookup("114.114.114.114".parse().unwrap());
    assert_eq!(sh.source, GeoSource::Geoip);
    assert_eq!(sh.country_code, "CN");
    assert_eq!(sh.city, "上海");
    assert_eq!(sh.lat, Some(31.2304));
    assert_eq!(sh.lng, Some(121.4737));

    // Unlisted IP in city DB seamlessly falls back to embedded country DB!
    let us_fallback = geoip.lookup("8.8.8.8".parse().unwrap());
    assert_eq!(us_fallback.country_code, "US");

    // Uploading corrupt bytes fails with GEOIP_INVALID_DATABASE and RETAINS existing city DB!
    let corrupt_err = geoip
        .upload_city_database(b"definitely-not-a-valid-maxmind-db")
        .unwrap_err();
    assert_eq!(corrupt_err.code, ErrorCode::GeoipInvalidDatabase);

    let still_sh = geoip.lookup("114.114.114.114".parse().unwrap());
    assert_eq!(still_sh.city, "上海");
    assert_eq!(still_sh.lat, Some(31.2304));
}

// ============================================================================
// 2. Asynchronous Batched Audit Logger & Mandatory Sensitive-Key Redaction
// ============================================================================

#[tokio::test]
async fn async_batched_audit_logger_flushes_and_redacts_secrets() {
    let db = Database::open_in_memory().unwrap();
    let (audit, worker) = AuditLogger::spawn(db.clone());

    let sanitized = sanitize_audit_value(json!({
        "username": "admin",
        "password": "my-clear-password",
        "nested": {
            "identity_secret": "super-secret-value",
            "csrf_token": "tok-123",
            "safe_note": "visible"
        },
        "items": [
            { "authorization": "Bearer xyz", "port": 20001 }
        ]
    }));
    assert_eq!(sanitized["username"], "admin");
    assert_eq!(sanitized["password"], "[REDACTED]");
    assert_eq!(sanitized["nested"]["identity_secret"], "[REDACTED]");
    assert_eq!(sanitized["nested"]["csrf_token"], "[REDACTED]");
    assert_eq!(sanitized["nested"]["safe_note"], "visible");
    assert_eq!(sanitized["items"][0]["authorization"], "[REDACTED]");
    assert_eq!(sanitized["items"][0]["port"], 20001);

    for i in 0..15 {
        audit.record(AuditEntry {
            event_type: AuditEventType::AdminLoginSuccess,
            actor_type: ActorType::Admin,
            actor_name: "admin".to_owned(),
            identity_id: None,
            session_id: None,
            mapping_id: None,
            remote_ip: "203.0.113.1".to_owned(),
            detail: json!({
                "seq": i,
                "secret": "LEAK_TEST_SECRET_VALUE",
                "password_plain": "LEAK_TEST_PASSWORD",
                "cookie": "session=LEAK_TEST_COOKIE",
            }),
            created_at_ms: Some(NOW_MS + i),
        });
    }

    audit.flush().await.expect("flush audit batch");

    let page = audit
        .list(&AuditLogFilter::default(), &PaginationQuery::default())
        .unwrap();
    assert_eq!(page.total, 15);
    for rec in &page.items {
        assert!(!rec.detail_json.contains("LEAK_TEST_SECRET_VALUE"));
        assert!(!rec.detail_json.contains("LEAK_TEST_PASSWORD"));
        assert!(!rec.detail_json.contains("LEAK_TEST_COOKIE"));
        assert!(rec.detail_json.contains("[REDACTED]"));
    }

    drop(audit);
    worker.await.unwrap();
}

// ============================================================================
// 3. Zero-Tamper Signed ZIP Packer & Linux One-Time Bootstrap Token Store
// ============================================================================

#[test]
fn zero_tamper_zip_packaging_and_linux_one_time_bootstrap_tokens() {
    let tmp = tempfile::tempdir().unwrap();
    let db = Database::open_in_memory().unwrap();
    let master_key = MasterKey::generate();
    let runtime = RuntimeRegistry::new();
    let events = EventBus::default();
    let audit = AuditLogger::sync_only(db.clone());
    let identities = IdentityService::new(
        db.clone(),
        master_key.clone(),
        runtime,
        events,
        audit,
    );
    let packer = PackageService::new(db.clone(), master_key.clone(), tmp.path());

    let id = identities
        .create(
            IdentityUpsertInput {
                name: "plant-north-01".to_owned(),
                group_tag: "north".to_owned(),
                remark: "field box".to_owned(),
                approval_mode: ApprovalMode::Auto,
                max_concurrent_sessions: 3,
                max_mappings_per_session: 10,
                allowed_protocols: AllowedProtocols::Both,
                max_single_duration_sec: 7200,
                max_total_duration_sec: 14400,
                bandwidth_limit_kbps: 0,
                total_expires_at_ms: None,
            },
            "admin",
            "127.0.0.1",
            NOW_MS,
        )
        .unwrap();

    // Missing artifact returns ARTIFACT_NOT_AVAILABLE.
    let missing = packer
        .build_identity_package(&id.id, Platform::Linux, Arch::Amd64, None)
        .unwrap_err();
    assert_eq!(missing.code, ErrorCode::ArtifactNotAvailable);

    // Upload presigned Linux ELF-like binary (arbitrary raw bytes).
    let linux_bin_v1: Vec<u8> = [b"\x7fELF\x02\x01\x01\x00".as_slice(), &[0xAB; 4096]].concat();
    let art_v1 = packer
        .register_artifact(
            Platform::Linux,
            Arch::Amd64,
            "0.1.0",
            "portgate-linux-amd64",
            &linux_bin_v1,
            NOW_MS,
        )
        .unwrap();
    assert!(art_v1.is_active);
    assert_eq!(art_v1.sha256, sha256_hex(&linux_bin_v1));

    // Upload v2 -> supersedes v1 as unique active artifact for (linux, amd64).
    let linux_bin_v2: Vec<u8> = [b"\x7fELF\x02\x01\x01\x00".as_slice(), &[0xCD; 8192]].concat();
    let art_v2 = packer
        .register_artifact(
            Platform::Linux,
            Arch::Amd64,
            "0.2.0",
            "portgate-linux-amd64",
            &linux_bin_v2,
            NOW_MS + 100,
        )
        .unwrap();
    assert!(art_v2.is_active);
    assert_eq!(packer.list_active_artifacts().unwrap().len(), 1);

    // Dynamically package ZIP in memory and verify byte-for-byte zero tampering!
    let pkg = packer
        .build_identity_package(&id.id, Platform::Linux, Arch::Amd64, None)
        .unwrap();
    assert_eq!(pkg.package_sha256, sha256_hex(&pkg.zip_bytes));
    assert_eq!(pkg.artifact_sha256, art_v2.sha256);

    let extracted_bin = read_zip_entry_bytes(&pkg.zip_bytes, "portgate").expect("portgate entry");
    assert_eq!(extracted_bin, linux_bin_v2, "presigned binary MUST be byte-for-byte intact");

    let extracted_cfg_bytes =
        read_zip_entry_bytes(&pkg.zip_bytes, "portgate-bootstrap.json").expect("bootstrap entry");
    let cfg: BootstrapConfig = serde_json::from_slice(&extracted_cfg_bytes).unwrap();
    cfg.validate().unwrap();
    assert_eq!(cfg.identity_id, id.id);
    assert_eq!(cfg.identity_name, id.name);
    assert_eq!(
        master_key.verify_identity_secret(&id, &cfg.identity_secret),
        SecretVerifyResult::Valid
    );

    // Verify ZERO plaintext bootstrap files were left on disk in artifacts_dir.
    for entry in std::fs::read_dir(tmp.path()).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().into_owned();
        assert!(!name.contains("bootstrap"), "no bootstrap file may touch disk: {name}");
    }

    // Also verify presigned macOS `.app.zip` bundle entries are raw-copied byte-for-byte intact!
    let mac_macho = b"\xcf\xfa\xed\xfeSIGNED_MACOS_APP_BINARY_PAYLOAD";
    let mut mac_zip_cursor = Cursor::new(Vec::new());
    {
        let mut w = ZipWriter::new(&mut mac_zip_cursor);
        let opts = SimpleFileOptions::default()
            .compression_method(CompressionMethod::Deflated)
            .unix_permissions(0o755);
        w.start_file("PortGate.app/Contents/MacOS/PortGate", opts).unwrap();
        w.write_all(mac_macho).unwrap();
        w.finish().unwrap();
    }
    packer
        .register_artifact(
            Platform::Macos,
            Arch::Universal,
            "0.2.0",
            "PortGate.app.zip",
            &mac_zip_cursor.into_inner(),
            NOW_MS + 200,
        )
        .unwrap();

    let mac_pkg = packer
        .build_identity_package(&id.id, Platform::Macos, Arch::Universal, None)
        .unwrap();
    let extracted_macho =
        read_zip_entry_bytes(&mac_pkg.zip_bytes, "PortGate.app/Contents/MacOS/PortGate").unwrap();
    assert_eq!(extracted_macho, mac_macho);
    assert!(read_zip_entry_bytes(&mac_pkg.zip_bytes, "portgate-bootstrap.json").is_some());

    // Linux 10-minute one-time bootstrap token (burn-after-reading!).
    let tok = packer
        .create_linux_bootstrap_token(&id.id, Arch::Amd64, "https://pg.example.com", NOW_MS + 300)
        .unwrap();
    assert_eq!(tok.expires_at_ms, NOW_MS + 300 + LINUX_BOOTSTRAP_TOKEN_TTL_MS);
    assert!(tok.command.contains(&tok.download_url));

    let consumed = packer
        .consume_linux_bootstrap_token(&tok.token, None, NOW_MS + 400)
        .unwrap();
    assert!(consumed.script.contains("chmod 600"));
    assert!(consumed.script.contains(&cfg.identity_secret));

    // Replaying the same token immediately fails with TOKEN_INVALID_OR_EXPIRED!
    let replay_err = packer
        .consume_linux_bootstrap_token(&tok.token, None, NOW_MS + 401)
        .unwrap_err();
    assert_eq!(replay_err.code, ErrorCode::TokenInvalidOrExpired);

    // Expired token fails with TOKEN_INVALID_OR_EXPIRED!
    let tok2 = packer
        .create_linux_bootstrap_token(&id.id, Arch::Amd64, "https://pg.example.com", NOW_MS + 500)
        .unwrap();
    let exp_err = packer
        .consume_linux_bootstrap_token(
            &tok2.token,
            None,
            NOW_MS + 500 + LINUX_BOOTSTRAP_TOKEN_TTL_MS + 1,
        )
        .unwrap_err();
    assert_eq!(exp_err.code, ErrorCode::TokenInvalidOrExpired);

    // Token invalidated if identity secret is rotated before consumption!
    let tok3 = packer
        .create_linux_bootstrap_token(&id.id, Arch::Amd64, "https://pg.example.com", NOW_MS + 600)
        .unwrap();
    identities
        .rotate_secret(&id.id, "admin", "127.0.0.1", NOW_MS + 700)
        .unwrap();
    let rotated_err = packer
        .consume_linux_bootstrap_token(&tok3.token, None, NOW_MS + 800)
        .unwrap_err();
    assert_eq!(rotated_err.code, ErrorCode::TokenInvalidOrExpired);

    // Disabled identity blocked from downloading delivery package.
    identities
        .toggle(&id.id, IdentityStatus::Disabled, "admin", "127.0.0.1", NOW_MS + 900)
        .unwrap();
    let dis_err = packer
        .build_identity_package(&id.id, Platform::Linux, Arch::Amd64, None)
        .unwrap_err();
    assert_eq!(dis_err.code, ErrorCode::IdentityDisabled);
}

#[test]
fn def002_linux_bootstrap_script_aligns_root_and_non_root_config_dirs() {
    let tmp = tempfile::tempdir().unwrap();
    let db = Database::open_in_memory().unwrap();
    let master_key = MasterKey::generate();
    let runtime = RuntimeRegistry::new();
    let events = EventBus::default();
    let audit = AuditLogger::sync_only(db.clone());
    let identities = IdentityService::new(
        db.clone(),
        master_key.clone(),
        runtime,
        events,
        audit,
    );
    let packer = PackageService::new(db.clone(), master_key, tmp.path());

    let id = identities
        .create(
            IdentityUpsertInput {
                name: "linux-root-align".to_owned(),
                group_tag: "ops".to_owned(),
                remark: String::new(),
                approval_mode: ApprovalMode::Auto,
                max_concurrent_sessions: 2,
                max_mappings_per_session: 5,
                allowed_protocols: AllowedProtocols::Both,
                max_single_duration_sec: 3600,
                max_total_duration_sec: 7200,
                bandwidth_limit_kbps: 0,
                total_expires_at_ms: None,
            },
            "admin",
            "127.0.0.1",
            NOW_MS,
        )
        .unwrap();

    packer
        .register_artifact(
            Platform::Linux,
            Arch::Amd64,
            "0.3.0",
            "portgate-linux-amd64",
            b"\x7fELF-MOCK-LINUX-BIN",
            NOW_MS,
        )
        .unwrap();

    let tok = packer
        .create_linux_bootstrap_token(&id.id, Arch::Amd64, "https://pg.example.com", NOW_MS + 10)
        .unwrap();
    let consumed = packer
        .consume_linux_bootstrap_token_with_quic(&tok.token, None, false, NOW_MS + 20)
        .unwrap();

    assert!(consumed.script.contains("if [ \"$(id -u)\" = \"0\" ]; then"));
    assert!(consumed.script.contains("CONFIG_DIR=\"/etc/portgate\""));
    assert!(consumed
        .script
        .contains("CONFIG_DIR=\"${XDG_CONFIG_HOME:-$HOME/.config}/portgate\""));
    assert!(consumed.script.contains("chmod 700 \"$CONFIG_DIR\""));
    assert!(consumed.script.contains("chmod 600 \"$BOOTSTRAP_FILE\""));
    assert!(consumed.script.contains("\"enable_quic\": false"));

    #[cfg(unix)]
    {
        use std::io::Write as _;
        use std::process::{Command, Stdio};

        // Validate POSIX `/bin/sh` syntax cleanly.
        let mut child = Command::new("sh")
            .arg("-n")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn sh -n");
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(consumed.script.as_bytes())
            .unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "generated script failed `sh -n`: {}",
            String::from_utf8_lossy(&output.stderr)
        );

        // Extract the CONFIG_DIR selection block and evaluate both uid=0 and uid=1000 branches in POSIX sh.
        let dir_block: String = consumed
            .script
            .lines()
            .take_while(|line| !line.starts_with("mkdir -p"))
            .skip(1) // skip shebang
            .collect::<Vec<_>>()
            .join("\n");

        let root_eval = Command::new("sh")
            .arg("-c")
            .arg(format!("id() {{ echo 0; }}\n{dir_block}\nprintf '%s' \"$CONFIG_DIR\""))
            .output()
            .expect("eval root branch");
        assert!(root_eval.status.success());
        assert_eq!(String::from_utf8_lossy(&root_eval.stdout), "/etc/portgate");

        let user_eval = Command::new("sh")
            .env("HOME", "/home/alice")
            .env_remove("XDG_CONFIG_HOME")
            .arg("-c")
            .arg(format!("id() {{ echo 1000; }}\n{dir_block}\nprintf '%s' \"$CONFIG_DIR\""))
            .output()
            .expect("eval non-root branch");
        assert!(user_eval.status.success());
        assert_eq!(
            String::from_utf8_lossy(&user_eval.stdout),
            "/home/alice/.config/portgate"
        );

        let xdg_eval = Command::new("sh")
            .env("HOME", "/home/alice")
            .env("XDG_CONFIG_HOME", "/var/custom-cfg")
            .arg("-c")
            .arg(format!("id() {{ echo 1000; }}\n{dir_block}\nprintf '%s' \"$CONFIG_DIR\""))
            .output()
            .expect("eval XDG_CONFIG_HOME branch");
        assert!(xdg_eval.status.success());
        assert_eq!(
            String::from_utf8_lossy(&xdg_eval.stdout),
            "/var/custom-cfg/portgate"
        );
    }
}
