//! Versioned, idempotent SQLite schema migration runner and connection pragma configuration.

use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{params, Connection};
use thiserror::Error;

/// Embedded initial SQLite schema SQL (`migrations/0001_initial_schema.sql`).
pub const INITIAL_SCHEMA_SQL: &str = include_str!("../../../../migrations/0001_initial_schema.sql");

struct Migration {
    version: i64,
    name: &'static str,
    sql: &'static str,
}

const MIGRATIONS: &[Migration] = &[Migration {
    version: 1,
    name: "0001_initial_schema",
    sql: INITIAL_SCHEMA_SQL,
}];

/// Errors produced when configuring SQLite pragmas or executing schema migrations.
#[derive(Debug, Error)]
pub enum MigrationError {
    #[error("SQLite error during migration: {0}")]
    Sqlite(#[from] rusqlite::Error),

    #[error("failed to apply migration v{version} ({name}): {source}")]
    ApplyFailed {
        version: i64,
        name: &'static str,
        #[source]
        source: rusqlite::Error,
    },
}

/// Applies mandatory PortGate SQLite runtime pragmas:
/// - `journal_mode = WAL`
/// - `foreign_keys = ON`
/// - `busy_timeout = 5000`
/// - `synchronous = NORMAL`
pub fn apply_pragmas(conn: &Connection) -> Result<(), MigrationError> {
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA foreign_keys = ON;
         PRAGMA busy_timeout = 5000;
         PRAGMA synchronous = NORMAL;",
    )?;
    Ok(())
}

/// Ensures `schema_migrations` exists and executes all pending versioned migrations idempotently.
///
/// Returns the number of newly applied migrations (`0` when already up to date).
pub fn run_migrations(conn: &Connection) -> Result<usize, MigrationError> {
    apply_pragmas(conn)?;

    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS schema_migrations (
             version       INTEGER PRIMARY KEY,
             name          TEXT    NOT NULL,
             applied_at_ms INTEGER NOT NULL
         );",
    )?;

    let mut applied_count = 0usize;

    for migration in MIGRATIONS {
        let already_applied: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM schema_migrations WHERE version = ?1)",
            params![migration.version],
            |row| row.get::<_, i64>(0),
        )? != 0;

        if already_applied {
            continue;
        }

        let tx = conn.unchecked_transaction()?;
        if let Err(source) = tx.execute_batch(migration.sql) {
            return Err(MigrationError::ApplyFailed {
                version: migration.version,
                name: migration.name,
                source,
            });
        }
        tx.execute(
            "INSERT INTO schema_migrations (version, name, applied_at_ms) VALUES (?1, ?2, ?3)",
            params![migration.version, migration.name, now_unix_ms()],
        )
        .map_err(|source| MigrationError::ApplyFailed {
            version: migration.version,
            name: migration.name,
            source,
        })?;
        tx.commit()?;
        applied_count += 1;
    }

    Ok(applied_count)
}

fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use tempfile::NamedTempFile;

    const EXPECTED_BUSINESS_TABLES: &[&str] = &[
        "access_rules",
        "admin_sessions",
        "admin_users",
        "approval_requests",
        "audit_logs",
        "client_artifacts",
        "identities",
        "port_leases",
        "sessions",
        "socket_mappings",
        "system_settings",
    ];

    fn open_migrated_memory_db() -> Connection {
        let conn = Connection::open_in_memory().expect("open in-memory sqlite");
        let applied = run_migrations(&conn).expect("run initial migrations");
        assert_eq!(applied, 1);
        conn
    }

    fn seed_identity(conn: &Connection, id: &str, name: &str) {
        conn.execute(
            "INSERT INTO identities (
                id, name, secret_hash, approval_mode, allowed_protocols, created_at_ms, updated_at_ms
             ) VALUES (?1, ?2, 'hash_value', 'auto', 'both', 1000, 1000)",
            params![id, name],
        )
        .expect("insert identity");
    }

    fn seed_session(
        conn: &Connection,
        id: &str,
        identity_id: &str,
        instance_id: &str,
        status: &str,
    ) -> rusqlite::Result<usize> {
        conn.execute(
            "INSERT INTO sessions (
                id, identity_id, instance_id, secret_version, platform, arch,
                client_version, remote_ip, status, last_heartbeat_at_ms, created_at_ms
             ) VALUES (?1, ?2, ?3, 1, 'linux', 'amd64', '0.1.0', '203.0.113.10', ?4, 1000, 1000)",
            params![id, identity_id, instance_id, status],
        )
    }

    fn seed_mapping(
        conn: &Connection,
        id: &str,
        session_id: &str,
        local_rule_id: &str,
        mapping_slot: i64,
        status: &str,
    ) -> rusqlite::Result<usize> {
        conn.execute(
            "INSERT INTO socket_mappings (
                id, session_id, local_rule_id, mapping_slot, protocol,
                target_ip, target_port, status, created_at_ms, updated_at_ms
             ) VALUES (?1, ?2, ?3, ?4, 'tcp', '192.168.1.50', 22, ?5, 1000, 1000)",
            params![id, session_id, local_rule_id, mapping_slot, status],
        )
    }

    #[test]
    fn all_eleven_business_tables_and_schema_migrations_exist() {
        let conn = open_migrated_memory_db();

        let mut stmt = conn
            .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'")
            .expect("prepare table list query");
        let tables: BTreeSet<String> = stmt
            .query_map([], |row| row.get::<_, String>(0))
            .expect("query tables")
            .map(|r| r.expect("table name"))
            .collect();

        let mut expected: BTreeSet<String> = EXPECTED_BUSINESS_TABLES
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
        expected.insert("schema_migrations".to_owned());

        assert_eq!(tables, expected);
        assert_eq!(EXPECTED_BUSINESS_TABLES.len(), 11);
    }

    #[test]
    fn wal_foreign_keys_and_busy_timeout_pragmas_take_effect_on_file_db() {
        let tmp = NamedTempFile::new().expect("create temp sqlite file");
        let conn = Connection::open(tmp.path()).expect("open file sqlite");

        let applied = run_migrations(&conn).expect("migrate file sqlite");
        assert_eq!(applied, 1);

        let journal_mode: String = conn
            .query_row("PRAGMA journal_mode;", [], |row| row.get(0))
            .expect("read journal_mode");
        let foreign_keys: i64 = conn
            .query_row("PRAGMA foreign_keys;", [], |row| row.get(0))
            .expect("read foreign_keys");
        let busy_timeout: i64 = conn
            .query_row("PRAGMA busy_timeout;", [], |row| row.get(0))
            .expect("read busy_timeout");

        assert_eq!(journal_mode.to_lowercase(), "wal");
        assert_eq!(foreign_keys, 1);
        assert_eq!(busy_timeout, 5000);
    }

    #[test]
    fn migrations_are_idempotent_on_rerun() {
        let conn = Connection::open_in_memory().expect("open memory sqlite");
        assert_eq!(run_migrations(&conn).expect("first run"), 1);
        assert_eq!(run_migrations(&conn).expect("second run"), 0);
        assert_eq!(run_migrations(&conn).expect("third run"), 0);

        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM schema_migrations", [], |row| row.get(0))
            .expect("count schema_migrations");
        assert_eq!(count, 1);
    }

    #[test]
    fn foreign_key_constraints_reject_orphan_rows() {
        let conn = open_migrated_memory_db();
        let err = seed_session(&conn, "sess-orphan", "missing-identity", "inst-1", "active")
            .expect_err("orphan session must fail FK constraint");
        assert!(err.to_string().contains("FOREIGN KEY"));
    }

    #[test]
    fn partial_unique_index_on_sessions_enforces_active_instance_uniqueness() {
        let conn = open_migrated_memory_db();
        seed_identity(&conn, "id-1", "site-a");

        // Positive: multiple distinct instance_ids under the same identity can be active concurrently.
        seed_session(&conn, "s-1", "id-1", "inst-a", "active").expect("inst-a active");
        seed_session(&conn, "s-2", "id-1", "inst-b", "active").expect("inst-b active");

        // Negative: same (identity_id, instance_id) in any non-terminal status must be rejected.
        for non_terminal in ["pending_approval", "active", "pending_renewal", "reconnecting"] {
            let err = seed_session(&conn, "s-dup", "id-1", "inst-a", non_terminal)
                .expect_err("duplicate non-terminal session for same instance_id must fail");
            assert!(
                err.to_string().contains("UNIQUE"),
                "expected UNIQUE error for status {non_terminal}, got: {err}"
            );
        }

        // Positive: historical terminal sessions for the same (identity_id, instance_id) may coexist.
        seed_session(&conn, "s-hist-1", "id-1", "inst-a", "expired").expect("expired history");
        seed_session(&conn, "s-hist-2", "id-1", "inst-a", "closed").expect("closed history");
        seed_session(&conn, "s-hist-3", "id-1", "inst-a", "force_closed")
            .expect("force_closed history");
        seed_session(&conn, "s-hist-4", "id-1", "inst-a", "rejected").expect("rejected history");
    }

    #[test]
    fn partial_unique_index_and_slot_uniqueness_on_socket_mappings() {
        let conn = open_migrated_memory_db();
        seed_identity(&conn, "id-1", "site-a");
        seed_session(&conn, "s-1", "id-1", "inst-a", "active").expect("session");

        // Positive: create an active listening mapping.
        seed_mapping(&conn, "m-1", "s-1", "rule-ssh", 1, "listening").expect("m-1");

        // Negative: duplicate active local_rule_id in the same session fails even with a different slot.
        for active_status in ["pending_approval", "listening", "paused_by_admin"] {
            let err = seed_mapping(&conn, "m-dup-rule", "s-1", "rule-ssh", 2, active_status)
                .expect_err("duplicate active local_rule_id must fail");
            assert!(err.to_string().contains("UNIQUE"));
        }

        // Negative: duplicate (session_id, mapping_slot) fails even if status is released/rejected.
        let err = seed_mapping(&conn, "m-dup-slot", "s-1", "rule-other", 1, "released")
            .expect_err("duplicate mapping_slot in same session must fail");
        assert!(err.to_string().contains("UNIQUE"));

        // Positive: released and rejected historical rows may share local_rule_id on fresh slots.
        seed_mapping(&conn, "m-rel", "s-1", "rule-ssh", 2, "released").expect("released history");
        seed_mapping(&conn, "m-rej", "s-1", "rule-ssh", 3, "rejected").expect("rejected history");
    }

    #[test]
    fn port_leases_composite_pk_and_non_null_mapping_id_unique_index() {
        let conn = open_migrated_memory_db();
        seed_identity(&conn, "id-1", "site-a");
        seed_session(&conn, "s-1", "id-1", "inst-a", "active").expect("session");
        seed_mapping(&conn, "m-1", "s-1", "rule-1", 1, "listening").expect("m-1");
        seed_mapping(&conn, "m-2", "s-1", "rule-2", 2, "listening").expect("m-2");

        // Positive: same port number across TCP and UDP can coexist because PK is (port, protocol).
        conn.execute(
            "INSERT INTO port_leases (port, protocol, status, mapping_id, session_id, identity_id, allocated_at_ms)
             VALUES (20001, 'tcp', 'allocated', 'm-1', 's-1', 'id-1', 1000)",
            [],
        )
        .expect("lease tcp 20001");
        conn.execute(
            "INSERT INTO port_leases (port, protocol, status, mapping_id, session_id, identity_id, allocated_at_ms)
             VALUES (20001, 'udp', 'allocated', 'm-2', 's-1', 'id-1', 1000)",
            [],
        )
        .expect("lease udp 20001");

        // Negative: duplicate (port, protocol) violates composite primary key.
        let err = conn
            .execute(
                "INSERT INTO port_leases (port, protocol, status, mapping_id, session_id, identity_id, allocated_at_ms)
                 VALUES (20001, 'tcp', 'cooling', NULL, NULL, 'id-1', 2000)",
                [],
            )
            .expect_err("duplicate (port, protocol) must fail PK");
        assert!(err.to_string().contains("UNIQUE") || err.to_string().contains("PRIMARY KEY"));

        // Negative: two leases referencing the same non-null mapping_id must fail unique index.
        let err = conn
            .execute(
                "INSERT INTO port_leases (port, protocol, status, mapping_id, session_id, identity_id, allocated_at_ms)
                 VALUES (20002, 'tcp', 'allocated', 'm-1', 's-1', 'id-1', 2000)",
                [],
            )
            .expect_err("duplicate non-null mapping_id must fail unique index");
        assert!(err.to_string().contains("UNIQUE"));

        // Positive: multiple cooling leases with mapping_id IS NULL coexist cleanly.
        conn.execute(
            "INSERT INTO port_leases (port, protocol, status, mapping_id, session_id, identity_id, allocated_at_ms, released_at_ms, cooldown_until_ms)
             VALUES (20003, 'tcp', 'cooling', NULL, NULL, 'id-1', 1000, 1500, 601500)",
            [],
        )
        .expect("cooling lease 1");
        conn.execute(
            "INSERT INTO port_leases (port, protocol, status, mapping_id, session_id, identity_id, allocated_at_ms, released_at_ms, cooldown_until_ms)
             VALUES (20004, 'tcp', 'cooling', NULL, NULL, 'id-1', 1000, 1500, 601500)",
            [],
        )
        .expect("cooling lease 2");
    }

    #[test]
    fn partial_unique_index_on_client_artifacts_enforces_single_active_per_target() {
        let conn = open_migrated_memory_db();

        // Positive: one active artifact + multiple inactive historical artifacts for (macos, universal).
        conn.execute(
            "INSERT INTO client_artifacts (id, platform, arch, version, file_path, file_size, sha256, is_active, uploaded_at_ms)
             VALUES ('art-1', 'macos', 'universal', '0.1.0', '/artifacts/mac-0.1.0.zip', 1024, 'aabb', 1, 1000)",
            [],
        )
        .expect("active macos universal");
        conn.execute(
            "INSERT INTO client_artifacts (id, platform, arch, version, file_path, file_size, sha256, is_active, uploaded_at_ms)
             VALUES ('art-2', 'macos', 'universal', '0.0.9', '/artifacts/mac-0.0.9.zip', 1000, 'ccdd', 0, 900)",
            [],
        )
        .expect("inactive historical 1");
        conn.execute(
            "INSERT INTO client_artifacts (id, platform, arch, version, file_path, file_size, sha256, is_active, uploaded_at_ms)
             VALUES ('art-3', 'macos', 'universal', '0.0.8', '/artifacts/mac-0.0.8.zip', 990, 'eeff', 0, 800)",
            [],
        )
        .expect("inactive historical 2");

        // Negative: a second active artifact for the same (platform, arch) must fail.
        let err = conn
            .execute(
                "INSERT INTO client_artifacts (id, platform, arch, version, file_path, file_size, sha256, is_active, uploaded_at_ms)
                 VALUES ('art-4', 'macos', 'universal', '0.2.0', '/artifacts/mac-0.2.0.zip', 1100, '1122', 1, 2000)",
                [],
            )
            .expect_err("second active artifact for same (platform, arch) must fail");
        assert!(err.to_string().contains("UNIQUE"));

        // Positive: a different (platform, arch) can simultaneously be active.
        conn.execute(
            "INSERT INTO client_artifacts (id, platform, arch, version, file_path, file_size, sha256, is_active, uploaded_at_ms)
             VALUES ('art-linux', 'linux', 'amd64', '0.1.0', '/artifacts/linux-amd64.zip', 2048, '5566', 1, 2000)",
            [],
        )
        .expect("active linux amd64");

        // Negative: universal arch is forbidden on non-macOS platforms by CHECK constraint.
        let err = conn
            .execute(
                "INSERT INTO client_artifacts (id, platform, arch, version, file_path, file_size, sha256, is_active, uploaded_at_ms)
                 VALUES ('art-bad', 'linux', 'universal', '0.1.0', '/artifacts/linux.zip', 100, '3344', 1, 2000)",
                [],
            )
            .expect_err("universal arch on linux must fail CHECK");
        assert!(err.to_string().contains("CHECK"));
    }

    #[test]
    fn access_rules_scope_check_and_uniqueness() {
        let conn = open_migrated_memory_db();

        conn.execute(
            "INSERT INTO access_rules (id, scope_type, scope_id, cidr, enabled, remark, created_at_ms)
             VALUES ('r-1', 'global', '', '203.0.113.0/24', 1, 'HQ', 1000)",
            [],
        )
        .expect("global rule");

        // Negative: duplicate CIDR in same scope fails unique index.
        let err = conn
            .execute(
                "INSERT INTO access_rules (id, scope_type, scope_id, cidr, enabled, remark, created_at_ms)
                 VALUES ('r-2', 'global', '', '203.0.113.0/24', 1, 'dup', 1001)",
                [],
            )
            .expect_err("duplicate global CIDR must fail");
        assert!(err.to_string().contains("UNIQUE"));

        // Negative: global rule with non-empty scope_id fails CHECK.
        let err = conn
            .execute(
                "INSERT INTO access_rules (id, scope_type, scope_id, cidr, enabled, remark, created_at_ms)
                 VALUES ('r-3', 'global', 'sess-1', '198.51.100.0/24', 1, 'bad', 1002)",
                [],
            )
            .expect_err("global rule with scope_id must fail CHECK");
        assert!(err.to_string().contains("CHECK"));

        // Negative: session rule with empty scope_id fails CHECK.
        let err = conn
            .execute(
                "INSERT INTO access_rules (id, scope_type, scope_id, cidr, enabled, remark, created_at_ms)
                 VALUES ('r-4', 'session', '', '198.51.100.0/24', 1, 'bad', 1003)",
                [],
            )
            .expect_err("session rule without scope_id must fail CHECK");
        assert!(err.to_string().contains("CHECK"));
    }
}
