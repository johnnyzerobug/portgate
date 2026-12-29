//! Serialized SQLite WAL database wrapper and repository functions for all 11 business tables.

use std::path::Path;
use std::str::FromStr;
use std::sync::Arc;

use parking_lot::Mutex;
use portgate_protocol::{
    ApprovalStatus, ApprovalType, Arch, ErrorCode, GeoSource, IdentityStatus, MappingProtocol,
    MappingStatus, Paginated, PaginationQuery, Platform, ScopeType, SessionStatus, TargetHealth,
};
use rusqlite::{params, Connection, OptionalExtension, Row, Transaction, TransactionBehavior};

use crate::db::migrations::{apply_pragmas, run_migrations};
use crate::db::models::{
    AccessRuleRecord, AdminSessionRecord, AdminUserRecord, ApprovalFilter, ApprovalListItem,
    ApprovalRecord, AuditLogFilter, AuditLogRecord, ClientArtifactRecord, IdentityFilter,
    IdentityListItem, IdentityRecord, PortLeaseFilter, PortLeaseListItem, PortLeaseRecord,
    PortPoolConfig, SessionFilter, SessionListItem, SessionRecord, SocketMappingRecord,
    SystemSettingsRecord,
};
use crate::domain::error::{DomainError, DomainResult};

pub const SETTING_PORT_POOL_CONFIG: &str = "port_pool_config";
pub const SETTING_SYSTEM_SETTINGS: &str = "system_settings";

/// Thread-safe SQLite WAL database handle using serialized single-connection access
/// (`parking_lot::Mutex<Connection>`) to eliminate `SQLITE_BUSY` write lock contention.
#[derive(Clone)]
pub struct Database {
    conn: Arc<Mutex<Connection>>,
}

impl std::fmt::Debug for Database {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Database").finish_non_exhaustive()
    }
}

impl Database {
    /// Opens a file-backed SQLite database, applies WAL/FK/busy_timeout pragmas,
    /// and runs all versioned migrations idempotently.
    pub fn open(path: impl AsRef<Path>) -> DomainResult<Self> {
        if let Some(parent) = path.as_ref().parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|e| {
                    DomainError::internal(format!("创建数据库目录失败: {e}"))
                })?;
            }
        }
        let conn = Connection::open(path)?;
        apply_pragmas(&conn)?;
        run_migrations(&conn)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    /// Opens an in-memory SQLite database with pragmas and migrations applied (for tests).
    pub fn open_in_memory() -> DomainResult<Self> {
        let conn = Connection::open_in_memory()?;
        apply_pragmas(&conn)?;
        run_migrations(&conn)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    /// Executes a closure with shared read/write access to the serialized SQLite connection.
    pub fn with_conn<T, F>(&self, f: F) -> DomainResult<T>
    where
        F: FnOnce(&Connection) -> DomainResult<T>,
    {
        let guard = self.conn.lock();
        f(&guard)
    }

    /// Executes an atomic `IMMEDIATE` SQLite transaction. Rolls back automatically on error.
    pub fn tx<T, F>(&self, f: F) -> DomainResult<T>
    where
        F: FnOnce(&Transaction<'_>) -> DomainResult<T>,
    {
        let mut guard = self.conn.lock();
        let tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let res = f(&tx)?;
        tx.commit()?;
        Ok(res)
    }
}

// ============================================================================
// Parsing Helpers
// ============================================================================

fn parse_enum<T: FromStr>(raw: &str, col: &str) -> rusqlite::Result<T>
where
    T::Err: std::fmt::Display,
{
    raw.parse::<T>().map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(
            0,
            rusqlite::types::Type::Text,
            Box::new(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("invalid enum in column '{col}': {raw} ({e})"),
            )),
        )
    })
}

fn is_unique_violation(err: &rusqlite::Error) -> bool {
    match err {
        rusqlite::Error::SqliteFailure(code, _) => {
            code.code == rusqlite::ErrorCode::ConstraintViolation
                && (code.extended_code == 2067 || code.extended_code == 1555)
        }
        _ => err.to_string().contains("UNIQUE"),
    }
}

// ============================================================================
// Row Mappers
// ============================================================================

fn map_admin_user(row: &Row<'_>) -> rusqlite::Result<AdminUserRecord> {
    Ok(AdminUserRecord {
        id: row.get(0)?,
        username: row.get(1)?,
        password_hash: row.get(2)?,
        failed_attempts: row.get::<_, i64>(3)? as u32,
        locked_until_ms: row.get(4)?,
        last_login_at_ms: row.get(5)?,
        created_at_ms: row.get(6)?,
        updated_at_ms: row.get(7)?,
    })
}

fn map_admin_session(row: &Row<'_>) -> rusqlite::Result<AdminSessionRecord> {
    Ok(AdminSessionRecord {
        id: row.get(0)?,
        admin_id: row.get(1)?,
        token_hash: row.get(2)?,
        remote_ip: row.get(3)?,
        user_agent: row.get(4)?,
        expires_at_ms: row.get(5)?,
        revoked_at_ms: row.get(6)?,
        created_at_ms: row.get(7)?,
    })
}

fn map_identity(row: &Row<'_>) -> rusqlite::Result<IdentityRecord> {
    let approval_mode: String = row.get(6)?;
    let allowed_protocols: String = row.get(9)?;
    let status: String = row.get(14)?;
    Ok(IdentityRecord {
        id: row.get(0)?,
        name: row.get(1)?,
        group_tag: row.get(2)?,
        remark: row.get(3)?,
        secret_hash: row.get(4)?,
        secret_version: row.get::<_, i64>(5)? as u32,
        approval_mode: parse_enum(&approval_mode, "approval_mode")?,
        max_concurrent_sessions: row.get::<_, i64>(7)? as u32,
        max_mappings_per_session: row.get::<_, i64>(8)? as u32,
        allowed_protocols: parse_enum(&allowed_protocols, "allowed_protocols")?,
        max_single_duration_sec: row.get::<_, i64>(10)? as u64,
        max_total_duration_sec: row.get::<_, i64>(11)? as u64,
        bandwidth_limit_kbps: row.get::<_, i64>(12)? as u64,
        total_expires_at_ms: row.get(13)?,
        status: parse_enum(&status, "status")?,
        created_at_ms: row.get(15)?,
        updated_at_ms: row.get(16)?,
    })
}

fn map_session(row: &Row<'_>) -> rusqlite::Result<SessionRecord> {
    let platform: String = row.get(6)?;
    let arch: String = row.get(7)?;
    let geo_source: String = row.get(10)?;
    let status: String = row.get(16)?;
    Ok(SessionRecord {
        id: row.get(0)?,
        identity_id: row.get(1)?,
        instance_id: row.get(2)?,
        secret_version: row.get::<_, i64>(3)? as u32,
        session_remark: row.get(4)?,
        hostname: row.get(5)?,
        platform: parse_enum(&platform, "platform")?,
        arch: parse_enum(&arch, "arch")?,
        client_version: row.get(8)?,
        remote_ip: row.get(9)?,
        geo_source: parse_enum(&geo_source, "geo_source")?,
        geo_country_code: row.get(11)?,
        geo_country: row.get(12)?,
        geo_city: row.get(13)?,
        geo_lat: row.get(14)?,
        geo_lng: row.get(15)?,
        status: parse_enum(&status, "status")?,
        expires_at_ms: row.get(17)?,
        renew_count: row.get::<_, i64>(18)? as u32,
        total_granted_sec: row.get::<_, i64>(19)? as u64,
        last_heartbeat_at_ms: row.get(20)?,
        rtt_ms: row.get::<_, i64>(21)? as u64,
        grace_until_ms: row.get(22)?,
        terminate_reason: row.get(23)?,
        created_at_ms: row.get(24)?,
        closed_at_ms: row.get(25)?,
    })
}

fn map_socket_mapping(row: &Row<'_>) -> rusqlite::Result<SocketMappingRecord> {
    let protocol: String = row.get(4)?;
    let status: String = row.get(9)?;
    let target_health: String = row.get(10)?;
    Ok(SocketMappingRecord {
        id: row.get(0)?,
        session_id: row.get(1)?,
        local_rule_id: row.get(2)?,
        mapping_slot: row.get::<_, i64>(3)? as u16,
        protocol: parse_enum(&protocol, "protocol")?,
        target_ip: row.get(5)?,
        target_port: row.get::<_, i64>(6)? as u16,
        remark: row.get(7)?,
        public_port: row.get::<_, Option<i64>>(8)?.map(|p| p as u16),
        status: parse_enum(&status, "status")?,
        target_health: parse_enum(&target_health, "target_health")?,
        target_health_msg: row.get(11)?,
        active_conns: row.get::<_, i64>(12)? as u64,
        bytes_in: row.get::<_, i64>(13)? as u64,
        bytes_out: row.get::<_, i64>(14)? as u64,
        created_at_ms: row.get(15)?,
        updated_at_ms: row.get(16)?,
    })
}

fn map_approval(row: &Row<'_>) -> rusqlite::Result<ApprovalRecord> {
    let request_type: String = row.get(3)?;
    let status: String = row.get(7)?;
    Ok(ApprovalRecord {
        id: row.get(0)?,
        identity_id: row.get(1)?,
        session_id: row.get(2)?,
        request_type: parse_enum(&request_type, "request_type")?,
        payload_json: row.get(4)?,
        requested_duration_sec: row.get::<_, Option<i64>>(5)?.map(|v| v as u64),
        granted_duration_sec: row.get::<_, Option<i64>>(6)?.map(|v| v as u64),
        status: parse_enum(&status, "status")?,
        decision_note: row.get(8)?,
        created_at_ms: row.get(9)?,
        decided_at_ms: row.get(10)?,
    })
}

fn map_port_lease(row: &Row<'_>) -> rusqlite::Result<PortLeaseRecord> {
    let protocol: String = row.get(1)?;
    let status: String = row.get(2)?;
    Ok(PortLeaseRecord {
        port: row.get::<_, i64>(0)? as u16,
        protocol: parse_enum(&protocol, "protocol")?,
        status: parse_enum(&status, "status")?,
        mapping_id: row.get(3)?,
        session_id: row.get(4)?,
        identity_id: row.get(5)?,
        allocated_at_ms: row.get(6)?,
        released_at_ms: row.get(7)?,
        cooldown_until_ms: row.get(8)?,
    })
}

fn map_access_rule(row: &Row<'_>) -> rusqlite::Result<AccessRuleRecord> {
    let scope_type: String = row.get(1)?;
    Ok(AccessRuleRecord {
        id: row.get(0)?,
        scope_type: parse_enum(&scope_type, "scope_type")?,
        scope_id: row.get(2)?,
        cidr: row.get(3)?,
        enabled: row.get::<_, i64>(4)? != 0,
        remark: row.get(5)?,
        created_at_ms: row.get(6)?,
    })
}

fn map_audit_log(row: &Row<'_>) -> rusqlite::Result<AuditLogRecord> {
    let actor_type: String = row.get(2)?;
    Ok(AuditLogRecord {
        id: row.get(0)?,
        event_type: row.get(1)?,
        actor_type: parse_enum(&actor_type, "actor_type")?,
        actor_name: row.get(3)?,
        identity_id: row.get(4)?,
        session_id: row.get(5)?,
        mapping_id: row.get(6)?,
        remote_ip: row.get(7)?,
        detail_json: row.get(8)?,
        created_at_ms: row.get(9)?,
    })
}

fn map_client_artifact(row: &Row<'_>) -> rusqlite::Result<ClientArtifactRecord> {
    let platform: String = row.get(1)?;
    let arch: String = row.get(2)?;
    Ok(ClientArtifactRecord {
        id: row.get(0)?,
        platform: parse_enum(&platform, "platform")?,
        arch: parse_enum(&arch, "arch")?,
        version: row.get(3)?,
        file_path: row.get(4)?,
        file_size: row.get::<_, i64>(5)? as u64,
        sha256: row.get(6)?,
        is_active: row.get::<_, i64>(7)? != 0,
        uploaded_at_ms: row.get(8)?,
    })
}

// ============================================================================
// Table 1 & 2: Admin Users & Admin Sessions
// ============================================================================

pub fn count_admin_users(conn: &Connection) -> DomainResult<u64> {
    let count: i64 = conn.query_row("SELECT COUNT(*) FROM admin_users", [], |r| r.get(0))?;
    Ok(count as u64)
}

pub fn get_admin_by_id(conn: &Connection, id: &str) -> DomainResult<Option<AdminUserRecord>> {
    conn.query_row(
        "SELECT id, username, password_hash, failed_attempts, locked_until_ms,
                last_login_at_ms, created_at_ms, updated_at_ms
         FROM admin_users WHERE id = ?1",
        params![id],
        map_admin_user,
    )
    .optional()
    .map_err(Into::into)
}

pub fn get_admin_by_username(
    conn: &Connection,
    username: &str,
) -> DomainResult<Option<AdminUserRecord>> {
    conn.query_row(
        "SELECT id, username, password_hash, failed_attempts, locked_until_ms,
                last_login_at_ms, created_at_ms, updated_at_ms
         FROM admin_users WHERE username = ?1",
        params![username],
        map_admin_user,
    )
    .optional()
    .map_err(Into::into)
}

pub fn insert_admin_user(conn: &Connection, record: &AdminUserRecord) -> DomainResult<()> {
    conn.execute(
        "INSERT INTO admin_users (
            id, username, password_hash, failed_attempts, locked_until_ms,
            last_login_at_ms, created_at_ms, updated_at_ms
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            record.id,
            record.username,
            record.password_hash,
            record.failed_attempts as i64,
            record.locked_until_ms,
            record.last_login_at_ms,
            record.created_at_ms,
            record.updated_at_ms,
        ],
    )?;
    Ok(())
}

pub fn update_admin_login_failure(
    conn: &Connection,
    admin_id: &str,
    failed_attempts: u32,
    locked_until_ms: Option<i64>,
    now_ms: i64,
) -> DomainResult<()> {
    conn.execute(
        "UPDATE admin_users
         SET failed_attempts = ?2, locked_until_ms = ?3, updated_at_ms = ?4
         WHERE id = ?1",
        params![admin_id, failed_attempts as i64, locked_until_ms, now_ms],
    )?;
    Ok(())
}

pub fn update_admin_login_success(
    conn: &Connection,
    admin_id: &str,
    now_ms: i64,
) -> DomainResult<()> {
    conn.execute(
        "UPDATE admin_users
         SET failed_attempts = 0, locked_until_ms = NULL, last_login_at_ms = ?2, updated_at_ms = ?2
         WHERE id = ?1",
        params![admin_id, now_ms],
    )?;
    Ok(())
}

pub fn update_admin_password(
    conn: &Connection,
    admin_id: &str,
    new_password_hash: &str,
    now_ms: i64,
) -> DomainResult<()> {
    conn.execute(
        "UPDATE admin_users
         SET password_hash = ?2, updated_at_ms = ?3
         WHERE id = ?1",
        params![admin_id, new_password_hash, now_ms],
    )?;
    Ok(())
}

pub fn insert_admin_session(conn: &Connection, session: &AdminSessionRecord) -> DomainResult<()> {
    conn.execute(
        "INSERT INTO admin_sessions (
            id, admin_id, token_hash, remote_ip, user_agent,
            expires_at_ms, revoked_at_ms, created_at_ms
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            session.id,
            session.admin_id,
            session.token_hash,
            session.remote_ip,
            session.user_agent,
            session.expires_at_ms,
            session.revoked_at_ms,
            session.created_at_ms,
        ],
    )?;
    Ok(())
}

pub fn get_admin_session_by_token_hash(
    conn: &Connection,
    token_hash: &str,
) -> DomainResult<Option<AdminSessionRecord>> {
    conn.query_row(
        "SELECT id, admin_id, token_hash, remote_ip, user_agent,
                expires_at_ms, revoked_at_ms, created_at_ms
         FROM admin_sessions WHERE token_hash = ?1",
        params![token_hash],
        map_admin_session,
    )
    .optional()
    .map_err(Into::into)
}

pub fn revoke_admin_session(
    conn: &Connection,
    session_id: &str,
    now_ms: i64,
) -> DomainResult<u64> {
    let changed = conn.execute(
        "UPDATE admin_sessions SET revoked_at_ms = ?2 WHERE id = ?1 AND revoked_at_ms IS NULL",
        params![session_id, now_ms],
    )?;
    Ok(changed as u64)
}

pub fn revoke_other_admin_sessions(
    conn: &Connection,
    admin_id: &str,
    keep_session_id: &str,
    now_ms: i64,
) -> DomainResult<u64> {
    let changed = conn.execute(
        "UPDATE admin_sessions
         SET revoked_at_ms = ?3
         WHERE admin_id = ?1 AND id <> ?2 AND revoked_at_ms IS NULL",
        params![admin_id, keep_session_id, now_ms],
    )?;
    Ok(changed as u64)
}

// ============================================================================
// Table 3: Identities
// ============================================================================

pub fn insert_identity(conn: &Connection, record: &IdentityRecord) -> DomainResult<()> {
    conn.execute(
        "INSERT INTO identities (
            id, name, group_tag, remark, secret_hash, secret_version,
            approval_mode, max_concurrent_sessions, max_mappings_per_session,
            allowed_protocols, max_single_duration_sec, max_total_duration_sec,
            bandwidth_limit_kbps, total_expires_at_ms, status, created_at_ms, updated_at_ms
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)",
        params![
            record.id,
            record.name,
            record.group_tag,
            record.remark,
            record.secret_hash,
            record.secret_version as i64,
            record.approval_mode.as_str(),
            record.max_concurrent_sessions as i64,
            record.max_mappings_per_session as i64,
            record.allowed_protocols.as_str(),
            record.max_single_duration_sec as i64,
            record.max_total_duration_sec as i64,
            record.bandwidth_limit_kbps as i64,
            record.total_expires_at_ms,
            record.status.as_str(),
            record.created_at_ms,
            record.updated_at_ms,
        ],
    )
    .map_err(|e| {
        if is_unique_violation(&e) {
            DomainError::from_code(ErrorCode::IdentityNameExists)
        } else {
            DomainError::from(e)
        }
    })?;
    Ok(())
}

pub fn get_identity(conn: &Connection, id: &str) -> DomainResult<Option<IdentityRecord>> {
    conn.query_row(
        "SELECT id, name, group_tag, remark, secret_hash, secret_version,
                approval_mode, max_concurrent_sessions, max_mappings_per_session,
                allowed_protocols, max_single_duration_sec, max_total_duration_sec,
                bandwidth_limit_kbps, total_expires_at_ms, status, created_at_ms, updated_at_ms
         FROM identities WHERE id = ?1",
        params![id],
        map_identity,
    )
    .optional()
    .map_err(Into::into)
}

pub fn update_identity(conn: &Connection, record: &IdentityRecord) -> DomainResult<()> {
    let changed = conn
        .execute(
            "UPDATE identities SET
                name = ?2, group_tag = ?3, remark = ?4,
                approval_mode = ?5, max_concurrent_sessions = ?6,
                max_mappings_per_session = ?7, allowed_protocols = ?8,
                max_single_duration_sec = ?9, max_total_duration_sec = ?10,
                bandwidth_limit_kbps = ?11, total_expires_at_ms = ?12,
                updated_at_ms = ?13
             WHERE id = ?1",
            params![
                record.id,
                record.name,
                record.group_tag,
                record.remark,
                record.approval_mode.as_str(),
                record.max_concurrent_sessions as i64,
                record.max_mappings_per_session as i64,
                record.allowed_protocols.as_str(),
                record.max_single_duration_sec as i64,
                record.max_total_duration_sec as i64,
                record.bandwidth_limit_kbps as i64,
                record.total_expires_at_ms,
                record.updated_at_ms,
            ],
        )
        .map_err(|e| {
            if is_unique_violation(&e) {
                DomainError::from_code(ErrorCode::IdentityNameExists)
            } else {
                DomainError::from(e)
            }
        })?;
    if changed == 0 {
        return Err(DomainError::from_code(ErrorCode::IdentityNotFound));
    }
    Ok(())
}

pub fn update_identity_status(
    conn: &Connection,
    identity_id: &str,
    status: IdentityStatus,
    now_ms: i64,
) -> DomainResult<()> {
    let changed = conn.execute(
        "UPDATE identities SET status = ?2, updated_at_ms = ?3 WHERE id = ?1",
        params![identity_id, status.as_str(), now_ms],
    )?;
    if changed == 0 {
        return Err(DomainError::from_code(ErrorCode::IdentityNotFound));
    }
    Ok(())
}

pub fn update_identity_secret(
    conn: &Connection,
    identity_id: &str,
    secret_hash: &str,
    secret_version: u32,
    now_ms: i64,
) -> DomainResult<()> {
    let changed = conn.execute(
        "UPDATE identities
         SET secret_hash = ?2, secret_version = ?3, updated_at_ms = ?4
         WHERE id = ?1",
        params![identity_id, secret_hash, secret_version as i64, now_ms],
    )?;
    if changed == 0 {
        return Err(DomainError::from_code(ErrorCode::IdentityNotFound));
    }
    Ok(())
}

pub fn delete_identity(conn: &Connection, identity_id: &str) -> DomainResult<()> {
    let changed = conn.execute("DELETE FROM identities WHERE id = ?1", params![identity_id])?;
    if changed == 0 {
        return Err(DomainError::from_code(ErrorCode::IdentityNotFound));
    }
    Ok(())
}

pub fn count_identities(conn: &Connection) -> DomainResult<u64> {
    let count: i64 = conn.query_row("SELECT COUNT(*) FROM identities", [], |r| r.get(0))?;
    Ok(count as u64)
}

pub fn list_identities(
    conn: &Connection,
    filter: &IdentityFilter,
    pagination: &PaginationQuery,
) -> DomainResult<Paginated<IdentityListItem>> {
    let (page, page_size, offset) = pagination.normalized();
    let keyword_like = filter
        .keyword
        .as_deref()
        .or(pagination.keyword.as_deref())
        .filter(|s| !s.trim().is_empty())
        .map(|k| format!("%{}%", k.trim()));

    let mut where_clauses = vec!["1 = 1".to_owned()];
    let mut bind_values: Vec<rusqlite::types::Value> = Vec::new();

    if let Some(ref kw) = keyword_like {
        where_clauses.push("(i.name LIKE ? OR i.group_tag LIKE ? OR i.remark LIKE ?)".to_owned());
        bind_values.push(kw.clone().into());
        bind_values.push(kw.clone().into());
        bind_values.push(kw.clone().into());
    }
    if let Some(ref group_tag) = filter.group_tag {
        if !group_tag.trim().is_empty() {
            where_clauses.push("i.group_tag = ?".to_owned());
            bind_values.push(group_tag.trim().to_owned().into());
        }
    }
    if let Some(mode) = filter.approval_mode {
        where_clauses.push("i.approval_mode = ?".to_owned());
        bind_values.push(mode.as_str().to_owned().into());
    }
    if let Some(status) = filter.status {
        where_clauses.push("i.status = ?".to_owned());
        bind_values.push(status.as_str().to_owned().into());
    }

    let where_sql = where_clauses.join(" AND ");
    let count_sql = format!("SELECT COUNT(*) FROM identities i WHERE {where_sql}");
    let total: i64 = conn.query_row(
        &count_sql,
        rusqlite::params_from_iter(bind_values.iter()),
        |r| r.get(0),
    )?;

    let list_sql = format!(
        "SELECT i.id, i.name, i.group_tag, i.remark, i.secret_hash, i.secret_version,
                i.approval_mode, i.max_concurrent_sessions, i.max_mappings_per_session,
                i.allowed_protocols, i.max_single_duration_sec, i.max_total_duration_sec,
                i.bandwidth_limit_kbps, i.total_expires_at_ms, i.status, i.created_at_ms, i.updated_at_ms,
                (SELECT COUNT(*) FROM sessions s
                 WHERE s.identity_id = i.id
                   AND s.status IN ('pending_approval', 'active', 'pending_renewal', 'reconnecting')) AS online_session_count,
                (SELECT COUNT(*) FROM socket_mappings m
                 INNER JOIN sessions s ON s.id = m.session_id
                 WHERE s.identity_id = i.id
                   AND s.status IN ('active', 'pending_renewal', 'reconnecting')
                   AND m.status = 'listening') AS active_mapping_count
         FROM identities i
         WHERE {where_sql}
         ORDER BY i.created_at_ms DESC, i.id DESC
         LIMIT ? OFFSET ?"
    );

    bind_values.push((page_size as i64).into());
    bind_values.push((offset as i64).into());

    let mut stmt = conn.prepare(&list_sql)?;
    let rows = stmt.query_map(rusqlite::params_from_iter(bind_values.iter()), |row| {
        let identity = map_identity(row)?;
        let online_session_count = row.get::<_, i64>(17)? as u64;
        let active_mapping_count = row.get::<_, i64>(18)? as u64;
        Ok(IdentityListItem {
            identity,
            online_session_count,
            active_mapping_count,
        })
    })?;

    let mut items = Vec::new();
    for item in rows {
        items.push(item?);
    }

    Ok(Paginated::new(items, total as u64, page, page_size))
}

// ============================================================================
// Table 4: Sessions
// ============================================================================

const SESSION_SELECT_COLS: &str = "
    id, identity_id, instance_id, secret_version, session_remark, hostname,
    platform, arch, client_version, remote_ip, geo_source, geo_country_code,
    geo_country, geo_city, geo_lat, geo_lng, status, expires_at_ms, renew_count,
    total_granted_sec, last_heartbeat_at_ms, rtt_ms, grace_until_ms,
    terminate_reason, created_at_ms, closed_at_ms";

pub fn insert_session(conn: &Connection, record: &SessionRecord) -> DomainResult<()> {
    conn.execute(
        "INSERT INTO sessions (
            id, identity_id, instance_id, secret_version, session_remark, hostname,
            platform, arch, client_version, remote_ip, geo_source, geo_country_code,
            geo_country, geo_city, geo_lat, geo_lng, status, expires_at_ms, renew_count,
            total_granted_sec, last_heartbeat_at_ms, rtt_ms, grace_until_ms,
            terminate_reason, created_at_ms, closed_at_ms
         ) VALUES (
            ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14,
            ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26
         )",
        params![
            record.id,
            record.identity_id,
            record.instance_id,
            record.secret_version as i64,
            record.session_remark,
            record.hostname,
            record.platform.as_str(),
            record.arch.as_str(),
            record.client_version,
            record.remote_ip,
            record.geo_source.as_str(),
            record.geo_country_code,
            record.geo_country,
            record.geo_city,
            record.geo_lat,
            record.geo_lng,
            record.status.as_str(),
            record.expires_at_ms,
            record.renew_count as i64,
            record.total_granted_sec as i64,
            record.last_heartbeat_at_ms,
            record.rtt_ms as i64,
            record.grace_until_ms,
            record.terminate_reason,
            record.created_at_ms,
            record.closed_at_ms,
        ],
    )?;
    Ok(())
}

pub fn get_session(conn: &Connection, session_id: &str) -> DomainResult<Option<SessionRecord>> {
    let sql = format!("SELECT {SESSION_SELECT_COLS} FROM sessions WHERE id = ?1");
    conn.query_row(&sql, params![session_id], map_session)
        .optional()
        .map_err(Into::into)
}

pub fn get_active_session_by_instance(
    conn: &Connection,
    identity_id: &str,
    instance_id: &str,
) -> DomainResult<Option<SessionRecord>> {
    let sql = format!(
        "SELECT {SESSION_SELECT_COLS}
         FROM sessions
         WHERE identity_id = ?1 AND instance_id = ?2
           AND status IN ('pending_approval', 'active', 'pending_renewal', 'reconnecting')"
    );
    conn.query_row(&sql, params![identity_id, instance_id], map_session)
        .optional()
        .map_err(Into::into)
}

pub fn list_active_sessions_by_identity(
    conn: &Connection,
    identity_id: &str,
) -> DomainResult<Vec<SessionRecord>> {
    let sql = format!(
        "SELECT {SESSION_SELECT_COLS}
         FROM sessions
         WHERE identity_id = ?1
           AND status IN ('pending_approval', 'active', 'pending_renewal', 'reconnecting')
         ORDER BY created_at_ms DESC"
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(params![identity_id], map_session)?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

pub fn count_active_sessions_by_identity(conn: &Connection, identity_id: &str) -> DomainResult<u64> {
    let count: i64 = conn.query_row(
        "SELECT COUNT(*) FROM sessions
         WHERE identity_id = ?1
           AND status IN ('pending_approval', 'active', 'pending_renewal', 'reconnecting')",
        params![identity_id],
        |r| r.get(0),
    )?;
    Ok(count as u64)
}

pub fn list_non_terminal_sessions(conn: &Connection) -> DomainResult<Vec<SessionRecord>> {
    let sql = format!(
        "SELECT {SESSION_SELECT_COLS}
         FROM sessions
         WHERE status IN ('pending_approval', 'active', 'pending_renewal', 'reconnecting')
         ORDER BY created_at_ms ASC"
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map([], map_session)?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

pub fn list_sessions_due_for_fusing(
    conn: &Connection,
    now_ms: i64,
) -> DomainResult<Vec<SessionRecord>> {
    let sql = format!(
        "SELECT {SESSION_SELECT_COLS}
         FROM sessions
         WHERE status IN ('pending_approval', 'active', 'pending_renewal', 'reconnecting')
           AND (
               (expires_at_ms IS NOT NULL AND expires_at_ms <= ?1)
               OR (status = 'reconnecting' AND grace_until_ms IS NOT NULL AND grace_until_ms <= ?1)
           )
         ORDER BY created_at_ms ASC"
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(params![now_ms], map_session)?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

pub fn list_recent_map_sessions(
    conn: &Connection,
    recent_cutoff_ms: i64,
) -> DomainResult<Vec<(SessionRecord, String, u64, u64)>> {
    let sql = "SELECT s.id, s.identity_id, s.instance_id, s.secret_version, s.session_remark, s.hostname,
                      s.platform, s.arch, s.client_version, s.remote_ip, s.geo_source, s.geo_country_code,
                      s.geo_country, s.geo_city, s.geo_lat, s.geo_lng, s.status, s.expires_at_ms, s.renew_count,
                      s.total_granted_sec, s.last_heartbeat_at_ms, s.rtt_ms, s.grace_until_ms,
                      s.terminate_reason, s.created_at_ms, s.closed_at_ms,
                      i.name AS identity_name,
                      (SELECT COUNT(*) FROM socket_mappings m WHERE m.session_id = s.id AND m.status = 'listening') AS active_mappings,
                      (SELECT COALESCE(SUM(m.active_conns), 0) FROM socket_mappings m WHERE m.session_id = s.id AND m.status = 'listening') AS active_conns
               FROM sessions s
               INNER JOIN identities i ON i.id = s.identity_id
               WHERE s.status IN ('pending_approval', 'active', 'pending_renewal', 'reconnecting')
                  OR (s.closed_at_ms IS NOT NULL AND s.closed_at_ms >= ?1)
               ORDER BY s.created_at_ms DESC";
    let mut stmt = conn.prepare(sql)?;
    let rows = stmt.query_map(params![recent_cutoff_ms], |row| {
        let session = map_session(row)?;
        let identity_name: String = row.get(26)?;
        let active_mappings = row.get::<_, i64>(27)? as u64;
        let active_conns = row.get::<_, i64>(28)? as u64;
        Ok((session, identity_name, active_mappings, active_conns))
    })?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

pub fn list_sessions(
    conn: &Connection,
    filter: &SessionFilter,
    pagination: &PaginationQuery,
) -> DomainResult<Paginated<SessionListItem>> {
    let (page, page_size, offset) = pagination.normalized();
    let keyword_like = filter
        .keyword
        .as_deref()
        .or(pagination.keyword.as_deref())
        .filter(|s| !s.trim().is_empty())
        .map(|k| format!("%{}%", k.trim()));

    let mut where_clauses = vec!["1 = 1".to_owned()];
    let mut bind_values: Vec<rusqlite::types::Value> = Vec::new();

    if let Some(ref identity_id) = filter.identity_id {
        if !identity_id.trim().is_empty() {
            where_clauses.push("s.identity_id = ?".to_owned());
            bind_values.push(identity_id.trim().to_owned().into());
        }
    }
    if let Some(status) = filter.status {
        where_clauses.push("s.status = ?".to_owned());
        bind_values.push(status.as_str().to_owned().into());
    }
    if let Some(platform) = filter.platform {
        where_clauses.push("s.platform = ?".to_owned());
        bind_values.push(platform.as_str().to_owned().into());
    }
    if let Some(ref kw) = keyword_like {
        where_clauses.push(
            "(i.name LIKE ? OR s.session_remark LIKE ? OR s.hostname LIKE ? OR s.remote_ip LIKE ?)"
                .to_owned(),
        );
        for _ in 0..4 {
            bind_values.push(kw.clone().into());
        }
    }

    let where_sql = where_clauses.join(" AND ");
    let count_sql = format!(
        "SELECT COUNT(*) FROM sessions s INNER JOIN identities i ON i.id = s.identity_id WHERE {where_sql}"
    );
    let total: i64 = conn.query_row(
        &count_sql,
        rusqlite::params_from_iter(bind_values.iter()),
        |r| r.get(0),
    )?;

    let list_sql = format!(
        "SELECT s.id, s.identity_id, s.instance_id, s.secret_version, s.session_remark, s.hostname,
                s.platform, s.arch, s.client_version, s.remote_ip, s.geo_source, s.geo_country_code,
                s.geo_country, s.geo_city, s.geo_lat, s.geo_lng, s.status, s.expires_at_ms, s.renew_count,
                s.total_granted_sec, s.last_heartbeat_at_ms, s.rtt_ms, s.grace_until_ms,
                s.terminate_reason, s.created_at_ms, s.closed_at_ms,
                i.name AS identity_name,
                (SELECT COUNT(*) FROM socket_mappings m WHERE m.session_id = s.id AND m.status = 'listening') AS active_mapping_count,
                (SELECT COALESCE(SUM(m.active_conns), 0) FROM socket_mappings m WHERE m.session_id = s.id) AS active_conns,
                (SELECT COALESCE(SUM(m.bytes_in), 0) FROM socket_mappings m WHERE m.session_id = s.id) AS bytes_in,
                (SELECT COALESCE(SUM(m.bytes_out), 0) FROM socket_mappings m WHERE m.session_id = s.id) AS bytes_out
         FROM sessions s
         INNER JOIN identities i ON i.id = s.identity_id
         WHERE {where_sql}
         ORDER BY s.created_at_ms DESC, s.id DESC
         LIMIT ? OFFSET ?"
    );

    bind_values.push((page_size as i64).into());
    bind_values.push((offset as i64).into());

    let mut stmt = conn.prepare(&list_sql)?;
    let rows = stmt.query_map(rusqlite::params_from_iter(bind_values.iter()), |row| {
        let session = map_session(row)?;
        Ok(SessionListItem {
            session,
            identity_name: row.get(26)?,
            active_mapping_count: row.get::<_, i64>(27)? as u64,
            active_conns: row.get::<_, i64>(28)? as u64,
            bytes_in: row.get::<_, i64>(29)? as u64,
            bytes_out: row.get::<_, i64>(30)? as u64,
        })
    })?;
    let mut items = Vec::new();
    for r in rows {
        items.push(r?);
    }

    Ok(Paginated::new(items, total as u64, page, page_size))
}

#[allow(clippy::too_many_arguments)]
pub fn update_session_resumed(
    conn: &Connection,
    session_id: &str,
    status: SessionStatus,
    session_remark: Option<&str>,
    hostname: &str,
    client_version: &str,
    remote_ip: &str,
    geo_source: GeoSource,
    geo_country_code: &str,
    geo_country: &str,
    geo_city: &str,
    geo_lat: Option<f64>,
    geo_lng: Option<f64>,
    now_ms: i64,
) -> DomainResult<()> {
    conn.execute(
        "UPDATE sessions SET
            status = ?2,
            session_remark = COALESCE(?3, session_remark),
            hostname = ?4,
            client_version = ?5,
            remote_ip = ?6,
            geo_source = ?7,
            geo_country_code = ?8,
            geo_country = ?9,
            geo_city = ?10,
            geo_lat = ?11,
            geo_lng = ?12,
            grace_until_ms = NULL,
            last_heartbeat_at_ms = ?13
         WHERE id = ?1",
        params![
            session_id,
            status.as_str(),
            session_remark,
            hostname,
            client_version,
            remote_ip,
            geo_source.as_str(),
            geo_country_code,
            geo_country,
            geo_city,
            geo_lat,
            geo_lng,
            now_ms,
        ],
    )?;
    Ok(())
}

pub fn update_session_status(
    conn: &Connection,
    session_id: &str,
    status: SessionStatus,
) -> DomainResult<()> {
    conn.execute(
        "UPDATE sessions SET status = ?2 WHERE id = ?1",
        params![session_id, status.as_str()],
    )?;
    Ok(())
}

pub fn update_session_remark(
    conn: &Connection,
    session_id: &str,
    remark: &str,
) -> DomainResult<()> {
    conn.execute(
        "UPDATE sessions SET session_remark = ?2 WHERE id = ?1",
        params![session_id, remark],
    )?;
    Ok(())
}

pub fn update_session_activation(
    conn: &Connection,
    session_id: &str,
    status: SessionStatus,
    expires_at_ms: i64,
    total_granted_sec: u64,
    renew_count: u32,
) -> DomainResult<()> {
    conn.execute(
        "UPDATE sessions
         SET status = ?2, expires_at_ms = ?3, total_granted_sec = ?4, renew_count = ?5
         WHERE id = ?1",
        params![
            session_id,
            status.as_str(),
            expires_at_ms,
            total_granted_sec as i64,
            renew_count as i64,
        ],
    )?;
    Ok(())
}

pub fn update_session_expires_at(
    conn: &Connection,
    session_id: &str,
    expires_at_ms: i64,
) -> DomainResult<()> {
    conn.execute(
        "UPDATE sessions SET expires_at_ms = ?2 WHERE id = ?1",
        params![session_id, expires_at_ms],
    )?;
    Ok(())
}

pub fn update_session_heartbeat(
    conn: &Connection,
    session_id: &str,
    rtt_ms: u64,
    now_ms: i64,
) -> DomainResult<()> {
    conn.execute(
        "UPDATE sessions SET last_heartbeat_at_ms = ?2, rtt_ms = ?3 WHERE id = ?1",
        params![session_id, now_ms, rtt_ms as i64],
    )?;
    Ok(())
}

pub fn update_session_reconnecting(
    conn: &Connection,
    session_id: &str,
    grace_until_ms: Option<i64>,
) -> DomainResult<()> {
    conn.execute(
        "UPDATE sessions SET status = 'reconnecting', grace_until_ms = ?2 WHERE id = ?1",
        params![session_id, grace_until_ms],
    )?;
    Ok(())
}

pub fn mark_session_terminal(
    conn: &Connection,
    session_id: &str,
    status: SessionStatus,
    terminate_reason: &str,
    closed_at_ms: i64,
) -> DomainResult<()> {
    conn.execute(
        "UPDATE sessions
         SET status = ?2, terminate_reason = ?3, grace_until_ms = NULL, closed_at_ms = ?4
         WHERE id = ?1",
        params![session_id, status.as_str(), terminate_reason, closed_at_ms],
    )?;
    Ok(())
}

// ============================================================================
// Table 5: Socket Mappings
// ============================================================================

const MAPPING_SELECT_COLS: &str = "
    id, session_id, local_rule_id, mapping_slot, protocol, target_ip, target_port,
    remark, public_port, status, target_health, target_health_msg, active_conns,
    bytes_in, bytes_out, created_at_ms, updated_at_ms";

pub fn insert_mapping(conn: &Connection, record: &SocketMappingRecord) -> DomainResult<()> {
    conn.execute(
        "INSERT INTO socket_mappings (
            id, session_id, local_rule_id, mapping_slot, protocol, target_ip, target_port,
            remark, public_port, status, target_health, target_health_msg, active_conns,
            bytes_in, bytes_out, created_at_ms, updated_at_ms
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)",
        params![
            record.id,
            record.session_id,
            record.local_rule_id,
            record.mapping_slot as i64,
            record.protocol.as_str(),
            record.target_ip,
            record.target_port as i64,
            record.remark,
            record.public_port.map(i64::from),
            record.status.as_str(),
            record.target_health.as_str(),
            record.target_health_msg,
            record.active_conns as i64,
            record.bytes_in as i64,
            record.bytes_out as i64,
            record.created_at_ms,
            record.updated_at_ms,
        ],
    )?;
    Ok(())
}

pub fn get_mapping(
    conn: &Connection,
    mapping_id: &str,
) -> DomainResult<Option<SocketMappingRecord>> {
    let sql = format!("SELECT {MAPPING_SELECT_COLS} FROM socket_mappings WHERE id = ?1");
    conn.query_row(&sql, params![mapping_id], map_socket_mapping)
        .optional()
        .map_err(Into::into)
}

pub fn list_mappings_by_session(
    conn: &Connection,
    session_id: &str,
) -> DomainResult<Vec<SocketMappingRecord>> {
    let sql = format!(
        "SELECT {MAPPING_SELECT_COLS} FROM socket_mappings WHERE session_id = ?1 ORDER BY mapping_slot ASC"
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(params![session_id], map_socket_mapping)?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

pub fn list_active_mappings_by_session(
    conn: &Connection,
    session_id: &str,
) -> DomainResult<Vec<SocketMappingRecord>> {
    let sql = format!(
        "SELECT {MAPPING_SELECT_COLS}
         FROM socket_mappings
         WHERE session_id = ?1 AND status NOT IN ('released', 'rejected')
         ORDER BY mapping_slot ASC"
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(params![session_id], map_socket_mapping)?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

pub fn next_mapping_slot(conn: &Connection, session_id: &str) -> DomainResult<u16> {
    let max_slot: Option<i64> = conn.query_row(
        "SELECT MAX(mapping_slot) FROM socket_mappings WHERE session_id = ?1",
        params![session_id],
        |r| r.get(0),
    )?;
    let next = match max_slot {
        None => 1,
        Some(v) if v < i64::from(u16::MAX) => v + 1,
        Some(_) => {
            return Err(DomainError::internal("单会话 mapping_slot 句柄已耗尽"));
        }
    };
    Ok(next as u16)
}

pub fn update_mapping_remark(
    conn: &Connection,
    mapping_id: &str,
    remark: &str,
    now_ms: i64,
) -> DomainResult<()> {
    conn.execute(
        "UPDATE socket_mappings SET remark = ?2, updated_at_ms = ?3 WHERE id = ?1",
        params![mapping_id, remark, now_ms],
    )?;
    Ok(())
}

pub fn update_mapping_target(
    conn: &Connection,
    mapping_id: &str,
    target_ip: &str,
    target_port: u16,
    remark: &str,
    now_ms: i64,
) -> DomainResult<()> {
    conn.execute(
        "UPDATE socket_mappings
         SET target_ip = ?2, target_port = ?3, remark = ?4, updated_at_ms = ?5
         WHERE id = ?1",
        params![mapping_id, target_ip, target_port as i64, remark, now_ms],
    )?;
    Ok(())
}

pub fn update_mapping_activated(
    conn: &Connection,
    mapping_id: &str,
    public_port: u16,
    now_ms: i64,
) -> DomainResult<()> {
    conn.execute(
        "UPDATE socket_mappings
         SET public_port = ?2, status = 'listening', updated_at_ms = ?3
         WHERE id = ?1",
        params![mapping_id, i64::from(public_port), now_ms],
    )?;
    Ok(())
}

pub fn update_mapping_status(
    conn: &Connection,
    mapping_id: &str,
    status: MappingStatus,
    clear_public_port: bool,
    now_ms: i64,
) -> DomainResult<()> {
    if clear_public_port {
        conn.execute(
            "UPDATE socket_mappings
             SET status = ?2, public_port = NULL, updated_at_ms = ?3
             WHERE id = ?1",
            params![mapping_id, status.as_str(), now_ms],
        )?;
    } else {
        conn.execute(
            "UPDATE socket_mappings
             SET status = ?2, updated_at_ms = ?3
             WHERE id = ?1",
            params![mapping_id, status.as_str(), now_ms],
        )?;
    }
    Ok(())
}

pub fn update_mapping_health(
    conn: &Connection,
    mapping_id: &str,
    health: TargetHealth,
    health_msg: &str,
    now_ms: i64,
) -> DomainResult<()> {
    conn.execute(
        "UPDATE socket_mappings
         SET target_health = ?2, target_health_msg = ?3, updated_at_ms = ?4
         WHERE id = ?1",
        params![mapping_id, health.as_str(), health_msg, now_ms],
    )?;
    Ok(())
}

pub fn update_mapping_stats(
    conn: &Connection,
    mapping_id: &str,
    active_conns: u64,
    bytes_in: u64,
    bytes_out: u64,
    now_ms: i64,
) -> DomainResult<()> {
    conn.execute(
        "UPDATE socket_mappings
         SET active_conns = ?2, bytes_in = ?3, bytes_out = ?4, updated_at_ms = ?5
         WHERE id = ?1",
        params![
            mapping_id,
            active_conns as i64,
            bytes_in as i64,
            bytes_out as i64,
            now_ms,
        ],
    )?;
    Ok(())
}

pub fn release_all_session_mappings(
    conn: &Connection,
    session_id: &str,
    final_status: MappingStatus,
    now_ms: i64,
) -> DomainResult<u64> {
    let changed = conn.execute(
        "UPDATE socket_mappings
         SET status = ?2, public_port = NULL, active_conns = 0, updated_at_ms = ?3
         WHERE session_id = ?1 AND status NOT IN ('released', 'rejected')",
        params![session_id, final_status.as_str(), now_ms],
    )?;
    Ok(changed as u64)
}

pub fn sum_mapping_totals(conn: &Connection) -> DomainResult<(u64, u64, u64, u64)> {
    conn.query_row(
        "SELECT
            (SELECT COUNT(*) FROM socket_mappings m
             INNER JOIN sessions s ON s.id = m.session_id
             WHERE m.status = 'listening' AND s.status IN ('active', 'pending_renewal', 'reconnecting')),
            COALESCE(SUM(active_conns), 0),
            COALESCE(SUM(bytes_in), 0),
            COALESCE(SUM(bytes_out), 0)
         FROM socket_mappings",
        [],
        |r| {
            Ok((
                r.get::<_, i64>(0)? as u64,
                r.get::<_, i64>(1)? as u64,
                r.get::<_, i64>(2)? as u64,
                r.get::<_, i64>(3)? as u64,
            ))
        },
    )
    .map_err(Into::into)
}

// ============================================================================
// Table 6: Approval Requests
// ============================================================================

const APPROVAL_SELECT_COLS: &str = "
    id, identity_id, session_id, request_type, payload_json,
    requested_duration_sec, granted_duration_sec, status, decision_note,
    created_at_ms, decided_at_ms";

pub fn insert_approval(conn: &Connection, record: &ApprovalRecord) -> DomainResult<()> {
    conn.execute(
        "INSERT INTO approval_requests (
            id, identity_id, session_id, request_type, payload_json,
            requested_duration_sec, granted_duration_sec, status, decision_note,
            created_at_ms, decided_at_ms
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        params![
            record.id,
            record.identity_id,
            record.session_id,
            record.request_type.as_str(),
            record.payload_json,
            record.requested_duration_sec.map(|v| v as i64),
            record.granted_duration_sec.map(|v| v as i64),
            record.status.as_str(),
            record.decision_note,
            record.created_at_ms,
            record.decided_at_ms,
        ],
    )?;
    Ok(())
}

pub fn get_approval(conn: &Connection, id: &str) -> DomainResult<Option<ApprovalRecord>> {
    let sql = format!("SELECT {APPROVAL_SELECT_COLS} FROM approval_requests WHERE id = ?1");
    conn.query_row(&sql, params![id], map_approval)
        .optional()
        .map_err(Into::into)
}

pub fn get_latest_pending_approval_by_session(
    conn: &Connection,
    session_id: &str,
) -> DomainResult<Option<ApprovalRecord>> {
    let sql = format!(
        "SELECT {APPROVAL_SELECT_COLS}
         FROM approval_requests
         WHERE session_id = ?1 AND status = 'pending'
         ORDER BY created_at_ms DESC
         LIMIT 1"
    );
    conn.query_row(&sql, params![session_id], map_approval)
        .optional()
        .map_err(Into::into)
}

pub fn list_approvals_by_session(
    conn: &Connection,
    session_id: &str,
    limit: u32,
) -> DomainResult<Vec<ApprovalRecord>> {
    let sql = format!(
        "SELECT {APPROVAL_SELECT_COLS}
         FROM approval_requests
         WHERE session_id = ?1
         ORDER BY created_at_ms DESC
         LIMIT ?2"
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(params![session_id, limit as i64], map_approval)?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

pub fn count_pending_approvals(conn: &Connection) -> DomainResult<u64> {
    let count: i64 = conn.query_row(
        "SELECT COUNT(*) FROM approval_requests WHERE status = 'pending'",
        [],
        |r| r.get(0),
    )?;
    Ok(count as u64)
}

pub fn decide_approval_if_pending(
    conn: &Connection,
    approval_id: &str,
    new_status: ApprovalStatus,
    granted_duration_sec: Option<u64>,
    decision_note: &str,
    decided_at_ms: i64,
) -> DomainResult<bool> {
    let changed = conn.execute(
        "UPDATE approval_requests
         SET status = ?2, granted_duration_sec = ?3, decision_note = ?4, decided_at_ms = ?5
         WHERE id = ?1 AND status = 'pending'",
        params![
            approval_id,
            new_status.as_str(),
            granted_duration_sec.map(|v| v as i64),
            decision_note,
            decided_at_ms,
        ],
    )?;
    Ok(changed > 0)
}

pub fn cancel_pending_approvals_by_session(
    conn: &Connection,
    session_id: &str,
    request_type: Option<ApprovalType>,
    decision_note: &str,
    now_ms: i64,
) -> DomainResult<Vec<String>> {
    let ids = if let Some(rt) = request_type {
        let mut stmt = conn.prepare(
            "SELECT id FROM approval_requests
             WHERE session_id = ?1 AND status = 'pending' AND request_type = ?2",
        )?;
        let rows = stmt.query_map(params![session_id, rt.as_str()], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        out
    } else {
        let mut stmt = conn.prepare(
            "SELECT id FROM approval_requests
             WHERE session_id = ?1 AND status = 'pending'",
        )?;
        let rows = stmt.query_map(params![session_id], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        out
    };

    if !ids.is_empty() {
        if let Some(rt) = request_type {
            conn.execute(
                "UPDATE approval_requests
                 SET status = 'cancelled', decision_note = ?3, decided_at_ms = ?4
                 WHERE session_id = ?1 AND status = 'pending' AND request_type = ?2",
                params![session_id, rt.as_str(), decision_note, now_ms],
            )?;
        } else {
            conn.execute(
                "UPDATE approval_requests
                 SET status = 'cancelled', decision_note = ?2, decided_at_ms = ?3
                 WHERE session_id = ?1 AND status = 'pending'",
                params![session_id, decision_note, now_ms],
            )?;
        }
    }

    Ok(ids)
}

pub fn list_approvals(
    conn: &Connection,
    filter: &ApprovalFilter,
    pagination: &PaginationQuery,
) -> DomainResult<Paginated<ApprovalListItem>> {
    let (page, page_size, offset) = pagination.normalized();
    let mut where_clauses = vec!["1 = 1".to_owned()];
    let mut bind_values: Vec<rusqlite::types::Value> = Vec::new();

    if let Some(status) = filter.status {
        where_clauses.push("a.status = ?".to_owned());
        bind_values.push(status.as_str().to_owned().into());
    }
    if let Some(rt) = filter.request_type {
        where_clauses.push("a.request_type = ?".to_owned());
        bind_values.push(rt.as_str().to_owned().into());
    }
    if let Some(ref identity_id) = filter.identity_id {
        if !identity_id.trim().is_empty() {
            where_clauses.push("a.identity_id = ?".to_owned());
            bind_values.push(identity_id.trim().to_owned().into());
        }
    }

    let where_sql = where_clauses.join(" AND ");
    let count_sql = format!("SELECT COUNT(*) FROM approval_requests a WHERE {where_sql}");
    let total: i64 = conn.query_row(
        &count_sql,
        rusqlite::params_from_iter(bind_values.iter()),
        |r| r.get(0),
    )?;

    let list_sql = format!(
        "SELECT a.id, a.identity_id, a.session_id, a.request_type, a.payload_json,
                a.requested_duration_sec, a.granted_duration_sec, a.status, a.decision_note,
                a.created_at_ms, a.decided_at_ms,
                i.name, s.session_remark, s.hostname, s.remote_ip,
                s.geo_source, s.geo_country_code, s.geo_country, s.geo_city
         FROM approval_requests a
         INNER JOIN identities i ON i.id = a.identity_id
         INNER JOIN sessions s ON s.id = a.session_id
         WHERE {where_sql}
         ORDER BY CASE WHEN a.status = 'pending' THEN 0 ELSE 1 END, a.created_at_ms DESC
         LIMIT ? OFFSET ?"
    );

    bind_values.push((page_size as i64).into());
    bind_values.push((offset as i64).into());

    let mut stmt = conn.prepare(&list_sql)?;
    let rows = stmt.query_map(rusqlite::params_from_iter(bind_values.iter()), |row| {
        let approval = map_approval(row)?;
        let geo_source: String = row.get(15)?;
        let payload = serde_json::from_str(&approval.payload_json)
            .unwrap_or(serde_json::Value::Object(serde_json::Map::new()));
        Ok(ApprovalListItem {
            approval,
            identity_name: row.get(11)?,
            session_remark: row.get(12)?,
            hostname: row.get(13)?,
            remote_ip: row.get(14)?,
            geo_source: parse_enum(&geo_source, "geo_source")?,
            geo_country_code: row.get(16)?,
            geo_country: row.get(17)?,
            geo_city: row.get(18)?,
            payload,
        })
    })?;
    let mut items = Vec::new();
    for r in rows {
        items.push(r?);
    }

    Ok(Paginated::new(items, total as u64, page, page_size))
}

// ============================================================================
// Table 7: Port Leases
// ============================================================================

pub fn upsert_allocated_lease(
    conn: &Connection,
    port: u16,
    protocol: MappingProtocol,
    mapping_id: &str,
    session_id: &str,
    identity_id: &str,
    now_ms: i64,
) -> DomainResult<()> {
    conn.execute(
        "INSERT INTO port_leases (
            port, protocol, status, mapping_id, session_id, identity_id,
            allocated_at_ms, released_at_ms, cooldown_until_ms
         ) VALUES (?1, ?2, 'allocated', ?3, ?4, ?5, ?6, NULL, NULL)
         ON CONFLICT(port, protocol) DO UPDATE SET
            status = 'allocated',
            mapping_id = excluded.mapping_id,
            session_id = excluded.session_id,
            identity_id = excluded.identity_id,
            allocated_at_ms = excluded.allocated_at_ms,
            released_at_ms = NULL,
            cooldown_until_ms = NULL",
        params![
            i64::from(port),
            protocol.as_str(),
            mapping_id,
            session_id,
            identity_id,
            now_ms,
        ],
    )?;
    Ok(())
}

pub fn get_lease(
    conn: &Connection,
    port: u16,
    protocol: MappingProtocol,
) -> DomainResult<Option<PortLeaseRecord>> {
    conn.query_row(
        "SELECT port, protocol, status, mapping_id, session_id, identity_id,
                allocated_at_ms, released_at_ms, cooldown_until_ms
         FROM port_leases WHERE port = ?1 AND protocol = ?2",
        params![i64::from(port), protocol.as_str()],
        map_port_lease,
    )
    .optional()
    .map_err(Into::into)
}

pub fn list_occupied_leases(
    conn: &Connection,
    protocol: MappingProtocol,
    now_ms: i64,
) -> DomainResult<Vec<PortLeaseRecord>> {
    let mut stmt = conn.prepare(
        "SELECT port, protocol, status, mapping_id, session_id, identity_id,
                allocated_at_ms, released_at_ms, cooldown_until_ms
         FROM port_leases
         WHERE protocol = ?1
           AND (status = 'allocated' OR (status = 'cooling' AND cooldown_until_ms > ?2))",
    )?;
    let rows = stmt.query_map(params![protocol.as_str(), now_ms], map_port_lease)?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

pub fn list_all_active_or_cooling_leases(
    conn: &Connection,
    now_ms: i64,
) -> DomainResult<Vec<PortLeaseRecord>> {
    let mut stmt = conn.prepare(
        "SELECT port, protocol, status, mapping_id, session_id, identity_id,
                allocated_at_ms, released_at_ms, cooldown_until_ms
         FROM port_leases
         WHERE status = 'allocated' OR (status = 'cooling' AND cooldown_until_ms > ?1)",
    )?;
    let rows = stmt.query_map(params![now_ms], map_port_lease)?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

pub fn transition_mapping_lease_to_cooling(
    conn: &Connection,
    mapping_id: &str,
    now_ms: i64,
    cooldown_sec: u64,
) -> DomainResult<u64> {
    let cooldown_until_ms = now_ms.saturating_add((cooldown_sec as i64).saturating_mul(1000));
    let changed = conn.execute(
        "UPDATE port_leases
         SET status = 'cooling', mapping_id = NULL, session_id = NULL,
             released_at_ms = ?2, cooldown_until_ms = ?3
         WHERE mapping_id = ?1 AND status = 'allocated'",
        params![mapping_id, now_ms, cooldown_until_ms],
    )?;
    Ok(changed as u64)
}

pub fn transition_session_leases_to_cooling(
    conn: &Connection,
    session_id: &str,
    now_ms: i64,
    cooldown_sec: u64,
) -> DomainResult<u64> {
    let cooldown_until_ms = now_ms.saturating_add((cooldown_sec as i64).saturating_mul(1000));
    let changed = conn.execute(
        "UPDATE port_leases
         SET status = 'cooling', mapping_id = NULL, session_id = NULL,
             released_at_ms = ?2, cooldown_until_ms = ?3
         WHERE session_id = ?1 AND status = 'allocated'",
        params![session_id, now_ms, cooldown_until_ms],
    )?;
    Ok(changed as u64)
}

pub fn cleanup_expired_cooling_leases(conn: &Connection, now_ms: i64) -> DomainResult<u64> {
    let deleted = conn.execute(
        "DELETE FROM port_leases
         WHERE status = 'cooling' AND cooldown_until_ms IS NOT NULL AND cooldown_until_ms <= ?1",
        params![now_ms],
    )?;
    Ok(deleted as u64)
}

pub fn list_port_leases(
    conn: &Connection,
    filter: &PortLeaseFilter,
    pagination: &PaginationQuery,
) -> DomainResult<Paginated<PortLeaseListItem>> {
    let (page, page_size, offset) = pagination.normalized();
    let mut where_clauses = vec!["1 = 1".to_owned()];
    let mut bind_values: Vec<rusqlite::types::Value> = Vec::new();

    if let Some(status) = filter.status {
        where_clauses.push("p.status = ?".to_owned());
        bind_values.push(status.as_str().to_owned().into());
    }
    if let Some(proto) = filter.protocol {
        where_clauses.push("p.protocol = ?".to_owned());
        bind_values.push(proto.as_str().to_owned().into());
    }
    if let Some(ref identity_id) = filter.identity_id {
        if !identity_id.trim().is_empty() {
            where_clauses.push("p.identity_id = ?".to_owned());
            bind_values.push(identity_id.trim().to_owned().into());
        }
    }

    let where_sql = where_clauses.join(" AND ");
    let count_sql = format!("SELECT COUNT(*) FROM port_leases p WHERE {where_sql}");
    let total: i64 = conn.query_row(
        &count_sql,
        rusqlite::params_from_iter(bind_values.iter()),
        |r| r.get(0),
    )?;

    let list_sql = format!(
        "SELECT p.port, p.protocol, p.status, p.mapping_id, p.session_id, p.identity_id,
                p.allocated_at_ms, p.released_at_ms, p.cooldown_until_ms, i.name
         FROM port_leases p
         INNER JOIN identities i ON i.id = p.identity_id
         WHERE {where_sql}
         ORDER BY p.status ASC, p.port ASC, p.protocol ASC
         LIMIT ? OFFSET ?"
    );

    bind_values.push((page_size as i64).into());
    bind_values.push((offset as i64).into());

    let mut stmt = conn.prepare(&list_sql)?;
    let rows = stmt.query_map(rusqlite::params_from_iter(bind_values.iter()), |row| {
        let lease = map_port_lease(row)?;
        let identity_name: String = row.get(9)?;
        Ok(PortLeaseListItem {
            lease,
            identity_name,
        })
    })?;
    let mut items = Vec::new();
    for r in rows {
        items.push(r?);
    }

    Ok(Paginated::new(items, total as u64, page, page_size))
}

// ============================================================================
// Table 8: Access Rules
// ============================================================================

pub fn insert_access_rule(conn: &Connection, record: &AccessRuleRecord) -> DomainResult<()> {
    conn.execute(
        "INSERT INTO access_rules (id, scope_type, scope_id, cidr, enabled, remark, created_at_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            record.id,
            record.scope_type.as_str(),
            record.scope_id,
            record.cidr,
            if record.enabled { 1_i64 } else { 0_i64 },
            record.remark,
            record.created_at_ms,
        ],
    )
    .map_err(|e| {
        if is_unique_violation(&e) {
            DomainError::from_code(ErrorCode::RuleAlreadyExists)
        } else {
            DomainError::from(e)
        }
    })?;
    Ok(())
}

pub fn delete_access_rule(conn: &Connection, rule_id: &str) -> DomainResult<()> {
    let changed = conn.execute("DELETE FROM access_rules WHERE id = ?1", params![rule_id])?;
    if changed == 0 {
        return Err(DomainError::from_code(ErrorCode::AccessRuleNotFound));
    }
    Ok(())
}

pub fn list_access_rules(
    conn: &Connection,
    scope_type: Option<ScopeType>,
    scope_id: Option<&str>,
) -> DomainResult<Vec<AccessRuleRecord>> {
    let mut where_clauses = vec!["1 = 1".to_owned()];
    let mut bind_values: Vec<rusqlite::types::Value> = Vec::new();

    if let Some(st) = scope_type {
        where_clauses.push("scope_type = ?".to_owned());
        bind_values.push(st.as_str().to_owned().into());
    }
    if let Some(sid) = scope_id {
        where_clauses.push("scope_id = ?".to_owned());
        bind_values.push(sid.to_owned().into());
    }

    let sql = format!(
        "SELECT id, scope_type, scope_id, cidr, enabled, remark, created_at_ms
         FROM access_rules
         WHERE {}
         ORDER BY created_at_ms DESC",
        where_clauses.join(" AND ")
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(
        rusqlite::params_from_iter(bind_values.iter()),
        map_access_rule,
    )?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

pub fn list_all_enabled_access_rules(conn: &Connection) -> DomainResult<Vec<AccessRuleRecord>> {
    let mut stmt = conn.prepare(
        "SELECT id, scope_type, scope_id, cidr, enabled, remark, created_at_ms
         FROM access_rules WHERE enabled = 1",
    )?;
    let rows = stmt.query_map([], map_access_rule)?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

pub fn list_access_rules_for_session_detail(
    conn: &Connection,
    session_id: &str,
) -> DomainResult<Vec<AccessRuleRecord>> {
    let mut stmt = conn.prepare(
        "SELECT id, scope_type, scope_id, cidr, enabled, remark, created_at_ms
         FROM access_rules
         WHERE (scope_type = 'session' AND scope_id = ?1)
            OR (scope_type = 'mapping' AND scope_id IN (
                SELECT id FROM socket_mappings WHERE session_id = ?1
            ))
         ORDER BY scope_type ASC, created_at_ms DESC",
    )?;
    let rows = stmt.query_map(params![session_id], map_access_rule)?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

// ============================================================================
// Table 9: Audit Logs
// ============================================================================

pub fn insert_audit_log(conn: &Connection, record: &AuditLogRecord) -> DomainResult<()> {
    conn.execute(
        "INSERT INTO audit_logs (
            id, event_type, actor_type, actor_name, identity_id, session_id,
            mapping_id, remote_ip, detail_json, created_at_ms
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        params![
            record.id,
            record.event_type,
            record.actor_type.as_str(),
            record.actor_name,
            record.identity_id,
            record.session_id,
            record.mapping_id,
            record.remote_ip,
            record.detail_json,
            record.created_at_ms,
        ],
    )?;
    Ok(())
}

pub fn insert_audit_logs_batch(conn: &Connection, records: &[AuditLogRecord]) -> DomainResult<()> {
    let mut stmt = conn.prepare_cached(
        "INSERT INTO audit_logs (
            id, event_type, actor_type, actor_name, identity_id, session_id,
            mapping_id, remote_ip, detail_json, created_at_ms
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
    )?;
    for record in records {
        stmt.execute(params![
            record.id,
            record.event_type,
            record.actor_type.as_str(),
            record.actor_name,
            record.identity_id,
            record.session_id,
            record.mapping_id,
            record.remote_ip,
            record.detail_json,
            record.created_at_ms,
        ])?;
    }
    Ok(())
}

pub fn list_audit_logs(
    conn: &Connection,
    filter: &AuditLogFilter,
    pagination: &PaginationQuery,
) -> DomainResult<Paginated<AuditLogRecord>> {
    let (page, page_size, offset) = pagination.normalized();
    let keyword_like = filter
        .keyword
        .as_deref()
        .or(pagination.keyword.as_deref())
        .filter(|s| !s.trim().is_empty())
        .map(|k| format!("%{}%", k.trim()));

    let mut where_clauses = vec!["1 = 1".to_owned()];
    let mut bind_values: Vec<rusqlite::types::Value> = Vec::new();

    if let Some(ref identity_id) = filter.identity_id {
        if !identity_id.trim().is_empty() {
            where_clauses.push("identity_id = ?".to_owned());
            bind_values.push(identity_id.trim().to_owned().into());
        }
    }
    if let Some(ref event_type) = filter.event_type {
        if !event_type.trim().is_empty() {
            where_clauses.push("event_type = ?".to_owned());
            bind_values.push(event_type.trim().to_owned().into());
        }
    }
    if let Some(from_ms) = filter.from_ms {
        where_clauses.push("created_at_ms >= ?".to_owned());
        bind_values.push(from_ms.into());
    }
    if let Some(to_ms) = filter.to_ms {
        where_clauses.push("created_at_ms <= ?".to_owned());
        bind_values.push(to_ms.into());
    }
    if let Some(ref kw) = keyword_like {
        where_clauses.push(
            "(event_type LIKE ? OR actor_name LIKE ? OR remote_ip LIKE ? OR detail_json LIKE ?)"
                .to_owned(),
        );
        for _ in 0..4 {
            bind_values.push(kw.clone().into());
        }
    }

    let where_sql = where_clauses.join(" AND ");
    let count_sql = format!("SELECT COUNT(*) FROM audit_logs WHERE {where_sql}");
    let total: i64 = conn.query_row(
        &count_sql,
        rusqlite::params_from_iter(bind_values.iter()),
        |r| r.get(0),
    )?;

    let list_sql = format!(
        "SELECT id, event_type, actor_type, actor_name, identity_id, session_id,
                mapping_id, remote_ip, detail_json, created_at_ms
         FROM audit_logs
         WHERE {where_sql}
         ORDER BY created_at_ms DESC, id DESC
         LIMIT ? OFFSET ?"
    );

    bind_values.push((page_size as i64).into());
    bind_values.push((offset as i64).into());

    let mut stmt = conn.prepare(&list_sql)?;
    let rows = stmt.query_map(
        rusqlite::params_from_iter(bind_values.iter()),
        map_audit_log,
    )?;
    let mut items = Vec::new();
    for r in rows {
        items.push(r?);
    }

    Ok(Paginated::new(items, total as u64, page, page_size))
}

// ============================================================================
// Table 10a: System Settings
// ============================================================================

pub fn get_setting_json(conn: &Connection, key: &str) -> DomainResult<Option<String>> {
    conn.query_row(
        "SELECT value_json FROM system_settings WHERE key = ?1",
        params![key],
        |r| r.get(0),
    )
    .optional()
    .map_err(Into::into)
}

pub fn set_setting_json(
    conn: &Connection,
    key: &str,
    value_json: &str,
    now_ms: i64,
) -> DomainResult<()> {
    conn.execute(
        "INSERT INTO system_settings (key, value_json, updated_at_ms)
         VALUES (?1, ?2, ?3)
         ON CONFLICT(key) DO UPDATE SET
            value_json = excluded.value_json,
            updated_at_ms = excluded.updated_at_ms",
        params![key, value_json, now_ms],
    )?;
    Ok(())
}

pub fn get_port_pool_config(conn: &Connection) -> DomainResult<PortPoolConfig> {
    match get_setting_json(conn, SETTING_PORT_POOL_CONFIG)? {
        Some(raw) => Ok(serde_json::from_str(&raw)?),
        None => Ok(PortPoolConfig::default()),
    }
}

pub fn set_port_pool_config(
    conn: &Connection,
    config: &PortPoolConfig,
    now_ms: i64,
) -> DomainResult<()> {
    let json = serde_json::to_string(config)?;
    set_setting_json(conn, SETTING_PORT_POOL_CONFIG, &json, now_ms)
}

pub fn get_system_settings(conn: &Connection) -> DomainResult<SystemSettingsRecord> {
    match get_setting_json(conn, SETTING_SYSTEM_SETTINGS)? {
        Some(raw) => Ok(serde_json::from_str(&raw)?),
        None => Ok(SystemSettingsRecord::default()),
    }
}

pub fn set_system_settings(
    conn: &Connection,
    settings: &SystemSettingsRecord,
    now_ms: i64,
) -> DomainResult<()> {
    let json = serde_json::to_string(settings)?;
    set_setting_json(conn, SETTING_SYSTEM_SETTINGS, &json, now_ms)
}

// ============================================================================
// Table 10b: Client Artifacts
// ============================================================================

pub fn insert_and_activate_artifact(
    conn: &Connection,
    record: &ClientArtifactRecord,
) -> DomainResult<()> {
    conn.execute(
        "UPDATE client_artifacts SET is_active = 0
         WHERE platform = ?1 AND arch = ?2 AND is_active = 1",
        params![record.platform.as_str(), record.arch.as_str()],
    )?;
    conn.execute(
        "INSERT INTO client_artifacts (
            id, platform, arch, version, file_path, file_size, sha256, is_active, uploaded_at_ms
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            record.id,
            record.platform.as_str(),
            record.arch.as_str(),
            record.version,
            record.file_path,
            record.file_size as i64,
            record.sha256,
            if record.is_active { 1_i64 } else { 0_i64 },
            record.uploaded_at_ms,
        ],
    )?;
    Ok(())
}

pub fn get_active_artifact(
    conn: &Connection,
    platform: Platform,
    arch: Arch,
) -> DomainResult<Option<ClientArtifactRecord>> {
    conn.query_row(
        "SELECT id, platform, arch, version, file_path, file_size, sha256, is_active, uploaded_at_ms
         FROM client_artifacts
         WHERE platform = ?1 AND arch = ?2 AND is_active = 1",
        params![platform.as_str(), arch.as_str()],
        map_client_artifact,
    )
    .optional()
    .map_err(Into::into)
}

pub fn list_artifacts(conn: &Connection) -> DomainResult<Vec<ClientArtifactRecord>> {
    let mut stmt = conn.prepare(
        "SELECT id, platform, arch, version, file_path, file_size, sha256, is_active, uploaded_at_ms
         FROM client_artifacts
         ORDER BY is_active DESC, platform ASC, arch ASC, uploaded_at_ms DESC",
    )?;
    let rows = stmt.query_map([], map_client_artifact)?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

pub fn list_active_artifacts(conn: &Connection) -> DomainResult<Vec<ClientArtifactRecord>> {
    let mut stmt = conn.prepare(
        "SELECT id, platform, arch, version, file_path, file_size, sha256, is_active, uploaded_at_ms
         FROM client_artifacts
         WHERE is_active = 1
         ORDER BY platform ASC, arch ASC",
    )?;
    let rows = stmt.query_map([], map_client_artifact)?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}
