//! Administrator authentication service: Argon2id password hashing, first-time setup,
//! brute-force lockout (5 consecutive failures -> 15 minutes lock), SHA-256 cookie sessions,
//! session-bound CSRF verification, and password rotation revoking other sessions.

use argon2::password_hash::rand_core::OsRng;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use portgate_protocol::{
    validate_admin_password, validate_admin_username, ActorType, AuditEventType, ErrorCode,
};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::db::{new_id, repo, AdminSessionRecord, AdminSummary, AdminUserRecord, Database};
use crate::domain::crypto::{generate_random_token_hex, sha256_hex, MasterKey};
use crate::domain::error::{DomainError, DomainResult};
use crate::services::audit::{AuditEntry, AuditLogger};

/// Number of consecutive login failures before temporary account lockout.
pub const MAX_FAILED_LOGIN_ATTEMPTS: u32 = 5;

/// Temporary lockout duration after hitting [`MAX_FAILED_LOGIN_ATTEMPTS`] (15 minutes).
pub const ACCOUNT_LOCKOUT_DURATION_MS: i64 = 15 * 60 * 1000;

/// Default administrator web session cookie lifetime (24 hours).
pub const DEFAULT_ADMIN_SESSION_TTL_MS: i64 = 24 * 60 * 60 * 1000;

/// Public status payload for `GET /api/v1/auth/status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthStatusData {
    pub initialized: bool,
    pub authenticated: bool,
    pub admin: Option<AdminSummary>,
    pub csrf_token: Option<String>,
}

/// Authenticated admin context resolved from a valid session cookie.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedAdmin {
    pub admin_id: String,
    pub username: String,
    pub session_id: String,
    pub csrf_token: String,
    pub last_login_at_ms: Option<i64>,
}

/// Outcome of `setup` or `login`, returning the raw session cookie token (never persisted in DB)
/// and session-bound CSRF token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminLoginOutcome {
    pub admin: AdminSummary,
    pub session_id: String,
    pub session_token: String,
    pub csrf_token: String,
    pub expires_at_ms: i64,
}

/// Administrator authentication and session management service.
#[derive(Clone)]
pub struct AuthService {
    db: Database,
    master_key: MasterKey,
    audit: AuditLogger,
    session_ttl_ms: i64,
}

impl std::fmt::Debug for AuthService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthService")
            .field("session_ttl_ms", &self.session_ttl_ms)
            .finish()
    }
}

impl AuthService {
    pub fn new(db: Database, master_key: MasterKey, audit: AuditLogger) -> Self {
        Self {
            db,
            master_key,
            audit,
            session_ttl_ms: DEFAULT_ADMIN_SESSION_TTL_MS,
        }
    }

    pub fn with_session_ttl_ms(mut self, ttl_ms: i64) -> Self {
        self.session_ttl_ms = ttl_ms.max(60_000);
        self
    }

    /// Returns initialization & current authentication state (`GET /api/v1/auth/status`).
    pub fn status(
        &self,
        raw_session_token: Option<&str>,
        now_ms: i64,
    ) -> DomainResult<AuthStatusData> {
        let initialized = self.db.with_conn(repo::count_admin_users)? > 0;
        if !initialized {
            return Ok(AuthStatusData {
                initialized: false,
                authenticated: false,
                admin: None,
                csrf_token: None,
            });
        }

        if let Some(token) = raw_session_token.filter(|t| !t.is_empty()) {
            if let Ok(auth) = self.verify_session(token, now_ms) {
                return Ok(AuthStatusData {
                    initialized: true,
                    authenticated: true,
                    admin: Some(AdminSummary {
                        id: auth.admin_id,
                        username: auth.username,
                        last_login_at_ms: auth.last_login_at_ms,
                    }),
                    csrf_token: Some(auth.csrf_token),
                });
            }
        }

        Ok(AuthStatusData {
            initialized: true,
            authenticated: false,
            admin: None,
            csrf_token: None,
        })
    }

    /// Creates the initial administrator account when no admin exists (`POST /api/v1/auth/setup`).
    pub fn setup(
        &self,
        username: &str,
        password: &str,
        remote_ip: &str,
        user_agent: &str,
        now_ms: i64,
    ) -> DomainResult<AdminLoginOutcome> {
        validate_admin_username(username)?;
        validate_admin_password(password)?;

        // Fast check before spending CPU on Argon2id.
        if self.db.with_conn(repo::count_admin_users)? > 0 {
            return Err(DomainError::from_code(ErrorCode::AuthAlreadyInitialized));
        }

        let password_hash = hash_password_argon2id(password)?;
        let admin_id = new_id();
        let session_id = new_id();
        let raw_token = generate_random_token_hex();
        let token_hash = sha256_hex(raw_token.as_bytes());
        let expires_at_ms = now_ms + self.session_ttl_ms;

        let admin = AdminUserRecord {
            id: admin_id.clone(),
            username: username.to_owned(),
            password_hash,
            failed_attempts: 0,
            locked_until_ms: None,
            last_login_at_ms: Some(now_ms),
            created_at_ms: now_ms,
            updated_at_ms: now_ms,
        };
        let session = AdminSessionRecord {
            id: session_id.clone(),
            admin_id: admin_id.clone(),
            token_hash,
            remote_ip: remote_ip.to_owned(),
            user_agent: user_agent.to_owned(),
            expires_at_ms,
            revoked_at_ms: None,
            created_at_ms: now_ms,
        };

        self.db.tx(|tx| {
            // Re-verify inside IMMEDIATE transaction to eliminate concurrent setup races.
            if repo::count_admin_users(tx)? > 0 {
                return Err(DomainError::from_code(ErrorCode::AuthAlreadyInitialized));
            }
            repo::insert_admin_user(tx, &admin)?;
            repo::insert_admin_session(tx, &session)?;
            Ok(())
        })?;

        self.audit.record(AuditEntry {
            event_type: AuditEventType::AdminLoginSuccess,
            actor_type: ActorType::Admin,
            actor_name: admin.username.clone(),
            identity_id: None,
            session_id: None,
            mapping_id: None,
            remote_ip: remote_ip.to_owned(),
            detail: json!({ "action": "initial_setup" }),
            created_at_ms: Some(now_ms),
        });

        let csrf_token = self.master_key.derive_csrf_token(&session_id);
        Ok(AdminLoginOutcome {
            admin: AdminSummary::from(&admin),
            session_id,
            session_token: raw_token,
            csrf_token,
            expires_at_ms,
        })
    }

    /// Authenticates an administrator (`POST /api/v1/auth/login`), enforcing 5-failure / 15-minute lockout.
    pub fn login(
        &self,
        username: &str,
        password: &str,
        remote_ip: &str,
        user_agent: &str,
        now_ms: i64,
    ) -> DomainResult<AdminLoginOutcome> {
        let Some(admin) = self
            .db
            .with_conn(|conn| repo::get_admin_by_username(conn, username))?
        else {
            self.audit.record(AuditEntry {
                event_type: AuditEventType::AdminLoginFailed,
                actor_type: ActorType::Admin,
                actor_name: username.to_owned(),
                identity_id: None,
                session_id: None,
                mapping_id: None,
                remote_ip: remote_ip.to_owned(),
                detail: json!({ "reason": "unknown_username" }),
                created_at_ms: Some(now_ms),
            });
            return Err(DomainError::from_code(ErrorCode::AuthInvalidCredentials));
        };

        if let Some(locked_until) = admin.locked_until_ms {
            if locked_until > now_ms {
                let remaining_sec = (locked_until - now_ms + 999) / 1000;
                self.audit.record(AuditEntry {
                    event_type: AuditEventType::AdminLoginFailed,
                    actor_type: ActorType::Admin,
                    actor_name: admin.username.clone(),
                    identity_id: None,
                    session_id: None,
                    mapping_id: None,
                    remote_ip: remote_ip.to_owned(),
                    detail: json!({ "reason": "account_locked", "remaining_sec": remaining_sec }),
                    created_at_ms: Some(now_ms),
                });
                return Err(DomainError::new(
                    ErrorCode::AuthAccountLocked,
                    format!("连续登录失败次数过多，账户已锁定，请 {remaining_sec} 秒后重试"),
                ));
            }
        }

        let valid = verify_password_argon2id(password, &admin.password_hash);
        if !valid {
            // If an earlier lockout window already expired, restart failure streak from 1.
            let prev_attempts = if admin.locked_until_ms.is_some_and(|t| t <= now_ms) {
                0
            } else {
                admin.failed_attempts
            };
            let new_attempts = prev_attempts.saturating_add(1);
            let new_locked_until = if new_attempts >= MAX_FAILED_LOGIN_ATTEMPTS {
                Some(now_ms + ACCOUNT_LOCKOUT_DURATION_MS)
            } else {
                None
            };

            self.db.tx(|tx| {
                repo::update_admin_login_failure(
                    tx,
                    &admin.id,
                    new_attempts,
                    new_locked_until,
                    now_ms,
                )
            })?;

            self.audit.record(AuditEntry {
                event_type: AuditEventType::AdminLoginFailed,
                actor_type: ActorType::Admin,
                actor_name: admin.username.clone(),
                identity_id: None,
                session_id: None,
                mapping_id: None,
                remote_ip: remote_ip.to_owned(),
                detail: json!({
                    "reason": "invalid_password",
                    "failed_attempts": new_attempts,
                    "locked": new_locked_until.is_some(),
                }),
                created_at_ms: Some(now_ms),
            });

            if new_locked_until.is_some() {
                return Err(DomainError::new(
                    ErrorCode::AuthAccountLocked,
                    "连续登录失败 5 次，账户已锁定 15 分钟",
                ));
            }
            return Err(DomainError::from_code(ErrorCode::AuthInvalidCredentials));
        }

        let session_id = new_id();
        let raw_token = generate_random_token_hex();
        let token_hash = sha256_hex(raw_token.as_bytes());
        let expires_at_ms = now_ms + self.session_ttl_ms;

        let session = AdminSessionRecord {
            id: session_id.clone(),
            admin_id: admin.id.clone(),
            token_hash,
            remote_ip: remote_ip.to_owned(),
            user_agent: user_agent.to_owned(),
            expires_at_ms,
            revoked_at_ms: None,
            created_at_ms: now_ms,
        };

        self.db.tx(|tx| {
            repo::update_admin_login_success(tx, &admin.id, now_ms)?;
            repo::insert_admin_session(tx, &session)?;
            Ok(())
        })?;

        self.audit.record(AuditEntry {
            event_type: AuditEventType::AdminLoginSuccess,
            actor_type: ActorType::Admin,
            actor_name: admin.username.clone(),
            identity_id: None,
            session_id: None,
            mapping_id: None,
            remote_ip: remote_ip.to_owned(),
            detail: json!({ "admin_session_id": session_id }),
            created_at_ms: Some(now_ms),
        });

        let csrf_token = self.master_key.derive_csrf_token(&session_id);
        Ok(AdminLoginOutcome {
            admin: AdminSummary {
                id: admin.id,
                username: admin.username,
                last_login_at_ms: Some(now_ms),
            },
            session_id,
            session_token: raw_token,
            csrf_token,
            expires_at_ms,
        })
    }

    /// Validates an opaque session cookie token (hashed via SHA-256) against `admin_sessions`.
    pub fn verify_session(
        &self,
        raw_session_token: &str,
        now_ms: i64,
    ) -> DomainResult<AuthenticatedAdmin> {
        if raw_session_token.is_empty() {
            return Err(DomainError::from_code(ErrorCode::AuthUnauthorized));
        }
        let token_hash = sha256_hex(raw_session_token.as_bytes());

        self.db.with_conn(|conn| {
            let session = repo::get_admin_session_by_token_hash(conn, &token_hash)?
                .ok_or_else(|| DomainError::from_code(ErrorCode::AuthUnauthorized))?;
            if session.revoked_at_ms.is_some() || session.expires_at_ms <= now_ms {
                return Err(DomainError::from_code(ErrorCode::AuthUnauthorized));
            }
            let admin = repo::get_admin_by_id(conn, &session.admin_id)?
                .ok_or_else(|| DomainError::from_code(ErrorCode::AuthUnauthorized))?;
            let csrf_token = self.master_key.derive_csrf_token(&session.id);
            Ok(AuthenticatedAdmin {
                admin_id: admin.id,
                username: admin.username,
                session_id: session.id,
                csrf_token,
                last_login_at_ms: admin.last_login_at_ms,
            })
        })
    }

    /// Verifies the session-bound CSRF token in constant time.
    pub fn verify_csrf(&self, admin_session_id: &str, provided_csrf: &str) -> DomainResult<()> {
        if provided_csrf.is_empty()
            || !self
                .master_key
                .verify_csrf_token(admin_session_id, provided_csrf)
        {
            return Err(DomainError::from_code(ErrorCode::AuthCsrfInvalid));
        }
        Ok(())
    }

    /// Revokes the active administrator session (`POST /api/v1/auth/logout`).
    pub fn logout(&self, admin_session_id: &str, now_ms: i64) -> DomainResult<()> {
        self.db
            .tx(|tx| repo::revoke_admin_session(tx, admin_session_id, now_ms))?;
        Ok(())
    }

    /// Verifies current password, hashes new password with Argon2id, updates DB, and
    /// revokes all OTHER administrator sessions atomically (`PUT /api/v1/auth/password`).
    ///
    /// Returns the number of revoked peer sessions.
    pub fn change_password(
        &self,
        admin_id: &str,
        current_session_id: &str,
        current_password: &str,
        new_password: &str,
        remote_ip: &str,
        now_ms: i64,
    ) -> DomainResult<u64> {
        validate_admin_password(new_password)?;

        let admin = self
            .db
            .with_conn(|conn| repo::get_admin_by_id(conn, admin_id))?
            .ok_or_else(|| DomainError::from_code(ErrorCode::AuthUnauthorized))?;

        if !verify_password_argon2id(current_password, &admin.password_hash) {
            return Err(DomainError::from_code(ErrorCode::AuthInvalidCredentials));
        }

        let new_hash = hash_password_argon2id(new_password)?;

        let revoked = self.db.tx(|tx| {
            repo::update_admin_password(tx, admin_id, &new_hash, now_ms)?;
            repo::revoke_other_admin_sessions(tx, admin_id, current_session_id, now_ms)
        })?;

        self.audit.record(AuditEntry {
            event_type: AuditEventType::AdminPasswordChanged,
            actor_type: ActorType::Admin,
            actor_name: admin.username,
            identity_id: None,
            session_id: None,
            mapping_id: None,
            remote_ip: remote_ip.to_owned(),
            detail: json!({ "revoked_other_sessions": revoked }),
            created_at_ms: Some(now_ms),
        });

        Ok(revoked)
    }
}

fn hash_password_argon2id(password: &str) -> DomainResult<String> {
    let salt = SaltString::generate(&mut OsRng);
    let argon2 = Argon2::default();
    argon2
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| DomainError::internal(format!("密码 Argon2id 哈希失败: {e}")))
}

fn verify_password_argon2id(password: &str, encoded_hash: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(encoded_hash) else {
        return false;
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}
