//! Lock-free three-tier source IP CIDR whitelist engine (`ArcSwap<WhitelistSnapshot>`).
//!
//! Strict evaluation precedence (`docs/detailed-design.md` §4.3):
//! 1. Enabled `mapping`-level rules (if any exist for `mapping_id`)
//! 2. Enabled `session`-level rules (if any exist for `session_id`)
//! 3. Enabled `global`-level rules (if any exist)
//! 4. Default allow when no enabled rules exist at any tier.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

use arc_swap::ArcSwap;
use ipnet::IpNet;
use portgate_protocol::{normalize_cidr, validate_remark, ErrorCode, ScopeType};

use crate::db::{new_id, now_unix_ms, repo, AccessRuleRecord, Database};
use crate::domain::error::{DomainError, DomainResult};

/// Immutable lock-free snapshot of all active CIDR whitelist rules.
#[derive(Debug, Default, Clone)]
pub struct WhitelistSnapshot {
    global: Vec<IpNet>,
    by_session: HashMap<String, Vec<IpNet>>,
    by_mapping: HashMap<String, Vec<IpNet>>,
}

impl WhitelistSnapshot {
    /// Evaluates whether `source_ip` is permitted to connect to `(mapping_id, session_id)`.
    pub fn is_allowed(&self, mapping_id: &str, session_id: &str, source_ip: IpAddr) -> bool {
        let norm_ip = normalize_ip(source_ip);

        if let Some(rules) = self.by_mapping.get(mapping_id) {
            if !rules.is_empty() {
                return matches_any(norm_ip, rules);
            }
        }
        if let Some(rules) = self.by_session.get(session_id) {
            if !rules.is_empty() {
                return matches_any(norm_ip, rules);
            }
        }
        if !self.global.is_empty() {
            return matches_any(norm_ip, &self.global);
        }
        true
    }
}

/// Input parameters for creating a new source IP whitelist rule.
#[derive(Debug, Clone)]
pub struct CreateAccessRuleInput {
    pub scope_type: ScopeType,
    pub scope_id: String,
    pub cidr: String,
    pub remark: String,
}

/// Three-tier lock-free CIDR whitelist engine backed by SQLite `access_rules`.
#[derive(Clone)]
pub struct WhitelistEngine {
    db: Database,
    snapshot: Arc<ArcSwap<WhitelistSnapshot>>,
}

impl std::fmt::Debug for WhitelistEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WhitelistEngine").finish_non_exhaustive()
    }
}

impl WhitelistEngine {
    /// Constructs the engine and hydrates its initial lock-free snapshot from SQLite.
    pub fn new(db: Database) -> DomainResult<Self> {
        let engine = Self {
            db,
            snapshot: Arc::new(ArcSwap::from_pointee(WhitelistSnapshot::default())),
        };
        engine.reload_from_db()?;
        Ok(engine)
    }

    /// Lock-free hot-path evaluation called on every public TCP accept or UDP datagram.
    #[inline]
    pub fn is_allowed(&self, mapping_id: &str, session_id: &str, source_ip: IpAddr) -> bool {
        self.snapshot
            .load()
            .is_allowed(mapping_id, session_id, source_ip)
    }

    /// Atomically rebuilds and swaps the entire in-memory snapshot from SQLite.
    pub fn reload_from_db(&self) -> DomainResult<()> {
        let records = self.db.with_conn(repo::list_all_enabled_access_rules)?;
        let mut next = WhitelistSnapshot::default();

        for rec in records {
            if !rec.enabled {
                continue;
            }
            match rec.cidr.parse::<IpNet>() {
                Ok(net) => {
                    let truncated = net.trunc();
                    match rec.scope_type {
                        ScopeType::Global => next.global.push(truncated),
                        ScopeType::Session => {
                            next.by_session
                                .entry(rec.scope_id)
                                .or_default()
                                .push(truncated);
                        }
                        ScopeType::Mapping => {
                            next.by_mapping
                                .entry(rec.scope_id)
                                .or_default()
                                .push(truncated);
                        }
                    }
                }
                Err(err) => {
                    tracing::warn!(rule_id = %rec.id, cidr = %rec.cidr, error = %err, "skipping malformed CIDR in database");
                }
            }
        }

        self.snapshot.store(Arc::new(next));
        Ok(())
    }

    /// Lists whitelist rules filtered by optional `scope_type` and `scope_id`.
    pub fn list_rules(
        &self,
        scope_type: Option<ScopeType>,
        scope_id: Option<&str>,
    ) -> DomainResult<Vec<AccessRuleRecord>> {
        self.db
            .with_conn(|conn| repo::list_access_rules(conn, scope_type, scope_id))
    }

    /// Validates, inserts, and immediately activates a new CIDR whitelist rule.
    pub fn add_rule(&self, input: CreateAccessRuleInput) -> DomainResult<AccessRuleRecord> {
        let scope_id = input.scope_id.trim().to_owned();
        match input.scope_type {
            ScopeType::Global => {
                if !scope_id.is_empty() {
                    return Err(DomainError::validation(
                        "scope_id",
                        "全局白名单规则的 scope_id 必须为空",
                    ));
                }
            }
            ScopeType::Session | ScopeType::Mapping => {
                if scope_id.is_empty() {
                    return Err(DomainError::validation(
                        "scope_id",
                        "会话级或映射级白名单规则必须提供 scope_id",
                    ));
                }
            }
        }

        validate_remark(&input.remark)?;
        let normalized_cidr = normalize_cidr(&input.cidr)?;

        let record = AccessRuleRecord {
            id: new_id(),
            scope_type: input.scope_type,
            scope_id,
            cidr: normalized_cidr,
            enabled: true,
            remark: input.remark,
            created_at_ms: now_unix_ms(),
        };

        self.db.tx(|tx| {
            // Verify referenced target exists for session/mapping scopes.
            match record.scope_type {
                ScopeType::Global => {}
                ScopeType::Session => {
                    if repo::get_session(tx, &record.scope_id)?.is_none() {
                        return Err(DomainError::from_code(ErrorCode::SessionNotFound));
                    }
                }
                ScopeType::Mapping => {
                    if repo::get_mapping(tx, &record.scope_id)?.is_none() {
                        return Err(DomainError::from_code(ErrorCode::MappingNotFound));
                    }
                }
            }
            repo::insert_access_rule(tx, &record)
        })?;

        self.reload_from_db()?;
        Ok(record)
    }

    /// Deletes a whitelist rule and immediately swaps the in-memory snapshot.
    pub fn delete_rule(&self, rule_id: &str) -> DomainResult<()> {
        self.db.tx(|tx| repo::delete_access_rule(tx, rule_id))?;
        self.reload_from_db()?;
        Ok(())
    }
}

/// Normalizes an IP address by converting IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`)
/// into their canonical IPv4 form (`a.b.c.d`).
#[inline]
pub fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    }
}

fn matches_any(norm_ip: IpAddr, nets: &[IpNet]) -> bool {
    for net in nets {
        if net.contains(&norm_ip) {
            return true;
        }
        // Also support IPv4-mapped IPv6 CIDR rules (e.g. `::ffff:203.0.113.0/120`) matching IPv4 peers.
        if let (IpAddr::V4(v4), IpNet::V6(_)) = (norm_ip, net) {
            if net.contains(&IpAddr::V6(v4.to_ipv6_mapped())) {
                return true;
            }
        }
    }
    false
}
