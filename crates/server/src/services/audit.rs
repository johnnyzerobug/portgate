//! Asynchronous batched SQLite audit logger with mandatory recursive sensitive-field redaction.

use std::time::Duration;

use portgate_protocol::{ActorType, AuditEventType, Paginated, PaginationQuery};
use serde_json::{Map, Value};
use tokio::sync::{mpsc, oneshot};

use crate::db::{new_id, now_unix_ms, repo, AuditLogFilter, AuditLogRecord, Database};
use crate::domain::error::{DomainError, DomainResult};

const AUDIT_CHANNEL_CAPACITY: usize = 4096;
const AUDIT_BATCH_MAX: usize = 64;
const AUDIT_FLUSH_INTERVAL: Duration = Duration::from_millis(200);

/// Substrings (lowercase) whose presence in any JSON key triggers mandatory redaction.
const SENSITIVE_KEY_PATTERNS: &[&str] = &[
    "secret",
    "password",
    "passwd",
    "token",
    "credential",
    "private_key",
    "master_key",
    "cookie",
    "authorization",
    "api_key",
];

/// Input event submitted to [`AuditLogger`].
#[derive(Debug, Clone)]
pub struct AuditEntry {
    pub event_type: AuditEventType,
    pub actor_type: ActorType,
    pub actor_name: String,
    pub identity_id: Option<String>,
    pub session_id: Option<String>,
    pub mapping_id: Option<String>,
    pub remote_ip: String,
    pub detail: Value,
    pub created_at_ms: Option<i64>,
}

impl AuditEntry {
    pub fn into_sanitized_record(self) -> AuditLogRecord {
        let sanitized = sanitize_audit_value(self.detail);
        let detail_json =
            serde_json::to_string(&sanitized).unwrap_or_else(|_| "{}".to_owned());
        AuditLogRecord {
            id: new_id(),
            event_type: self.event_type.as_str().to_owned(),
            actor_type: self.actor_type,
            actor_name: self.actor_name,
            identity_id: self.identity_id,
            session_id: self.session_id,
            mapping_id: self.mapping_id,
            remote_ip: self.remote_ip,
            detail_json,
            created_at_ms: self.created_at_ms.unwrap_or_else(now_unix_ms),
        }
    }
}

/// Recursively sanitizes a JSON value, redacting any field whose key looks sensitive
/// (`secret`, `password`, `token`, `credential`, `cookie`, etc.).
pub fn sanitize_audit_value(value: Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut out = Map::with_capacity(map.len());
            for (k, v) in map {
                if is_sensitive_key(&k) {
                    out.insert(k, Value::String("[REDACTED]".to_owned()));
                } else {
                    out.insert(k, sanitize_audit_value(v));
                }
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.into_iter().map(sanitize_audit_value).collect()),
        other => other,
    }
}

fn is_sensitive_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    SENSITIVE_KEY_PATTERNS
        .iter()
        .any(|pattern| lower.contains(pattern))
}

enum AuditCommand {
    Record(AuditLogRecord),
    Flush(oneshot::Sender<Result<(), String>>),
}

/// Bounded asynchronous batched audit writer backed by SQLite `audit_logs`.
///
/// When created inside a Tokio runtime via [`AuditLogger::spawn`], writes are batched in the
/// background and flushed every 200ms or 64 entries (or immediately on [`AuditLogger::flush`]).
/// When used synchronously without a background worker via [`AuditLogger::sync_only`], records
/// are written directly in sanitized form.
#[derive(Clone)]
pub struct AuditLogger {
    db: Database,
    tx: Option<mpsc::Sender<AuditCommand>>,
}

impl std::fmt::Debug for AuditLogger {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditLogger")
            .field("async_worker", &self.tx.is_some())
            .finish()
    }
}

impl AuditLogger {
    /// Creates a synchronous fallback audit logger (no background task required).
    pub fn sync_only(db: Database) -> Self {
        Self { db, tx: None }
    }

    /// Spawns the asynchronous batched audit writer task on the current Tokio runtime.
    pub fn spawn(db: Database) -> (Self, tokio::task::JoinHandle<()>) {
        let (tx, rx) = mpsc::channel(AUDIT_CHANNEL_CAPACITY);
        let worker_db = db.clone();
        let handle = tokio::spawn(run_audit_worker(worker_db, rx));
        (Self { db, tx: Some(tx) }, handle)
    }

    /// Enqueues a sanitized audit event for batched persistence.
    ///
    /// Never blocks the hot path; falls back to direct sanitized SQLite write if no async
    /// worker is attached or if the bounded queue is momentarily full.
    pub fn record(&self, entry: AuditEntry) {
        let record = entry.into_sanitized_record();
        if let Some(ref tx) = self.tx {
            match tx.try_send(AuditCommand::Record(record)) {
                Ok(()) => (),
                Err(mpsc::error::TrySendError::Full(AuditCommand::Record(rec)))
                | Err(mpsc::error::TrySendError::Closed(AuditCommand::Record(rec))) => {
                    tracing::warn!("audit queue full or closed, writing audit record synchronously");
                    let _ = self.db.tx(|tx| repo::insert_audit_log(tx, &rec));
                }
                Err(_) => {}
            }
        } else {
            let _ = self.db.tx(|tx| repo::insert_audit_log(tx, &record));
        }
    }

    /// Flushes all previously queued audit entries to SQLite before returning.
    pub async fn flush(&self) -> DomainResult<()> {
        let Some(ref tx) = self.tx else {
            return Ok(());
        };
        let (reply_tx, reply_rx) = oneshot::channel();
        tx.send(AuditCommand::Flush(reply_tx))
            .await
            .map_err(|_| DomainError::internal("审计落盘后台任务已关闭"))?;
        reply_rx
            .await
            .map_err(|_| DomainError::internal("审计落盘刷新确认通道中断"))?
            .map_err(DomainError::internal)
    }

    /// Paginated query over persisted `audit_logs`.
    pub fn list(
        &self,
        filter: &AuditLogFilter,
        pagination: &PaginationQuery,
    ) -> DomainResult<Paginated<AuditLogRecord>> {
        self.db
            .with_conn(|conn| repo::list_audit_logs(conn, filter, pagination))
    }
}

async fn run_audit_worker(db: Database, mut rx: mpsc::Receiver<AuditCommand>) {
    let mut batch: Vec<AuditLogRecord> = Vec::with_capacity(AUDIT_BATCH_MAX);
    let mut ticker = tokio::time::interval(AUDIT_FLUSH_INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            cmd = rx.recv() => {
                match cmd {
                    Some(AuditCommand::Record(rec)) => {
                        batch.push(rec);
                        if batch.len() >= AUDIT_BATCH_MAX {
                            if let Err(err) = flush_batch(&db, &mut batch) {
                                tracing::error!(error = %err, "failed to flush audit batch");
                            }
                        }
                    }
                    Some(AuditCommand::Flush(reply)) => {
                        let res = flush_batch(&db, &mut batch).map_err(|e| e.to_string());
                        let _ = reply.send(res);
                    }
                    None => {
                        if !batch.is_empty() {
                            if let Err(err) = flush_batch(&db, &mut batch) {
                                tracing::error!(error = %err, "failed final audit flush on shutdown");
                            }
                        }
                        break;
                    }
                }
            }
            _ = ticker.tick() => {
                if !batch.is_empty() {
                    if let Err(err) = flush_batch(&db, &mut batch) {
                        tracing::error!(error = %err, "failed periodic audit flush");
                    }
                }
            }
        }
    }
}

fn flush_batch(db: &Database, batch: &mut Vec<AuditLogRecord>) -> DomainResult<()> {
    if batch.is_empty() {
        return Ok(());
    }
    let pending = std::mem::take(batch);
    db.tx(|tx| repo::insert_audit_logs_batch(tx, &pending))
}
