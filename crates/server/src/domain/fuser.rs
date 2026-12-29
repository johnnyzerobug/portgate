//! Second-level expiration fuser & cooldown sweeper.
//!
//! Exposes a deterministic `sweep_once(now_ms)` for exact unit testing alongside
//! `spawn_background` for 1-second production scheduling.

use std::sync::Arc;
use std::time::Duration;

use portgate_protocol::{
    ActorType, ApprovalStatus, AuditEventType, ErrorCode, SessionStatus, SessionTerminatePush,
    TerminateReason,
};
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::db::{now_unix_ms, repo, Database};
use crate::domain::error::DomainResult;
use crate::domain::events::{EventBus, ServerEventKind};
use crate::domain::orchestrator::{build_map_node_from_db, close_session_in_tx};
use crate::domain::runtime::RuntimeRegistry;

/// Deterministic summary returned by a single fuser sweep cycle.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FuserSweepReport {
    pub expired_sessions: u64,
    pub grace_cleaned_sessions: u64,
    pub cancelled_approvals: u64,
    pub released_ports: u64,
    pub cleaned_cooling_leases: u64,
}

/// Second-level expiration fuser & port lease cooldown recycler.
#[derive(Clone)]
pub struct ExpirationFuser {
    db: Database,
    runtime: RuntimeRegistry,
    events: EventBus,
}

impl std::fmt::Debug for ExpirationFuser {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExpirationFuser").finish_non_exhaustive()
    }
}

impl ExpirationFuser {
    pub fn new(db: Database, runtime: RuntimeRegistry, events: EventBus) -> Self {
        Self {
            db,
            runtime,
            events,
        }
    }

    /// Executes one deterministic sweep at `now_ms`:
    /// 1. Fuses sessions whose `expires_at_ms <= now_ms` (sending `SessionTerminatePush(Expired)`,
    ///    cutting listeners/streams, cooling port leases, cancelling pending approvals, writing audit).
    /// 2. Cleans up `reconnecting` sessions whose `grace_until_ms <= now_ms`.
    /// 3. Deletes cooling port leases whose `cooldown_until_ms <= now_ms`.
    pub fn sweep_once(&self, now_ms: i64) -> DomainResult<FuserSweepReport> {
        let due_sessions = self
            .db
            .with_conn(|conn| repo::list_sessions_due_for_fusing(conn, now_ms))?;

        let mut report = FuserSweepReport::default();

        for sess in due_sessions {
            let is_expired = sess.expires_at_ms.is_some_and(|exp| exp <= now_ms);
            let (final_status, reason, note, audit_evt, push) = if is_expired {
                (
                    SessionStatus::Expired,
                    TerminateReason::Expired,
                    "会话已到达统一到期时间，自动熔断",
                    AuditEventType::SessionExpired,
                    Some(SessionTerminatePush {
                        reason_code: TerminateReason::Expired,
                        message: ErrorCode::SessionExpired.default_message().to_owned(),
                        allow_reconnect: false,
                    }),
                )
            } else {
                (
                    SessionStatus::Closed,
                    TerminateReason::ClientClosed,
                    "断线重连宽限期已超，自动清理会话并释放端口",
                    AuditEventType::SessionClosed,
                    None,
                )
            };

            // Step 1: Cut in-memory listeners and streams immediately (and push terminate frame if live).
            let final_stats = self.runtime.terminate_session(&sess.id, push);

            // Step 2: Atomic DB transaction per fused session.
            let (close_out, pending_count) = self.db.tx(|tx| {
                for (mid, _conns, bin, bout) in &final_stats {
                    repo::update_mapping_stats(tx, mid, 0, *bin, *bout, now_ms)?;
                }
                let Some(current) = repo::get_session(tx, &sess.id)? else {
                    return Ok((None, repo::count_pending_approvals(tx)?));
                };
                if current.status.is_terminal() {
                    return Ok((None, repo::count_pending_approvals(tx)?));
                }
                let cooldown = repo::get_port_pool_config(tx)?.cooldown_sec;
                let out = close_session_in_tx(
                    tx,
                    &sess.id,
                    final_status,
                    reason.as_str(),
                    note,
                    cooldown,
                    ActorType::System,
                    "system",
                    &current.remote_ip,
                    audit_evt,
                    now_ms,
                )?;
                let pending_count = repo::count_pending_approvals(tx)?;
                Ok((Some(out), pending_count))
            })?;

            if let Some(out) = close_out {
                if is_expired {
                    report.expired_sessions += 1;
                } else {
                    report.grace_cleaned_sessions += 1;
                }
                report.released_ports += u64::from(out.released_ports_count);
                report.cancelled_approvals += out.cancelled_approval_ids.len() as u64;

                for aid in out.cancelled_approval_ids {
                    self.events.publish(ServerEventKind::ApprovalDecided {
                        approval_id: aid,
                        status: ApprovalStatus::Cancelled,
                        session_id: sess.id.clone(),
                        pending_approval_count: pending_count,
                    });
                }

                if let Ok(Some(node)) = self
                    .db
                    .with_conn(|conn| build_map_node_from_db(conn, &self.runtime, &sess.id))
                {
                    self.events.publish(ServerEventKind::SessionUpdated {
                        map_node: node,
                        session_status: final_status,
                        terminate_reason: reason.as_str().to_owned(),
                    });
                }
            }
        }

        // Step 3: Reclaim expired cooling port leases.
        let cleaned = self
            .db
            .tx(|tx| repo::cleanup_expired_cooling_leases(tx, now_ms))?;
        report.cleaned_cooling_leases = cleaned;

        Ok(report)
    }

    /// Spawns the 1-second background expiration fuser & cooldown recycler loop.
    pub fn spawn_background(
        self: Arc<Self>,
        cancel: CancellationToken,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(1));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            loop {
                tokio::select! {
                    _ = cancel.cancelled() => {
                        tracing::info!("expiration fuser stopped cleanly");
                        break;
                    }
                    _ = ticker.tick() => {
                        let now_ms = now_unix_ms();
                        if let Err(err) = self.sweep_once(now_ms) {
                            tracing::error!(error = %err, "expiration fuser sweep failed");
                        }
                    }
                }
            }
        })
    }
}
