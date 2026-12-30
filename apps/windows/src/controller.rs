//! Pure-Rust testable UI state machine (`AppStateMachine`) and live `ClientCore` bridge
//! (`LiveController`) for the PortGate Windows native client.

use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use parking_lot::{Mutex, RwLock};
use portgate_client_core::{ClientCore, ClientCoreOptions, RenewOutcome, SyncMappingsOutcome};
use portgate_protocol::{
    validate_session_remark, ApprovalType, ClientStateSnapshot, ConnectionPhase, IpcExportLogsData,
    IpcProbeResult, IpcProbeTarget, LogEvent, MappingProtocol, MappingRuleInput, MappingStatus,
    PendingApprovalSummary, RenewSessionResult, SessionStatus, SyncMappingsResult, TerminateReason,
};

use crate::clipboard::ClipboardBackend;
use crate::state::{
    build_window_view_model, format_duration_compact, format_duration_hms, format_public_manifest,
    format_terminate_reason, resolve_requested_duration_sec, validate_draft_list,
    validate_draft_row, BannerKind, DurationPreset, LogFilter, MappingDraftRow, WindowViewModel,
};
use crate::tray::{TrayAction, TrayBackend, TrayMenuState};

/// Maximum number of recent sanitized log entries retained in the UI panel.
pub const MAX_UI_LOG_ENTRIES: usize = 500;

/// Environment variable overriding default user config directory (`%LOCALAPPDATA%\PortGate`).
pub const ENV_CONFIG_DIR: &str = "PORTGATE_CONFIG_DIR";

/// Environment variable overriding default sibling bootstrap hint directory.
pub const ENV_BOOTSTRAP_HINT_DIR: &str = "PORTGATE_BOOTSTRAP_HINT_DIR";

/// Decision returned when the user clicks the main window's close (`X`) button.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowCloseDecision {
    /// Hide the main window to the Windows system tray to prevent accidental tunnel drops.
    HideToTray { show_first_time_tip: bool },
    /// Allow the window and process to exit (only after explicit Quit & Disconnect).
    ExitApplication,
}

/// Edge-triggered notification emitted by [`AppStateMachine`] for system tray balloons.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrayNotification {
    MinimizedToTray,
    ExpiringSoon {
        remaining_sec: u64,
    },
    ApprovalResult {
        approved: bool,
        title: String,
        body: String,
    },
    SessionTerminated {
        reason: TerminateReason,
        title: String,
        body: String,
    },
}

impl TrayNotification {
    pub fn to_balloon(&self) -> (String, String, bool) {
        match self {
            Self::MinimizedToTray => (
                "PortGate 已最小化到托盘".to_owned(),
                "隧道将继续在后台保持连接。右键托盘图标可打开窗口、快捷续期或彻底退出。".to_owned(),
                false,
            ),
            Self::ExpiringSoon { remaining_sec } => (
                "PortGate 会话临近到期".to_owned(),
                format!(
                    "当前会话仅剩 {}，请及时点击「续期 +1h」以免公网端口自动切断。",
                    format_duration_hms(*remaining_sec)
                ),
                true,
            ),
            Self::ApprovalResult {
                approved,
                title,
                body,
            } => (title.clone(), body.clone(), !approved),
            Self::SessionTerminated { title, body, .. } => (title.clone(), body.clone(), true),
        }
    }
}

/// Pure, display-independent state machine governing all Windows UI interactions,
/// mapping draft edits, edge-triggered notifications, and tray close/quit behavior.
pub struct AppStateMachine {
    app_version: String,
    snapshot: ClientStateSnapshot,
    drafts: Vec<MappingDraftRow>,
    last_synced_rules: Option<Vec<MappingRuleInput>>,
    session_remark: String,
    selected_preset: DurationPreset,
    custom_minutes: String,
    ttl_baseline_sec: u64,
    banner_text: String,
    banner_kind: BannerKind,
    logs: VecDeque<LogEvent>,
    logs_expanded: bool,
    log_filter: LogFilter,
    is_probing_all: bool,

    // Tray close/quit state
    window_visible: bool,
    close_to_tray_notified: bool,
    quitting: bool,

    // Edge-trigger trackers to prevent duplicate balloon spam
    last_expiring_soon_key: Option<(Option<String>, Option<u64>)>,
    last_pending_approval: Option<PendingApprovalSummary>,
    last_session_status: Option<SessionStatus>,
    last_expires_at_ms: Option<u64>,
    last_mapping_statuses: HashMap<String, MappingStatus>,
    last_terminated_key: Option<(Option<String>, TerminateReason)>,
}

impl AppStateMachine {
    /// Creates a new state machine seeded with initial `ClientStateSnapshot`, saved drafts, and logs.
    pub fn new(
        app_version: impl Into<String>,
        initial_snapshot: ClientStateSnapshot,
        saved_drafts: Vec<MappingRuleInput>,
        initial_logs: Vec<LogEvent>,
    ) -> Self {
        let drafts: Vec<MappingDraftRow> = if !saved_drafts.is_empty() {
            saved_drafts
                .iter()
                .map(MappingDraftRow::from_rule_input)
                .collect()
        } else if !initial_snapshot.mappings.is_empty() {
            initial_snapshot
                .mappings
                .iter()
                .map(MappingDraftRow::from_server_mapping)
                .collect()
        } else {
            Vec::new()
        };

        let mut logs = VecDeque::with_capacity(MAX_UI_LOG_ENTRIES);
        let skip = initial_logs.len().saturating_sub(MAX_UI_LOG_ENTRIES);
        for ev in initial_logs.into_iter().skip(skip) {
            logs.push_back(ev);
        }

        let session_remark = initial_snapshot.session.session_remark.clone();
        let last_pending_approval = initial_snapshot.session.pending_approval.clone();
        let last_session_status = initial_snapshot.session.status;
        let last_expires_at_ms = initial_snapshot.session.expires_at_ms;
        let last_mapping_statuses = initial_snapshot
            .mappings
            .iter()
            .map(|m| (m.local_rule_id.clone(), m.status))
            .collect();
        let ttl_baseline_sec = initial_snapshot.session.remaining_sec.unwrap_or(0);

        Self {
            app_version: app_version.into(),
            snapshot: initial_snapshot,
            drafts,
            last_synced_rules: None,
            session_remark,
            selected_preset: DurationPreset::Hour4,
            custom_minutes: "90".to_owned(),
            ttl_baseline_sec,
            banner_text: String::new(),
            banner_kind: BannerKind::None,
            logs,
            logs_expanded: false,
            log_filter: LogFilter::All,
            is_probing_all: false,
            window_visible: true,
            close_to_tray_notified: false,
            quitting: false,
            last_expiring_soon_key: None,
            last_pending_approval,
            last_session_status,
            last_expires_at_ms,
            last_mapping_statuses,
            last_terminated_key: None,
        }
    }

    /// Applies an authoritative [`ClientStateSnapshot`] from `ClientCore` and returns any
    /// edge-triggered [`TrayNotification`] events that should be displayed to the user.
    pub fn apply_snapshot(&mut self, next: ClientStateSnapshot) -> Vec<TrayNotification> {
        let mut notifications = Vec::new();

        // 1. Edge-detect approval decisions (NewSession, SessionRenew, MappingDelta).
        let mut approval_notified = false;
        if let Some(prev_pending) = self.last_pending_approval.clone() {
            if next.session.pending_approval.is_none() {
                match prev_pending.request_type {
                    ApprovalType::NewSession => {
                        if next.session.status == Some(SessionStatus::Active) {
                            notifications.push(TrayNotification::ApprovalResult {
                                approved: true,
                                title: "新会话审批已通过".to_owned(),
                                body: "管理员已批准本次连接，公网端口已分配并生效。".to_owned(),
                            });
                            approval_notified = true;
                        } else if next.session.status == Some(SessionStatus::Rejected) {
                            let reason = next
                                .session
                                .terminate_msg
                                .clone()
                                .filter(|s| !s.trim().is_empty())
                                .unwrap_or_else(|| "管理员拒绝了本次会话申请。".to_owned());
                            notifications.push(TrayNotification::ApprovalResult {
                                approved: false,
                                title: "新会话审批被拒绝".to_owned(),
                                body: reason,
                            });
                            approval_notified = true;
                        }
                    }
                    ApprovalType::SessionRenew => {
                        let extended = match (self.last_expires_at_ms, next.session.expires_at_ms) {
                            (Some(prev_exp), Some(next_exp)) => next_exp > prev_exp,
                            (None, Some(_)) => true,
                            _ => false,
                        };
                        if extended {
                            let rem = next
                                .session
                                .remaining_sec
                                .map(format_duration_hms)
                                .unwrap_or_else(|| "已更新".to_owned());
                            notifications.push(TrayNotification::ApprovalResult {
                                approved: true,
                                title: "会话续期审批已通过".to_owned(),
                                body: format!("统一有效期已延长，当前剩余 {rem}。"),
                            });
                            approval_notified = true;
                        } else if next.session.status == Some(SessionStatus::Active) {
                            notifications.push(TrayNotification::ApprovalResult {
                                approved: false,
                                title: "会话续期审批被拒绝".to_owned(),
                                body: "管理员拒绝了续期请求，当前维持原到期时间。".to_owned(),
                            });
                            approval_notified = true;
                        }
                    }
                    ApprovalType::MappingDelta => {
                        let mut approved_count = 0usize;
                        let mut rejected_notes = Vec::new();
                        for m in &next.mappings {
                            if self.last_mapping_statuses.get(&m.local_rule_id)
                                == Some(&MappingStatus::PendingApproval)
                            {
                                match m.status {
                                    MappingStatus::Listening => approved_count += 1,
                                    MappingStatus::Rejected => {
                                        let note = m
                                            .decision_note
                                            .clone()
                                            .filter(|s| !s.trim().is_empty())
                                            .unwrap_or_else(|| "已被拒绝".to_owned());
                                        rejected_notes.push(format!(
                                            "{}:{} ({})",
                                            m.target_ip, m.target_port, note
                                        ));
                                    }
                                    _ => {}
                                }
                            }
                        }
                        if !rejected_notes.is_empty() {
                            notifications.push(TrayNotification::ApprovalResult {
                                approved: false,
                                title: "映射变更审批被拒绝".to_owned(),
                                body: rejected_notes.join("；"),
                            });
                            approval_notified = true;
                        } else if approved_count > 0 {
                            notifications.push(TrayNotification::ApprovalResult {
                                approved: true,
                                title: "映射变更审批已通过".to_owned(),
                                body: format!("{approved_count} 条新增/变更映射已分配公网端口并生效。"),
                            });
                            approval_notified = true;
                        }
                    }
                }
            }
        }

        // Secondary edge detection if a mapping transitioned directly from PendingApproval
        // without an accompanying `pending_approval` header.
        if !approval_notified {
            let mut newly_listening = 0usize;
            let mut newly_rejected_note: Option<String> = None;
            for m in &next.mappings {
                if self.last_mapping_statuses.get(&m.local_rule_id)
                    == Some(&MappingStatus::PendingApproval)
                {
                    match m.status {
                        MappingStatus::Listening => newly_listening += 1,
                        MappingStatus::Rejected => {
                            newly_rejected_note = Some(
                                m.decision_note
                                    .clone()
                                    .filter(|s| !s.trim().is_empty())
                                    .unwrap_or_else(|| {
                                        format!("规则 {}:{} 被管理员拒绝", m.target_ip, m.target_port)
                                    }),
                            );
                        }
                        _ => {}
                    }
                }
            }
            if let Some(note) = newly_rejected_note {
                notifications.push(TrayNotification::ApprovalResult {
                    approved: false,
                    title: "映射审批被拒绝".to_owned(),
                    body: note,
                });
            } else if newly_listening > 0 {
                notifications.push(TrayNotification::ApprovalResult {
                    approved: true,
                    title: "映射审批已通过".to_owned(),
                    body: format!("{newly_listening} 条映射已生效并开始转发。"),
                });
            }
        }

        // 2. Edge-detect expiring_soon (<= 15 minutes remaining) once per (session_id, expires_at_ms).
        let is_running = matches!(
            next.connection.phase,
            ConnectionPhase::Connected | ConnectionPhase::Reconnecting
        ) && matches!(
            next.session.status,
            Some(SessionStatus::Active | SessionStatus::PendingRenewal)
        );

        if is_running && next.session.expiring_soon {
            let key = (next.session.session_id.clone(), next.session.expires_at_ms);
            if self.last_expiring_soon_key.as_ref() != Some(&key) {
                self.last_expiring_soon_key = Some(key);
                notifications.push(TrayNotification::ExpiringSoon {
                    remaining_sec: next.session.remaining_sec.unwrap_or(0),
                });
            }
        } else if !is_running || !next.session.expiring_soon {
            self.last_expiring_soon_key = None;
        }

        // 3. Edge-detect non-user session termination (expired, force-closed, disabled, rotated).
        if next.connection.phase == ConnectionPhase::Terminated {
            if let Some(reason) = next.session.terminate_reason {
                if reason != TerminateReason::ClientClosed {
                    let tkey = (next.session.session_id.clone(), reason);
                    if self.last_terminated_key.as_ref() != Some(&tkey) {
                        self.last_terminated_key = Some(tkey);
                        let title = format_terminate_reason(reason).to_owned();
                        let body = next
                            .session
                            .terminate_msg
                            .clone()
                            .filter(|s| !s.trim().is_empty())
                            .unwrap_or_else(|| title.clone());
                        notifications.push(TrayNotification::SessionTerminated {
                            reason,
                            title,
                            body,
                        });
                    }
                }
            }
        } else {
            self.last_terminated_key = None;
        }

        // 4. Maintain TTL progress baseline smoothly across connect, resume, and renewal.
        if is_running {
            if let Some(rem) = next.session.remaining_sec {
                if self.ttl_baseline_sec == 0 || rem > self.ttl_baseline_sec {
                    self.ttl_baseline_sec = rem.max(1);
                }
            }
        } else if matches!(
            next.connection.phase,
            ConnectionPhase::Disconnected | ConnectionPhase::Terminated
        ) {
            self.ttl_baseline_sec = 0;
            self.last_synced_rules = None;
        }

        // 5. Adopt server-resumed mappings if local drafts are empty, without clobbering user edits.
        if self.drafts.is_empty() && !next.mappings.is_empty() {
            self.drafts = next
                .mappings
                .iter()
                .map(MappingDraftRow::from_server_mapping)
                .collect();
            self.last_synced_rules = Some(
                next.mappings
                    .iter()
                    .map(|m| MappingRuleInput {
                        local_rule_id: m.local_rule_id.clone(),
                        protocol: m.protocol,
                        target_ip: m.target_ip.clone(),
                        target_port: m.target_port,
                        remark: if m.remark.is_empty() {
                            None
                        } else {
                            Some(m.remark.clone())
                        },
                    })
                    .collect(),
            );
        } else if self.last_synced_rules.is_none()
            && next.connection.phase == ConnectionPhase::Connected
            && !next.mappings.is_empty()
        {
            self.last_synced_rules = Some(
                next.mappings
                    .iter()
                    .map(|m| MappingRuleInput {
                        local_rule_id: m.local_rule_id.clone(),
                        protocol: m.protocol,
                        target_ip: m.target_ip.clone(),
                        target_port: m.target_port,
                        remark: if m.remark.is_empty() {
                            None
                        } else {
                            Some(m.remark.clone())
                        },
                    })
                    .collect(),
            );
        }

        // Update edge trackers
        self.last_pending_approval = next.session.pending_approval.clone();
        self.last_session_status = next.session.status;
        self.last_expires_at_ms = next.session.expires_at_ms;
        self.last_mapping_statuses = next
            .mappings
            .iter()
            .map(|m| (m.local_rule_id.clone(), m.status))
            .collect();
        self.snapshot = next;

        notifications
    }

    /// Appends a sanitized [`LogEvent`] to the bounded UI log ring.
    pub fn push_log(&mut self, event: LogEvent) {
        if self.logs.len() >= MAX_UI_LOG_ENTRIES {
            self.logs.pop_front();
        }
        self.logs.push_back(event);
    }

    pub fn set_banner(&mut self, kind: BannerKind, text: impl Into<String>) {
        self.banner_kind = kind;
        self.banner_text = text.into();
    }

    pub fn dismiss_banner(&mut self) {
        self.banner_kind = BannerKind::None;
        self.banner_text.clear();
    }

    pub fn set_session_remark(&mut self, remark: String) {
        self.session_remark = remark;
    }

    pub fn session_remark(&self) -> Option<String> {
        let trimmed = self.session_remark.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_owned())
        }
    }

    pub fn select_preset(&mut self, preset: DurationPreset) {
        self.selected_preset = preset;
    }

    pub fn set_custom_minutes(&mut self, minutes: String) {
        self.custom_minutes = minutes;
    }

    pub fn resolve_connect_duration(&self) -> Result<u64, String> {
        resolve_requested_duration_sec(
            self.selected_preset,
            &self.custom_minutes,
            self.snapshot.identity.quota.as_ref(),
        )
    }

    /// Marks the requested duration as the TTL progress baseline when starting a new connection.
    pub fn note_connect_submitted(&mut self, duration_sec: u64, rules: Vec<MappingRuleInput>) {
        self.ttl_baseline_sec = duration_sec.max(1);
        self.last_synced_rules = Some(rules);
    }

    /// Records the rules just synchronized via hot-reload so the dirty badge clears.
    pub fn note_sync_applied(&mut self, rules: Vec<MappingRuleInput>) {
        self.last_synced_rules = Some(rules);
    }

    pub fn toggle_logs_expanded(&mut self) {
        self.logs_expanded = !self.logs_expanded;
    }

    pub fn set_log_filter(&mut self, filter: LogFilter) {
        self.log_filter = filter;
    }

    // ------------------------------------------------------------------------
    // Mapping Worksheet Draft Operations
    // ------------------------------------------------------------------------

    pub fn drafts(&self) -> &[MappingDraftRow] {
        &self.drafts
    }

    pub fn add_mapping_row(&mut self) -> usize {
        let mut row = MappingDraftRow::new_blank();
        if let Some(q) = self.snapshot.identity.quota.as_ref() {
            if !q.allowed_protocols.allows(row.protocol) {
                row.protocol = MappingProtocol::Udp;
            }
        }
        self.drafts.push(row);
        self.drafts.len() - 1
    }

    pub fn add_mapping_row_with(&mut self, row: MappingDraftRow) -> usize {
        self.drafts.push(row);
        self.drafts.len() - 1
    }

    pub fn remove_mapping_row(&mut self, index: usize) -> Option<MappingDraftRow> {
        if index < self.drafts.len() {
            Some(self.drafts.remove(index))
        } else {
            None
        }
    }

    pub fn toggle_row_protocol(&mut self, index: usize) -> bool {
        let Some(row) = self.drafts.get_mut(index) else {
            return false;
        };
        row.protocol = match row.protocol {
            MappingProtocol::Tcp => MappingProtocol::Udp,
            MappingProtocol::Udp => MappingProtocol::Tcp,
        };
        row.clear_probe();
        true
    }

    pub fn update_row_ip(&mut self, index: usize, ip: String) -> bool {
        let Some(row) = self.drafts.get_mut(index) else {
            return false;
        };
        if row.target_ip != ip {
            row.target_ip = ip;
            row.clear_probe();
        }
        true
    }

    pub fn update_row_port(&mut self, index: usize, port: String) -> bool {
        let Some(row) = self.drafts.get_mut(index) else {
            return false;
        };
        if row.target_port_text != port {
            row.target_port_text = port;
            row.clear_probe();
        }
        true
    }

    pub fn update_row_remark(&mut self, index: usize, remark: String) -> bool {
        let Some(row) = self.drafts.get_mut(index) else {
            return false;
        };
        row.remark = remark;
        true
    }

    /// Validates all mapping draft rows against protocol & quota rules before connect/hot-reload.
    pub fn validate_all_drafts(&self) -> Result<Vec<MappingRuleInput>, String> {
        validate_draft_list(&self.drafts, self.snapshot.identity.quota.as_ref())
    }

    /// Builds a single probe target for `index` after strictly validating its IP and port.
    pub fn build_single_probe_target(&mut self, index: usize) -> Result<IpcProbeTarget, String> {
        let allowed = self
            .snapshot
            .identity
            .quota
            .as_ref()
            .map(|q| q.allowed_protocols);
        let row = self
            .drafts
            .get_mut(index)
            .ok_or_else(|| "映射行不存在".to_owned())?;
        let rule = validate_draft_row(row, allowed)?;
        row.probing = true;
        Ok(IpcProbeTarget {
            local_rule_id: rule.local_rule_id,
            protocol: rule.protocol,
            target_ip: rule.target_ip,
            target_port: rule.target_port,
        })
    }

    /// Builds probe targets for every valid row in the worksheet and marks them as probing.
    pub fn build_all_probe_targets(&mut self) -> Result<Vec<IpcProbeTarget>, String> {
        if self.drafts.is_empty() {
            return Err("请先新增至少一条 Socket 映射规则后再执行预检".to_owned());
        }
        let validated = self.validate_all_drafts()?;
        for row in &mut self.drafts {
            row.probing = true;
        }
        self.is_probing_all = true;
        Ok(validated
            .into_iter()
            .map(|rule| IpcProbeTarget {
                local_rule_id: rule.local_rule_id,
                protocol: rule.protocol,
                target_ip: rule.target_ip,
                target_port: rule.target_port,
            })
            .collect())
    }

    /// Applies local probe results back onto matching worksheet draft rows.
    pub fn apply_probe_results(&mut self, results: &[IpcProbeResult]) {
        self.is_probing_all = false;
        let map: HashMap<&str, &IpcProbeResult> = results
            .iter()
            .map(|r| (r.local_rule_id.as_str(), r))
            .collect();
        for row in &mut self.drafts {
            if let Some(res) = map.get(row.local_rule_id.as_str()) {
                row.probing = false;
                row.probe_reachable = Some(res.reachable);
                row.probe_rtt_ms = res.rtt_ms;
                row.probe_error = res.error_msg.clone();
            }
        }
    }

    pub fn clear_probing_flags(&mut self) {
        self.is_probing_all = false;
        for row in &mut self.drafts {
            row.probing = false;
        }
    }

    // ------------------------------------------------------------------------
    // Window Close-to-Tray & Graceful Quit State Machine
    // ------------------------------------------------------------------------

    pub fn is_window_visible(&self) -> bool {
        self.window_visible
    }

    pub fn is_quitting(&self) -> bool {
        self.quitting
    }

    /// Handles a window close button (`X`) press: hides to tray by default to prevent accidental
    /// tunnel disconnection, showing a first-time balloon tip once.
    pub fn handle_window_close_requested(&mut self) -> WindowCloseDecision {
        if self.quitting {
            return WindowCloseDecision::ExitApplication;
        }
        self.window_visible = false;
        let show_first_time_tip = !self.close_to_tray_notified;
        self.close_to_tray_notified = true;
        WindowCloseDecision::HideToTray {
            show_first_time_tip,
        }
    }

    /// Marks the main window as restored/visible from the tray.
    pub fn mark_window_shown(&mut self) {
        self.window_visible = true;
    }

    /// Transitions into explicit graceful quit; returns `true` when `ClientCore::disconnect`
    /// should be executed to immediately release server public ports before exiting.
    pub fn begin_quit_and_disconnect(&mut self) -> bool {
        self.quitting = true;
        matches!(
            self.snapshot.connection.phase,
            ConnectionPhase::Connecting | ConnectionPhase::Connected | ConnectionPhase::Reconnecting
        )
    }

    /// Returns the public address assigned to mapping `index`, if any.
    pub fn public_addr_for_row(&self, index: usize) -> Option<String> {
        let row = self.drafts.get(index)?;
        self.snapshot
            .mappings
            .iter()
            .find(|m| m.local_rule_id == row.local_rule_id)
            .and_then(|m| m.public_addr.clone())
            .filter(|s| !s.is_empty())
    }

    /// Formats the complete public endpoint manifest text for clipboard copying.
    pub fn build_public_manifest(&self) -> Option<String> {
        let vm = self.to_view_model();
        format_public_manifest(
            &vm.mappings,
            self.snapshot.identity.identity_name.as_deref(),
            &self.session_remark,
        )
    }

    /// Produces the current [`TrayMenuState`] synchronized with live session state.
    pub fn to_tray_menu_state(&self) -> TrayMenuState {
        let vm = self.to_view_model();
        TrayMenuState {
            status_line: vm.tray_tooltip,
            can_copy_manifest: vm.has_public_addrs,
            can_quick_renew: vm.can_renew,
        }
    }

    /// Projects the full internal state into an immutable [`WindowViewModel`].
    pub fn to_view_model(&self) -> WindowViewModel {
        let log_slice: Vec<LogEvent> = self.logs.iter().cloned().collect();
        build_window_view_model(
            &self.app_version,
            &self.snapshot,
            &self.drafts,
            self.last_synced_rules.as_deref(),
            &self.session_remark,
            self.selected_preset,
            &self.custom_minutes,
            self.ttl_baseline_sec,
            &self.banner_text,
            self.banner_kind,
            &log_slice,
            self.logs_expanded,
            self.log_filter,
            self.is_probing_all,
        )
    }
}

/// Detects whether `exe_dir` appears to be an OS temporary archive-preview extraction folder
/// (for example Windows Explorer opening a `.zip` without extracting and launching `portgate.exe`
/// from `%TEMP%\Temp1_portgate-...zip\`, or WinRAR/7-Zip direct-run temp directories).
pub fn is_likely_temp_zip_preview_dir(exe_dir: &Path, temp_dir: &Path) -> bool {
    let exe_norm = exe_dir.to_string_lossy().replace('\\', "/").to_ascii_lowercase();
    let temp_norm = temp_dir
        .to_string_lossy()
        .replace('\\', "/")
        .trim_end_matches('/')
        .to_ascii_lowercase();
    if temp_norm.is_empty() {
        return false;
    }
    let Some(rest) = exe_norm.strip_prefix(&temp_norm) else {
        return false;
    };
    if !rest.starts_with('/') {
        return false;
    }
    rest.split('/').filter(|seg| !seg.is_empty()).any(|seg| {
        seg.ends_with(".zip") || seg.starts_with("rar$ex") || seg.starts_with("7zo")
    })
}

/// Resolves optional `config_dir` and `bootstrap_hint_dir` honoring explicit args first,
/// then environment variable overrides (`PORTGATE_CONFIG_DIR`, `PORTGATE_BOOTSTRAP_HINT_DIR`),
/// and otherwise falling back to `portgate-client-core` defaults (`%LOCALAPPDATA%\PortGate`
/// and `.exe` sibling directory on Windows).
pub fn resolve_core_dirs(
    config_dir: Option<PathBuf>,
    bootstrap_hint_dir: Option<PathBuf>,
) -> (Option<PathBuf>, Option<PathBuf>) {
    let resolved_config = config_dir.or_else(|| {
        std::env::var_os(ENV_CONFIG_DIR)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    });
    let resolved_hint = bootstrap_hint_dir.or_else(|| {
        std::env::var_os(ENV_BOOTSTRAP_HINT_DIR)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    });
    (resolved_config, resolved_hint)
}

type UiChangedCallback = Arc<dyn Fn() + Send + Sync>;

/// Live controller bridging [`AppStateMachine`], `portgate_client_core::ClientCore`,
/// [`TrayBackend`], and [`ClipboardBackend`].
#[derive(Clone)]
pub struct LiveController {
    state: Arc<Mutex<AppStateMachine>>,
    core: ClientCore,
    tray: Arc<dyn TrayBackend>,
    clipboard: Arc<dyn ClipboardBackend>,
    rt: tokio::runtime::Handle,
    on_ui_changed: Arc<RwLock<Option<UiChangedCallback>>>,
    quit_executed: Arc<AtomicBool>,
}

impl LiveController {
    /// Initializes `ClientCore` (auto-importing sibling `portgate-bootstrap.json` into
    /// `%LOCALAPPDATA%\PortGate\` on Windows) and wires live state/log callbacks into
    /// [`AppStateMachine`] and [`TrayBackend`].
    pub fn new(
        rt: tokio::runtime::Handle,
        config_dir: Option<PathBuf>,
        bootstrap_hint_dir: Option<PathBuf>,
        tray: Arc<dyn TrayBackend>,
        clipboard: Arc<dyn ClipboardBackend>,
    ) -> Result<Self, String> {
        let (resolved_config, resolved_hint) = resolve_core_dirs(config_dir, bootstrap_hint_dir);
        let on_ui_changed: Arc<RwLock<Option<UiChangedCallback>>> = Arc::new(RwLock::new(None));

        // Placeholder state created after core loads initial persisted config/drafts;
        // callbacks safely buffer once `state_slot` is populated.
        let state_slot: Arc<RwLock<Option<Arc<Mutex<AppStateMachine>>>>> =
            Arc::new(RwLock::new(None));

        let state_slot_for_snap = Arc::clone(&state_slot);
        let tray_for_snap = Arc::clone(&tray);
        let ui_cb_for_snap = Arc::clone(&on_ui_changed);
        let state_callback = Arc::new(move |snap: ClientStateSnapshot| {
            let guard = state_slot_for_snap.read();
            if let Some(ref sm_arc) = *guard {
                let (notifications, menu_state, tooltip) = {
                    let mut sm = sm_arc.lock();
                    let notifs = sm.apply_snapshot(snap);
                    let menu = sm.to_tray_menu_state();
                    let tip = menu.status_line.clone();
                    (notifs, menu, tip)
                };
                tray_for_snap.update_tooltip(&tooltip);
                tray_for_snap.update_menu_state(menu_state);
                for notif in notifications {
                    let (title, body, is_warn) = notif.to_balloon();
                    tray_for_snap.show_notification(&title, &body, is_warn);
                }
                if let Some(cb) = ui_cb_for_snap.read().clone() {
                    cb();
                }
            }
        });

        let state_slot_for_log = Arc::clone(&state_slot);
        let ui_cb_for_log = Arc::clone(&on_ui_changed);
        let log_callback = Arc::new(move |ev: LogEvent| {
            let guard = state_slot_for_log.read();
            if let Some(ref sm_arc) = *guard {
                sm_arc.lock().push_log(ev);
                if let Some(cb) = ui_cb_for_log.read().clone() {
                    cb();
                }
            }
        });

        let options = ClientCoreOptions {
            config_dir: resolved_config,
            bootstrap_hint_dir: resolved_hint.clone(),
            state_callback: Some(state_callback),
            log_callback: Some(log_callback),
            ..Default::default()
        };

        let core = ClientCore::with_handle(rt.clone(), options)
            .map_err(|e| format!("初始化 PortGate 核心失败：{e}"))?;

        let initial_snapshot = core.get_snapshot();
        let saved_drafts = core.saved_mappings();
        let initial_logs = core.recent_logs();
        let version_label = format!("v{}", env!("CARGO_PKG_VERSION"));

        let mut initial_sm = AppStateMachine::new(
            version_label,
            initial_snapshot.clone(),
            saved_drafts,
            initial_logs.clone(),
        );
        if !initial_snapshot.identity.loaded {
            let launched_from_zip_preview = resolved_hint.is_none()
                && std::env::current_exe()
                    .ok()
                    .and_then(|p| p.parent().map(Path::to_path_buf))
                    .is_some_and(|dir| is_likely_temp_zip_preview_dir(&dir, &std::env::temp_dir()));
            if launched_from_zip_preview {
                initial_sm.set_banner(
                    BannerKind::Warning,
                    "检测到当前直接从压缩包预览运行，系统未释放同级引导配置；请先将 ZIP 全部解压到文件夹后再打开，即可自动导入标识。",
                );
            } else if initial_logs.iter().any(|ev| {
                ev.module == "config"
                    && ev.level == portgate_protocol::LogLevel::Warn
                    && ev.message.to_ascii_lowercase().contains("permission denied")
            }) {
                initial_sm.set_banner(
                    BannerKind::Warning,
                    "无法读取同级引导配置（权限不足），请检查目录权限或点击「导入标识」手动选择 portgate-bootstrap.json。",
                );
            }
        }
        let sm = Arc::new(Mutex::new(initial_sm));

        *state_slot.write() = Some(Arc::clone(&sm));

        let initial_menu = sm.lock().to_tray_menu_state();
        tray.update_tooltip(&initial_menu.status_line);
        tray.update_menu_state(initial_menu);

        Ok(Self {
            state: sm,
            core,
            tray,
            clipboard,
            rt,
            on_ui_changed,
            quit_executed: Arc::new(AtomicBool::new(false)),
        })
    }

    pub fn is_tray_resident(&self) -> bool {
        self.tray.is_resident()
    }

    pub fn set_ui_changed_callback(&self, cb: UiChangedCallback) {
        *self.on_ui_changed.write() = Some(cb);
    }

    pub fn notify_ui(&self) {
        let menu = self.state.lock().to_tray_menu_state();
        self.tray.update_tooltip(&menu.status_line);
        self.tray.update_menu_state(menu);
        if let Some(cb) = self.on_ui_changed.read().clone() {
            cb();
        }
    }

    pub fn view_model(&self) -> WindowViewModel {
        self.state.lock().to_view_model()
    }

    pub fn with_state<R>(&self, f: impl FnOnce(&mut AppStateMachine) -> R) -> R {
        let res = f(&mut self.state.lock());
        res
    }

    pub fn core(&self) -> &ClientCore {
        &self.core
    }

    pub fn runtime_handle(&self) -> &tokio::runtime::Handle {
        &self.rt
    }

    /// Imports a `portgate-bootstrap.json` file atomically into the isolated user config dir.
    pub async fn import_bootstrap_async(&self, path: &Path) -> Result<String, String> {
        match self.core.import_bootstrap(path).await {
            Ok(cfg) => {
                let msg = format!(
                    "已导入标识「{}」（服务端 {}）",
                    cfg.identity_name,
                    cfg.server_addr()
                );
                self.state
                    .lock()
                    .set_banner(BannerKind::Success, msg.clone());
                self.notify_ui();
                Ok(msg)
            }
            Err(err) => {
                let msg = format!("导入引导配置失败：{err}");
                self.state
                    .lock()
                    .set_banner(BannerKind::Error, msg.clone());
                self.notify_ui();
                Err(msg)
            }
        }
    }

    /// Validates all drafts, session remark & requested TTL, then connects and activates a new session.
    pub async fn connect_async(&self) -> Result<(), String> {
        let prepared = {
            let sm = self.state.lock();
            let remark = sm.session_remark();
            if let Some(ref r) = remark {
                if validate_session_remark(r).is_err() {
                    Err("会话备注最长 128 字符且不能包含控制字符".to_owned())
                } else {
                    sm.resolve_connect_duration()
                        .and_then(|d| sm.validate_all_drafts().map(|rules| (remark, d, rules)))
                }
            } else {
                sm.resolve_connect_duration()
                    .and_then(|d| sm.validate_all_drafts().map(|rules| (remark, d, rules)))
            }
        };

        let (remark, duration_sec, rules) = match prepared {
            Ok(tuple) => tuple,
            Err(err) => {
                let msg = format!("无法发起连接：{err}");
                self.state
                    .lock()
                    .set_banner(BannerKind::Error, msg.clone());
                self.notify_ui();
                return Err(msg);
            }
        };

        self.state
            .lock()
            .note_connect_submitted(duration_sec, rules.clone());

        match self.core.connect(remark, duration_sec, rules).await {
            Ok(()) => {
                self.state.lock().set_banner(
                    BannerKind::Info,
                    format!(
                        "正在建立加密隧道（期望有效期 {}）...",
                        format_duration_compact(duration_sec)
                    ),
                );
                self.notify_ui();
                Ok(())
            }
            Err(err) => {
                let msg = format!("发起连接失败：{err}");
                self.state
                    .lock()
                    .set_banner(BannerKind::Error, msg.clone());
                self.notify_ui();
                Err(msg)
            }
        }
    }

    /// Gracefully disconnects the active session and releases all server public ports.
    pub async fn disconnect_async(&self) -> Result<u32, String> {
        match self.core.disconnect().await {
            Ok(released) => {
                self.state.lock().set_banner(
                    BannerKind::Info,
                    format!("已优雅断开会话（服务端已释放 {released} 个公网端口）"),
                );
                self.notify_ui();
                Ok(released)
            }
            Err(err) => {
                let msg = format!("断开会话失败：{err}");
                self.state
                    .lock()
                    .set_banner(BannerKind::Error, msg.clone());
                self.notify_ui();
                Err(msg)
            }
        }
    }

    /// Performs zero-downtime incremental hot-reload of all mapping drafts.
    pub async fn sync_mappings_async(&self) -> Result<SyncMappingsOutcome, String> {
        let prepared = {
            let sm = self.state.lock();
            let remark = sm.session_remark();
            if let Some(ref r) = remark {
                if validate_session_remark(r).is_err() {
                    Err("会话备注最长 128 字符且不能包含控制字符".to_owned())
                } else {
                    sm.validate_all_drafts().map(|rules| (remark, rules))
                }
            } else {
                sm.validate_all_drafts().map(|rules| (remark, rules))
            }
        };

        let (remark, rules) = match prepared {
            Ok(pair) => pair,
            Err(err) => {
                let msg = format!("无法应用映射变更：{err}");
                self.state
                    .lock()
                    .set_banner(BannerKind::Error, msg.clone());
                self.notify_ui();
                return Err(msg);
            }
        };

        match self.core.sync_mappings(remark, rules.clone()).await {
            Ok(outcome) => {
                let mut sm = self.state.lock();
                match outcome.result {
                    SyncMappingsResult::Applied => {
                        sm.note_sync_applied(rules);
                        sm.set_banner(
                            BannerKind::Success,
                            format!(
                                "热更新已生效（新增 {} / 更新 {} / 删除 {}），未变更隧道保持不断线",
                                outcome.added, outcome.updated, outcome.removed
                            ),
                        );
                    }
                    SyncMappingsResult::PendingApproval => {
                        sm.note_sync_applied(rules);
                        sm.set_banner(
                            BannerKind::Warning,
                            format!(
                                "映射变更已提交等待管理员审批（新增 {} / 更新 {} / 删除 {}），既有映射持续运行",
                                outcome.added, outcome.updated, outcome.removed
                            ),
                        );
                    }
                    SyncMappingsResult::Rejected => {
                        let detail = outcome
                            .error_msg
                            .clone()
                            .unwrap_or_else(|| "服务端拒绝了此次映射变更".to_owned());
                        sm.set_banner(BannerKind::Error, format!("映射变更被拒绝：{detail}"));
                    }
                }
                drop(sm);
                self.notify_ui();
                Ok(outcome)
            }
            Err(err) => {
                let msg = format!("应用映射变更失败：{err}");
                self.state
                    .lock()
                    .set_banner(BannerKind::Error, msg.clone());
                self.notify_ui();
                Err(msg)
            }
        }
    }

    /// Requests unified session renewal for `extend_duration_sec` seconds.
    pub async fn renew_async(
        &self,
        extend_duration_sec: u64,
        reason: Option<String>,
    ) -> Result<RenewOutcome, String> {
        match self.core.renew(extend_duration_sec, reason).await {
            Ok(outcome) => {
                let mut sm = self.state.lock();
                match outcome.result {
                    RenewSessionResult::Approved => {
                        sm.set_banner(
                            BannerKind::Success,
                            format!(
                                "会话续期成功（+{}）",
                                format_duration_compact(extend_duration_sec)
                            ),
                        );
                    }
                    RenewSessionResult::PendingApproval => {
                        sm.set_banner(
                            BannerKind::Warning,
                            format!(
                                "续期申请（+{}）已提交，等待管理员审批（当前隧道不受影响）",
                                format_duration_compact(extend_duration_sec)
                            ),
                        );
                    }
                    RenewSessionResult::Rejected => {
                        let detail = outcome
                            .error_msg
                            .clone()
                            .filter(|s| !s.is_empty())
                            .unwrap_or_else(|| outcome.message.clone());
                        sm.set_banner(BannerKind::Error, format!("会话续期被拒绝：{detail}"));
                    }
                }
                drop(sm);
                self.notify_ui();
                Ok(outcome)
            }
            Err(err) => {
                let msg = format!("发起续期失败：{err}");
                self.state
                    .lock()
                    .set_banner(BannerKind::Error, msg.clone());
                self.notify_ui();
                Err(msg)
            }
        }
    }

    /// Probes a single worksheet row's LAN target locally (works even while disconnected).
    pub async fn probe_row_async(&self, index: usize) -> Result<Vec<IpcProbeResult>, String> {
        let target = {
            let mut sm = self.state.lock();
            match sm.build_single_probe_target(index) {
                Ok(t) => t,
                Err(err) => {
                    sm.set_banner(BannerKind::Error, format!("预检失败：{err}"));
                    drop(sm);
                    self.notify_ui();
                    return Err(err);
                }
            }
        };
        self.notify_ui();

        match self.core.probe_targets(Some(vec![target])).await {
            Ok(results) => {
                let mut sm = self.state.lock();
                sm.apply_probe_results(&results);
                if let Some(first) = results.first() {
                    if first.reachable {
                        let rtt = first.rtt_ms.unwrap_or(0);
                        sm.set_banner(
                            BannerKind::Success,
                            format!(
                                "内网目标 {}:{} 可达（{}ms）",
                                first.target_ip, first.target_port, rtt
                            ),
                        );
                    } else {
                        let reason = first
                            .error_msg
                            .as_deref()
                            .unwrap_or("连接失败");
                        sm.set_banner(
                            BannerKind::Warning,
                            format!(
                                "内网目标 {}:{} 不可达：{}",
                                first.target_ip, first.target_port, reason
                            ),
                        );
                    }
                }
                drop(sm);
                self.notify_ui();
                Ok(results)
            }
            Err(err) => {
                let msg = format!("执行预检失败：{err}");
                let mut sm = self.state.lock();
                sm.clear_probing_flags();
                sm.set_banner(BannerKind::Error, msg.clone());
                drop(sm);
                self.notify_ui();
                Err(msg)
            }
        }
    }

    /// Concurrently probes all valid rows in the mapping worksheet.
    pub async fn probe_all_async(&self) -> Result<Vec<IpcProbeResult>, String> {
        let targets = {
            let mut sm = self.state.lock();
            match sm.build_all_probe_targets() {
                Ok(list) => list,
                Err(err) => {
                    sm.set_banner(BannerKind::Error, format!("无法执行全部预检：{err}"));
                    drop(sm);
                    self.notify_ui();
                    return Err(err);
                }
            }
        };
        self.notify_ui();

        match self.core.probe_targets(Some(targets)).await {
            Ok(results) => {
                let ok_count = results.iter().filter(|r| r.reachable).count();
                let fail_count = results.len().saturating_sub(ok_count);
                let mut sm = self.state.lock();
                sm.apply_probe_results(&results);
                let kind = if fail_count == 0 {
                    BannerKind::Success
                } else {
                    BannerKind::Warning
                };
                sm.set_banner(
                    kind,
                    format!("全部预检完成：可达 {ok_count} 条，不可达 {fail_count} 条"),
                );
                drop(sm);
                self.notify_ui();
                Ok(results)
            }
            Err(err) => {
                let msg = format!("执行全部预检失败：{err}");
                let mut sm = self.state.lock();
                sm.clear_probing_flags();
                sm.set_banner(BannerKind::Error, msg.clone());
                drop(sm);
                self.notify_ui();
                Err(msg)
            }
        }
    }

    /// Copies a single mapping's allocated public address to the clipboard.
    pub fn copy_row_public_addr(&self, index: usize) -> Result<String, String> {
        let addr = self
            .state
            .lock()
            .public_addr_for_row(index)
            .ok_or_else(|| "该映射尚未分配公网地址".to_owned())?;
        self.clipboard.set_text(&addr)?;
        self.state.lock().set_banner(
            BannerKind::Success,
            format!("已复制公网地址：{addr}"),
        );
        self.notify_ui();
        Ok(addr)
    }

    /// Copies the formatted public endpoint manifest for all allocated mappings to the clipboard.
    pub fn copy_public_manifest(&self) -> Result<String, String> {
        let manifest = self
            .state
            .lock()
            .build_public_manifest()
            .ok_or_else(|| "当前没有已分配的公网映射地址".to_owned())?;
        self.clipboard.set_text(&manifest)?;
        self.state
            .lock()
            .set_banner(BannerKind::Success, "已复制全部公网访问清单到剪贴板");
        self.notify_ui();
        Ok(manifest)
    }

    /// Exports sanitized ring logs + redacted diagnostic snapshot to `output_path`.
    pub fn export_logs(&self, output_path: &Path) -> Result<IpcExportLogsData, String> {
        match self.core.export_logs(output_path) {
            Ok(data) => {
                self.state.lock().set_banner(
                    BannerKind::Success,
                    format!(
                        "诊断日志已导出：{}（{} 条日志）",
                        data.output_path, data.log_entries_count
                    ),
                );
                self.notify_ui();
                Ok(data)
            }
            Err(err) => {
                let msg = format!("导出诊断日志失败：{err}");
                self.state
                    .lock()
                    .set_banner(BannerKind::Error, msg.clone());
                self.notify_ui();
                Err(msg)
            }
        }
    }

    /// Handles window close (`X`) by minimizing to tray (showing a first-time balloon tip once)
    /// unless explicit Quit & Disconnect has been initiated.
    pub fn handle_window_close_requested(&self) -> WindowCloseDecision {
        let decision = self.state.lock().handle_window_close_requested();
        if let WindowCloseDecision::HideToTray {
            show_first_time_tip: true,
        } = decision
        {
            let (title, body, is_warn) = TrayNotification::MinimizedToTray.to_balloon();
            self.tray.show_notification(&title, &body, is_warn);
        }
        decision
    }

    /// Gracefully disconnects any active session (bounded to 3 seconds), shuts down `ClientCore`,
    /// and removes the system tray icon cleanly. Strictly idempotent across repeated invocations.
    pub async fn graceful_quit_async(&self) {
        if self.quit_executed.swap(true, Ordering::SeqCst) {
            return;
        }
        let should_disconnect = self.state.lock().begin_quit_and_disconnect();
        if should_disconnect {
            let _ = tokio::time::timeout(Duration::from_secs(3), self.core.disconnect()).await;
        }
        let _ = tokio::time::timeout(Duration::from_secs(3), self.core.shutdown()).await;
        self.tray.shutdown();
    }

    /// Dispatches a [`TrayAction`] that does not directly manipulate the Slint window handle.
    pub fn handle_tray_non_window_action(&self, action: TrayAction) {
        match action {
            TrayAction::CopyPublicManifest => {
                if let Err(err) = self.copy_public_manifest() {
                    self.tray.show_notification("复制公网清单", &err, true);
                } else {
                    self.tray
                        .show_notification("复制成功", "已将当前全部公网映射清单复制到剪贴板。", false);
                }
            }
            TrayAction::QuickRenewOneHour => {
                let ctrl = self.clone();
                self.rt.spawn(async move {
                    if let Err(err) = ctrl.renew_async(3600, Some("托盘快捷续期 +1h".to_owned())).await {
                        ctrl.tray.show_notification("快捷续期失败", &err, true);
                    }
                });
            }
            TrayAction::ShowMainWindow | TrayAction::QuitAndDisconnect => {}
        }
    }
}
