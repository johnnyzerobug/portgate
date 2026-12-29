//! Pure-Rust UI view models, strict socket mapping validation, formatting helpers,
//! and clipboard manifest serialization for the PortGate Windows desktop client.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

use chrono::{Local, TimeZone};
use portgate_protocol::{
    validate_local_rule_id, validate_port, validate_remark, validate_target_ip, AllowedProtocols,
    ApprovalMode, ApprovalType, ClientMappingSnapshot, ClientStateSnapshot, ConnectionPhase,
    IdentityQuota, LogEvent, LogLevel, MappingProtocol, MappingRuleInput, MappingStatus,
    SessionStatus, TargetHealth, TerminateReason, TransportKind,
};
use uuid::Uuid;

/// Maximum custom duration selectable from UI (7 days in minutes; server quota still governs).
pub const MAX_CUSTOM_DURATION_MINUTES: u64 = 7 * 24 * 60;

/// Preset session TTL buttons shown before connecting or when reactivating.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DurationPreset {
    Min30 = 0,
    Hour1 = 1,
    Hour2 = 2,
    Hour4 = 3,
    Hour8 = 4,
    Custom = 5,
}

impl DurationPreset {
    pub const fn from_index(idx: i32) -> Self {
        match idx {
            0 => Self::Min30,
            1 => Self::Hour1,
            2 => Self::Hour2,
            3 => Self::Hour4,
            4 => Self::Hour8,
            _ => Self::Custom,
        }
    }

    pub const fn as_index(self) -> i32 {
        self as i32
    }

    pub const fn preset_seconds(self) -> Option<u64> {
        match self {
            Self::Min30 => Some(30 * 60),
            Self::Hour1 => Some(60 * 60),
            Self::Hour2 => Some(2 * 60 * 60),
            Self::Hour4 => Some(4 * 60 * 60),
            Self::Hour8 => Some(8 * 60 * 60),
            Self::Custom => None,
        }
    }
}

/// Level filter for the collapsible diagnostic log panel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogFilter {
    All = 0,
    Info = 1,
    Warn = 2,
    Error = 3,
}

impl LogFilter {
    pub const fn from_index(idx: i32) -> Self {
        match idx {
            1 => Self::Info,
            2 => Self::Warn,
            3 => Self::Error,
            _ => Self::All,
        }
    }

    pub const fn as_index(self) -> i32 {
        self as i32
    }

    pub const fn matches(self, level: LogLevel) -> bool {
        match self {
            Self::All => true,
            Self::Info => matches!(level, LogLevel::Info),
            Self::Warn => matches!(level, LogLevel::Warn),
            Self::Error => matches!(level, LogLevel::Error),
        }
    }
}

/// Semantic visual tone used across badges, banners, and status lights.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UiTone {
    Neutral = 0,
    Success = 1,
    Warning = 2,
    Danger = 3,
    Info = 4,
}

/// Global top banner message kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BannerKind {
    None = 0,
    Info = 1,
    Success = 2,
    Warning = 3,
    Error = 4,
}

/// Editable draft representation of a single socket mapping row in the worksheet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MappingDraftRow {
    pub local_rule_id: String,
    pub protocol: MappingProtocol,
    pub target_ip: String,
    pub target_port_text: String,
    pub remark: String,
    pub probe_reachable: Option<bool>,
    pub probe_rtt_ms: Option<u64>,
    pub probe_error: Option<String>,
    pub probing: bool,
}

impl MappingDraftRow {
    /// Creates a brand-new empty editable draft row with a stable `local_rule_id`.
    pub fn new_blank() -> Self {
        let short = &Uuid::new_v4().simple().to_string()[..12];
        Self {
            local_rule_id: format!("rule-{short}"),
            protocol: MappingProtocol::Tcp,
            target_ip: "127.0.0.1".to_owned(),
            target_port_text: String::new(),
            remark: String::new(),
            probe_reachable: None,
            probe_rtt_ms: None,
            probe_error: None,
            probing: false,
        }
    }

    /// Creates a draft row from a persisted [`MappingRuleInput`].
    pub fn from_rule_input(rule: &MappingRuleInput) -> Self {
        Self {
            local_rule_id: rule.local_rule_id.clone(),
            protocol: rule.protocol,
            target_ip: rule.target_ip.clone(),
            target_port_text: rule.target_port.to_string(),
            remark: rule.remark.clone().unwrap_or_default(),
            probe_reachable: None,
            probe_rtt_ms: None,
            probe_error: None,
            probing: false,
        }
    }

    /// Creates a draft row from an authoritative server [`ClientMappingSnapshot`].
    pub fn from_server_mapping(mapping: &ClientMappingSnapshot) -> Self {
        let probe_reachable = match mapping.target_health {
            TargetHealth::Ok => Some(true),
            TargetHealth::Unreachable => Some(false),
            TargetHealth::Unknown => None,
        };
        Self {
            local_rule_id: mapping.local_rule_id.clone(),
            protocol: mapping.protocol,
            target_ip: mapping.target_ip.clone(),
            target_port_text: mapping.target_port.to_string(),
            remark: mapping.remark.clone(),
            probe_reachable,
            probe_rtt_ms: mapping.probe_rtt_ms,
            probe_error: mapping.probe_error.clone(),
            probing: false,
        }
    }

    /// Clears cached probe results when the target protocol/IP/port is edited.
    pub fn clear_probe(&mut self) {
        self.probe_reachable = None;
        self.probe_rtt_ms = None;
        self.probe_error = None;
        self.probing = false;
    }

    /// Returns whether this draft matches a previously synced [`MappingRuleInput`].
    pub fn matches_rule(&self, rule: &MappingRuleInput) -> bool {
        let parsed_port = self.target_port_text.trim().parse::<u16>().ok();
        let remark_norm = self.remark.trim();
        let rule_remark = rule.remark.as_deref().unwrap_or("").trim();
        self.local_rule_id == rule.local_rule_id
            && self.protocol == rule.protocol
            && self.target_ip == rule.target_ip
            && parsed_port == Some(rule.target_port)
            && remark_norm == rule_remark
    }
}

/// Pure view model for one socket mapping row in the UI worksheet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MappingRowView {
    pub local_rule_id: String,
    pub protocol: MappingProtocol,
    pub protocol_label: String,
    pub target_ip: String,
    pub target_port: String,
    pub remark: String,
    pub public_addr: Option<String>,
    pub public_addr_display: String,
    pub status_label: String,
    pub status_tone: UiTone,
    pub probe_label: String,
    pub probe_tone: i32, // 0=neutral, 1=ok, 2=fail, 3=probing
    pub traffic_label: String,
    pub note_text: String,
    pub note_is_error: bool,
    pub is_dirty: bool,
}

/// Pure view model for one sanitized log line in the bottom panel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogLineView {
    pub timestamp: String,
    pub level_label: String,
    pub level_tone: i32, // 0=info, 1=warn, 2=error
    pub module: String,
    pub message: String,
}

/// Complete immutable UI view model rendered directly onto Slint `MainWindow`.
#[derive(Debug, Clone, PartialEq)]
pub struct WindowViewModel {
    pub app_version: String,
    pub banner_text: String,
    pub banner_kind: BannerKind,

    // Section 1: Identity & Connection Bar
    pub identity_loaded: bool,
    pub identity_name: String,
    pub server_addr: String,
    pub approval_mode_label: String,
    pub approval_mode_tone: UiTone,
    pub connection_label: String,
    pub connection_tone: i32, // 0=gray, 1=blue, 2=green, 3=amber, 4=red
    pub transport_label: String,
    pub rtt_label: String,
    pub session_remark: String,
    pub is_connected_or_active: bool,
    pub primary_action_label: String,
    pub can_primary_action: bool,
    pub last_error_text: String,

    // Section 2: Session TTL & Renewal Bar
    pub session_running: bool,
    pub session_terminated: bool,
    pub selected_preset: DurationPreset,
    pub custom_minutes: String,
    pub duration_hint: String,
    pub remaining_label: String,
    pub ttl_progress: f32,
    pub expiring_soon: bool,
    pub session_status_label: String,
    pub session_status_tone: UiTone,
    pub pending_approval_label: String,
    pub can_renew: bool,
    pub terminate_title: String,
    pub terminate_detail: String,
    pub can_reactivate: bool,

    // Section 3: Socket Mapping Worksheet
    pub mappings: Vec<MappingRowView>,
    pub quota_label: String,
    pub has_unsaved_changes: bool,
    pub has_public_addrs: bool,
    pub can_apply_changes: bool,
    pub is_probing_all: bool,

    // Section 4: Diagnostic Logs
    pub logs_expanded: bool,
    pub log_filter: LogFilter,
    pub logs_count_label: String,
    pub log_warn_count: usize,
    pub log_error_count: usize,
    pub logs: Vec<LogLineView>,

    // Tray summary
    pub tray_tooltip: String,
}

/// Resolves the requested session duration in seconds from preset & custom minutes input.
pub fn resolve_requested_duration_sec(
    preset: DurationPreset,
    custom_minutes: &str,
    quota: Option<&IdentityQuota>,
) -> Result<u64, String> {
    let seconds = match preset.preset_seconds() {
        Some(sec) => sec,
        None => {
            let trimmed = custom_minutes.trim();
            if trimmed.is_empty() {
                return Err("请输入自定义会话时长（分钟）".to_owned());
            }
            let mins: u64 = trimmed
                .parse()
                .map_err(|_| "自定义时长必须为正整数分钟".to_owned())?;
            if mins == 0 {
                return Err("自定义会话时长必须大于 0 分钟".to_owned());
            }
            if mins > MAX_CUSTOM_DURATION_MINUTES {
                return Err(format!(
                    "自定义时长不能超过 {} 分钟",
                    MAX_CUSTOM_DURATION_MINUTES
                ));
            }
            mins * 60
        }
    };

    if let Some(q) = quota {
        if q.max_single_duration_sec > 0 && seconds > q.max_single_duration_sec {
            return Err(format!(
                "所选时长（{}）超出标识单次上限（{}）",
                format_duration_compact(seconds),
                format_duration_compact(q.max_single_duration_sec)
            ));
        }
    }

    Ok(seconds)
}

/// Strictly validates a single editable [`MappingDraftRow`] against PortGate protocol constraints
/// (IPv4/IPv6 literal only, port `1..=65535`, allowed protocol, valid remark & rule ID).
pub fn validate_draft_row(
    row: &MappingDraftRow,
    allowed_protocols: Option<AllowedProtocols>,
) -> Result<MappingRuleInput, String> {
    if let Err(err) = validate_local_rule_id(&row.local_rule_id) {
        return Err(format!("规则标识无效：{err}"));
    }

    if let Some(allowed) = allowed_protocols {
        if !allowed.allows(row.protocol) {
            return Err(format!(
                "当前标识策略仅允许 {} 协议，不支持 {}",
                format_allowed_protocols(allowed),
                row.protocol.as_str().to_uppercase()
            ));
        }
    }

    if validate_target_ip(&row.target_ip).is_err() {
        return Err(
            "内网目标 IP 必须为合法 IPv4/IPv6 字面量（禁止域名及前后空格）".to_owned(),
        );
    }

    let port_text = row.target_port_text.trim();
    if port_text.is_empty() {
        return Err("内网目标端口不能为空（1–65535）".to_owned());
    }
    let port: u16 = port_text
        .parse()
        .map_err(|_| "目标端口必须为 1–65535 之间的整数".to_owned())?;
    if validate_port(port).is_err() {
        return Err("目标端口必须为 1–65535 之间的整数".to_owned());
    }

    if validate_remark(&row.remark).is_err() {
        return Err("备注最长 255 字符且不能包含控制字符".to_owned());
    }

    let remark = if row.remark.trim().is_empty() {
        None
    } else {
        Some(row.remark.clone())
    };

    Ok(MappingRuleInput {
        local_rule_id: row.local_rule_id.clone(),
        protocol: row.protocol,
        target_ip: row.target_ip.clone(),
        target_port: port,
        remark,
    })
}

/// Validates the entire mapping worksheet including duplicate rule IDs, duplicate targets,
/// protocol policy, and `max_mappings_per_session` quota.
pub fn validate_draft_list(
    rows: &[MappingDraftRow],
    quota: Option<&IdentityQuota>,
) -> Result<Vec<MappingRuleInput>, String> {
    if let Some(q) = quota {
        if q.max_mappings_per_session > 0 && rows.len() > q.max_mappings_per_session as usize {
            return Err(format!(
                "映射数量（{}）超出标识单会话上限（{}）",
                rows.len(),
                q.max_mappings_per_session
            ));
        }
    }

    let allowed = quota.map(|q| q.allowed_protocols);
    let mut seen_ids = HashSet::with_capacity(rows.len());
    let mut seen_targets: HashSet<(MappingProtocol, IpAddr, u16)> = HashSet::with_capacity(rows.len());
    let mut out = Vec::with_capacity(rows.len());

    for (idx, row) in rows.iter().enumerate() {
        let validated = validate_draft_row(row, allowed)
            .map_err(|msg| format!("第 {} 条规则：{}", idx + 1, msg))?;

        if !seen_ids.insert(validated.local_rule_id.clone()) {
            return Err(format!("第 {} 条规则存在重复的规则 ID", idx + 1));
        }

        let canonical_ip: IpAddr = validated
            .target_ip
            .parse()
            .expect("already validated as IpAddr");
        if !seen_targets.insert((validated.protocol, canonical_ip, validated.target_port)) {
            return Err(format!(
                "第 {} 条规则目标重复（{} {}:{}）",
                idx + 1,
                validated.protocol.as_str().to_uppercase(),
                validated.target_ip,
                validated.target_port
            ));
        }

        out.push(validated);
    }

    Ok(out)
}

/// Formats all currently allocated public endpoints into a clean copyable manifest text.
/// Returns `None` if no mapping currently holds an allocated public address.
pub fn format_public_manifest(
    mappings: &[MappingRowView],
    identity_name: Option<&str>,
    session_remark: &str,
) -> Option<String> {
    let entries: Vec<&MappingRowView> = mappings
        .iter()
        .filter(|m| m.public_addr.as_deref().is_some_and(|a| !a.is_empty()))
        .collect();
    if entries.is_empty() {
        return None;
    }

    let mut lines = Vec::with_capacity(entries.len() + 1);
    let title_identity = identity_name.unwrap_or("PortGate");
    if session_remark.trim().is_empty() {
        lines.push(format!("# PortGate 公网访问清单 · {title_identity}"));
    } else {
        lines.push(format!(
            "# PortGate 公网访问清单 · {title_identity} ({})",
            session_remark.trim()
        ));
    }

    for row in entries {
        let pub_addr = row.public_addr.as_deref().unwrap_or("--");
        let target = format_endpoint(&row.target_ip, &row.target_port);
        if row.remark.trim().is_empty() {
            lines.push(format!(
                "[{}] {} -> {} ({})",
                row.protocol_label, target, pub_addr, row.status_label
            ));
        } else {
            lines.push(format!(
                "[{}] {} -> {} | {} ({})",
                row.protocol_label,
                target,
                pub_addr,
                row.remark.trim(),
                row.status_label
            ));
        }
    }

    Some(lines.join("\n"))
}

/// Formats `ip:port` cleanly (wrapping IPv6 literals in brackets).
pub fn format_endpoint(ip: &str, port: &str) -> String {
    if ip.contains(':') && !ip.starts_with('[') {
        format!("[{ip}]:{port}")
    } else {
        format!("{ip}:{port}")
    }
}

/// Formats remaining seconds as `HH:MM:SS`.
pub fn format_duration_hms(total_sec: u64) -> String {
    let hours = total_sec / 3600;
    let mins = (total_sec % 3600) / 60;
    let secs = total_sec % 60;
    format!("{hours:02}:{mins:02}:{secs:02}")
}

/// Formats duration compactly (e.g. `30m`, `4h`, `1h30m`).
pub fn format_duration_compact(total_sec: u64) -> String {
    let hours = total_sec / 3600;
    let mins = (total_sec % 3600) / 60;
    let secs = total_sec % 60;
    match (hours, mins, secs) {
        (h, 0, 0) if h > 0 => format!("{h}h"),
        (h, m, 0) if h > 0 => format!("{h}h{m}m"),
        (0, m, 0) if m > 0 => format!("{m}m"),
        (0, 0, s) => format!("{s}s"),
        (0, m, s) => format!("{m}m{s}s"),
        (h, m, s) => format!("{h}h{m}m{s}s"),
    }
}

/// Formats a byte count into human-readable units (`B`, `KB`, `MB`, `GB`).
pub fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;

    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.1} MB", b / MB)
    } else if b >= KB {
        format!("{:.1} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

/// Formats a UTC millisecond timestamp as local `HH:MM:SS` for the log viewer.
pub fn format_log_timestamp(ts_ms: u64) -> String {
    Local
        .timestamp_millis_opt(ts_ms as i64)
        .single()
        .map(|dt| dt.format("%H:%M:%S").to_string())
        .unwrap_or_else(|| "--:--:--".to_owned())
}

pub const fn format_approval_mode(mode: Option<ApprovalMode>) -> (&'static str, UiTone) {
    match mode {
        Some(ApprovalMode::Auto) => ("自动通过", UiTone::Success),
        Some(ApprovalMode::Manual) => ("需要审批", UiTone::Warning),
        None => ("待握手识别", UiTone::Neutral),
    }
}

pub const fn format_allowed_protocols(allowed: AllowedProtocols) -> &'static str {
    match allowed {
        AllowedProtocols::Tcp => "TCP",
        AllowedProtocols::Udp => "UDP",
        AllowedProtocols::Both => "TCP / UDP",
    }
}

pub const fn format_session_status(status: Option<SessionStatus>) -> (&'static str, UiTone) {
    match status {
        Some(SessionStatus::PendingApproval) => ("待首次审批", UiTone::Warning),
        Some(SessionStatus::Active) => ("运行中", UiTone::Success),
        Some(SessionStatus::PendingRenewal) => ("续期审批中", UiTone::Warning),
        Some(SessionStatus::Reconnecting) => ("断线恢复中", UiTone::Warning),
        Some(SessionStatus::Expired) => ("已到期", UiTone::Danger),
        Some(SessionStatus::Rejected) => ("已拒绝", UiTone::Danger),
        Some(SessionStatus::ForceClosed) => ("管理员强断", UiTone::Danger),
        Some(SessionStatus::Closed) => ("已断开", UiTone::Neutral),
        None => ("未启动", UiTone::Neutral),
    }
}

pub const fn format_mapping_status(status: MappingStatus) -> (&'static str, UiTone) {
    match status {
        MappingStatus::Listening => ("生效中", UiTone::Success),
        MappingStatus::PendingApproval => ("待审批", UiTone::Warning),
        MappingStatus::PausedByAdmin => ("管理员停用", UiTone::Neutral),
        MappingStatus::Rejected => ("已拒绝", UiTone::Danger),
        MappingStatus::Released => ("已释放", UiTone::Neutral),
    }
}

pub const fn format_approval_type(kind: ApprovalType) -> &'static str {
    match kind {
        ApprovalType::NewSession => "新会话待审批",
        ApprovalType::MappingDelta => "映射变更待审批",
        ApprovalType::SessionRenew => "会话续期待审批",
    }
}

pub const fn format_terminate_reason(reason: TerminateReason) -> &'static str {
    match reason {
        TerminateReason::Expired => "会话已到达统一有效期并自动切断",
        TerminateReason::AdminForceClose => "会话已被管理员强制断开",
        TerminateReason::IdentityDisabled => "当前标识已被管理员禁用",
        TerminateReason::SecretRotated => "标识凭证已轮换，请导入最新交付包",
        TerminateReason::ServerShutdown => "服务端正在维护重启",
        TerminateReason::ClientClosed => "已主动断开隧道会话",
    }
}

pub fn format_connection_phase(
    phase: ConnectionPhase,
    reconnect_in_sec: Option<u64>,
) -> (String, i32) {
    match phase {
        ConnectionPhase::Disconnected => ("未连接".to_owned(), 0),
        ConnectionPhase::Connecting => ("连接中...".to_owned(), 1),
        ConnectionPhase::Connected => ("已连接".to_owned(), 2),
        ConnectionPhase::Reconnecting => {
            let label = match reconnect_in_sec {
                Some(sec) if sec > 0 => format!("重连中 ({sec}s)"),
                _ => "重连中...".to_owned(),
            };
            (label, 3)
        }
        ConnectionPhase::Terminated => ("已终止".to_owned(), 4),
    }
}

pub const fn format_transport(kind: TransportKind) -> &'static str {
    match kind {
        TransportKind::Quic => "QUIC",
        TransportKind::Tls => "TLS",
        TransportKind::None => "--",
    }
}

/// Projects [`ClientStateSnapshot`], local draft rows, and log events into an immutable
/// [`WindowViewModel`] ready for direct UI binding.
#[allow(clippy::too_many_arguments)]
pub fn build_window_view_model(
    app_version: &str,
    snapshot: &ClientStateSnapshot,
    drafts: &[MappingDraftRow],
    last_synced_rules: Option<&[MappingRuleInput]>,
    session_remark: &str,
    selected_preset: DurationPreset,
    custom_minutes: &str,
    ttl_baseline_sec: u64,
    banner_text: &str,
    banner_kind: BannerKind,
    logs: &[LogEvent],
    logs_expanded: bool,
    log_filter: LogFilter,
    is_probing_all: bool,
) -> WindowViewModel {
    let identity_loaded = snapshot.identity.loaded;
    let identity_name = if identity_loaded {
        snapshot
            .identity
            .identity_name
            .clone()
            .unwrap_or_else(|| "已加载标识".to_owned())
    } else {
        "未导入标识配置".to_owned()
    };
    let server_addr = snapshot
        .identity
        .server_addr
        .clone()
        .unwrap_or_else(|| "--".to_owned());
    let (approval_mode_label, approval_mode_tone) =
        format_approval_mode(snapshot.identity.approval_mode);

    let (connection_label, connection_tone) =
        format_connection_phase(snapshot.connection.phase, snapshot.connection.reconnect_in_sec);
    let transport_label = format_transport(snapshot.connection.transport).to_owned();
    let rtt_label = snapshot
        .connection
        .rtt_ms
        .map(|ms| format!("{ms} ms"))
        .unwrap_or_else(|| "--".to_owned());

    let is_connected_or_active = matches!(
        snapshot.connection.phase,
        ConnectionPhase::Connecting | ConnectionPhase::Connected | ConnectionPhase::Reconnecting
    );

    let session_terminated = snapshot.connection.phase == ConnectionPhase::Terminated
        || matches!(
            snapshot.session.status,
            Some(SessionStatus::Expired | SessionStatus::Rejected | SessionStatus::ForceClosed)
        );

    let session_running = is_connected_or_active && !session_terminated;

    let (terminate_title, terminate_detail, can_reactivate) = if session_terminated {
        let title = if let Some(reason) = snapshot.session.terminate_reason {
            format_terminate_reason(reason).to_owned()
        } else if snapshot.session.status == Some(SessionStatus::Rejected) {
            "会话申请已被管理员拒绝".to_owned()
        } else if snapshot.session.status == Some(SessionStatus::Expired) {
            format_terminate_reason(TerminateReason::Expired).to_owned()
        } else {
            "隧道会话已终止".to_owned()
        };

        let detail = snapshot
            .session
            .terminate_msg
            .clone()
            .or_else(|| snapshot.connection.last_error_msg.clone())
            .unwrap_or_default();

        // Secret rotated / identity disabled require importing updated credentials or admin re-enable,
        // while expired / rejected / force_closed can be reactivated directly.
        let reactivate = identity_loaded
            && !matches!(
                snapshot.session.terminate_reason,
                Some(TerminateReason::SecretRotated | TerminateReason::IdentityDisabled)
            );
        (title, detail, reactivate)
    } else {
        (String::new(), String::new(), false)
    };

    let primary_action_label = if is_connected_or_active {
        "断开".to_owned()
    } else if session_terminated && can_reactivate {
        "重新连接激活".to_owned()
    } else {
        "连接".to_owned()
    };
    let can_primary_action = if is_connected_or_active {
        true
    } else {
        identity_loaded
    };

    let last_error_text = if !session_terminated {
        snapshot
            .connection
            .last_error_msg
            .clone()
            .unwrap_or_default()
    } else {
        String::new()
    };

    let duration_hint = match snapshot.identity.quota.as_ref() {
        Some(q) => format!(
            "单次上限 {} · 累计上限 {}",
            format_duration_compact(q.max_single_duration_sec),
            format_duration_compact(q.max_total_duration_sec)
        ),
        None => "默认 4h（连接后按服务端标识配额自动校准）".to_owned(),
    };

    let (session_status_label, session_status_tone) = format_session_status(snapshot.session.status);
    let pending_approval_label = snapshot
        .session
        .pending_approval
        .as_ref()
        .map(|p| format_approval_type(p.request_type).to_owned())
        .unwrap_or_default();

    let remaining_label = match snapshot.session.remaining_sec {
        Some(sec) => format_duration_hms(sec),
        None if snapshot.session.status == Some(SessionStatus::PendingApproval) => {
            "等待审批".to_owned()
        }
        None => "--:--:--".to_owned(),
    };

    let ttl_progress = match snapshot.session.remaining_sec {
        Some(rem) if ttl_baseline_sec > 0 => (rem as f32 / ttl_baseline_sec as f32).clamp(0.0, 1.0),
        _ => 0.0,
    };

    let expiring_soon = session_running && snapshot.session.expiring_soon;
    let can_renew = session_running
        && snapshot.connection.phase == ConnectionPhase::Connected
        && matches!(
            snapshot.session.status,
            Some(SessionStatus::Active | SessionStatus::PendingRenewal)
        );

    // Index authoritative server mappings by local_rule_id for fast O(1) lookup.
    let server_map: HashMap<&str, &ClientMappingSnapshot> = snapshot
        .mappings
        .iter()
        .map(|m| (m.local_rule_id.as_str(), m))
        .collect();
    let synced_map: HashMap<&str, &MappingRuleInput> = last_synced_rules
        .unwrap_or(&[])
        .iter()
        .map(|r| (r.local_rule_id.as_str(), r))
        .collect();

    let allowed_protocols = snapshot.identity.quota.as_ref().map(|q| q.allowed_protocols);
    let mut mapping_views = Vec::with_capacity(drafts.len());
    let mut any_row_dirty = false;

    for draft in drafts {
        let server_entry = server_map.get(draft.local_rule_id.as_str()).copied();
        let validation_err = validate_draft_row(draft, allowed_protocols).err();

        let is_dirty = if session_running {
            match synced_map.get(draft.local_rule_id.as_str()) {
                Some(synced) => !draft.matches_rule(synced),
                None => true,
            }
        } else {
            false
        };
        if is_dirty {
            any_row_dirty = true;
        }

        let public_addr = server_entry
            .and_then(|s| s.public_addr.clone())
            .filter(|s| !s.is_empty());
        let public_addr_display = public_addr.clone().unwrap_or_else(|| "--".to_owned());

        let (status_label, status_tone) = match server_entry {
            Some(s) => {
                let (l, t) = format_mapping_status(s.status);
                (l.to_owned(), t)
            }
            None => ("草稿".to_owned(), UiTone::Neutral),
        };

        // Prefer live local probe results; fall back to server target_health/probe_rtt_ms.
        let (probe_label, probe_tone, probe_err) = if draft.probing {
            ("预检中...".to_owned(), 3, None)
        } else if let Some(reachable) = draft.probe_reachable {
            if reachable {
                let rtt = draft
                    .probe_rtt_ms
                    .map(|ms| format!("可达 {ms}ms"))
                    .unwrap_or_else(|| "可达".to_owned());
                (rtt, 1, None)
            } else {
                ("不可达".to_owned(), 2, draft.probe_error.clone())
            }
        } else if let Some(s) = server_entry {
            match s.target_health {
                TargetHealth::Ok => {
                    let rtt = s
                        .probe_rtt_ms
                        .map(|ms| format!("可达 {ms}ms"))
                        .unwrap_or_else(|| "可达".to_owned());
                    (rtt, 1, None)
                }
                TargetHealth::Unreachable => ("不可达".to_owned(), 2, s.probe_error.clone()),
                TargetHealth::Unknown => ("未预检".to_owned(), 0, None),
            }
        } else {
            ("未预检".to_owned(), 0, None)
        };

        let traffic_label = match server_entry {
            Some(s) => format!(
                "{} 连接 · ↓{} / ↑{}",
                s.active_conns,
                format_bytes(s.bytes_in),
                format_bytes(s.bytes_out)
            ),
            None => "0 连接 · ↓0 B / ↑0 B".to_owned(),
        };

        // Priority for row detail line: validation error > probe error > approval decision_note.
        let (note_text, note_is_error) = if let Some(err) = validation_err {
            (format!("校验失败：{err}"), true)
        } else if let Some(err) = probe_err {
            (format!("预检异常：{err}"), true)
        } else if let Some(note) = server_entry
            .and_then(|s| s.decision_note.as_deref())
            .filter(|n| !n.trim().is_empty())
        {
            let is_err = server_entry
                .is_some_and(|s| matches!(s.status, MappingStatus::Rejected | MappingStatus::PausedByAdmin));
            (format!("审批意见：{note}"), is_err)
        } else {
            (String::new(), false)
        };

        mapping_views.push(MappingRowView {
            local_rule_id: draft.local_rule_id.clone(),
            protocol: draft.protocol,
            protocol_label: draft.protocol.as_str().to_uppercase(),
            target_ip: draft.target_ip.clone(),
            target_port: draft.target_port_text.clone(),
            remark: draft.remark.clone(),
            public_addr,
            public_addr_display,
            status_label,
            status_tone,
            probe_label,
            probe_tone,
            traffic_label,
            note_text,
            note_is_error,
            is_dirty,
        });
    }

    // Also mark unsaved changes if a previously synced rule was deleted locally.
    let deleted_any_synced = session_running
        && last_synced_rules.is_some_and(|synced| {
            synced
                .iter()
                .any(|old| !drafts.iter().any(|d| d.local_rule_id == old.local_rule_id))
        });
    let has_unsaved_changes = session_running && (any_row_dirty || deleted_any_synced);
    let has_public_addrs = mapping_views.iter().any(|m| m.public_addr.is_some());
    let can_apply_changes =
        session_running && snapshot.connection.phase == ConnectionPhase::Connected && has_unsaved_changes;

    let quota_label = match snapshot.identity.quota.as_ref() {
        Some(q) => format!(
            "已配置 {} / {} 条 · 允许 {}",
            drafts.len(),
            q.max_mappings_per_session,
            format_allowed_protocols(q.allowed_protocols)
        ),
        None => format!("已配置 {} 条映射", drafts.len()),
    };

    // Logs filtering & summary counts
    let mut warn_count = 0usize;
    let mut error_count = 0usize;
    let mut filtered_logs = Vec::new();
    for ev in logs {
        match ev.level {
            LogLevel::Warn => warn_count += 1,
            LogLevel::Error => error_count += 1,
            LogLevel::Info => {}
        }
        if log_filter.matches(ev.level) {
            filtered_logs.push(LogLineView {
                timestamp: format_log_timestamp(ev.ts_ms),
                level_label: ev.level.as_str().to_uppercase(),
                level_tone: match ev.level {
                    LogLevel::Info => 0,
                    LogLevel::Warn => 1,
                    LogLevel::Error => 2,
                },
                module: ev.module.clone(),
                message: ev.message.clone(),
            });
        }
    }
    let logs_count_label = format!("{} / {} 条", filtered_logs.len(), logs.len());

    let tray_tooltip = if session_running {
        format!(
            "PortGate · {} · {} (剩余 {})",
            identity_name, session_status_label, remaining_label
        )
    } else if session_terminated {
        format!("PortGate · {} · {}", identity_name, session_status_label)
    } else {
        format!("PortGate · {} · {}", identity_name, connection_label)
    };

    WindowViewModel {
        app_version: app_version.to_owned(),
        banner_text: banner_text.to_owned(),
        banner_kind,
        identity_loaded,
        identity_name,
        server_addr,
        approval_mode_label: approval_mode_label.to_owned(),
        approval_mode_tone,
        connection_label,
        connection_tone,
        transport_label,
        rtt_label,
        session_remark: session_remark.to_owned(),
        is_connected_or_active,
        primary_action_label,
        can_primary_action,
        last_error_text,
        session_running,
        session_terminated,
        selected_preset,
        custom_minutes: custom_minutes.to_owned(),
        duration_hint,
        remaining_label,
        ttl_progress,
        expiring_soon,
        session_status_label: session_status_label.to_owned(),
        session_status_tone,
        pending_approval_label,
        can_renew,
        terminate_title,
        terminate_detail,
        can_reactivate,
        mappings: mapping_views,
        quota_label,
        has_unsaved_changes,
        has_public_addrs,
        can_apply_changes,
        is_probing_all,
        logs_expanded,
        log_filter,
        logs_count_label,
        log_warn_count: warn_count,
        log_error_count: error_count,
        logs: filtered_logs,
        tray_tooltip,
    }
}
