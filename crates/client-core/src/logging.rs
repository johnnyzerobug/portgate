//! Thread-safe bounded ring log buffer with strict secret redaction and
//! diagnostic ZIP archive export.

use std::collections::VecDeque;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use chrono::{DateTime, Utc};
use parking_lot::{Mutex, RwLock};
use portgate_protocol::{ClientStateSnapshot, IpcExportLogsData, LogEvent, LogLevel};
use serde_json::json;
use uuid::Uuid;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

use crate::config::{redacted_summary_from_dir, LOGS_SUBDIR};
use crate::error::ClientError;
use crate::unix_now_ms;

/// Default maximum number of structured [`LogEvent`] entries retained in memory.
pub const DEFAULT_LOG_BUFFER_CAPACITY: usize = 2000;

/// Maximum size of the on-disk sanitized JSONL log file before rotation (`2 MiB`).
const MAX_LOG_FILE_BYTES: u64 = 2 * 1024 * 1024;

/// Persisted sanitized log file name inside `<config_dir>/logs/`.
pub const PERSISTED_LOG_FILENAME: &str = "portgate-client.jsonl";

/// Callback invoked whenever a new sanitized [`LogEvent`] is emitted.
pub type LogCallback = Arc<dyn Fn(LogEvent) + Send + Sync>;

/// Sanitizes log messages so plaintext secrets (`identity_secret`, JSON `"secret"` fields,
/// or registered credential strings) can never appear in memory buffers, callbacks, or exports.
#[derive(Debug, Default)]
pub struct LogSanitizer {
    secrets: RwLock<Vec<String>>,
}

impl LogSanitizer {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a secret string to be unconditionally redacted from all log output.
    pub fn register_secret(&self, secret: &str) {
        let trimmed = secret.trim();
        if trimmed.is_empty() {
            return;
        }
        let mut guard = self.secrets.write();
        if !guard.iter().any(|s| s == trimmed) {
            guard.push(trimmed.to_owned());
            // Sort longest-first so substrings cannot leave partial secret fragments.
            guard.sort_by_key(|s| std::cmp::Reverse(s.len()));
        }
    }

    /// Redacts every registered secret as well as common key-value secret patterns.
    pub fn sanitize(&self, input: &str) -> String {
        let mut out = input.replace(['\r', '\n'], " ");
        {
            let guard = self.secrets.read();
            for secret in guard.iter() {
                if !secret.is_empty() && out.contains(secret.as_str()) {
                    out = out.replace(secret.as_str(), "[REDACTED]");
                }
            }
        }
        redact_json_field(&mut out, "identity_secret");
        redact_json_field(&mut out, "secret");
        redact_kv_field(&mut out, "identity_secret=");
        redact_kv_field(&mut out, "secret=");
        out
    }
}

fn redact_json_field(text: &mut String, field: &str) {
    let needle = format!("\"{field}\"");
    let mut search_from = 0usize;
    while let Some(rel) = text[search_from..].find(&needle) {
        let key_end = search_from + rel + needle.len();
        let bytes = text.as_bytes();
        let mut idx = key_end;
        while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
            idx += 1;
        }
        if idx >= bytes.len() || bytes[idx] != b':' {
            search_from = key_end;
            continue;
        }
        idx += 1;
        while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
            idx += 1;
        }
        if idx >= bytes.len() || bytes[idx] != b'"' {
            search_from = idx;
            continue;
        }
        let val_start = idx + 1;
        let mut val_end = val_start;
        let mut escaped = false;
        while val_end < bytes.len() {
            let b = bytes[val_end];
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                break;
            }
            val_end += 1;
        }
        if val_end < bytes.len() {
            text.replace_range(val_start..val_end, "[REDACTED]");
            search_from = val_start + "[REDACTED]".len() + 1;
        } else {
            break;
        }
    }
}

fn redact_kv_field(text: &mut String, prefix: &str) {
    let mut search_from = 0usize;
    while let Some(rel) = text[search_from..].find(prefix) {
        let val_start = search_from + rel + prefix.len();
        let rest = &text[val_start..];
        let val_len = rest
            .find(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '&' | ')' | '}' | ']'))
            .unwrap_or(rest.len());
        if val_len > 0 {
            let val_end = val_start + val_len;
            text.replace_range(val_start..val_end, "[REDACTED]");
            search_from = val_start + "[REDACTED]".len();
        } else {
            search_from = val_start;
        }
    }
}

/// Thread-safe fixed-capacity ring buffer of sanitized [`LogEvent`] records.
pub struct RingLogBuffer {
    capacity: usize,
    entries: Mutex<VecDeque<LogEvent>>,
    sanitizer: Arc<LogSanitizer>,
    callback: RwLock<Option<LogCallback>>,
    persist_path: Option<PathBuf>,
    file_lock: Mutex<()>,
}

impl RingLogBuffer {
    /// Creates a new ring buffer with optional disk persistence path and real-time callback.
    pub fn new(
        capacity: usize,
        persist_dir: Option<PathBuf>,
        callback: Option<LogCallback>,
    ) -> Self {
        let persist_path = persist_dir.map(|d| d.join(PERSISTED_LOG_FILENAME));
        Self {
            capacity: capacity.max(1),
            entries: Mutex::new(VecDeque::with_capacity(capacity.min(256))),
            sanitizer: Arc::new(LogSanitizer::new()),
            callback: RwLock::new(callback),
            persist_path,
            file_lock: Mutex::new(()),
        }
    }

    /// Registers a secret string so it is redacted from all subsequent log entries.
    pub fn register_secret(&self, secret: &str) {
        self.sanitizer.register_secret(secret);
    }

    /// Replaces or clears the real-time log callback.
    pub fn set_callback(&self, callback: Option<LogCallback>) {
        *self.callback.write() = callback;
    }

    /// Appends a new sanitized log event into the ring buffer, persists it (best-effort),
    /// and notifies any registered callback outside internal locks.
    pub fn push(&self, level: LogLevel, module: impl Into<String>, message: impl AsRef<str>) {
        let sanitized = self.sanitizer.sanitize(message.as_ref());
        let event = LogEvent {
            ts_ms: unix_now_ms(),
            level,
            module: module.into(),
            message: sanitized,
        };

        {
            let mut guard = self.entries.lock();
            if guard.len() >= self.capacity {
                guard.pop_front();
            }
            guard.push_back(event.clone());
        }

        self.append_to_disk_best_effort(&event);

        let cb = self.callback.read().clone();
        if let Some(cb) = cb {
            cb(event);
        }
    }

    pub fn info(&self, module: impl Into<String>, message: impl AsRef<str>) {
        self.push(LogLevel::Info, module, message);
    }

    pub fn warn(&self, module: impl Into<String>, message: impl AsRef<str>) {
        self.push(LogLevel::Warn, module, message);
    }

    pub fn error(&self, module: impl Into<String>, message: impl AsRef<str>) {
        self.push(LogLevel::Error, module, message);
    }

    /// Returns a chronological snapshot of all currently buffered log entries.
    pub fn snapshot(&self) -> Vec<LogEvent> {
        self.entries.lock().iter().cloned().collect()
    }

    /// Returns the number of entries currently stored in the ring buffer.
    pub fn len(&self) -> usize {
        self.entries.lock().len()
    }

    /// Returns `true` when no log entries are currently stored.
    pub fn is_empty(&self) -> bool {
        self.entries.lock().is_empty()
    }

    /// Exports the in-memory ring logs (both `logs.jsonl` and human-readable `logs.txt`)
    /// plus a redacted diagnostic summary (`diagnostics.json`) as a standard ZIP archive.
    pub fn export_logs_zip(
        &self,
        output_path: impl AsRef<Path>,
        state_snapshot: &ClientStateSnapshot,
        config_summary: &serde_json::Value,
    ) -> Result<IpcExportLogsData, ClientError> {
        let entries = self.snapshot();
        write_diagnostic_zip(
            output_path.as_ref(),
            &entries,
            Some(state_snapshot),
            config_summary,
            &self.sanitizer,
        )
    }

    fn append_to_disk_best_effort(&self, event: &LogEvent) {
        let Some(ref path) = self.persist_path else {
            return;
        };
        let _guard = self.file_lock.lock();
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Ok(meta) = fs::metadata(path) {
            if meta.len() >= MAX_LOG_FILE_BYTES {
                let backup = path.with_extension("jsonl.1");
                let _ = fs::rename(path, backup);
            }
        }
        let Ok(line) = serde_json::to_string(event) else {
            return;
        };
        let mut opts = OpenOptions::new();
        opts.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        if let Ok(mut file) = opts.open(path) {
            let _ = writeln!(file, "{line}");
        }
    }
}

/// Exports persisted local log files from `<config_dir>/logs/` when the daemon is not running.
pub fn export_offline_logs_zip(
    config_dir: impl AsRef<Path>,
    output_path: impl AsRef<Path>,
) -> Result<IpcExportLogsData, ClientError> {
    let config_dir = config_dir.as_ref();
    let logs_dir = config_dir.join(LOGS_SUBDIR);
    let sanitizer = LogSanitizer::new();

    // Register current bootstrap secret(s) if present so offline exports are guaranteed sanitized.
    for filename in [
        crate::config::STORED_BOOTSTRAP_FILENAME,
        crate::config::BOOTSTRAP_HINT_FILENAME,
    ] {
        if let Ok(raw) = fs::read(config_dir.join(filename)) {
            if let Ok(cfg) = serde_json::from_slice::<portgate_protocol::BootstrapConfig>(&raw) {
                sanitizer.register_secret(&cfg.identity_secret);
            }
        }
    }

    let mut entries = Vec::new();
    let candidates = [
        logs_dir.join("portgate-client.jsonl.1"),
        logs_dir.join(PERSISTED_LOG_FILENAME),
    ];

    for file_path in candidates {
        if !file_path.is_file() {
            continue;
        }
        if let Ok(content) = fs::read_to_string(&file_path) {
            for line in content.lines() {
                if line.trim().is_empty() {
                    continue;
                }
                if let Ok(mut ev) = serde_json::from_str::<LogEvent>(line) {
                    ev.message = sanitizer.sanitize(&ev.message);
                    entries.push(ev);
                }
            }
        }
    }

    if entries.len() > DEFAULT_LOG_BUFFER_CAPACITY {
        let drop_count = entries.len() - DEFAULT_LOG_BUFFER_CAPACITY;
        entries.drain(0..drop_count);
    }

    let summary = redacted_summary_from_dir(config_dir);
    write_diagnostic_zip(output_path.as_ref(), &entries, None, &summary, &sanitizer)
}

fn write_diagnostic_zip(
    output_path: &Path,
    entries: &[LogEvent],
    state_snapshot: Option<&ClientStateSnapshot>,
    config_summary: &serde_json::Value,
    sanitizer: &LogSanitizer,
) -> Result<IpcExportLogsData, ClientError> {
    if let Some(parent) = output_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| ClientError::ExportLogs(format!("failed to create dir: {e}")))?;
        }
    }

    let tmp_path = output_path.with_file_name(format!(
        ".{}.{}.zip.tmp",
        output_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("portgate-logs"),
        Uuid::new_v4()
    ));

    let write_result = (|| -> Result<u64, ClientError> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file = opts.open(&tmp_path).map_err(|e| {
            ClientError::ExportLogs(format!("failed to open temp archive '{}': {e}", tmp_path.display()))
        })?;
        let mut zip = ZipWriter::new(file);
        let file_opts =
            SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);

        // 1. logs.jsonl
        zip.start_file("logs.jsonl", file_opts)
            .map_err(|e| ClientError::ExportLogs(e.to_string()))?;
        for ev in entries {
            let clean = LogEvent {
                ts_ms: ev.ts_ms,
                level: ev.level,
                module: ev.module.clone(),
                message: sanitizer.sanitize(&ev.message),
            };
            let line = serde_json::to_string(&clean)
                .map_err(|e| ClientError::ExportLogs(e.to_string()))?;
            writeln!(zip, "{line}").map_err(|e| ClientError::ExportLogs(e.to_string()))?;
        }

        // 2. logs.txt
        zip.start_file("logs.txt", file_opts)
            .map_err(|e| ClientError::ExportLogs(e.to_string()))?;
        for ev in entries {
            let ts = format_ts_iso(ev.ts_ms);
            let msg = sanitizer.sanitize(&ev.message);
            writeln!(
                zip,
                "[{ts}] [{}] [{}] {msg}",
                ev.level.as_str().to_uppercase(),
                ev.module
            )
            .map_err(|e| ClientError::ExportLogs(e.to_string()))?;
        }

        // 3. diagnostics.json
        zip.start_file("diagnostics.json", file_opts)
            .map_err(|e| ClientError::ExportLogs(e.to_string()))?;
        let diagnostics = json!({
            "exported_at_ms": unix_now_ms(),
            "client_version": crate::CLIENT_VERSION,
            "platform": crate::current_platform().as_str(),
            "arch": crate::current_arch().as_str(),
            "log_entries_count": entries.len(),
            "config": config_summary,
            "state_snapshot": state_snapshot,
        });
        let diag_raw = serde_json::to_string_pretty(&diagnostics)
            .map_err(|e| ClientError::ExportLogs(e.to_string()))?;
        let diag_clean = sanitizer.sanitize(&diag_raw);
        zip.write_all(diag_clean.as_bytes())
            .map_err(|e| ClientError::ExportLogs(e.to_string()))?;

        let inner_file = zip
            .finish()
            .map_err(|e| ClientError::ExportLogs(e.to_string()))?;
        inner_file
            .sync_all()
            .map_err(|e| ClientError::ExportLogs(e.to_string()))?;
        let file_size = inner_file
            .metadata()
            .map_err(|e| ClientError::ExportLogs(e.to_string()))?
            .len();

        fs::rename(&tmp_path, output_path).map_err(|e| {
            ClientError::ExportLogs(format!(
                "failed to finalize archive '{}': {e}",
                output_path.display()
            ))
        })?;
        Ok(file_size)
    })();

    match write_result {
        Ok(file_size) => Ok(IpcExportLogsData {
            output_path: output_path.display().to_string(),
            file_size,
            log_entries_count: entries.len(),
        }),
        Err(err) => {
            let _ = fs::remove_file(&tmp_path);
            Err(err)
        }
    }
}

fn format_ts_iso(ts_ms: u64) -> String {
    DateTime::<Utc>::from_timestamp_millis(ts_ms as i64)
        .map(|dt| dt.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string())
        .unwrap_or_else(|| ts_ms.to_string())
}

#[cfg(test)]
mod tests {
    use std::io::Read;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tempfile::TempDir;
    use zip::ZipArchive;

    use super::*;

    #[test]
    fn ring_buffer_redacts_secrets_enforces_capacity_and_exports_valid_zip() {
        let tmp = TempDir::new().unwrap();
        let cb_count = Arc::new(AtomicUsize::new(0));
        let cb_counter = Arc::clone(&cb_count);

        let buf = RingLogBuffer::new(
            5,
            Some(tmp.path().join("logs")),
            Some(Arc::new(move |ev| {
                assert!(!ev.message.contains("TOP_SECRET_CREDENTIAL_999"));
                assert!(!ev.message.contains("inline-secret-value"));
                cb_counter.fetch_add(1, Ordering::SeqCst);
            })),
        );
        buf.register_secret("TOP_SECRET_CREDENTIAL_999");

        for i in 0..8 {
            buf.info(
                "engine",
                format!(
                    "event #{i} token=TOP_SECRET_CREDENTIAL_999 {{\"identity_secret\":\"inline-secret-value\"}}"
                ),
            );
        }

        // Fixed capacity = 5 keeps only the latest 5 events (#3..#7).
        assert_eq!(cb_count.load(Ordering::SeqCst), 8);
        let snap = buf.snapshot();
        assert_eq!(snap.len(), 5);
        assert!(snap[0].message.contains("event #3"));
        assert!(snap[4].message.contains("event #7"));
        for ev in &snap {
            assert!(!ev.message.contains("TOP_SECRET_CREDENTIAL_999"));
            assert!(!ev.message.contains("inline-secret-value"));
            assert!(ev.message.contains("[REDACTED]"));
        }

        // Export ZIP and verify all 3 files and zero plaintext secrets.
        let zip_path = tmp.path().join("diag.zip");
        let state = ClientStateSnapshot::default();
        let config_summary = json!({ "identity_secret": "TOP_SECRET_CREDENTIAL_999" });
        let exported = buf.export_logs_zip(&zip_path, &state, &config_summary).unwrap();
        assert_eq!(exported.log_entries_count, 5);
        assert!(exported.file_size > 0);

        let file = fs::File::open(&zip_path).unwrap();
        let mut archive = ZipArchive::new(file).unwrap();
        assert_eq!(archive.len(), 3);

        for name in ["logs.jsonl", "logs.txt", "diagnostics.json"] {
            let mut entry = archive.by_name(name).unwrap();
            let mut text = String::new();
            entry.read_to_string(&mut text).unwrap();
            assert!(!text.is_empty(), "{name} should not be empty");
            assert!(
                !text.contains("TOP_SECRET_CREDENTIAL_999"),
                "{name} leaked registered secret"
            );
            assert!(
                !text.contains("inline-secret-value"),
                "{name} leaked inline JSON secret"
            );
        }
    }
}
