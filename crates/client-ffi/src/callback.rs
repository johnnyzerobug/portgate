//! Dedicated non-blocking callback dispatcher thread with bounded queues and strict
//! post-destroy silence guarantee (`callbacks_after_destroy == 0`).

use std::collections::VecDeque;
use std::ffi::c_void;
use std::os::raw::c_char;
use std::panic::{self, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};

use parking_lot::{Condvar, Mutex};
use portgate_client_core::unix_now_ms;
use portgate_protocol::{ClientStateSnapshot, LogEvent, LogLevel};

use crate::convert::string_to_cstring_sanitized;

/// C-ABI callback receiving immutable JSON-encoded [`ClientStateSnapshot`] updates.
///
/// The `snapshot_json` pointer is only valid for the duration of the callback frame.
/// Host code must copy the string immediately and avoid blocking inside the callback.
pub type PgStateCallback =
    unsafe extern "C" fn(snapshot_json: *const c_char, user_data: *mut c_void);

/// C-ABI callback receiving immutable JSON-encoded sanitized [`LogEvent`] notifications.
///
/// The `log_json` pointer is only valid for the duration of the callback frame.
/// Host code must copy the string immediately and avoid blocking inside the callback.
pub type PgLogCallback = unsafe extern "C" fn(log_json: *const c_char, user_data: *mut c_void);

/// Maximum number of pending state snapshots retained in the bounded dispatcher queue.
/// Under slow host callbacks, the oldest stale snapshot is evicted so the newest state is never lost.
const MAX_QUEUED_STATES: usize = 64;

/// Maximum number of pending log events retained in the bounded dispatcher queue.
/// Under slow host callbacks, the oldest log entry is evicted so memory stays strictly O(1) bounded.
const MAX_QUEUED_LOGS: usize = 512;

/// Opaque host-owned context pointer forwarded unchanged to C callbacks until `pg_core_destroy` returns.
#[derive(Clone, Copy)]
struct SendUserData(*mut c_void);

// SAFETY: The FFI contract requires the host to keep `user_data` valid and thread-safe
// across background callback thread invocations until `pg_core_destroy` returns.
unsafe impl Send for SendUserData {}
unsafe impl Sync for SendUserData {}

struct CallbackQueues {
    closed: bool,
    states: VecDeque<ClientStateSnapshot>,
    logs: VecDeque<LogEvent>,
}

impl CallbackQueues {
    fn new() -> Self {
        Self {
            closed: false,
            states: VecDeque::with_capacity(16),
            logs: VecDeque::with_capacity(64),
        }
    }
}

enum DispatchItem {
    State(Box<ClientStateSnapshot>),
    Log(LogEvent),
}

/// Asynchronous callback dispatcher that isolates host UI callbacks onto a dedicated OS thread.
///
/// Guarantees:
/// 1. Producers (Tokio network/actor I/O threads) never block waiting for host callbacks.
/// 2. Bounded queues cap memory usage even if host callbacks stall or run slowly.
/// 3. Calling [`CallbackDispatcher::close_and_join`] marks the dispatcher closed, clears
///    unsent items, and joins the worker thread so **strictly zero** callbacks can fire after return.
pub(crate) struct CallbackDispatcher {
    has_state_cb: bool,
    has_log_cb: bool,
    closed: Arc<AtomicBool>,
    shared: Arc<(Mutex<CallbackQueues>, Condvar)>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

impl CallbackDispatcher {
    pub(crate) fn new(
        state_cb: Option<PgStateCallback>,
        log_cb: Option<PgLogCallback>,
        user_data: *mut c_void,
    ) -> Result<Arc<Self>, std::io::Error> {
        let has_state_cb = state_cb.is_some();
        let has_log_cb = log_cb.is_some();
        let closed = Arc::new(AtomicBool::new(false));
        let shared = Arc::new((Mutex::new(CallbackQueues::new()), Condvar::new()));

        let worker_handle = if has_state_cb || has_log_cb {
            let shared_worker = Arc::clone(&shared);
            let ctx = SendUserData(user_data);
            let handle = thread::Builder::new()
                .name("portgate-ffi-cb".to_owned())
                .spawn(move || {
                    dispatch_loop(shared_worker, state_cb, log_cb, ctx);
                })?;
            Some(handle)
        } else {
            None
        };

        Ok(Arc::new(Self {
            has_state_cb,
            has_log_cb,
            closed,
            shared,
            worker: Mutex::new(worker_handle),
        }))
    }

    /// Non-blocking enqueue of a [`ClientStateSnapshot`] onto the callback thread.
    pub(crate) fn enqueue_state(&self, snapshot: ClientStateSnapshot) {
        if !self.has_state_cb || self.closed.load(Ordering::Acquire) {
            return;
        }
        let (lock, cvar) = &*self.shared;
        let mut guard = lock.lock();
        if guard.closed {
            return;
        }
        if guard.states.len() >= MAX_QUEUED_STATES {
            guard.states.pop_front();
        }
        guard.states.push_back(snapshot);
        cvar.notify_one();
    }

    /// Non-blocking enqueue of a sanitized [`LogEvent`] onto the callback thread.
    pub(crate) fn enqueue_log(&self, event: LogEvent) {
        if !self.has_log_cb || self.closed.load(Ordering::Acquire) {
            return;
        }
        let (lock, cvar) = &*self.shared;
        let mut guard = lock.lock();
        if guard.closed {
            return;
        }
        if guard.logs.len() >= MAX_QUEUED_LOGS {
            guard.logs.pop_front();
        }
        guard.logs.push_back(event);
        cvar.notify_one();
    }

    /// Emits a sanitized single-line FFI bridge log event directly to `log_cb`.
    pub(crate) fn emit_ffi_log(
        &self,
        level: LogLevel,
        module: &str,
        message: impl AsRef<str>,
    ) {
        if !self.has_log_cb || self.closed.load(Ordering::Acquire) {
            return;
        }
        let clean = message.as_ref().replace(['\r', '\n'], " ");
        self.enqueue_log(LogEvent {
            ts_ms: unix_now_ms(),
            level,
            module: module.to_owned(),
            message: clean,
        });
    }

    /// Permanently closes the dispatcher, discards any queued undelivered callbacks,
    /// and joins the dedicated callback thread.
    ///
    /// After this method returns, no `state_cb` or `log_cb` invocation can ever happen again.
    pub(crate) fn close_and_join(&self) {
        self.closed.store(true, Ordering::SeqCst);
        {
            let (lock, cvar) = &*self.shared;
            let mut guard = lock.lock();
            guard.closed = true;
            guard.states.clear();
            guard.logs.clear();
            cvar.notify_all();
        }
        if let Some(handle) = self.worker.lock().take() {
            // Defensively avoid self-join deadlock if host mistakenly called destroy from a callback.
            if handle.thread().id() != thread::current().id() {
                let _ = handle.join();
            }
        }
    }
}

fn dispatch_loop(
    shared: Arc<(Mutex<CallbackQueues>, Condvar)>,
    state_cb: Option<PgStateCallback>,
    log_cb: Option<PgLogCallback>,
    user_data: SendUserData,
) {
    let (lock, cvar) = &*shared;
    // Alternate between states and logs when both queues are populated to prevent starvation.
    let mut prefer_state = true;

    loop {
        let item = {
            let mut guard = lock.lock();
            while !guard.closed && guard.states.is_empty() && guard.logs.is_empty() {
                cvar.wait(&mut guard);
            }
            if guard.closed {
                break;
            }
            let next = if prefer_state {
                guard
                    .states
                    .pop_front()
                    .map(|s| DispatchItem::State(Box::new(s)))
                    .or_else(|| guard.logs.pop_front().map(DispatchItem::Log))
            } else {
                guard
                    .logs
                    .pop_front()
                    .map(DispatchItem::Log)
                    .or_else(|| {
                        guard
                            .states
                            .pop_front()
                            .map(|s| DispatchItem::State(Box::new(s)))
                    })
            };
            prefer_state = !prefer_state;
            next
        };

        let Some(item) = item else {
            continue;
        };

        match item {
            DispatchItem::State(snapshot) => {
                if let Some(cb) = state_cb {
                    if let Ok(json) = serde_json::to_string(&snapshot) {
                        let cstr = string_to_cstring_sanitized(json);
                        let _ = panic::catch_unwind(AssertUnwindSafe(|| unsafe {
                            cb(cstr.as_ptr(), user_data.0);
                        }));
                    }
                }
            }
            DispatchItem::Log(event) => {
                if let Some(cb) = log_cb {
                    if let Ok(json) = serde_json::to_string(&event) {
                        let cstr = string_to_cstring_sanitized(json);
                        let _ = panic::catch_unwind(AssertUnwindSafe(|| unsafe {
                            cb(cstr.as_ptr(), user_data.0);
                        }));
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::CStr;
    use std::sync::atomic::AtomicUsize;
    use std::time::{Duration, Instant};

    use super::*;

    struct SlowSink {
        closed: AtomicBool,
        before: AtomicUsize,
        after: AtomicUsize,
        last_session_remark: Mutex<String>,
    }

    unsafe extern "C" fn slow_state_cb(json: *const c_char, user_data: *mut c_void) {
        let sink = unsafe { &*(user_data.cast::<SlowSink>()) };
        if sink.closed.load(Ordering::SeqCst) {
            sink.after.fetch_add(1, Ordering::SeqCst);
            return;
        }
        thread::sleep(Duration::from_millis(2));
        let text = unsafe { CStr::from_ptr(json) }.to_str().unwrap();
        if let Ok(snap) = serde_json::from_str::<ClientStateSnapshot>(text) {
            *sink.last_session_remark.lock() = snap.session.session_remark;
        }
        sink.before.fetch_add(1, Ordering::SeqCst);
    }

    unsafe extern "C" fn slow_log_cb(_json: *const c_char, user_data: *mut c_void) {
        let sink = unsafe { &*(user_data.cast::<SlowSink>()) };
        if sink.closed.load(Ordering::SeqCst) {
            sink.after.fetch_add(1, Ordering::SeqCst);
            return;
        }
        thread::sleep(Duration::from_millis(2));
        sink.before.fetch_add(1, Ordering::SeqCst);
    }

    #[test]
    fn bounded_dispatcher_never_blocks_producers_and_silences_after_close() {
        let sink = Box::new(SlowSink {
            closed: AtomicBool::new(false),
            before: AtomicUsize::new(0),
            after: AtomicUsize::new(0),
            last_session_remark: Mutex::new(String::new()),
        });
        let user_data = (&*sink as *const SlowSink as *mut SlowSink).cast::<c_void>();
        let disp = CallbackDispatcher::new(Some(slow_state_cb), Some(slow_log_cb), user_data)
            .expect("spawn dispatcher");

        // Flood far beyond bounded queue caps (64 states / 512 logs); producers must stay non-blocking.
        let started = Instant::now();
        for i in 0..300usize {
            let mut snap = ClientStateSnapshot::default();
            snap.session.session_remark = format!("seq-{i}");
            disp.enqueue_state(snap);
        }
        for i in 0..800usize {
            disp.emit_ffi_log(LogLevel::Info, "test", format!("line-{i}"));
        }
        assert!(
            started.elapsed() < Duration::from_millis(250),
            "enqueue must be O(1) non-blocking even when callbacks are slow"
        );

        // Give worker a moment to process at least one item, then close_and_join immediately.
        thread::sleep(Duration::from_millis(15));
        disp.close_and_join();
        sink.closed.store(true, Ordering::SeqCst);

        // Enqueuing after close must be completely ignored.
        disp.enqueue_state(ClientStateSnapshot::default());
        disp.emit_ffi_log(LogLevel::Warn, "test", "after close");
        thread::sleep(Duration::from_millis(40));

        assert!(sink.before.load(Ordering::SeqCst) > 0);
        assert_eq!(sink.after.load(Ordering::SeqCst), 0);
    }
}
