//! Unified multiplexing session (`TunnelSession`), bidirectional stream (`TunnelStream`),
//! high-priority Stream #0 control channel (`ControlChannel`), and unified UDP datagram
//! abstraction across both QUIC and TLS 1.3 + Yamux backends.

use std::collections::VecDeque;
use std::fmt;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use portgate_protocol::{
    read_control_frame_opt, write_control_frame, ControlFrame, ControlMessageType,
    ProtocolCodecError, TcpOpenHeader, TransportKind, UdpDatagramFrame, ADDR_FAMILY_IPV4,
    ADDR_FAMILY_IPV6, DATA_STREAM_VERSION, MAX_UDP_PAYLOAD_LEN, TCP_OPEN_HEADER_IPV4_LEN,
    TCP_OPEN_HEADER_IPV6_LEN, TCP_STREAM_KIND, UDP_FRAME_HEADER_LEN, UDP_STREAM_KIND,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::futures::OwnedNotified;
use tokio::sync::{mpsc, oneshot, Mutex as AsyncMutex, Notify};
use tokio_util::compat::{Compat, FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};
use tokio_util::sync::CancellationToken;

use crate::error::TransportError;

/// Default target per-stream receive window aligned with LLD §3.1 (`1 MiB`).
pub const DEFAULT_STREAM_RECEIVE_WINDOW: usize = 1024 * 1024;

/// Default connection-wide receive window aligned with LLD §3.1 (`16 MiB`).
pub const DEFAULT_CONNECTION_RECEIVE_WINDOW: usize = 16 * 1024 * 1024;

/// Default maximum concurrent Yamux streams (`64 * 256 KiB == 16 MiB` connection window).
///
/// Accommodates Stream #0 (control) + 1 UDP stream + 62 simultaneous TCP data substreams
/// while strictly honoring `yamux 0.13`'s invariant `connection_window >= max_num_streams * 256 KiB`.
pub const DEFAULT_YAMUX_MAX_STREAMS: usize = 64;

/// Default Yamux frame split size (`16 KiB`) to minimize cross-stream head-of-line blocking.
pub const DEFAULT_YAMUX_SPLIT_SEND_SIZE: usize = 16 * 1024;

/// Maximum slice written per single `poll_write` on a non-control data stream (`16 KiB`)
/// so data transfers yield cooperatively to high-priority Stream #0 control writes.
const DATA_STREAM_POLL_WRITE_CAP: usize = 16 * 1024;

/// Bounded buffer depth for ControlChannel urgent and normal outbound queues.
const CONTROL_URGENT_QUEUE_CAP: usize = 256;
const CONTROL_NORMAL_QUEUE_CAP: usize = 256;

/// Default maximum duration to wait for peer receipt/ACK of Stream #0 control FIN
/// before tearing down the underlying QUIC or Yamux session.
pub const DEFAULT_CONTROL_DRAIN_TIMEOUT: Duration = Duration::from_millis(400);

/// Bounded buffer depth for TLS/Yamux `0x20` UDP multiplexing substream queues.
const TLS_UDP_QUEUE_CAP: usize = 1024;

/// Endpoint role within a multiplexed tunnel session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TunnelRole {
    Client,
    Server,
}

/// Yamux session tuning parameters aligned with LLD §3.1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct YamuxOptions {
    /// Target per-stream receive window (`1 MiB` default).
    pub stream_receive_window: usize,
    /// Connection-wide receive window upper bound (`16 MiB` default).
    pub connection_receive_window: usize,
    /// Maximum concurrent streams (`64` default, matching `16 MiB / 256 KiB`).
    pub max_num_streams: usize,
    /// Maximum payload bytes per Yamux DATA frame (`16 KiB` default).
    pub split_send_size: usize,
}

impl Default for YamuxOptions {
    fn default() -> Self {
        Self {
            stream_receive_window: DEFAULT_STREAM_RECEIVE_WINDOW,
            connection_receive_window: DEFAULT_CONNECTION_RECEIVE_WINDOW,
            max_num_streams: DEFAULT_YAMUX_MAX_STREAMS,
            split_send_size: DEFAULT_YAMUX_SPLIT_SEND_SIZE,
        }
    }
}

impl YamuxOptions {
    /// Adjusts `max_num_streams`, automatically ensuring the connection receive window
    /// remains compatible with `yamux 0.13`'s `max_num_streams * 256 KiB` lower bound.
    pub fn with_max_num_streams(mut self, max_num_streams: usize) -> Self {
        self.max_num_streams = max_num_streams.max(4);
        self
    }

    /// Builds a validated [`yamux::Config`] without panicking on window/stream invariants.
    pub fn to_yamux_config(&self) -> yamux::Config {
        let max_streams = self.max_num_streams.max(4);
        let min_required_window = max_streams.saturating_mul(yamux::DEFAULT_CREDIT as usize);
        let effective_conn_window = self.connection_receive_window.max(min_required_window);

        let mut cfg = yamux::Config::default();
        // Temporarily lift window cap so setting max_num_streams never trips yamux's order-sensitive assert.
        cfg.set_max_connection_receive_window(None);
        cfg.set_max_num_streams(max_streams);
        cfg.set_max_connection_receive_window(Some(effective_conn_window));
        cfg.set_split_send_size(self.split_send_size.clamp(4096, 65536));
        cfg.set_read_after_close(true);
        cfg
    }
}

/// Cooperative priority gate ensuring Stream #0 control writes are never starved by
/// saturated concurrent TCP/UDP data substreams.
///
/// While any control frame write is in flight, non-control data streams cooperatively
/// pause their `poll_write` (using a race-free `Notify::notified_owned` waiter) until
/// the control write flushes.
#[derive(Debug)]
pub struct ControlPriorityGate {
    pending_control: AtomicUsize,
    notify: Arc<Notify>,
}

impl Default for ControlPriorityGate {
    fn default() -> Self {
        Self::new()
    }
}

impl ControlPriorityGate {
    /// Creates a new idle priority gate.
    pub fn new() -> Self {
        Self {
            pending_control: AtomicUsize::new(0),
            notify: Arc::new(Notify::new()),
        }
    }

    /// Marks the start of a high-priority control write and returns an RAII guard
    /// that releases waiting data streams upon drop.
    pub fn enter_control_write(self: &Arc<Self>) -> ControlWriteGuard {
        self.pending_control.fetch_add(1, Ordering::SeqCst);
        ControlWriteGuard {
            gate: Arc::clone(self),
        }
    }

    /// Returns `true` if at least one control frame write is currently in progress.
    #[inline]
    pub fn has_pending_control(&self) -> bool {
        self.pending_control.load(Ordering::SeqCst) > 0
    }

    /// Creates an owned notification future for waking when control writes complete.
    #[inline]
    pub fn notified_owned(&self) -> OwnedNotified {
        Arc::clone(&self.notify).notified_owned()
    }

    /// Async helper that cooperatively waits if a control frame write is currently active.
    pub async fn wait_if_control_pending(&self) {
        while self.has_pending_control() {
            let notified = self.notified_owned();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if !self.has_pending_control() {
                break;
            }
            notified.await;
        }
    }
}

/// RAII guard returned by [`ControlPriorityGate::enter_control_write`].
#[derive(Debug)]
pub struct ControlWriteGuard {
    gate: Arc<ControlPriorityGate>,
}

impl Drop for ControlWriteGuard {
    fn drop(&mut self) {
        if self.gate.pending_control.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.gate.notify.notify_waiters();
        }
    }
}

// ============================================================================
// Unified Bidirectional Stream (`TunnelStream`, `TunnelReadHalf`, `TunnelWriteHalf`)
// ============================================================================

enum TunnelStreamInner {
    Yamux(Compat<yamux::Stream>),
    Quic {
        send: quinn::SendStream,
        recv: quinn::RecvStream,
    },
}

/// Unified bidirectional multiplexed stream over either Yamux-over-TLS or QUIC.
///
/// Implements `tokio::io::AsyncRead + AsyncWrite + Send + Unpin`. Data streams carry
/// a reference to the session's [`ControlPriorityGate`] and cap per-poll writes to
/// `16 KiB` so heavy bulk data cannot starve Stream #0 control traffic.
pub struct TunnelStream {
    inner: TunnelStreamInner,
    /// `Some` for data streams (yields to control writes), `None` for the control stream itself.
    priority_gate: Option<Arc<ControlPriorityGate>>,
    wait_fut: Option<Pin<Box<OwnedNotified>>>,
}

impl fmt::Debug for TunnelStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = match &self.inner {
            TunnelStreamInner::Yamux(_) => "yamux",
            TunnelStreamInner::Quic { .. } => "quic",
        };
        f.debug_struct("TunnelStream")
            .field("backend", &kind)
            .field("is_control", &self.priority_gate.is_none())
            .finish()
    }
}

impl TunnelStream {
    pub(crate) fn from_yamux(
        stream: yamux::Stream,
        priority_gate: Option<Arc<ControlPriorityGate>>,
    ) -> Self {
        Self {
            inner: TunnelStreamInner::Yamux(stream.compat()),
            priority_gate,
            wait_fut: None,
        }
    }

    pub(crate) fn from_quic(
        send: quinn::SendStream,
        recv: quinn::RecvStream,
        priority_gate: Option<Arc<ControlPriorityGate>>,
    ) -> Self {
        Self {
            inner: TunnelStreamInner::Quic { send, recv },
            priority_gate,
            wait_fut: None,
        }
    }

    /// Promotes this stream to Stream #0 control priority (removes data-plane throttling
    /// and sets native maximum stream priority on QUIC).
    pub(crate) fn promote_to_control(&mut self) {
        self.priority_gate = None;
        self.wait_fut = None;
        if let TunnelStreamInner::Quic { send, .. } = &self.inner {
            let _ = send.set_priority(i32::MAX);
        }
    }

    /// Splits this bidirectional stream into independent read and write halves.
    ///
    /// On QUIC this split is completely lock-free; on Yamux it uses `tokio::io::split`.
    pub fn into_split(self) -> (TunnelReadHalf, TunnelWriteHalf) {
        match self.inner {
            TunnelStreamInner::Quic { send, recv } => (
                TunnelReadHalf {
                    inner: TunnelReadHalfInner::Quic(recv),
                },
                TunnelWriteHalf {
                    inner: TunnelWriteHalfInner::Quic(send),
                    priority_gate: self.priority_gate,
                    wait_fut: None,
                },
            ),
            TunnelStreamInner::Yamux(stream) => {
                let (r, w) = tokio::io::split(stream);
                (
                    TunnelReadHalf {
                        inner: TunnelReadHalfInner::Yamux(r),
                    },
                    TunnelWriteHalf {
                        inner: TunnelWriteHalfInner::Yamux(w),
                        priority_gate: self.priority_gate,
                        wait_fut: None,
                    },
                )
            }
        }
    }
}

fn poll_priority_gate(
    gate: &Option<Arc<ControlPriorityGate>>,
    wait_fut: &mut Option<Pin<Box<OwnedNotified>>>,
    cx: &mut Context<'_>,
) -> Poll<()> {
    let Some(gate) = gate.as_ref() else {
        return Poll::Ready(());
    };
    loop {
        if let Some(fut) = wait_fut.as_mut() {
            match fut.as_mut().poll(cx) {
                Poll::Ready(()) => {
                    *wait_fut = None;
                }
                Poll::Pending => return Poll::Pending,
            }
        }
        if gate.has_pending_control() {
            let mut notified = Box::pin(gate.notified_owned());
            // Register waiter BEFORE re-checking atomic flag to eliminate lost wakeups.
            notified.as_mut().enable();
            if gate.has_pending_control() {
                *wait_fut = Some(notified);
                continue;
            }
        }
        return Poll::Ready(());
    }
}

impl AsyncRead for TunnelStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match &mut this.inner {
            TunnelStreamInner::Yamux(s) => Pin::new(s).poll_read(cx, buf),
            TunnelStreamInner::Quic { recv, .. } => Pin::new(recv).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for TunnelStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if poll_priority_gate(&this.priority_gate, &mut this.wait_fut, cx).is_pending() {
            return Poll::Pending;
        }
        let slice = if this.priority_gate.is_some() && buf.len() > DATA_STREAM_POLL_WRITE_CAP {
            &buf[..DATA_STREAM_POLL_WRITE_CAP]
        } else {
            buf
        };
        match &mut this.inner {
            TunnelStreamInner::Yamux(s) => Pin::new(s).poll_write(cx, slice),
            TunnelStreamInner::Quic { send, .. } => AsyncWrite::poll_write(Pin::new(send), cx, slice),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match &mut this.inner {
            TunnelStreamInner::Yamux(s) => Pin::new(s).poll_flush(cx),
            TunnelStreamInner::Quic { send, .. } => Pin::new(send).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match &mut this.inner {
            TunnelStreamInner::Yamux(s) => Pin::new(s).poll_shutdown(cx),
            TunnelStreamInner::Quic { send, .. } => Pin::new(send).poll_shutdown(cx),
        }
    }
}

enum TunnelReadHalfInner {
    Yamux(tokio::io::ReadHalf<Compat<yamux::Stream>>),
    Quic(quinn::RecvStream),
}

/// Read half returned by [`TunnelStream::into_split`].
pub struct TunnelReadHalf {
    inner: TunnelReadHalfInner,
}

impl AsyncRead for TunnelReadHalf {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut self.get_mut().inner {
            TunnelReadHalfInner::Yamux(r) => Pin::new(r).poll_read(cx, buf),
            TunnelReadHalfInner::Quic(r) => Pin::new(r).poll_read(cx, buf),
        }
    }
}

enum TunnelWriteHalfInner {
    Yamux(tokio::io::WriteHalf<Compat<yamux::Stream>>),
    Quic(quinn::SendStream),
}

/// Write half returned by [`TunnelStream::into_split`].
pub struct TunnelWriteHalf {
    inner: TunnelWriteHalfInner,
    priority_gate: Option<Arc<ControlPriorityGate>>,
    wait_fut: Option<Pin<Box<OwnedNotified>>>,
}

impl TunnelWriteHalf {
    /// Flushes buffered bytes, sends a graceful stream FIN (`quinn::SendStream::finish()` on QUIC
    /// or `AsyncWriteExt::shutdown()` on Yamux), and waits up to `timeout` for the peer/driver
    /// to receive and acknowledge the stream before returning.
    pub async fn finish_and_drain(&mut self, timeout: Duration) {
        let _ = self.flush().await;
        match &mut self.inner {
            TunnelWriteHalfInner::Quic(send) => {
                // Explicitly send FIN on the QUIC stream (without resetting or dropping early),
                // then await `stopped()` which resolves as soon as the peer's QUIC stack ACKs
                // all written stream bytes + FIN (or stops the stream).
                let _ = send.finish();
                let _ = tokio::time::timeout(timeout, send.stopped()).await;
            }
            TunnelWriteHalfInner::Yamux(w) => {
                let _ = w.shutdown().await;
                // Give the Yamux driver a brief window to push queued DATA + FIN frames onto
                // the TLS socket before the connection transitions to Term / TCP FIN.
                let drain_wait = timeout.min(Duration::from_millis(20));
                if !drain_wait.is_zero() {
                    tokio::task::yield_now().await;
                    tokio::time::sleep(drain_wait).await;
                }
            }
        }
    }
}

impl AsyncWrite for TunnelWriteHalf {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if poll_priority_gate(&this.priority_gate, &mut this.wait_fut, cx).is_pending() {
            return Poll::Pending;
        }
        let slice = if this.priority_gate.is_some() && buf.len() > DATA_STREAM_POLL_WRITE_CAP {
            &buf[..DATA_STREAM_POLL_WRITE_CAP]
        } else {
            buf
        };
        match &mut this.inner {
            TunnelWriteHalfInner::Yamux(w) => Pin::new(w).poll_write(cx, slice),
            TunnelWriteHalfInner::Quic(w) => AsyncWrite::poll_write(Pin::new(w), cx, slice),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match &mut this.inner {
            TunnelWriteHalfInner::Yamux(w) => Pin::new(w).poll_flush(cx),
            TunnelWriteHalfInner::Quic(w) => Pin::new(w).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match &mut this.inner {
            TunnelWriteHalfInner::Yamux(w) => Pin::new(w).poll_shutdown(cx),
            TunnelWriteHalfInner::Quic(w) => Pin::new(w).poll_shutdown(cx),
        }
    }
}

// ============================================================================
// High-Priority Stream #0 Control Channel (`ControlChannel`, `ControlSender`, `ControlReceiver`)
// ============================================================================

struct OutboundControlItem {
    frame: ControlFrame,
    ack: Option<oneshot::Sender<Result<(), TransportError>>>,
}

struct FinishControlRequest {
    timeout: Duration,
    done: oneshot::Sender<()>,
}

fn is_urgent_control_message(msg_type: ControlMessageType) -> bool {
    matches!(
        msg_type,
        ControlMessageType::Ping
            | ControlMessageType::Pong
            | ControlMessageType::SessionTerminatePush
            | ControlMessageType::GracefulCloseReq
            | ControlMessageType::GracefulCloseAck
            | ControlMessageType::ProtocolError
    )
}

/// Cloneable high-priority sender handle for Stream #0 control frames.
///
/// Heartbeat (`Ping`/`Pong`), termination, graceful close, and protocol error frames
/// are automatically placed on the urgent lane that preempts normal control traffic
/// and pauses concurrent data-plane writes via [`ControlPriorityGate`].
#[derive(Debug, Clone)]
pub struct ControlSender {
    urgent_tx: mpsc::Sender<OutboundControlItem>,
    normal_tx: mpsc::Sender<OutboundControlItem>,
    finish_tx: mpsc::Sender<FinishControlRequest>,
}

impl ControlSender {
    /// Sends a [`ControlFrame`] on Stream #0 and awaits completion of the underlying write + flush.
    ///
    /// Automatically routes heartbeats and termination frames to the urgent lane.
    pub async fn send_frame(&self, frame: ControlFrame) -> Result<(), TransportError> {
        if is_urgent_control_message(frame.message.message_type()) {
            self.send_priority_frame(frame).await
        } else {
            self.send_on_lane(&self.normal_tx, frame).await
        }
    }

    /// Sends a [`ControlFrame`] explicitly on the highest-priority urgent lane.
    pub async fn send_priority_frame(&self, frame: ControlFrame) -> Result<(), TransportError> {
        self.send_on_lane(&self.urgent_tx, frame).await
    }

    /// Enqueues a [`ControlFrame`] asynchronously without waiting for the underlying socket flush.
    pub async fn enqueue_frame(&self, frame: ControlFrame) -> Result<(), TransportError> {
        let tx = if is_urgent_control_message(frame.message.message_type()) {
            &self.urgent_tx
        } else {
            &self.normal_tx
        };
        tx.send(OutboundControlItem { frame, ack: None })
            .await
            .map_err(|_| TransportError::ControlChannel("control writer task closed".to_owned()))
    }

    /// Drains all queued urgent and normal control frames to the underlying Stream #0 write half,
    /// sends a graceful FIN, and waits up to `timeout` for peer receipt/ACK before returning.
    ///
    /// Safe and idempotent to call even if the writer task has already terminated.
    pub async fn finish_and_drain(&self, timeout: Duration) {
        let (done_tx, done_rx) = oneshot::channel();
        let outer_budget = timeout.saturating_add(Duration::from_millis(200));
        let _ = tokio::time::timeout(outer_budget, async {
            if self
                .finish_tx
                .send(FinishControlRequest {
                    timeout,
                    done: done_tx,
                })
                .await
                .is_ok()
            {
                let _ = done_rx.await;
            }
        })
        .await;
    }

    async fn send_on_lane(
        &self,
        tx: &mpsc::Sender<OutboundControlItem>,
        frame: ControlFrame,
    ) -> Result<(), TransportError> {
        let (ack_tx, ack_rx) = oneshot::channel();
        tx.send(OutboundControlItem {
            frame,
            ack: Some(ack_tx),
        })
        .await
        .map_err(|_| TransportError::ControlChannel("control writer task closed".to_owned()))?;

        ack_rx.await.map_err(|_| {
            TransportError::ControlChannel("control writer terminated before ack".to_owned())
        })?
    }
}

/// Receiving half of Stream #0 [`ControlChannel`].
pub struct ControlReceiver {
    read_half: TunnelReadHalf,
}

impl fmt::Debug for ControlReceiver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ControlReceiver").finish_non_exhaustive()
    }
}

impl ControlReceiver {
    /// Reads the next [`ControlFrame`], returning `Ok(None)` on clean EOF at a frame boundary.
    pub async fn recv_frame(&mut self) -> Result<Option<ControlFrame>, TransportError> {
        read_control_frame_opt(&mut self.read_half)
            .await
            .map_err(TransportError::from)
    }
}

/// Stream #0 control channel with dedicated two-tier priority write queue and frame reader.
pub struct ControlChannel {
    sender: ControlSender,
    receiver: ControlReceiver,
}

impl fmt::Debug for ControlChannel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ControlChannel").finish_non_exhaustive()
    }
}

impl ControlChannel {
    /// Wraps the first bidirectional control substream with a dedicated prioritized writer task.
    pub fn new(mut stream: TunnelStream, priority_gate: Arc<ControlPriorityGate>) -> Self {
        stream.promote_to_control();
        let (read_half, mut write_half) = stream.into_split();

        let (urgent_tx, mut urgent_rx) = mpsc::channel::<OutboundControlItem>(CONTROL_URGENT_QUEUE_CAP);
        let (normal_tx, mut normal_rx) = mpsc::channel::<OutboundControlItem>(CONTROL_NORMAL_QUEUE_CAP);
        let (finish_tx, mut finish_rx) = mpsc::channel::<FinishControlRequest>(4);

        tokio::spawn(async move {
            async fn write_item(
                write_half: &mut TunnelWriteHalf,
                priority_gate: &Arc<ControlPriorityGate>,
                item: OutboundControlItem,
            ) -> bool {
                let _guard = priority_gate.enter_control_write();
                let res = write_control_frame(write_half, &item.frame)
                    .await
                    .map_err(TransportError::from);
                drop(_guard);

                let failed = res.is_err();
                if let Some(ack) = item.ack {
                    let _ = ack.send(res);
                }
                failed
            }

            let mut finished = false;
            loop {
                tokio::select! {
                    biased;
                    Some(urgent) = urgent_rx.recv() => {
                        if write_item(&mut write_half, &priority_gate, urgent).await {
                            break;
                        }
                    }
                    Some(normal) = normal_rx.recv() => {
                        if write_item(&mut write_half, &priority_gate, normal).await {
                            break;
                        }
                    }
                    Some(fin) = finish_rx.recv() => {
                        // Drain any remaining already-queued frames (urgent first, then normal)
                        // before sending FIN and awaiting peer receipt/ACK.
                        urgent_rx.close();
                        normal_rx.close();

                        let mut write_failed = false;
                        while let Ok(item) = urgent_rx.try_recv() {
                            if write_item(&mut write_half, &priority_gate, item).await {
                                write_failed = true;
                                break;
                            }
                        }

                        if !write_failed {
                            while let Ok(item) = normal_rx.try_recv() {
                                if write_item(&mut write_half, &priority_gate, item).await {
                                    write_failed = true;
                                    break;
                                }
                            }
                        }

                        if !write_failed {
                            let _guard = priority_gate.enter_control_write();
                            write_half.finish_and_drain(fin.timeout).await;
                            drop(_guard);
                        } else {
                            let _ = write_half.shutdown().await;
                        }

                        let _ = fin.done.send(());
                        finish_rx.close();
                        while let Ok(extra) = finish_rx.try_recv() {
                            let _ = extra.done.send(());
                        }
                        finished = true;
                        break;
                    }
                    else => break,
                }
            }
            if !finished {
                let _ = write_half.shutdown().await;
            }
        });

        Self {
            sender: ControlSender {
                urgent_tx,
                normal_tx,
                finish_tx,
            },
            receiver: ControlReceiver { read_half },
        }
    }

    /// Returns a cloneable [`ControlSender`] handle so multiple tasks can send control frames concurrently.
    pub fn sender(&self) -> ControlSender {
        self.sender.clone()
    }

    /// Sends a control frame using automatic urgent/normal priority routing.
    pub async fn send_frame(&self, frame: ControlFrame) -> Result<(), TransportError> {
        self.sender.send_frame(frame).await
    }

    /// Sends a control frame explicitly on the highest-priority urgent lane.
    pub async fn send_priority_frame(&self, frame: ControlFrame) -> Result<(), TransportError> {
        self.sender.send_priority_frame(frame).await
    }

    /// Drains queued control frames, sends FIN on Stream #0, and waits up to `timeout`
    /// for peer acknowledgement/drain before closing the session.
    pub async fn finish_and_drain(&self, timeout: Duration) {
        self.sender.finish_and_drain(timeout).await;
    }

    /// Reads the next control frame (`Ok(None)` on clean peer EOF).
    pub async fn recv_frame(&mut self) -> Result<Option<ControlFrame>, TransportError> {
        self.receiver.recv_frame().await
    }

    /// Splits into independent `(ControlSender, ControlReceiver)` handles.
    pub fn split(self) -> (ControlSender, ControlReceiver) {
        (self.sender, self.receiver)
    }
}

// ============================================================================
// Incoming Server-Initiated Data Stream Classification (`0x10` TCP vs `0x20` UDP)
// ============================================================================

/// Server-initiated data substream demultiplexed by its leading `stream_kind` byte.
#[derive(Debug)]
pub enum IncomingDataStream {
    /// TCP data substream (`0x10`) with its decoded [`TcpOpenHeader`].
    Tcp {
        header: TcpOpenHeader,
        stream: TunnelStream,
    },
    /// Dedicated UDP multiplexing substream (`0x20`) used over TLS/Yamux fallback.
    Udp(TunnelStream),
}

/// Reads the leading `stream_kind` byte (`0x10` or `0x20`) from a server-initiated substream
/// and decodes `TcpOpenHeader` when `stream_kind == 0x10`.
pub async fn classify_incoming_data_stream(
    mut stream: TunnelStream,
) -> Result<IncomingDataStream, TransportError> {
    let mut kind = [0u8; 1];
    stream.read_exact(&mut kind).await.map_err(|e| {
        if e.kind() == io::ErrorKind::UnexpectedEof {
            TransportError::Protocol(ProtocolCodecError::TruncatedFrame)
        } else {
            TransportError::Io(e)
        }
    })?;

    match kind[0] {
        TCP_STREAM_KIND => {
            let header = read_tcp_open_header_body(&mut stream).await?;
            Ok(IncomingDataStream::Tcp { header, stream })
        }
        UDP_STREAM_KIND => Ok(IncomingDataStream::Udp(stream)),
        other => Err(TransportError::Protocol(
            ProtocolCodecError::InvalidStreamKind(other),
        )),
    }
}

/// Reads the remainder of a [`TcpOpenHeader`] after the leading `TCP_STREAM_KIND` (`0x10`)
/// byte has already been consumed, reusing `TcpOpenHeader::decode_prefix` for zero drift.
async fn read_tcp_open_header_body<R>(reader: &mut R) -> Result<TcpOpenHeader, TransportError>
where
    R: AsyncRead + Unpin,
{
    let mut rest_prefix = [0u8; 4]; // version(1) + mapping_slot(2) + addr_family(1)
    read_exact_frame(reader, &mut rest_prefix).await?;

    let version = rest_prefix[0];
    if version != DATA_STREAM_VERSION {
        return Err(TransportError::Protocol(
            ProtocolCodecError::UnsupportedVersion(version),
        ));
    }

    let addr_family = rest_prefix[3];
    let mut raw = [0u8; TCP_OPEN_HEADER_IPV6_LEN];
    raw[0] = TCP_STREAM_KIND;
    raw[1..5].copy_from_slice(&rest_prefix);

    let total_len = match addr_family {
        ADDR_FAMILY_IPV4 => {
            read_exact_frame(reader, &mut raw[5..TCP_OPEN_HEADER_IPV4_LEN]).await?;
            TCP_OPEN_HEADER_IPV4_LEN
        }
        ADDR_FAMILY_IPV6 => {
            read_exact_frame(reader, &mut raw[5..TCP_OPEN_HEADER_IPV6_LEN]).await?;
            TCP_OPEN_HEADER_IPV6_LEN
        }
        other => {
            return Err(TransportError::Protocol(
                ProtocolCodecError::InvalidAddressFamily(other),
            ));
        }
    };

    let (header, _) = TcpOpenHeader::decode_prefix(&raw[..total_len])?;
    Ok(header)
}

async fn read_exact_frame<R>(reader: &mut R, buf: &mut [u8]) -> Result<(), TransportError>
where
    R: AsyncRead + Unpin,
{
    match reader.read_exact(buf).await {
        Ok(_) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => {
            Err(TransportError::Protocol(ProtocolCodecError::TruncatedFrame))
        }
        Err(err) => Err(TransportError::Io(err)),
    }
}

// ============================================================================
// Yamux Background Driver
// ============================================================================

enum YamuxCmd {
    Open(oneshot::Sender<Result<yamux::Stream, TransportError>>),
    Close(oneshot::Sender<Result<(), TransportError>>),
}

struct YamuxDriver<T> {
    conn: yamux::Connection<Compat<T>>,
    cmd_rx: mpsc::UnboundedReceiver<YamuxCmd>,
    inbound_tx: mpsc::UnboundedSender<Result<yamux::Stream, TransportError>>,
    pending_opens: VecDeque<oneshot::Sender<Result<yamux::Stream, TransportError>>>,
    closing_waiters: Vec<oneshot::Sender<Result<(), TransportError>>>,
    is_closing: bool,
    closed_flag: Arc<AtomicBool>,
    session_cancel: CancellationToken,
}

impl<T> YamuxDriver<T> {
    fn fail_pending_opens(&mut self, msg: &str) {
        while let Some(tx) = self.pending_opens.pop_front() {
            let err = if msg.is_empty() {
                TransportError::SessionClosed
            } else {
                TransportError::Yamux(msg.to_owned())
            };
            let _ = tx.send(Err(err));
        }
    }

    fn mark_closed(&self) {
        self.closed_flag.store(true, Ordering::Release);
        self.session_cancel.cancel();
    }
}

impl<T> Future for YamuxDriver<T>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        loop {
            let mut progressed = false;

            // 1. Drain control commands from session handles.
            while let Poll::Ready(maybe_cmd) = this.cmd_rx.poll_recv(cx) {
                match maybe_cmd {
                    Some(YamuxCmd::Open(tx)) => {
                        if this.is_closing {
                            let _ = tx.send(Err(TransportError::SessionClosed));
                        } else {
                            this.pending_opens.push_back(tx);
                            progressed = true;
                        }
                    }
                    Some(YamuxCmd::Close(tx)) => {
                        this.is_closing = true;
                        this.closing_waiters.push(tx);
                        this.fail_pending_opens("");
                        progressed = true;
                    }
                    None => {
                        this.is_closing = true;
                        this.fail_pending_opens("");
                        progressed = true;
                        break;
                    }
                }
            }

            // 2. Drive graceful Yamux close when requested.
            if this.is_closing {
                match this.conn.poll_close(cx) {
                    Poll::Ready(res) => {
                        this.mark_closed();
                        let err_msg = match res {
                            Ok(()) | Err(yamux::ConnectionError::Closed) => None,
                            Err(yamux::ConnectionError::Io(ref io_err))
                                if matches!(
                                    io_err.kind(),
                                    io::ErrorKind::BrokenPipe
                                        | io::ErrorKind::ConnectionReset
                                        | io::ErrorKind::ConnectionAborted
                                        | io::ErrorKind::NotConnected
                                        | io::ErrorKind::UnexpectedEof
                                ) =>
                            {
                                None
                            }
                            Err(other) => Some(other.to_string()),
                        };
                        for tx in this.closing_waiters.drain(..) {
                            let reply = match &err_msg {
                                None => Ok(()),
                                Some(msg) => Err(TransportError::Yamux(msg.clone())),
                            };
                            let _ = tx.send(reply);
                        }
                        return Poll::Ready(());
                    }
                    Poll::Pending => return Poll::Pending,
                }
            }

            // 3. Open requested outbound streams.
            while !this.pending_opens.is_empty() {
                match this.conn.poll_new_outbound(cx) {
                    Poll::Ready(Ok(stream)) => {
                        if let Some(tx) = this.pending_opens.pop_front() {
                            let _ = tx.send(Ok(stream));
                        }
                        progressed = true;
                    }
                    Poll::Ready(Err(err)) => {
                        this.mark_closed();
                        let msg = err.to_string();
                        this.fail_pending_opens(&msg);
                        let _ = this.inbound_tx.send(Err(TransportError::Yamux(msg)));
                        return Poll::Ready(());
                    }
                    Poll::Pending => break,
                }
            }

            // 4. Always drive poll_next_inbound so frames, ACKs, and window updates keep flowing.
            match this.conn.poll_next_inbound(cx) {
                Poll::Ready(Some(Ok(stream))) => {
                    if this.inbound_tx.send(Ok(stream)).is_err() {
                        this.is_closing = true;
                    }
                    progressed = true;
                }
                Poll::Ready(Some(Err(err))) => {
                    this.mark_closed();
                    let msg = err.to_string();
                    this.fail_pending_opens(&msg);
                    let _ = this.inbound_tx.send(Err(TransportError::Yamux(msg)));
                    return Poll::Ready(());
                }
                Poll::Ready(None) => {
                    this.mark_closed();
                    this.fail_pending_opens("");
                    return Poll::Ready(());
                }
                Poll::Pending => {}
            }

            if !progressed {
                return Poll::Pending;
            }
        }
    }
}

// ============================================================================
// Unified `TunnelSession` (Yamux-over-TLS + QUIC + Unified UDP Datagrams)
// ============================================================================

struct YamuxUdpChannel {
    outbound_tx: parking_lot::Mutex<Option<mpsc::Sender<UdpDatagramFrame>>>,
    ready_notify: Arc<Notify>,
    inbound_tx: mpsc::Sender<Result<UdpDatagramFrame, TransportError>>,
    inbound_rx: AsyncMutex<mpsc::Receiver<Result<UdpDatagramFrame, TransportError>>>,
    open_lock: AsyncMutex<()>,
}

impl YamuxUdpChannel {
    fn new() -> Self {
        let (inbound_tx, inbound_rx) = mpsc::channel(TLS_UDP_QUEUE_CAP);
        Self {
            outbound_tx: parking_lot::Mutex::new(None),
            ready_notify: Arc::new(Notify::new()),
            inbound_tx,
            inbound_rx: AsyncMutex::new(inbound_rx),
            open_lock: AsyncMutex::new(()),
        }
    }

    fn attach_stream(
        self: &Arc<Self>,
        stream: TunnelStream,
        session_cancel: CancellationToken,
    ) {
        let (mut read_half, mut write_half) = stream.into_split();
        let (out_tx, mut out_rx) = mpsc::channel::<UdpDatagramFrame>(TLS_UDP_QUEUE_CAP);

        {
            let mut guard = self.outbound_tx.lock();
            *guard = Some(out_tx);
        }
        self.ready_notify.notify_waiters();

        // Dedicated UDP writer task with coalesced flushing for low latency.
        let writer_self = Arc::clone(self);
        let writer_cancel = session_cancel.clone();
        tokio::spawn(async move {
            loop {
                let first = tokio::select! {
                    biased;
                    _ = writer_cancel.cancelled() => break,
                    maybe = out_rx.recv() => match maybe {
                        Some(frame) => frame,
                        None => break,
                    },
                };
                if first.write_async(&mut write_half).await.is_err() {
                    break;
                }
                // Drain any immediately queued datagrams before flushing once.
                while let Ok(next) = out_rx.try_recv() {
                    if next.write_async(&mut write_half).await.is_err() {
                        let _ = write_half.shutdown().await;
                        *writer_self.outbound_tx.lock() = None;
                        return;
                    }
                }
                if write_half.flush().await.is_err() {
                    break;
                }
            }
            let _ = write_half.shutdown().await;
            *writer_self.outbound_tx.lock() = None;
        });

        // Dedicated UDP reader task decoding continuous 8-byte UdpDatagramFrames.
        let inbound_tx = self.inbound_tx.clone();
        tokio::spawn(async move {
            loop {
                let read_res = tokio::select! {
                    biased;
                    _ = session_cancel.cancelled() => break,
                    res = UdpDatagramFrame::read_async_opt(&mut read_half) => res,
                };
                match read_res {
                    Ok(Some(frame)) => {
                        if inbound_tx.send(Ok(frame)).await.is_err() {
                            break;
                        }
                    }
                    Ok(None) => break,
                    Err(err) => {
                        let _ = inbound_tx.send(Err(TransportError::Protocol(err))).await;
                        break;
                    }
                }
            }
        });
    }
}

struct YamuxBackend {
    cmd_tx: mpsc::UnboundedSender<YamuxCmd>,
    inbound_rx: AsyncMutex<mpsc::UnboundedReceiver<Result<yamux::Stream, TransportError>>>,
    closed: Arc<AtomicBool>,
    udp: Arc<YamuxUdpChannel>,
}

struct QuicBackend {
    conn: quinn::Connection,
    /// Owned client endpoint (if created solely for this client connection); `None` on server.
    owned_endpoint: Option<quinn::Endpoint>,
}

enum SessionBackend {
    Yamux(YamuxBackend),
    Quic(QuicBackend),
}

struct TunnelSessionInner {
    role: TunnelRole,
    remote_addr: Option<SocketAddr>,
    priority_gate: Arc<ControlPriorityGate>,
    cancel: CancellationToken,
    backend: SessionBackend,
}

/// Cheaply cloneable unified multiplexed tunnel session supporting both
/// TLS 1.3 + Yamux and QUIC transports.
#[derive(Clone)]
pub struct TunnelSession {
    inner: Arc<TunnelSessionInner>,
}

impl fmt::Debug for TunnelSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TunnelSession")
            .field("role", &self.inner.role)
            .field("transport", &self.transport_kind())
            .field("remote_addr", &self.inner.remote_addr)
            .field("closed", &self.is_closed())
            .finish()
    }
}

impl TunnelSession {
    /// Creates a [`TunnelSession`] backed by Yamux over any `AsyncRead + AsyncWrite` stream
    /// (typically `tokio_rustls::client::TlsStream` or `server::TlsStream`).
    pub fn from_yamux<T>(
        io: T,
        role: TunnelRole,
        remote_addr: Option<SocketAddr>,
        options: YamuxOptions,
    ) -> Self
    where
        T: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        let mode = match role {
            TunnelRole::Client => yamux::Mode::Client,
            TunnelRole::Server => yamux::Mode::Server,
        };
        let cfg = options.to_yamux_config();
        let conn = yamux::Connection::new(io.compat(), cfg, mode);

        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        let (inbound_tx, inbound_rx) = mpsc::unbounded_channel();
        let closed = Arc::new(AtomicBool::new(false));
        let cancel = CancellationToken::new();

        let driver = YamuxDriver {
            conn,
            cmd_rx,
            inbound_tx,
            pending_opens: VecDeque::new(),
            closing_waiters: Vec::new(),
            is_closing: false,
            closed_flag: Arc::clone(&closed),
            session_cancel: cancel.clone(),
        };
        tokio::spawn(driver);

        Self {
            inner: Arc::new(TunnelSessionInner {
                role,
                remote_addr,
                priority_gate: Arc::new(ControlPriorityGate::new()),
                cancel,
                backend: SessionBackend::Yamux(YamuxBackend {
                    cmd_tx,
                    inbound_rx: AsyncMutex::new(inbound_rx),
                    closed,
                    udp: Arc::new(YamuxUdpChannel::new()),
                }),
            }),
        }
    }

    /// Creates a [`TunnelSession`] backed by an established [`quinn::Connection`].
    pub fn from_quic(
        conn: quinn::Connection,
        role: TunnelRole,
        owned_endpoint: Option<quinn::Endpoint>,
    ) -> Self {
        let remote_addr = Some(conn.remote_address());
        Self {
            inner: Arc::new(TunnelSessionInner {
                role,
                remote_addr,
                priority_gate: Arc::new(ControlPriorityGate::new()),
                cancel: CancellationToken::new(),
                backend: SessionBackend::Quic(QuicBackend {
                    conn,
                    owned_endpoint,
                }),
            }),
        }
    }

    /// Returns the active underlying transport kind (`TransportKind::Quic` or `TransportKind::Tls`).
    pub fn transport_kind(&self) -> TransportKind {
        match &self.inner.backend {
            SessionBackend::Yamux(_) => TransportKind::Tls,
            SessionBackend::Quic(_) => TransportKind::Quic,
        }
    }

    /// Returns the role (`Client` or `Server`) of this endpoint.
    pub fn role(&self) -> TunnelRole {
        self.inner.role
    }

    /// Returns the peer's remote socket address when available.
    pub fn remote_addr(&self) -> Option<SocketAddr> {
        self.inner.remote_addr
    }

    /// Returns the session's shared [`ControlPriorityGate`].
    pub fn priority_gate(&self) -> Arc<ControlPriorityGate> {
        Arc::clone(&self.inner.priority_gate)
    }

    /// Returns `true` if the session has been closed.
    pub fn is_closed(&self) -> bool {
        if self.inner.cancel.is_cancelled() {
            return true;
        }
        match &self.inner.backend {
            SessionBackend::Yamux(y) => y.closed.load(Ordering::Acquire),
            SessionBackend::Quic(q) => q.conn.close_reason().is_some(),
        }
    }

    /// Returns the maximum single UDP datagram frame size supported by the active transport.
    pub fn max_datagram_size(&self) -> Option<usize> {
        match &self.inner.backend {
            SessionBackend::Quic(q) => q.conn.max_datagram_size(),
            SessionBackend::Yamux(_) => Some(UDP_FRAME_HEADER_LEN + MAX_UDP_PAYLOAD_LEN),
        }
    }

    /// Opens a new bidirectional data substream (subject to Stream #0 control priority gating).
    pub async fn open_bi_stream(&self) -> Result<TunnelStream, TransportError> {
        self.open_bi_stream_with_gate(Some(Arc::clone(&self.inner.priority_gate)))
            .await
    }

    /// Accepts the next peer-initiated bidirectional substream (default data-stream priority).
    pub async fn accept_bi_stream(&self) -> Result<TunnelStream, TransportError> {
        self.accept_bi_stream_with_gate(Some(Arc::clone(&self.inner.priority_gate)))
            .await
    }

    /// Client-side helper: opens the first bidirectional substream (Stream #0) as a
    /// prioritized [`ControlChannel`].
    pub async fn open_control_channel(&self) -> Result<ControlChannel, TransportError> {
        let stream = self.open_bi_stream_with_gate(None).await?;
        Ok(ControlChannel::new(
            stream,
            Arc::clone(&self.inner.priority_gate),
        ))
    }

    /// Server-side helper: accepts the client's first bidirectional substream (Stream #0)
    /// as a prioritized [`ControlChannel`].
    pub async fn accept_control_channel(&self) -> Result<ControlChannel, TransportError> {
        let stream = self.accept_bi_stream_with_gate(None).await?;
        Ok(ControlChannel::new(
            stream,
            Arc::clone(&self.inner.priority_gate),
        ))
    }

    /// Client-side helper: accepts the next server-initiated data substream and classifies it
    /// as either `TCP (0x10)` with decoded [`TcpOpenHeader`] or `UDP (0x20)`.
    pub async fn accept_data_stream(&self) -> Result<IncomingDataStream, TransportError> {
        let stream = self.accept_bi_stream().await?;
        classify_incoming_data_stream(stream).await
    }

    /// Client-side convenience loop helper: accepts incoming server-initiated data substreams,
    /// transparently attaching any `0x20` UDP fallback substream to this session's datagram
    /// transport and returning each decoded `(TcpOpenHeader, TunnelStream)`.
    pub async fn accept_tcp_stream(&self) -> Result<(TcpOpenHeader, TunnelStream), TransportError> {
        loop {
            match self.accept_data_stream().await? {
                IncomingDataStream::Tcp { header, stream } => return Ok((header, stream)),
                IncomingDataStream::Udp(stream) => {
                    self.attach_udp_stream(stream);
                }
            }
        }
    }

    /// Explicitly attaches an accepted `0x20` UDP multiplexing substream (TLS/Yamux fallback)
    /// to this session so `send_datagram()` and `recv_datagram()` operate seamlessly.
    pub fn attach_udp_stream(&self, stream: TunnelStream) {
        if let SessionBackend::Yamux(y) = &self.inner.backend {
            y.udp.attach_stream(stream, self.inner.cancel.clone());
        }
    }

    /// Accepts the next inbound substream expecting it to be the server-opened `0x20` UDP
    /// fallback substream, attaching it to this session. No-op on QUIC.
    pub async fn accept_udp_stream(&self) -> Result<(), TransportError> {
        match &self.inner.backend {
            SessionBackend::Quic(_) => Ok(()),
            SessionBackend::Yamux(_) => match self.accept_data_stream().await? {
                IncomingDataStream::Udp(stream) => {
                    self.attach_udp_stream(stream);
                    Ok(())
                }
                IncomingDataStream::Tcp { .. } => Err(TransportError::UdpUnavailable(
                    "expected 0x20 UDP substream, received 0x10 TCP substream".to_owned(),
                )),
            },
        }
    }

    /// Opens the dedicated `0x20` UDP multiplexing substream over TLS/Yamux (idempotent).
    /// No-op on QUIC because QUIC uses native unreliable datagrams.
    pub async fn open_udp_stream(&self) -> Result<(), TransportError> {
        match &self.inner.backend {
            SessionBackend::Quic(_) => Ok(()),
            SessionBackend::Yamux(y) => self.ensure_yamux_udp_stream_open(y).await,
        }
    }

    /// Sends a [`UdpDatagramFrame`] using QUIC native unreliable Datagram when available,
    /// or over the dedicated `0x20` UDP multiplexing substream when running on TLS/Yamux.
    pub async fn send_datagram(&self, frame: &UdpDatagramFrame) -> Result<(), TransportError> {
        if frame.payload.len() > MAX_UDP_PAYLOAD_LEN {
            return Err(TransportError::UdpPayloadTooLarge {
                len: frame.payload.len(),
                max: MAX_UDP_PAYLOAD_LEN,
            });
        }
        match &self.inner.backend {
            SessionBackend::Quic(q) => {
                let encoded = frame.to_bytes()?;
                q.conn.send_datagram(encoded).map_err(|err| match err {
                    quinn::SendDatagramError::TooLarge => TransportError::UdpPayloadTooLarge {
                        len: frame.payload.len(),
                        max: MAX_UDP_PAYLOAD_LEN,
                    },
                    quinn::SendDatagramError::ConnectionLost(_) => TransportError::SessionClosed,
                    other => TransportError::QuicTransport(other.to_string()),
                })
            }
            SessionBackend::Yamux(y) => {
                if self.is_closed() {
                    return Err(TransportError::SessionClosed);
                }
                let existing_tx = y.udp.outbound_tx.lock().clone();
                let tx = match existing_tx {
                    Some(tx) => tx,
                    None => {
                        if self.inner.role == TunnelRole::Server {
                            self.ensure_yamux_udp_stream_open(y).await?;
                            let opened_tx = y.udp.outbound_tx.lock().clone();
                            opened_tx.ok_or_else(|| {
                                TransportError::UdpUnavailable(
                                    "failed to establish TLS UDP substream".to_owned(),
                                )
                            })?
                        } else {
                            return Err(TransportError::UdpUnavailable(
                                "TLS 0x20 UDP substream not yet attached on client".to_owned(),
                            ));
                        }
                    }
                };
                tx.send(frame.clone())
                    .await
                    .map_err(|_| TransportError::SessionClosed)
            }
        }
    }

    /// Receives the next [`UdpDatagramFrame`] from either QUIC native Datagrams or the
    /// TLS/Yamux `0x20` UDP multiplexing substream.
    pub async fn recv_datagram(&self) -> Result<UdpDatagramFrame, TransportError> {
        match &self.inner.backend {
            SessionBackend::Quic(q) => {
                let raw = tokio::select! {
                    biased;
                    _ = self.inner.cancel.cancelled() => return Err(TransportError::SessionClosed),
                    res = q.conn.read_datagram() => res.map_err(|err| match err {
                        quinn::ConnectionError::LocallyClosed
                        | quinn::ConnectionError::ApplicationClosed(_)
                        | quinn::ConnectionError::ConnectionClosed(_) => TransportError::SessionClosed,
                        other => TransportError::QuicTransport(other.to_string()),
                    })?,
                };
                UdpDatagramFrame::decode(&raw).map_err(TransportError::Protocol)
            }
            SessionBackend::Yamux(y) => {
                let mut rx = y.udp.inbound_rx.lock().await;
                tokio::select! {
                    biased;
                    _ = self.inner.cancel.cancelled() => Err(TransportError::SessionClosed),
                    maybe = rx.recv() => match maybe {
                        Some(res) => res,
                        None => Err(TransportError::SessionClosed),
                    },
                }
            }
        }
    }

    /// Gracefully closes the multiplexed session and cancels all internal UDP tasks.
    pub async fn close(&self) -> Result<(), TransportError> {
        self.inner.cancel.cancel();
        match &self.inner.backend {
            SessionBackend::Yamux(y) => {
                if y.closed.load(Ordering::Acquire) {
                    return Ok(());
                }
                let (tx, rx) = oneshot::channel();
                if y.cmd_tx.send(YamuxCmd::Close(tx)).is_err() {
                    y.closed.store(true, Ordering::Release);
                    return Ok(());
                }
                rx.await.unwrap_or(Ok(()))
            }
            SessionBackend::Quic(q) => {
                q.conn.close(0u32.into(), b"session_closed");
                if let Some(ep) = &q.owned_endpoint {
                    ep.close(0u32.into(), b"session_closed");
                }
                Ok(())
            }
        }
    }

    /// Flushes and gracefully finishes the Stream #0 control write half (waiting up to `timeout`
    /// for peer receipt/ACK of FIN on QUIC or Yamux frame drain) before closing the session.
    ///
    /// Prevents `CONNECTION_CLOSE` from racing ahead of terminal/rejection control frames
    /// (`HelloResp(accepted=false)`, `SessionTerminatePush`, `GracefulCloseAck`, `ProtocolError`).
    pub async fn close_after_control_drain(
        &self,
        control: &ControlSender,
        timeout: Duration,
    ) -> Result<(), TransportError> {
        control.finish_and_drain(timeout).await;
        self.close().await
    }

    async fn open_bi_stream_with_gate(
        &self,
        gate: Option<Arc<ControlPriorityGate>>,
    ) -> Result<TunnelStream, TransportError> {
        if self.is_closed() {
            return Err(TransportError::SessionClosed);
        }
        match &self.inner.backend {
            SessionBackend::Yamux(y) => {
                let (tx, rx) = oneshot::channel();
                y.cmd_tx
                    .send(YamuxCmd::Open(tx))
                    .map_err(|_| TransportError::SessionClosed)?;
                let stream = rx.await.map_err(|_| TransportError::SessionClosed)??;
                Ok(TunnelStream::from_yamux(stream, gate))
            }
            SessionBackend::Quic(q) => {
                let (send, recv) = q.conn.open_bi().await.map_err(|err| match err {
                    quinn::ConnectionError::LocallyClosed
                    | quinn::ConnectionError::ApplicationClosed(_)
                    | quinn::ConnectionError::ConnectionClosed(_) => TransportError::SessionClosed,
                    other => TransportError::QuicTransport(other.to_string()),
                })?;
                Ok(TunnelStream::from_quic(send, recv, gate))
            }
        }
    }

    async fn accept_bi_stream_with_gate(
        &self,
        gate: Option<Arc<ControlPriorityGate>>,
    ) -> Result<TunnelStream, TransportError> {
        match &self.inner.backend {
            SessionBackend::Yamux(y) => {
                let mut rx = y.inbound_rx.lock().await;
                let res = tokio::select! {
                    biased;
                    _ = self.inner.cancel.cancelled() => return Err(TransportError::SessionClosed),
                    maybe = rx.recv() => maybe,
                };
                match res {
                    Some(Ok(stream)) => Ok(TunnelStream::from_yamux(stream, gate)),
                    Some(Err(err)) => Err(err),
                    None => Err(TransportError::SessionClosed),
                }
            }
            SessionBackend::Quic(q) => {
                let (send, recv) = tokio::select! {
                    biased;
                    _ = self.inner.cancel.cancelled() => return Err(TransportError::SessionClosed),
                    res = q.conn.accept_bi() => res.map_err(|err| match err {
                        quinn::ConnectionError::LocallyClosed
                        | quinn::ConnectionError::ApplicationClosed(_)
                        | quinn::ConnectionError::ConnectionClosed(_) => TransportError::SessionClosed,
                        other => TransportError::QuicTransport(other.to_string()),
                    })?,
                };
                Ok(TunnelStream::from_quic(send, recv, gate))
            }
        }
    }

    async fn ensure_yamux_udp_stream_open(&self, y: &YamuxBackend) -> Result<(), TransportError> {
        let _guard = y.udp.open_lock.lock().await;
        if y.udp.outbound_tx.lock().is_some() {
            return Ok(());
        }
        let mut stream = self.open_bi_stream().await?;
        stream.write_all(&[UDP_STREAM_KIND]).await?;
        stream.flush().await?;
        y.udp.attach_stream(stream, self.inner.cancel.clone());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn yamux_options_defaults_and_invariants_never_panic() {
        let default_opts = YamuxOptions::default();
        assert_eq!(default_opts.stream_receive_window, 1024 * 1024);
        assert_eq!(default_opts.connection_receive_window, 16 * 1024 * 1024);
        assert_eq!(default_opts.max_num_streams, 64);
        let _cfg = default_opts.to_yamux_config();

        // Even larger stream counts auto-scale connection window cleanly without panicking.
        let large_opts = YamuxOptions::default().with_max_num_streams(256);
        let _cfg2 = large_opts.to_yamux_config();
    }
}
