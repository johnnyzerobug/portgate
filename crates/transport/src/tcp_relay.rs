//! TCP data substream handshake helpers (`TcpOpenHeader` / `TcpOpenAck`) and
//! bidirectional 32 KiB stream relay with token-bucket throttling, atomic traffic
//! accounting, and sub-second `CancellationToken` teardown.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use portgate_protocol::{TcpOpenAck, TcpOpenHeader};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_util::sync::CancellationToken;

use crate::error::TransportError;
use crate::metrics::TrafficCounter;
use crate::mux::{TunnelSession, TunnelStream};
use crate::rate_limit::TokenBucket;

/// Default bidirectional TCP relay buffer size aligned with LLD §3.3.1 (`32 KiB`).
pub const TCP_RELAY_BUFFER_SIZE: usize = 32 * 1024;

/// Default private LAN target TCP dial timeout aligned with Spec §2.4.1 (`5s`).
pub const DEFAULT_TARGET_DIAL_TIMEOUT: Duration = Duration::from_secs(5);

/// Default server-side wait timeout for client's 1-byte [`TcpOpenAck`] (`7s`, covering 5s LAN dial + RTT).
pub const DEFAULT_TCP_OPEN_ACK_TIMEOUT: Duration = Duration::from_secs(7);

/// Outcome of a client-side private LAN TCP dial attempt.
#[derive(Debug)]
pub enum TcpDialOutcome {
    /// Connected to the private LAN target and sent `TcpOpenAck::Ok` (`0x00`).
    Connected(TcpStream),
    /// Dial failed or timed out; sent `TcpOpenAck::TargetUnreachable` (`0x01`).
    Unreachable(io::Error),
}

/// Summary statistics returned when [`relay_tcp_stream`] completes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RelayStats {
    /// Bytes forwarded from `inbound` -> `outbound` (external -> internal).
    pub bytes_in: u64,
    /// Bytes forwarded from `outbound` -> `inbound` (internal -> external).
    pub bytes_out: u64,
    /// `true` when the relay terminated because the external `CancellationToken` fired.
    pub cancelled: bool,
}

/// Server-side helper: opens a new bidirectional substream on `session`, writes
/// [`TcpOpenHeader`], and waits for the client's 1-byte [`TcpOpenAck`].
///
/// Returns the ready [`TunnelStream`] if the client replies with [`TcpOpenAck::Ok`],
/// or [`TransportError::TcpOpenRejected`] if the client reports target unreachable
/// or an invalid/inactive `mapping_slot`.
pub async fn open_tcp_data_stream(
    session: &TunnelSession,
    header: TcpOpenHeader,
    ack_timeout: Duration,
    cancel: &CancellationToken,
) -> Result<TunnelStream, TransportError> {
    if cancel.is_cancelled() {
        return Err(TransportError::Cancelled);
    }

    let mut stream = tokio::select! {
        biased;
        _ = cancel.cancelled() => return Err(TransportError::Cancelled),
        res = session.open_bi_stream() => res?,
    };

    tokio::select! {
        biased;
        _ = cancel.cancelled() => {
            let _ = stream.shutdown().await;
            return Err(TransportError::Cancelled);
        }
        res = header.write_async(&mut stream) => res?,
    }

    let ack = tokio::select! {
        biased;
        _ = cancel.cancelled() => {
            let _ = stream.shutdown().await;
            return Err(TransportError::Cancelled);
        }
        timed = tokio::time::timeout(ack_timeout, TcpOpenAck::read_async(&mut stream)) => match timed {
            Ok(Ok(ack)) => ack,
            Ok(Err(err)) => {
                let _ = stream.shutdown().await;
                return Err(TransportError::Protocol(err));
            }
            Err(_) => {
                let _ = stream.shutdown().await;
                return Err(TransportError::Timeout(ack_timeout));
            }
        },
    };

    match ack {
        TcpOpenAck::Ok => Ok(stream),
        rejected => {
            let _ = stream.shutdown().await;
            Err(TransportError::TcpOpenRejected(rejected))
        }
    }
}

/// Client-side helper: reads a full [`TcpOpenHeader`] directly from an accepted substream
/// (when the caller did not already demultiplex the leading `stream_kind` byte).
pub async fn accept_tcp_open_header(
    stream: &mut TunnelStream,
) -> Result<TcpOpenHeader, TransportError> {
    TcpOpenHeader::read_async(stream)
        .await
        .map_err(TransportError::Protocol)
}

/// Client-side helper: writes and flushes the 1-byte [`TcpOpenAck`] response on a TCP substream.
pub async fn respond_tcp_open_ack(
    stream: &mut TunnelStream,
    ack: TcpOpenAck,
) -> Result<(), TransportError> {
    ack.write_async(stream)
        .await
        .map_err(TransportError::Protocol)
}

/// Client-side helper: dials a private LAN TCP target within `dial_timeout` (default `5s`),
/// writes `TcpOpenAck::Ok` (`0x00`) on success or `TcpOpenAck::TargetUnreachable` (`0x01`)
/// on dial error/timeout, and returns [`TcpDialOutcome`].
pub async fn dial_tcp_target_and_ack(
    tunnel_stream: &mut TunnelStream,
    target_addr: SocketAddr,
    dial_timeout: Duration,
    cancel: &CancellationToken,
) -> Result<TcpDialOutcome, TransportError> {
    if cancel.is_cancelled() {
        return Err(TransportError::Cancelled);
    }

    let dial_res = tokio::select! {
        biased;
        _ = cancel.cancelled() => return Err(TransportError::Cancelled),
        timed = tokio::time::timeout(dial_timeout, TcpStream::connect(target_addr)) => match timed {
            Ok(Ok(tcp)) => Ok(tcp),
            Ok(Err(err)) => Err(err),
            Err(_) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("TCP dial to {target_addr} timed out after {dial_timeout:?}"),
            )),
        },
    };

    match dial_res {
        Ok(tcp) => {
            let _ = tcp.set_nodelay(true);
            respond_tcp_open_ack(tunnel_stream, TcpOpenAck::Ok).await?;
            Ok(TcpDialOutcome::Connected(tcp))
        }
        Err(err) => {
            // Best-effort ack write so server immediately learns target is unreachable.
            let _ = respond_tcp_open_ack(tunnel_stream, TcpOpenAck::TargetUnreachable).await;
            let _ = tunnel_stream.shutdown().await;
            Ok(TcpDialOutcome::Unreachable(err))
        }
    }
}

/// Relays bytes bidirectionally between `inbound` and `outbound` using 32 KiB buffers.
///
/// - Direction convention: `inbound -> outbound` increments `bytes_in` (external -> internal),
///   and `outbound -> inbound` increments `bytes_out` (internal -> external).
/// - When `traffic` is provided, acquires an RAII [`crate::metrics::ActiveConnGuard`] for the
///   entire duration of the relay so `active_conns` is guaranteed to decrement on any exit path.
/// - When `rate_limiter` is provided, both directions share the same [`TokenBucket`].
/// - Triggering `cancel` tears down both halves promptly (well within the 1-second forced-close SLA).
pub async fn relay_tcp_stream<A, B>(
    inbound: A,
    outbound: B,
    cancel: CancellationToken,
    rate_limiter: Option<Arc<TokenBucket>>,
    traffic: Option<Arc<TrafficCounter>>,
) -> Result<RelayStats, TransportError>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let _conn_guard = traffic.as_ref().map(TrafficCounter::track_connection);

    if cancel.is_cancelled() {
        return Ok(RelayStats {
            bytes_in: 0,
            bytes_out: 0,
            cancelled: true,
        });
    }

    let (mut in_read, mut in_write) = tokio::io::split(inbound);
    let (mut out_read, mut out_write) = tokio::io::split(outbound);

    // Child token lets a hard I/O error on one half promptly tear down the opposite half,
    // while clean half-close EOF preserves TCP half-duplex semantics.
    let local_cancel = cancel.child_token();

    let in_to_out = copy_one_direction(
        &mut in_read,
        &mut out_write,
        &local_cancel,
        rate_limiter.as_deref(),
        traffic.as_deref(),
        true,
    );
    let out_to_in = copy_one_direction(
        &mut out_read,
        &mut in_write,
        &local_cancel,
        rate_limiter.as_deref(),
        traffic.as_deref(),
        false,
    );

    let (bytes_in, bytes_out) = tokio::join!(in_to_out, out_to_in);

    Ok(RelayStats {
        bytes_in,
        bytes_out,
        cancelled: cancel.is_cancelled(),
    })
}

async fn copy_one_direction<R, W>(
    reader: &mut R,
    writer: &mut W,
    local_cancel: &CancellationToken,
    rate_limiter: Option<&TokenBucket>,
    traffic: Option<&TrafficCounter>,
    is_inbound: bool,
) -> u64
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; TCP_RELAY_BUFFER_SIZE];
    let mut transferred = 0u64;

    loop {
        let chunk_cap = rate_limiter
            .map(|b| b.suggested_chunk_size(TCP_RELAY_BUFFER_SIZE))
            .unwrap_or(TCP_RELAY_BUFFER_SIZE);

        let read_res = tokio::select! {
            biased;
            _ = local_cancel.cancelled() => break,
            res = reader.read(&mut buf[..chunk_cap]) => res,
        };

        let n = match read_res {
            Ok(0) => {
                // Clean EOF: propagate half-close FIN so peer finishes draining reverse direction.
                let _ = writer.shutdown().await;
                break;
            }
            Ok(n) => n,
            Err(_) => {
                local_cancel.cancel();
                break;
            }
        };

        if let Some(bucket) = rate_limiter {
            if bucket.acquire(n, local_cancel).await.is_err() {
                break;
            }
        }

        let write_res = tokio::select! {
            biased;
            _ = local_cancel.cancelled() => break,
            res = writer.write_all(&buf[..n]) => res,
        };

        if write_res.is_err() {
            local_cancel.cancel();
            break;
        }

        transferred = transferred.saturating_add(n as u64);
        if let Some(counter) = traffic {
            if is_inbound {
                counter.add_bytes_in(n as u64);
            } else {
                counter.add_bytes_out(n as u64);
            }
        }
    }

    transferred
}
