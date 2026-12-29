//! Unified tunnel control-plane session handler shared identically by
//! TCP TLS 1.3 + Yamux (`ALPN = portgate-tunnel/1`) and UDP QUIC transports.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

use portgate_protocol::{
    ControlFrame, ControlMessage, ErrorCode, HelloResp, Pong, ProtocolCodecError, ProtocolError,
    RenewSessionResp, RenewSessionResult, SyncMappingsResp, SyncMappingsResult,
};
use portgate_transport::{
    ControlChannel, TransportError, TunnelSession, DEFAULT_CONTROL_DRAIN_TIMEOUT,
};
use tokio::sync::mpsc;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::db::now_unix_ms;
use crate::domain::{normalize_ip, TunnelOrchestrator};
use crate::gateway::listener::DataPlaneHub;

/// Maximum time allowed for a newly connected client to open Stream #0 and send `HelloReq`.
const HELLO_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

/// Default idle timeout on Stream #0 control frames before marking a session `reconnecting` (LLD §3.2).
pub const DEFAULT_CONTROL_IDLE_TIMEOUT: Duration = Duration::from_secs(35);

/// Depth of the server -> tunnel control-loop push channel (`StateSnapshotPush` / `SessionTerminatePush`).
const CONTROL_PUSH_QUEUE_CAP: usize = 128;

/// Drives the complete control-plane lifecycle of a single accepted [`TunnelSession`].
pub async fn handle_tunnel_session(
    tunnel: TunnelSession,
    orchestrator: TunnelOrchestrator,
    data_plane: Arc<DataPlaneHub>,
    idle_timeout: Duration,
    shutdown_cancel: CancellationToken,
) {
    let remote_ip = tunnel
        .remote_addr()
        .map(|addr| normalize_ip(addr.ip()))
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));

    // Step 1: Accept Stream #0 control channel within handshake deadline.
    let control_res = tokio::select! {
        biased;
        _ = shutdown_cancel.cancelled() => {
            let _ = tunnel.close().await;
            return;
        }
        res = tokio::time::timeout(HELLO_HANDSHAKE_TIMEOUT, tunnel.accept_control_channel()) => res,
    };

    let control = match control_res {
        Ok(Ok(ch)) => ch,
        Ok(Err(err)) => {
            debug!(remote_ip = %remote_ip, error = %err, "failed to accept tunnel control channel");
            let _ = tunnel.close().await;
            return;
        }
        Err(_) => {
            debug!(remote_ip = %remote_ip, "timed out waiting for tunnel Stream #0 control channel");
            let _ = tunnel.close().await;
            return;
        }
    };

    let (control_tx, mut control_rx) = control.split();

    // Step 2: Receive initial `0x01 HelloReq`.
    let first_frame = tokio::select! {
        biased;
        _ = shutdown_cancel.cancelled() => {
            let _ = tunnel.close().await;
            return;
        }
        res = tokio::time::timeout(HELLO_HANDSHAKE_TIMEOUT, control_rx.recv_frame()) => res,
    };

    let (hello_req_id, hello_req) = match first_frame {
        Ok(Ok(Some(ControlFrame {
            request_id,
            message: ControlMessage::HelloReq(req),
        }))) => (request_id, req),
        Ok(Ok(Some(other))) => {
            let _ = control_tx
                .send_priority_frame(ControlFrame::new(
                    other.request_id,
                    ControlMessage::ProtocolError(ProtocolError {
                        error_code: ErrorCode::ValidationFailed,
                        message: "首个控制消息必须为 HelloReq (0x01)".to_owned(),
                    }),
                ))
                .await;
            let _ = tunnel
                .close_after_control_drain(&control_tx, DEFAULT_CONTROL_DRAIN_TIMEOUT)
                .await;
            return;
        }
        Ok(Ok(None)) => {
            let _ = tunnel.close().await;
            return;
        }
        Ok(Err(TransportError::Protocol(ProtocolCodecError::UnsupportedVersion(_)))) => {
            let _ = control_tx
                .send_priority_frame(ControlFrame::new(
                    0,
                    ControlMessage::ProtocolError(ProtocolError {
                        error_code: ErrorCode::ProtocolVersionUnsupported,
                        message: ErrorCode::ProtocolVersionUnsupported
                            .default_message()
                            .to_owned(),
                    }),
                ))
                .await;
            let _ = tunnel
                .close_after_control_drain(&control_tx, DEFAULT_CONTROL_DRAIN_TIMEOUT)
                .await;
            return;
        }
        Ok(Err(err)) => {
            debug!(remote_ip = %remote_ip, error = %err, "invalid initial control frame");
            let _ = tunnel.close().await;
            return;
        }
        Err(_) => {
            debug!(remote_ip = %remote_ip, "timed out waiting for HelloReq");
            let _ = tunnel.close().await;
            return;
        }
    };

    // Step 3: Authenticate & register/resume session through TunnelOrchestrator.
    let (push_tx, mut push_rx) = mpsc::channel::<ControlMessage>(CONTROL_PUSH_QUEUE_CAP);
    let now_ms = now_unix_ms();
    let orch_clone = orchestrator.clone();
    let hello_outcome = tokio::task::spawn_blocking(move || {
        orch_clone.handle_hello(hello_req, remote_ip, now_ms, push_tx)
    })
    .await;

    let hello_resp = match hello_outcome {
        Ok(Ok(resp)) => resp,
        Ok(Err(err)) => HelloResp {
            accepted: false,
            error_code: Some(err.code),
            error_msg: Some(err.message),
            session_id: None,
            resumed: false,
            approval_mode: None,
            quota: None,
            server_now_ms: now_ms.max(0) as u64,
            snapshot: None,
        },
        Err(join_err) => {
            warn!(error = %join_err, "handle_hello blocking task panicked");
            HelloResp {
                accepted: false,
                error_code: Some(ErrorCode::InternalError),
                error_msg: Some(ErrorCode::InternalError.default_message().to_owned()),
                session_id: None,
                resumed: false,
                approval_mode: None,
                quota: None,
                server_now_ms: now_ms.max(0) as u64,
                snapshot: None,
            }
        }
    };

    if !hello_resp.accepted {
        let _ = control_tx
            .send_priority_frame(ControlFrame::new(
                hello_req_id,
                ControlMessage::HelloResp(hello_resp),
            ))
            .await;
        let _ = tunnel
            .close_after_control_drain(&control_tx, DEFAULT_CONTROL_DRAIN_TIMEOUT)
            .await;
        return;
    }

    let Some(session_id) = hello_resp.session_id.clone() else {
        let _ = tunnel.close().await;
        return;
    };

    // Attach transport BEFORE sending HelloResp so any sticky listeners spawned during
    // handle_hello (resumed session) immediately wake up with the live TunnelSession.
    let live = data_plane.attach_session(&session_id, tunnel.clone());
    let resumed = hello_resp.resumed;

    if let Err(err) = control_tx
        .send_frame(ControlFrame::new(
            hello_req_id,
            ControlMessage::HelloResp(hello_resp),
        ))
        .await
    {
        debug!(session_id = %session_id, error = %err, "failed to send HelloResp");
        cleanup_unexpected_disconnect(&orchestrator, &data_plane, &session_id, &live).await;
        let _ = tunnel.close().await;
        return;
    }

    info!(
        session_id = %session_id,
        remote_ip = %remote_ip,
        transport = %tunnel.transport_kind(),
        resumed,
        "tunnel session authenticated"
    );

    // Step 4: Main bidirectional control loop with 35s idle timeout.
    let mut gracefully_closed = false;
    let mut terminated_by_server = false;
    let mut drain_control_before_close = false;
    let idle_sleep = tokio::time::sleep(idle_timeout);
    tokio::pin!(idle_sleep);

    loop {
        tokio::select! {
            biased;

            // Server-initiated authoritative pushes (`StateSnapshotPush` / `SessionTerminatePush`).
            push = push_rx.recv() => {
                match push {
                    Some(ControlMessage::SessionTerminatePush(term)) => {
                        let _ = control_tx
                            .send_priority_frame(ControlFrame::new(
                                0,
                                ControlMessage::SessionTerminatePush(term),
                            ))
                            .await;
                        terminated_by_server = true;
                        drain_control_before_close = true;
                        break;
                    }
                    Some(msg) => {
                        if let Err(err) = control_tx.send_frame(ControlFrame::new(0, msg)).await {
                            debug!(session_id = %session_id, error = %err, "failed to push server control message");
                            break;
                        }
                    }
                    None => {
                        // Control sender was dropped by RuntimeRegistry (either terminated, e.g. right
                        // after pushing StateSnapshotPush(Rejected), or superseded by reconnect).
                        terminated_by_server = true;
                        drain_control_before_close = true;
                        break;
                    }
                }
            }

            // Client-initiated control frames.
            frame_res = control_rx.recv_frame() => {
                idle_sleep.as_mut().reset(Instant::now() + idle_timeout);
                match frame_res {
                    Ok(Some(frame)) => {
                        let continue_loop = dispatch_client_frame(
                            &session_id,
                            frame,
                            &control_tx,
                            &orchestrator,
                            &mut gracefully_closed,
                        ).await;
                        if !continue_loop {
                            if gracefully_closed {
                                drain_control_before_close = true;
                            }
                            break;
                        }
                    }
                    Ok(None) => {
                        debug!(session_id = %session_id, "tunnel control stream closed by peer (EOF)");
                        break;
                    }
                    Err(TransportError::Protocol(ProtocolCodecError::UnsupportedVersion(_))) => {
                        let _ = control_tx
                            .send_priority_frame(ControlFrame::new(
                                0,
                                ControlMessage::ProtocolError(ProtocolError {
                                    error_code: ErrorCode::ProtocolVersionUnsupported,
                                    message: ErrorCode::ProtocolVersionUnsupported
                                        .default_message()
                                        .to_owned(),
                                }),
                            ))
                            .await;
                        drain_control_before_close = true;
                        break;
                    }
                    Err(err) => {
                        debug!(session_id = %session_id, error = %err, "tunnel control stream read error");
                        break;
                    }
                }
            }

            // 35-second control-channel idle timeout -> mark session reconnecting.
            () = &mut idle_sleep => {
                warn!(
                    session_id = %session_id,
                    idle_sec = idle_timeout.as_secs(),
                    "tunnel control channel idle timeout exceeded; detaching transport"
                );
                break;
            }
        }
    }

    // Step 5: Post-loop cleanup (skip disconnect transition if gracefully closed, server-terminated,
    // or already superseded by a newer reconnecting transport).
    if gracefully_closed || terminated_by_server {
        data_plane.detach_session(&session_id, &live);
    } else {
        cleanup_unexpected_disconnect(&orchestrator, &data_plane, &session_id, &live).await;
    }

    if drain_control_before_close {
        let _ = tunnel
            .close_after_control_drain(&control_tx, DEFAULT_CONTROL_DRAIN_TIMEOUT)
            .await;
    } else {
        let _ = tunnel.close().await;
    }
    debug!(
        session_id = %session_id,
        gracefully_closed,
        terminated_by_server,
        "tunnel session handler exited"
    );
}

async fn dispatch_client_frame(
    session_id: &str,
    frame: ControlFrame,
    control_tx: &portgate_transport::ControlSender,
    orchestrator: &TunnelOrchestrator,
    gracefully_closed: &mut bool,
) -> bool {
    let req_id = frame.request_id;
    let now_ms = now_unix_ms();

    match frame.message {
        ControlMessage::Ping(ping) => {
            let pong = Pong {
                echo_client_ts_ms: ping.client_ts_ms,
                server_now_ms: now_ms.max(0) as u64,
            };
            if control_tx
                .send_priority_frame(ControlFrame::new(req_id, ControlMessage::Pong(pong)))
                .await
                .is_err()
            {
                return false;
            }
            let est_rtt = if now_ms >= ping.client_ts_ms as i64 {
                ((now_ms - ping.client_ts_ms as i64) as u64).min(5_000)
            } else {
                0
            };
            let orch = orchestrator.clone();
            let sid = session_id.to_owned();
            let _ = tokio::task::spawn_blocking(move || orch.handle_heartbeat(&sid, est_rtt, now_ms))
                .await;
            true
        }

        ControlMessage::SyncMappingsReq(req) => {
            let orch = orchestrator.clone();
            let sid = session_id.to_owned();
            let resp = match tokio::task::spawn_blocking(move || {
                match orch.handle_sync_mappings(&sid, req, now_ms) {
                    Ok(resp) => resp,
                    Err(err) => SyncMappingsResp {
                        result: SyncMappingsResult::Rejected,
                        approval_id: None,
                        error_code: Some(err.code),
                        error_msg: Some(err.message),
                        snapshot: orch.build_state_snapshot(&sid, now_ms).ok(),
                    },
                }
            })
            .await
            {
                Ok(resp) => resp,
                Err(_) => SyncMappingsResp {
                    result: SyncMappingsResult::Rejected,
                    approval_id: None,
                    error_code: Some(ErrorCode::InternalError),
                    error_msg: Some(ErrorCode::InternalError.default_message().to_owned()),
                    snapshot: None,
                },
            };

            control_tx
                .send_frame(ControlFrame::new(
                    req_id,
                    ControlMessage::SyncMappingsResp(resp),
                ))
                .await
                .is_ok()
        }

        ControlMessage::RenewSessionReq(req) => {
            let orch = orchestrator.clone();
            let sid = session_id.to_owned();
            let resp = match tokio::task::spawn_blocking(move || {
                match orch.handle_renew_session(&sid, req, now_ms) {
                    Ok(resp) => resp,
                    Err(err) => RenewSessionResp {
                        result: RenewSessionResult::Rejected,
                        approval_id: None,
                        new_expires_at_ms: None,
                        error_code: Some(err.code),
                        error_msg: Some(err.message),
                        snapshot: orch.build_state_snapshot(&sid, now_ms).ok(),
                    },
                }
            })
            .await
            {
                Ok(resp) => resp,
                Err(_) => RenewSessionResp {
                    result: RenewSessionResult::Rejected,
                    approval_id: None,
                    new_expires_at_ms: None,
                    error_code: Some(ErrorCode::InternalError),
                    error_msg: Some(ErrorCode::InternalError.default_message().to_owned()),
                    snapshot: None,
                },
            };

            control_tx
                .send_frame(ControlFrame::new(
                    req_id,
                    ControlMessage::RenewSessionResp(resp),
                ))
                .await
                .is_ok()
        }

        ControlMessage::TargetHealthReport(report) => {
            let orch = orchestrator.clone();
            let sid = session_id.to_owned();
            if let Ok(Err(err)) = tokio::task::spawn_blocking(move || {
                orch.handle_target_health_report(&sid, report, now_ms)
            })
            .await
            {
                debug!(
                    session_id = %session_id,
                    error = %err,
                    "ignored target health report error"
                );
            }
            true
        }

        ControlMessage::GracefulCloseReq(req) => {
            let orch = orchestrator.clone();
            let sid = session_id.to_owned();
            let res = tokio::task::spawn_blocking(move || {
                orch.handle_graceful_close(&sid, req, now_ms)
            })
            .await;

            match res {
                Ok(Ok(ack)) => {
                    let _ = control_tx
                        .send_priority_frame(ControlFrame::new(
                            req_id,
                            ControlMessage::GracefulCloseAck(ack),
                        ))
                        .await;
                }
                Ok(Err(err)) => {
                    let _ = control_tx
                        .send_priority_frame(ControlFrame::new(
                            req_id,
                            ControlMessage::ProtocolError(ProtocolError {
                                error_code: err.code,
                                message: err.message,
                            }),
                        ))
                        .await;
                }
                Err(_) => {}
            }
            *gracefully_closed = true;
            false
        }

        ControlMessage::ProtocolError(err) => {
            warn!(
                session_id = %session_id,
                code = %err.error_code,
                message = %err.message,
                "received ProtocolError from client"
            );
            false
        }

        other => {
            let _ = control_tx
                .send_priority_frame(ControlFrame::new(
                    req_id,
                    ControlMessage::ProtocolError(ProtocolError {
                        error_code: ErrorCode::ValidationFailed,
                        message: format!(
                            "当前会话状态下不支持客户端发送消息类型 {:?}",
                            other.message_type()
                        ),
                    }),
                ))
                .await;
            true
        }
    }
}

async fn cleanup_unexpected_disconnect(
    orchestrator: &TunnelOrchestrator,
    data_plane: &Arc<DataPlaneHub>,
    session_id: &str,
    live: &Arc<crate::gateway::listener::LiveTunnelSession>,
) {
    // Only mark session `reconnecting` if this transport is still the current live transport
    // (avoid clobbering a session that already seamlessly resumed on a newer connection).
    if !data_plane.is_current_session(session_id, live) {
        live.stop_udp_router();
        return;
    }

    data_plane.detach_session(session_id, live);
    let orch = orchestrator.clone();
    let sid = session_id.to_owned();
    let now_ms = now_unix_ms();
    if let Ok(Err(err)) = tokio::task::spawn_blocking(move || {
        orch.handle_transport_disconnected(&sid, None, now_ms)
    })
    .await
    {
        debug!(session_id = %session_id, error = %err, "failed to mark session reconnecting");
    }
}

/// Ensures `ControlChannel` is referenced cleanly without dead-code warnings.
#[allow(dead_code)]
fn _assert_control_channel(_: &ControlChannel) {}
