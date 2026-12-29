//! Optional UDP QUIC ingress (`ALPN = portgate-tunnel/1`, 0-RTT disabled, Datagrams enabled)
//! routing accepted [`portgate_transport::TunnelSession`]s into the exact same control-plane
//! handler as TLS 1.3 + Yamux.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use portgate_transport::QuicServerEndpoint;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tracing::{debug, trace};

use crate::domain::TunnelOrchestrator;
use crate::gateway::listener::DataPlaneHub;
use crate::gateway::tunnel::handle_tunnel_session;

/// Context shared by the UDP QUIC ingress accept loop.
#[derive(Clone)]
pub struct QuicIngressContext {
    pub quic_enabled: Arc<AtomicBool>,
    pub orchestrator: TunnelOrchestrator,
    pub data_plane: Arc<DataPlaneHub>,
    pub idle_timeout: Duration,
    pub tunnel_tasks: TaskTracker,
}

/// Runs the QUIC accept loop until `accept_cancel` triggers or the endpoint closes.
pub async fn run_quic_ingress(
    endpoint: QuicServerEndpoint,
    ctx: QuicIngressContext,
    accept_cancel: CancellationToken,
    shutdown_cancel: CancellationToken,
) {
    loop {
        let accepted = tokio::select! {
            biased;
            _ = accept_cancel.cancelled() => break,
            res = endpoint.accept_session() => res,
        };

        match accepted {
            Ok(Some(session)) => {
                if !ctx.quic_enabled.load(Ordering::Acquire) {
                    trace!(
                        peer = ?session.remote_addr(),
                        "QUIC disabled in system settings; rejecting QUIC connection so client falls back to TLS"
                    );
                    let _ = session.close().await;
                    continue;
                }

                let orch = ctx.orchestrator.clone();
                let hub = Arc::clone(&ctx.data_plane);
                let idle = ctx.idle_timeout;
                let conn_shutdown = shutdown_cancel.clone();
                ctx.tunnel_tasks.spawn(async move {
                    handle_tunnel_session(session, orch, hub, idle, conn_shutdown).await;
                });
            }
            Ok(None) => break,
            Err(err) => {
                debug!(error = %err, "QUIC accept_session failed");
            }
        }
    }

    endpoint.close();
}
