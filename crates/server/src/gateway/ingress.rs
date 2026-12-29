//! Unified TCP TLS 1.3 ALPN ingress demultiplexer (`portgate-tunnel/1` vs `h2`/`http/1.1`)
//! and optional plain-HTTP dev/test listener bridging into Axum with peer socket metadata.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::Router;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::Request;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use portgate_transport::{accept_tls_alpn, AlpnProtocol, TunnelRole, TunnelSession, YamuxOptions};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tower::ServiceExt;
use tracing::{debug, trace, warn};

use crate::api::{IsTls, PeerAddr};
use crate::domain::TunnelOrchestrator;
use crate::gateway::listener::DataPlaneHub;
use crate::gateway::tunnel::handle_tunnel_session;

/// Maximum grace period for in-flight HTTP requests to drain on server shutdown.
const HTTP_CONN_SHUTDOWN_GRACE: Duration = Duration::from_secs(2);

/// Context shared by the unified TLS ALPN ingress loop.
#[derive(Clone)]
pub struct TlsIngressContext {
    pub tls_acceptor: TlsAcceptor,
    pub router: Router,
    pub orchestrator: TunnelOrchestrator,
    pub data_plane: Arc<DataPlaneHub>,
    pub idle_timeout: Duration,
    pub tunnel_tasks: TaskTracker,
    pub http_tasks: TaskTracker,
}

/// Runs the unified TCP TLS 1.3 ALPN accept loop:
/// - `AlpnProtocol::Tunnel` (`portgate-tunnel/1`) -> Yamux [`TunnelSession`] -> [`handle_tunnel_session`]
/// - `AlpnProtocol::Http2` / `AlpnProtocol::Http1` / no-ALPN fallback -> Hyper auto HTTP/1.1+HTTP/2 -> Axum [`Router`]
pub async fn run_tls_alpn_ingress(
    listener: TcpListener,
    ctx: TlsIngressContext,
    accept_cancel: CancellationToken,
    shutdown_cancel: CancellationToken,
) {
    loop {
        let (tcp_stream, peer_addr) = tokio::select! {
            biased;
            _ = accept_cancel.cancelled() => break,
            res = listener.accept() => match res {
                Ok(pair) => pair,
                Err(err) => {
                    warn!(error = %err, "TLS ingress TCP accept error");
                    tokio::time::sleep(Duration::from_millis(25)).await;
                    continue;
                }
            }
        };

        let _ = tcp_stream.set_nodelay(true);
        let ctx = ctx.clone();
        let conn_shutdown = shutdown_cancel.clone();

        tokio::spawn(async move {
            let handshake = tokio::time::timeout(
                Duration::from_secs(15),
                accept_tls_alpn(&ctx.tls_acceptor, tcp_stream),
            )
            .await;

            let (tls_stream, alpn) = match handshake {
                Ok(Ok(pair)) => pair,
                Ok(Err(err)) => {
                    debug!(peer = %peer_addr, error = %err, "TLS handshake failed");
                    return;
                }
                Err(_) => {
                    debug!(peer = %peer_addr, "TLS handshake timed out");
                    return;
                }
            };

            match alpn {
                AlpnProtocol::Tunnel => {
                    trace!(peer = %peer_addr, "ALPN routed to portgate-tunnel/1 (Yamux)");
                    let tunnel = TunnelSession::from_yamux(
                        tls_stream,
                        TunnelRole::Server,
                        Some(peer_addr),
                        YamuxOptions::default(),
                    );
                    let orch = ctx.orchestrator.clone();
                    let hub = Arc::clone(&ctx.data_plane);
                    let idle = ctx.idle_timeout;
                    ctx.tunnel_tasks.spawn(async move {
                        handle_tunnel_session(tunnel, orch, hub, idle, conn_shutdown).await;
                    });
                }
                AlpnProtocol::Http2 | AlpnProtocol::Http1 | AlpnProtocol::Unknown(_) => {
                    trace!(peer = %peer_addr, alpn = ?alpn, "ALPN routed to HTTPS management/web router");
                    let router = ctx.router.clone();
                    ctx.http_tasks.spawn(async move {
                        serve_http_connection(tls_stream, peer_addr, true, router, conn_shutdown)
                            .await;
                    });
                }
            }
        });
    }
}

/// Optional plain-HTTP listener (disabled by default in production; available for explicit dev/test setups).
pub async fn run_plain_http_ingress(
    listener: TcpListener,
    router: Router,
    http_tasks: TaskTracker,
    accept_cancel: CancellationToken,
    shutdown_cancel: CancellationToken,
) {
    loop {
        let (tcp_stream, peer_addr) = tokio::select! {
            biased;
            _ = accept_cancel.cancelled() => break,
            res = listener.accept() => match res {
                Ok(pair) => pair,
                Err(err) => {
                    warn!(error = %err, "plain HTTP accept error");
                    tokio::time::sleep(Duration::from_millis(25)).await;
                    continue;
                }
            }
        };

        let _ = tcp_stream.set_nodelay(true);
        let router = router.clone();
        let conn_shutdown = shutdown_cancel.clone();
        http_tasks.spawn(async move {
            serve_http_connection(tcp_stream, peer_addr, false, router, conn_shutdown).await;
        });
    }
}

async fn serve_http_connection<S>(
    stream: S,
    peer_addr: SocketAddr,
    is_tls: bool,
    router: Router,
    shutdown_cancel: CancellationToken,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let io = TokioIo::new(stream);
    let service = service_fn(move |mut req: Request<Incoming>| {
        let router = router.clone();
        req.extensions_mut().insert(PeerAddr(peer_addr));
        req.extensions_mut().insert(IsTls(is_tls));
        async move {
            let req = req.map(Body::new);
            router.oneshot(req).await
        }
    });

    let builder = auto::Builder::new(TokioExecutor::new());
    let conn = builder.serve_connection(io, service);
    tokio::pin!(conn);

    tokio::select! {
        res = conn.as_mut() => {
            if let Err(err) = res {
                trace!(peer = %peer_addr, error = %err, "HTTP connection closed");
            }
        }
        _ = shutdown_cancel.cancelled() => {
            conn.as_mut().graceful_shutdown();
            let _ = tokio::time::timeout(HTTP_CONN_SHUTDOWN_GRACE, conn.as_mut()).await;
        }
    }
}
