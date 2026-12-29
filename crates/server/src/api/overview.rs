//! Dashboard overview snapshot (`GET /api/v1/overview`) and SSE real-time event stream
//! (`GET /api/v1/events/stream`, Spec §3.3 & §3.9).

use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::State;
use axum::http::header::{HeaderName, HeaderValue, CACHE_CONTROL};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use futures_util::stream;
use tokio::sync::broadcast::error::RecvError;
use tokio::sync::mpsc;

use crate::api::middleware::AdminAuth;
use crate::api::response::{ApiErr, ApiOk, ApiResult, TraceId};
use crate::db::{now_unix_ms, repo, OverviewData};
use crate::gateway::ServerState;

/// SSE idle keep-alive comment interval (`: keep-alive\n\n` every 15s, Spec §3.9).
const SSE_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(15);

/// `GET /api/v1/overview` (requires auth).
pub async fn get_overview(
    State(state): State<Arc<ServerState>>,
    _auth: AdminAuth,
    TraceId(trace_id): TraceId,
) -> ApiResult<OverviewData> {
    let now_ms = now_unix_ms();
    let overview = state
        .orchestrator
        .build_overview(now_ms)
        .map_err(|err| ApiErr::from_domain(err, trace_id.clone()))?;
    Ok(ApiOk::new(overview, trace_id))
}

/// `GET /api/v1/events/stream` (requires auth; streams all 6 canonical SSE events).
pub async fn events_stream(
    State(state): State<Arc<ServerState>>,
    _auth: AdminAuth,
    TraceId(trace_id): TraceId,
) -> Result<Response, ApiErr> {
    // Subscribe BEFORE querying initial pending count so no event is lost in the window.
    let mut rx = state.events.subscribe();
    let pending_approval_count = state
        .db
        .with_conn(repo::count_pending_approvals)
        .map_err(|err| ApiErr::from_domain(err, trace_id.clone()))?;

    let initial = state
        .events
        .make_connected_event(now_unix_ms().max(0) as u64, pending_approval_count);

    let (tx, stream_rx) = mpsc::channel::<Result<Event, Infallible>>(128);
    let shutdown_cancel = state.shutdown_cancel.clone();

    tokio::spawn(async move {
        let init_ev = Event::default()
            .id(initial.id.to_string())
            .event(initial.event_name())
            .data(initial.data_json());
        if tx.send(Ok(init_ev)).await.is_err() {
            return;
        }

        loop {
            tokio::select! {
                biased;
                _ = shutdown_cancel.cancelled() => break,
                _ = tx.closed() => break,
                recv = rx.recv() => match recv {
                    Ok(evt) => {
                        let sse_ev = Event::default()
                            .id(evt.id.to_string())
                            .event(evt.event_name())
                            .data(evt.data_json());
                        if tx.send(Ok(sse_ev)).await.is_err() {
                            break;
                        }
                    }
                    Err(RecvError::Lagged(skipped)) => {
                        tracing::debug!(skipped, "SSE subscriber lagged behind broadcast bus; continuing");
                    }
                    Err(RecvError::Closed) => break,
                }
            }
        }
    });

    let event_stream = stream::unfold(stream_rx, |mut rx| async move {
        rx.recv().await.map(|item| (item, rx))
    });

    let sse = Sse::new(event_stream).keep_alive(
        KeepAlive::new()
            .interval(SSE_KEEP_ALIVE_INTERVAL)
            .text("keep-alive"),
    );

    let mut resp = sse.into_response();
    resp.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    resp.headers_mut().insert(
        HeaderName::from_static("x-accel-buffering"),
        HeaderValue::from_static("no"),
    );
    Ok(resp)
}
