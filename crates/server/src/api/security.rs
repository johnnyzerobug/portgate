//! Port pool & 3-tier source IP CIDR whitelist REST endpoints
//! (`/api/v1/port-pool/*` & `/api/v1/access-rules/*`, Spec §3.7).

use std::sync::Arc;

use axum::extract::{Path, State};
use portgate_protocol::{LeaseStatus, MappingProtocol, Paginated, PaginationQuery, ScopeType};
use serde::Deserialize;

use crate::api::middleware::AdminAuth;
use crate::api::response::{ApiErr, ApiOk, ApiResult, TraceId, ValidatedJson, ValidatedQuery};
use crate::db::{
    now_unix_ms, AccessRuleRecord, PortLeaseFilter, PortLeaseListItem, PortPoolConfig,
    PortPoolConfigView,
};
use crate::domain::CreateAccessRuleInput;
use crate::gateway::ServerState;

#[derive(Debug, Default, Deserialize)]
pub struct ListPortLeasesQuery {
    pub page: Option<u32>,
    pub page_size: Option<u32>,
    pub status: Option<LeaseStatus>,
    pub protocol: Option<MappingProtocol>,
    pub identity_id: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub struct ListAccessRulesQuery {
    pub scope_type: Option<ScopeType>,
    pub scope_id: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct CreateAccessRuleBody {
    pub scope_type: ScopeType,
    #[serde(default)]
    pub scope_id: String,
    pub cidr: String,
    #[serde(default)]
    pub remark: String,
}

/// `GET /api/v1/port-pool/config`
pub async fn get_port_pool_config(
    State(state): State<Arc<ServerState>>,
    _auth: AdminAuth,
    TraceId(trace_id): TraceId,
) -> ApiResult<PortPoolConfigView> {
    let view = state
        .port_pool
        .get_config_view(now_unix_ms())
        .map_err(|err| ApiErr::from_domain(err, trace_id.clone()))?;
    Ok(ApiOk::new(view, trace_id))
}

/// `PUT /api/v1/port-pool/config`
pub async fn update_port_pool_config(
    State(state): State<Arc<ServerState>>,
    _auth: AdminAuth,
    TraceId(trace_id): TraceId,
    ValidatedJson(body): ValidatedJson<PortPoolConfig>,
) -> ApiResult<PortPoolConfigView> {
    let view = state
        .port_pool
        .update_config(body, now_unix_ms())
        .map_err(|err| ApiErr::from_domain(err, trace_id.clone()))?;
    Ok(ApiOk::new(view, trace_id))
}

/// `GET /api/v1/port-pool/leases`
pub async fn list_port_pool_leases(
    State(state): State<Arc<ServerState>>,
    _auth: AdminAuth,
    TraceId(trace_id): TraceId,
    ValidatedQuery(query): ValidatedQuery<ListPortLeasesQuery>,
) -> ApiResult<Paginated<PortLeaseListItem>> {
    let filter = PortLeaseFilter {
        status: query.status,
        protocol: query.protocol,
        identity_id: query.identity_id,
    };
    let pagination = PaginationQuery {
        page: query.page,
        page_size: query.page_size,
        keyword: None,
    };

    let page = state
        .port_pool
        .list_leases(&filter, &pagination)
        .map_err(|err| ApiErr::from_domain(err, trace_id.clone()))?;
    Ok(ApiOk::new(page, trace_id))
}

/// `GET /api/v1/access-rules`
pub async fn list_access_rules(
    State(state): State<Arc<ServerState>>,
    _auth: AdminAuth,
    TraceId(trace_id): TraceId,
    ValidatedQuery(query): ValidatedQuery<ListAccessRulesQuery>,
) -> ApiResult<Vec<AccessRuleRecord>> {
    let scope_id = query
        .scope_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let rules = state
        .whitelist
        .list_rules(query.scope_type, scope_id)
        .map_err(|err| ApiErr::from_domain(err, trace_id.clone()))?;
    Ok(ApiOk::new(rules, trace_id))
}

/// `POST /api/v1/access-rules`
pub async fn create_access_rule(
    State(state): State<Arc<ServerState>>,
    _auth: AdminAuth,
    TraceId(trace_id): TraceId,
    ValidatedJson(body): ValidatedJson<CreateAccessRuleBody>,
) -> ApiResult<AccessRuleRecord> {
    let record = state
        .whitelist
        .add_rule(CreateAccessRuleInput {
            scope_type: body.scope_type,
            scope_id: body.scope_id,
            cidr: body.cidr,
            remark: body.remark,
        })
        .map_err(|err| ApiErr::from_domain(err, trace_id.clone()))?;
    Ok(ApiOk::new(record, trace_id))
}

/// `DELETE /api/v1/access-rules/{id}`
pub async fn delete_access_rule(
    State(state): State<Arc<ServerState>>,
    _auth: AdminAuth,
    TraceId(trace_id): TraceId,
    Path(rule_id): Path<String>,
) -> ApiResult<Option<()>> {
    state
        .whitelist
        .delete_rule(&rule_id)
        .map_err(|err| ApiErr::from_domain(err, trace_id.clone()))?;
    Ok(ApiOk::new(None, trace_id))
}
