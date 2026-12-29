import {
  apiRequest,
  downloadBinaryFile,
  setCsrfToken,
  triggerBrowserDownload,
  type PackageDownloadResult,
} from './client';
import type {
  AccessRuleItem,
  AccessRulesQueryParams,
  AdjustTtlRequest,
  AdjustTtlResponse,
  ApprovalRequestItem,
  ApprovalsQueryParams,
  ApproveApprovalRequest,
  AuditLogItem,
  AuditLogsQueryParams,
  AuthSessionResponse,
  AuthStatusResponse,
  ChangePasswordRequest,
  ClientArtifactItem,
  CreateAccessRuleRequest,
  DeleteIdentityResponse,
  DisconnectSessionRequest,
  DisconnectSessionResponse,
  GeoipUploadResponse,
  IdentityDetail,
  IdentityItem,
  IdentityMutationRequest,
  IdentityQueryParams,
  LinuxBootstrapRequest,
  LinuxBootstrapResponse,
  LoginRequest,
  OverviewResponse,
  Paginated,
  PortLeaseItem,
  PortLeasesQueryParams,
  PortPoolConfig,
  RejectApprovalRequest,
  RotateSecretResponse,
  SessionDetail,
  SessionItem,
  SessionsQueryParams,
  SetupRequest,
  SocketMappingItem,
  SystemSettings,
  ToggleIdentityRequest,
  ToggleIdentityResponse,
  ToggleMappingRequest,
  UpdatePortPoolConfigRequest,
  UpdateSystemSettingsRequest,
} from '@/types/api';
import type { Arch, Platform } from '@/types/protocol';

// ============================================================================
// Auth Domain (§3.2)
// ============================================================================

export async function fetchAuthStatus(): Promise<AuthStatusResponse> {
  const data = await apiRequest<AuthStatusResponse>('/auth/status', {
    skipAuthRedirect: true,
  });
  setCsrfToken(data.csrf_token);
  return data;
}

export async function setupAdmin(payload: SetupRequest): Promise<AuthSessionResponse> {
  const data = await apiRequest<AuthSessionResponse>('/auth/setup', {
    method: 'POST',
    body: payload,
    skipAuthRedirect: true,
  });
  if (data?.csrf_token) {
    setCsrfToken(data.csrf_token);
  }
  return data;
}

export async function loginAdmin(payload: LoginRequest): Promise<AuthSessionResponse> {
  const data = await apiRequest<AuthSessionResponse>('/auth/login', {
    method: 'POST',
    body: payload,
    skipAuthRedirect: true,
  });
  if (data?.csrf_token) {
    setCsrfToken(data.csrf_token);
  }
  return data;
}

export async function logoutAdmin(): Promise<void> {
  await apiRequest<null>('/auth/logout', { method: 'POST' });
  setCsrfToken(null);
}

export async function changeAdminPassword(payload: ChangePasswordRequest): Promise<void> {
  await apiRequest<null>('/auth/password', {
    method: 'PUT',
    body: payload,
  });
}

// ============================================================================
// Overview Domain (§3.3)
// ============================================================================

export async function fetchOverview(): Promise<OverviewResponse> {
  return apiRequest<OverviewResponse>('/overview');
}

// ============================================================================
// Identity & Client Delivery Domain (§3.4)
// ============================================================================

export async function fetchIdentities(
  params?: IdentityQueryParams,
): Promise<Paginated<IdentityItem>> {
  return apiRequest<Paginated<IdentityItem>>('/identities', { query: params });
}

export async function fetchIdentityDetail(id: string): Promise<IdentityDetail> {
  return apiRequest<IdentityDetail>(`/identities/${encodeURIComponent(id)}`);
}

export async function createIdentity(payload: IdentityMutationRequest): Promise<IdentityItem> {
  return apiRequest<IdentityItem>('/identities', {
    method: 'POST',
    body: payload,
  });
}

export async function updateIdentity(
  id: string,
  payload: IdentityMutationRequest,
): Promise<IdentityDetail> {
  return apiRequest<IdentityDetail>(`/identities/${encodeURIComponent(id)}`, {
    method: 'PUT',
    body: payload,
  });
}

export async function deleteIdentity(id: string): Promise<DeleteIdentityResponse> {
  return apiRequest<DeleteIdentityResponse>(`/identities/${encodeURIComponent(id)}`, {
    method: 'DELETE',
  });
}

export async function toggleIdentityStatus(
  id: string,
  payload: ToggleIdentityRequest,
): Promise<ToggleIdentityResponse> {
  return apiRequest<ToggleIdentityResponse>(`/identities/${encodeURIComponent(id)}/toggle`, {
    method: 'POST',
    body: payload,
  });
}

export async function rotateIdentitySecret(id: string): Promise<RotateSecretResponse> {
  return apiRequest<RotateSecretResponse>(
    `/identities/${encodeURIComponent(id)}/rotate-secret`,
    {
      method: 'POST',
    },
  );
}

export async function downloadIdentityPackage(
  id: string,
  platform: Platform,
  arch: Arch,
): Promise<PackageDownloadResult> {
  const result = await downloadBinaryFile(
    `/identities/${encodeURIComponent(id)}/package`,
    { platform, arch },
    `portgate-${platform}-${arch}.zip`,
  );
  triggerBrowserDownload(result.blob, result.filename);
  return result;
}

export async function createLinuxBootstrap(
  id: string,
  payload: LinuxBootstrapRequest,
): Promise<LinuxBootstrapResponse> {
  return apiRequest<LinuxBootstrapResponse>(
    `/identities/${encodeURIComponent(id)}/linux-bootstrap`,
    {
      method: 'POST',
      body: payload,
    },
  );
}

// ============================================================================
// Approvals Domain (§3.5)
// ============================================================================

export async function fetchApprovals(
  params?: ApprovalsQueryParams,
): Promise<Paginated<ApprovalRequestItem>> {
  return apiRequest<Paginated<ApprovalRequestItem>>('/approvals', { query: params });
}

export async function approveApprovalRequest(
  id: string,
  payload?: ApproveApprovalRequest,
): Promise<ApprovalRequestItem> {
  return apiRequest<ApprovalRequestItem>(`/approvals/${encodeURIComponent(id)}/approve`, {
    method: 'POST',
    body: payload ?? {},
  });
}

export async function rejectApprovalRequest(
  id: string,
  payload?: RejectApprovalRequest,
): Promise<ApprovalRequestItem> {
  return apiRequest<ApprovalRequestItem>(`/approvals/${encodeURIComponent(id)}/reject`, {
    method: 'POST',
    body: payload ?? {},
  });
}

// ============================================================================
// Sessions & Mappings Domain (§3.6)
// ============================================================================

export async function fetchSessions(
  params?: SessionsQueryParams,
): Promise<Paginated<SessionItem>> {
  return apiRequest<Paginated<SessionItem>>('/sessions', { query: params });
}

export async function fetchSessionDetail(id: string): Promise<SessionDetail> {
  return apiRequest<SessionDetail>(`/sessions/${encodeURIComponent(id)}`);
}

export async function disconnectSession(
  id: string,
  payload?: DisconnectSessionRequest,
): Promise<DisconnectSessionResponse> {
  return apiRequest<DisconnectSessionResponse>(
    `/sessions/${encodeURIComponent(id)}/disconnect`,
    {
      method: 'POST',
      body: payload ?? {},
    },
  );
}

export async function adjustSessionTtl(
  id: string,
  payload: AdjustTtlRequest,
): Promise<AdjustTtlResponse> {
  return apiRequest<AdjustTtlResponse>(`/sessions/${encodeURIComponent(id)}/adjust-ttl`, {
    method: 'POST',
    body: payload,
  });
}

export async function toggleMapping(
  id: string,
  payload: ToggleMappingRequest,
): Promise<SocketMappingItem> {
  return apiRequest<SocketMappingItem>(`/mappings/${encodeURIComponent(id)}/toggle`, {
    method: 'POST',
    body: payload,
  });
}

export async function deleteMapping(id: string): Promise<void> {
  await apiRequest<null>(`/mappings/${encodeURIComponent(id)}`, {
    method: 'DELETE',
  });
}

// ============================================================================
// Port Pool & Access Rules Domain (§3.7)
// ============================================================================

export async function fetchPortPoolConfig(): Promise<PortPoolConfig> {
  return apiRequest<PortPoolConfig>('/port-pool/config');
}

export async function updatePortPoolConfig(
  payload: UpdatePortPoolConfigRequest,
): Promise<PortPoolConfig> {
  return apiRequest<PortPoolConfig>('/port-pool/config', {
    method: 'PUT',
    body: payload,
  });
}

export async function fetchPortPoolLeases(
  params?: PortLeasesQueryParams,
): Promise<Paginated<PortLeaseItem>> {
  return apiRequest<Paginated<PortLeaseItem>>('/port-pool/leases', { query: params });
}

export async function fetchAccessRules(
  params?: AccessRulesQueryParams,
): Promise<AccessRuleItem[]> {
  return apiRequest<AccessRuleItem[]>('/access-rules', { query: params });
}

export async function createAccessRule(
  payload: CreateAccessRuleRequest,
): Promise<AccessRuleItem> {
  return apiRequest<AccessRuleItem>('/access-rules', {
    method: 'POST',
    body: payload,
  });
}

export async function deleteAccessRule(id: string): Promise<void> {
  await apiRequest<null>(`/access-rules/${encodeURIComponent(id)}`, {
    method: 'DELETE',
  });
}

// ============================================================================
// Audit Logs, System Settings & Artifacts Domain (§3.8)
// ============================================================================

export async function fetchAuditLogs(
  params?: AuditLogsQueryParams,
): Promise<Paginated<AuditLogItem>> {
  return apiRequest<Paginated<AuditLogItem>>('/audit-logs', { query: params });
}

export async function fetchSystemSettings(): Promise<SystemSettings> {
  return apiRequest<SystemSettings>('/system/settings');
}

export async function updateSystemSettings(
  payload: UpdateSystemSettingsRequest,
): Promise<SystemSettings> {
  return apiRequest<SystemSettings>('/system/settings', {
    method: 'PUT',
    body: payload,
  });
}

export async function uploadGeoipDatabase(file: File): Promise<GeoipUploadResponse> {
  const form = new FormData();
  form.append('file', file);
  return apiRequest<GeoipUploadResponse>('/system/geoip/upload', {
    method: 'POST',
    body: form,
  });
}

export async function fetchSystemArtifacts(): Promise<ClientArtifactItem[]> {
  return apiRequest<ClientArtifactItem[]>('/system/artifacts');
}

export async function uploadClientArtifact(input: {
  platform: Platform;
  arch: Arch;
  version: string;
  file: File;
}): Promise<ClientArtifactItem> {
  const form = new FormData();
  form.append('platform', input.platform);
  form.append('arch', input.arch);
  form.append('version', input.version);
  form.append('file', input.file);
  return apiRequest<ClientArtifactItem>('/system/artifacts', {
    method: 'POST',
    body: form,
  });
}
