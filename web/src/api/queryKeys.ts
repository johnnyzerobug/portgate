import type {
  AccessRulesQueryParams,
  ApprovalsQueryParams,
  AuditLogsQueryParams,
  IdentityQueryParams,
  PortLeasesQueryParams,
  SessionsQueryParams,
} from '@/types/api';

export const queryKeys = {
  authStatus: ['auth', 'status'] as const,
  overview: ['overview'] as const,
  identities: (params?: IdentityQueryParams) => ['identities', params ?? {}] as const,
  identitiesAll: ['identities'] as const,
  identityDetail: (id: string) => ['identities', 'detail', id] as const,
  approvals: (params?: ApprovalsQueryParams) => ['approvals', params ?? {}] as const,
  approvalsAll: ['approvals'] as const,
  sessions: (params?: SessionsQueryParams) => ['sessions', params ?? {}] as const,
  sessionsAll: ['sessions'] as const,
  sessionDetail: (id: string) => ['sessions', 'detail', id] as const,
  portPoolConfig: ['port-pool', 'config'] as const,
  portPoolLeases: (params?: PortLeasesQueryParams) => ['port-pool', 'leases', params ?? {}] as const,
  accessRules: (params?: AccessRulesQueryParams) => ['access-rules', params ?? {}] as const,
  accessRulesAll: ['access-rules'] as const,
  auditLogs: (params?: AuditLogsQueryParams) => ['audit-logs', params ?? {}] as const,
  systemSettings: ['system', 'settings'] as const,
  systemArtifacts: ['system', 'artifacts'] as const,
};
