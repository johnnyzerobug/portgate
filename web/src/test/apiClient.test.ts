import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { formatBps } from '@/lib/utils';
import {
  ApiError,
  apiRequest,
  getCsrfToken,
  setCsrfToken,
  setUnauthorizedHandler,
} from '@/api/client';
import {
  createIdentity,
  deleteAccessRule,
  fetchAuthStatus,
  fetchIdentities,
  loginAdmin,
  updateSystemSettings,
} from '@/api/endpoints';
import {
  ALLOWED_PROTOCOLS,
  APPROVAL_MODES,
  APPROVAL_STATUSES,
  APPROVAL_TYPES,
  ARCHS,
  AUDIT_EVENT_TYPES,
  ERROR_CODES,
  ERROR_CODE_DEFAULT_MESSAGES,
  GEO_SOURCES,
  IDENTITY_STATUSES,
  LEASE_STATUSES,
  MAPPING_PROTOCOLS,
  MAPPING_STATUSES,
  PLATFORMS,
  SCOPE_TYPES,
  SESSION_STATUSES,
  TARGET_HEALTH_STATES,
  TERMINATE_REASONS,
} from '@/types/protocol';

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8' },
  });
}

describe('Protocol contract completeness', () => {
  it('defines all 14 global enum groups, 16 audit events, and all 34 unified error codes', () => {
    expect(APPROVAL_MODES).toEqual(['auto', 'manual']);
    expect(MAPPING_PROTOCOLS).toEqual(['tcp', 'udp']);
    expect(ALLOWED_PROTOCOLS).toEqual(['tcp', 'udp', 'both']);
    expect(IDENTITY_STATUSES).toEqual(['enabled', 'disabled']);
    expect(SESSION_STATUSES).toHaveLength(8);
    expect(MAPPING_STATUSES).toHaveLength(5);
    expect(TARGET_HEALTH_STATES).toEqual(['unknown', 'ok', 'unreachable']);
    expect(APPROVAL_TYPES).toEqual(['new_session', 'mapping_delta', 'session_renew']);
    expect(APPROVAL_STATUSES).toEqual(['pending', 'approved', 'rejected', 'cancelled']);
    expect(LEASE_STATUSES).toEqual(['allocated', 'cooling']);
    expect(SCOPE_TYPES).toEqual(['global', 'session', 'mapping']);
    expect(GEO_SOURCES).toEqual(['geoip', 'lan', 'unknown']);
    expect(TERMINATE_REASONS).toHaveLength(6);
    expect(PLATFORMS).toEqual(['linux', 'macos', 'windows']);
    expect(ARCHS).toEqual(['amd64', 'arm64', 'universal']);

    expect(AUDIT_EVENT_TYPES).toHaveLength(16);
    expect(ERROR_CODES).toHaveLength(34);
    for (const code of ERROR_CODES) {
      expect(ERROR_CODE_DEFAULT_MESSAGES[code]).toBeTruthy();
    }
  });
});

describe('API Client (CSRF headers, credentials, envelope unwrap & errors)', () => {
  const fetchMock = vi.fn<typeof fetch>();

  beforeEach(() => {
    vi.stubGlobal('fetch', fetchMock);
    setCsrfToken(null);
    setUnauthorizedHandler(null);
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    setCsrfToken(null);
    setUnauthorizedHandler(null);
  });

  it('fetches auth status with credentials include, stores csrf_token, and unwraps { data, trace_id }', async () => {
    fetchMock.mockResolvedValueOnce(
      jsonResponse({
        data: {
          initialized: true,
          authenticated: true,
          admin: { id: 'adm-1', username: 'admin', last_login_at_ms: 1700000000000 },
          csrf_token: 'csrf-secret-xyz',
        },
        trace_id: 'tr-auth-1',
      }),
    );

    const status = await fetchAuthStatus();
    expect(status.authenticated).toBe(true);
    expect(status.admin?.username).toBe('admin');
    expect(getCsrfToken()).toBe('csrf-secret-xyz');

    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [url, init] = fetchMock.mock.calls[0];
    expect(url).toBe('/api/v1/auth/status');
    expect(init?.credentials).toBe('include');
    const headers = new Headers(init?.headers);
    expect(headers.get('X-CSRF-Token')).toBeNull();
    expect(headers.get('X-Requested-With')).toBeNull();
  });

  it('automatically attaches X-CSRF-Token and X-Requested-With on POST, PUT, DELETE requests', async () => {
    setCsrfToken('tok-csrf-999');

    fetchMock
      .mockResolvedValueOnce(
        jsonResponse({
          data: { id: 'id-1', name: '厂区A' },
          trace_id: 'tr-post',
        }),
      )
      .mockResolvedValueOnce(
        jsonResponse({
          data: {
            public_host: 'gate.example.com',
            trusted_proxy_headers: ['X-Real-IP'],
            enable_quic: true,
            geoip_city_status: 'embedded_only',
            geoip_updated_at_ms: null,
          },
          trace_id: 'tr-put',
        }),
      )
      .mockResolvedValueOnce(new Response(null, { status: 204 }));

    await createIdentity({
      name: '厂区A',
      group_tag: '华东',
      remark: '',
      approval_mode: 'manual',
      max_concurrent_sessions: 3,
      max_mappings_per_session: 10,
      allowed_protocols: 'both',
      max_single_duration_sec: 14400,
      max_total_duration_sec: 86400,
      bandwidth_limit_kbps: 0,
      total_expires_at_ms: null,
    });

    await updateSystemSettings({
      public_host: 'gate.example.com',
      trusted_proxy_headers: ['X-Real-IP'],
      enable_quic: true,
    });

    await deleteAccessRule('rule-1');

    expect(fetchMock).toHaveBeenCalledTimes(3);
    for (const [, init] of fetchMock.mock.calls) {
      expect(init?.credentials).toBe('include');
      const headers = new Headers(init?.headers);
      expect(headers.get('X-Requested-With')).toBe('XMLHttpRequest');
      expect(headers.get('X-CSRF-Token')).toBe('tok-csrf-999');
    }
  });

  it('serializes pagination and filter query parameters cleanly while skipping empty values', async () => {
    fetchMock.mockResolvedValueOnce(
      jsonResponse({
        data: { items: [], total: 42, page: 2, page_size: 20 },
        trace_id: 'tr-page',
      }),
    );

    const res = await fetchIdentities({
      page: 2,
      page_size: 20,
      keyword: '产线',
      group_tag: '',
      approval_mode: 'manual',
    });

    expect(res.total).toBe(42);
    expect(res.page).toBe(2);
    const [url] = fetchMock.mock.calls[0];
    expect(url).toContain('/api/v1/identities?');
    expect(url).toContain('page=2');
    expect(url).toContain('page_size=20');
    expect(url).toContain('approval_mode=manual');
    expect(url).not.toContain('group_tag=');
  });

  it('unwraps structured API errors with code, message, trace_id, and field details', async () => {
    fetchMock.mockResolvedValueOnce(
      jsonResponse(
        {
          code: 'VALIDATION_FAILED',
          message: '标识名称不合法',
          trace_id: 'tr-err-400',
          details: [{ field: 'name', message: '名称不能为空' }],
        },
        400,
      ),
    );

    await expect(apiRequest('/identities', { method: 'POST', body: {} })).rejects.toSatisfy(
      (err: unknown) => {
        expect(err).toBeInstanceOf(ApiError);
        const apiErr = err as ApiError;
        expect(apiErr.status).toBe(400);
        expect(apiErr.code).toBe('VALIDATION_FAILED');
        expect(apiErr.message).toBe('标识名称不合法');
        expect(apiErr.traceId).toBe('tr-err-400');
        expect(apiErr.details).toEqual([{ field: 'name', message: '名称不能为空' }]);
        return true;
      },
    );
  });

  it('identifies AUTH_ACCOUNT_LOCKED on login and triggers unauthorized callback on protected 401', async () => {
    const onUnauthorized = vi.fn();
    setUnauthorizedHandler(onUnauthorized);

    fetchMock
      .mockResolvedValueOnce(
        jsonResponse(
          {
            code: 'AUTH_ACCOUNT_LOCKED',
            message: '连续登录失败次数过多，请 15 分钟后重试',
            trace_id: 'tr-locked',
          },
          429,
        ),
      )
      .mockResolvedValueOnce(
        jsonResponse(
          {
            code: 'AUTH_UNAUTHORIZED',
            message: '会话已过期',
            trace_id: 'tr-401',
          },
          401,
        ),
      );

    await expect(loginAdmin({ username: 'admin', password: 'wrong' })).rejects.toSatisfy(
      (err: unknown) => {
        const apiErr = err as ApiError;
        expect(apiErr.isAccountLocked).toBe(true);
        expect(apiErr.status).toBe(429);
        return true;
      },
    );
    expect(onUnauthorized).not.toHaveBeenCalled();

    await expect(apiRequest('/overview')).rejects.toThrow('会话已过期');
    expect(onUnauthorized).toHaveBeenCalledTimes(1);
  });

  it('formats server bits/s throughput accurately without 8x unit distortion', () => {
    expect(formatBps(0)).toBe('0 bps');
    expect(formatBps(null)).toBe('0 bps');
    expect(formatBps(800)).toBe('800 bps');
    expect(formatBps(1000)).toBe('1.00 Kbps');
    expect(formatBps(800_000)).toBe('800.0 Kbps');
    expect(formatBps(1_500_000)).toBe('1.50 Mbps');
    expect(formatBps(2_500_000_000)).toBe('2.50 Gbps');
  });
});
