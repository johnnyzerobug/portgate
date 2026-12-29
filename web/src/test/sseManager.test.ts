import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { QueryClient } from '@tanstack/react-query';
import { queryKeys } from '@/api/queryKeys';
import { realtimeStore } from '@/realtime/realtimeStore';
import { SseManager, type EventSourceLike } from '@/realtime/sseManager';
import type { OverviewResponse, SessionDetail } from '@/types/api';

class MockEventSource implements EventSourceLike {
  public readyState = 1;
  public onerror: ((event: Event) => void) | null = null;
  public onopen: ((event: Event) => void) | null = null;
  public closed = false;
  public readonly url: string;
  private listeners = new Map<string, Array<(event: MessageEvent<string>) => void>>();

  constructor(url: string) {
    this.url = url;
  }

  addEventListener(type: string, listener: (event: MessageEvent<string>) => void): void {
    const existing = this.listeners.get(type) ?? [];
    existing.push(listener);
    this.listeners.set(type, existing);
  }

  removeEventListener(type: string, listener: (event: MessageEvent<string>) => void): void {
    const existing = this.listeners.get(type) ?? [];
    this.listeners.set(
      type,
      existing.filter((fn) => fn !== listener),
    );
  }

  close(): void {
    this.closed = true;
    this.readyState = 2;
  }

  emit(type: string, payload: unknown): void {
    const handlers = this.listeners.get(type) ?? [];
    const ev = { data: JSON.stringify(payload) } as MessageEvent<string>;
    for (const h of handlers) {
      h(ev);
    }
  }
}

function makeOverviewFixture(): OverviewResponse {
  return {
    summary: {
      identity_total: 4,
      online_sessions: 1,
      pending_approvals: 1,
      active_mappings: 2,
      active_conns: 5,
      port_pool_used: 2,
      port_pool_total: 1000,
      rx_bps: 1024,
      tx_bps: 2048,
      bytes_in_total: 10000,
      bytes_out_total: 20000,
    },
    server_node: {
      public_host: 'gate.portgate.local',
      version: '0.2.0',
      geo_source: 'geoip',
      country: 'China',
      city: 'Shanghai',
      lat: 31.23,
      lng: 121.47,
    },
    map_nodes: [
      {
        session_id: 'sess-1',
        identity_id: 'id-1',
        identity_name: 'A厂交付组',
        session_remark: '工控机-01',
        status: 'active',
        remote_ip: '203.0.113.10',
        geo_source: 'geoip',
        country_code: 'CN',
        country: 'China',
        city: 'Suzhou',
        lat: 31.3,
        lng: 120.6,
        active_mappings: 2,
        active_conns: 5,
        expires_at_ms: Date.now() + 3600_000,
        rtt_ms: 18,
      },
    ],
  };
}

function makeSessionDetailFixture(): SessionDetail {
  return {
    id: 'sess-1',
    identity_id: 'id-1',
    identity_name: 'A厂交付组',
    instance_id: 'inst-1',
    secret_version: 1,
    session_remark: '工控机-01',
    hostname: 'plc-gw-01',
    platform: 'linux',
    arch: 'amd64',
    client_version: '0.2.0',
    remote_ip: '203.0.113.10',
    geo_source: 'geoip',
    geo_country_code: 'CN',
    geo_country: 'China',
    geo_city: 'Suzhou',
    geo_lat: 31.3,
    geo_lng: 120.6,
    status: 'active',
    expires_at_ms: Date.now() + 3600_000,
    renew_count: 0,
    total_granted_sec: 7200,
    last_heartbeat_at_ms: Date.now(),
    rtt_ms: 18,
    terminate_reason: '',
    active_mappings: 2,
    active_conns: 5,
    created_at_ms: Date.now() - 60_000,
    closed_at_ms: null,
    mappings: [
      {
        id: 'map-1',
        session_id: 'sess-1',
        local_rule_id: 'rule-ssh',
        mapping_slot: 1,
        protocol: 'tcp',
        target_ip: '192.168.1.10',
        target_port: 22,
        remark: 'SSH',
        public_port: 20101,
        status: 'listening',
        target_health: 'ok',
        target_health_msg: '',
        active_conns: 2,
        bytes_in: 1000,
        bytes_out: 2000,
        created_at_ms: Date.now() - 60_000,
        updated_at_ms: Date.now() - 60_000,
      },
      {
        id: 'map-2',
        session_id: 'sess-1',
        local_rule_id: 'rule-modbus',
        mapping_slot: 2,
        protocol: 'tcp',
        target_ip: '192.168.1.20',
        target_port: 502,
        remark: 'Modbus',
        public_port: null,
        status: 'pending_approval',
        target_health: 'unknown',
        target_health_msg: '',
        active_conns: 0,
        bytes_in: 0,
        bytes_out: 0,
        created_at_ms: Date.now() - 60_000,
        updated_at_ms: Date.now() - 60_000,
      },
    ],
    access_rules: [],
    approvals: [],
  };
}

describe('SSE Real-Time Fusion Engine', () => {
  let queryClient: QueryClient;
  let sources: MockEventSource[];
  let notifySpy: ReturnType<typeof vi.fn>;
  let manager: SseManager;

  beforeEach(() => {
    vi.useFakeTimers();
    realtimeStore.reset();
    queryClient = new QueryClient();
    sources = [];
    notifySpy = vi.fn().mockReturnValue('toast-1');
    manager = new SseManager({
      eventSourceFactory: (url) => {
        const mock = new MockEventSource(url);
        sources.push(mock);
        return mock;
      },
      notify: notifySpy,
    });

    queryClient.setQueryData(queryKeys.overview, makeOverviewFixture());
    queryClient.setQueryData(queryKeys.sessionDetail('sess-1'), makeSessionDetailFixture());
  });

  afterEach(() => {
    manager.stop();
    vi.useRealTimers();
  });

  it('handles connected, approval.created, approval.decided, session.updated, mapping.updated, and in-place traffic.tick', () => {
    const invalidateSpy = vi.spyOn(queryClient, 'invalidateQueries');
    manager.start(queryClient);

    expect(sources).toHaveLength(1);
    expect(sources[0].url).toBe('/api/v1/events/stream');
    const es = sources[0];

    // 1. connected: sync server clock offset + pending count
    const fakeServerNow = Date.now() + 5000;
    es.emit('connected', {
      server_now_ms: fakeServerNow,
      pending_approval_count: 3,
    });
    expect(realtimeStore.getSnapshot().connectionState).toBe('connected');
    expect(realtimeStore.getSnapshot().pendingApprovalCount).toBe(3);
    expect(realtimeStore.getSnapshot().serverClockOffsetMs).toBeGreaterThanOrEqual(4900);
    expect(queryClient.getQueryData<OverviewResponse>(queryKeys.overview)?.summary.pending_approvals).toBe(3);

    // 2. approval.created: updates badge, invalidates approvals cache, pops toast
    es.emit('approval.created', {
      approval_id: 'app-99',
      request_type: 'mapping_delta',
      identity_id: 'id-1',
      identity_name: 'A厂交付组',
      session_id: 'sess-1',
      pending_approval_count: 4,
    });
    expect(realtimeStore.getSnapshot().pendingApprovalCount).toBe(4);
    expect(notifySpy).toHaveBeenCalledWith(
      expect.objectContaining({
        title: expect.stringContaining('映射变更'),
        variant: 'warning',
        actionHref: '/approvals',
      }),
    );
    expect(invalidateSpy).toHaveBeenCalledWith({ queryKey: queryKeys.approvalsAll });

    // 3. approval.decided: updates badge & invalidates approvals + session detail
    invalidateSpy.mockClear();
    es.emit('approval.decided', {
      approval_id: 'app-99',
      status: 'approved',
      session_id: 'sess-1',
      pending_approval_count: 3,
    });
    expect(realtimeStore.getSnapshot().pendingApprovalCount).toBe(3);
    expect(invalidateSpy).toHaveBeenCalledWith({ queryKey: queryKeys.approvalsAll });
    expect(invalidateSpy).toHaveBeenCalledWith({ queryKey: queryKeys.sessionDetail('sess-1') });

    // 4. session.updated: incrementally upserts map_node and updates online_sessions
    es.emit('session.updated', {
      session_status: 'active',
      map_node: {
        session_id: 'sess-2',
        identity_id: 'id-2',
        identity_name: 'B厂现场',
        session_remark: '调试笔记本',
        status: 'active',
        remote_ip: '198.51.100.7',
        geo_source: 'geoip',
        country_code: 'CN',
        country: 'China',
        city: 'Beijing',
        lat: 39.9,
        lng: 116.4,
        active_mappings: 1,
        active_conns: 1,
        expires_at_ms: Date.now() + 7200_000,
        rtt_ms: 25,
      },
    });
    const overviewAfterSession = queryClient.getQueryData<OverviewResponse>(queryKeys.overview)!;
    expect(overviewAfterSession.map_nodes).toHaveLength(2);
    expect(overviewAfterSession.summary.online_sessions).toBe(2);
    expect(overviewAfterSession.summary.active_mappings).toBe(3);

    // 5. mapping.updated: incrementally patches mapping inside session detail cache
    es.emit('mapping.updated', {
      session_id: 'sess-1',
      mapping_id: 'map-2',
      status: 'listening',
      public_port: 20102,
      target_health: 'ok',
    });
    const detailAfterMapping = queryClient.getQueryData<SessionDetail>(
      queryKeys.sessionDetail('sess-1'),
    )!;
    const updatedMap2 = detailAfterMapping.mappings.find((m) => m.id === 'map-2')!;
    expect(updatedMap2.status).toBe('listening');
    expect(updatedMap2.public_port).toBe(20102);
    expect(updatedMap2.target_health).toBe('ok');

    // 6. traffic.tick: merges in-place into realtimeStore WITHOUT invalidating queries
    invalidateSpy.mockClear();
    const overviewRefBeforeTick = queryClient.getQueryData(queryKeys.overview);
    es.emit('traffic.tick', {
      server_now_ms: Date.now() + 5000,
      global_rx_bps: 81920,
      global_tx_bps: 163840,
      sessions: [
        {
          session_id: 'sess-1',
          rtt_ms: 14,
          active_conns: 9,
          mappings: [
            {
              mapping_id: 'map-1',
              active_conns: 6,
              bytes_in: 55000,
              bytes_out: 99000,
            },
          ],
        },
      ],
    });

    expect(invalidateSpy).not.toHaveBeenCalled();
    expect(queryClient.getQueryData(queryKeys.overview)).toBe(overviewRefBeforeTick);
    const snap = realtimeStore.getSnapshot();
    expect(snap.globalRxBps).toBe(81920);
    expect(snap.globalTxBps).toBe(163840);
    expect(snap.sessionMetrics['sess-1']).toEqual({ rtt_ms: 14, active_conns: 9 });
    expect(snap.mappingMetrics['map-1']).toEqual({
      active_conns: 6,
      bytes_in: 55000,
      bytes_out: 99000,
    });
  });

  it('auto-reconnects with backoff on error and calibrates caches on reconnect', () => {
    const invalidateSpy = vi.spyOn(queryClient, 'invalidateQueries');
    manager.start(queryClient);
    expect(sources).toHaveLength(1);

    // Simulate drop
    sources[0].onerror?.(new Event('error'));
    expect(sources[0].closed).toBe(true);
    expect(realtimeStore.getSnapshot().connectionState).toBe('reconnecting');

    vi.advanceTimersByTime(1000);
    expect(sources).toHaveLength(2);

    // Simulate reconnect open
    sources[1].onopen?.(new Event('open'));
    expect(realtimeStore.getSnapshot().connectionState).toBe('connected');
    expect(invalidateSpy).toHaveBeenCalledWith({ queryKey: queryKeys.overview });
    expect(invalidateSpy).toHaveBeenCalledWith({ queryKey: queryKeys.approvalsAll });
  });
});
