import type { QueryClient } from '@tanstack/react-query';
import { queryKeys } from '@/api/queryKeys';
import { pushToast } from '@/components/ui/toast-store';
import type {
  OverviewResponse,
  SessionDetail,
  SseApprovalCreatedEvent,
  SseApprovalDecidedEvent,
  SseConnectedEvent,
  SseMappingUpdatedEvent,
  SseSessionUpdatedEvent,
  SseTrafficTickEvent,
} from '@/types/api';
import { APPROVAL_TYPE_LABELS, isSessionOnline } from '@/types/protocol';
import { realtimeStore } from './realtimeStore';

export interface EventSourceLike {
  readyState: number;
  addEventListener(type: string, listener: (event: MessageEvent<string>) => void): void;
  removeEventListener(type: string, listener: (event: MessageEvent<string>) => void): void;
  onerror: ((event: Event) => void) | null;
  onopen: ((event: Event) => void) | null;
  close(): void;
}

export type EventSourceFactory = (url: string) => EventSourceLike;

const DEFAULT_SSE_URL = '/api/v1/events/stream';
const RECONNECT_BACKOFF_MS = [1000, 2000, 4000, 8000, 15000];

const defaultEventSourceFactory: EventSourceFactory = (url) =>
  new EventSource(url, { withCredentials: true });

export interface SseManagerOptions {
  url?: string;
  eventSourceFactory?: EventSourceFactory;
  notify?: typeof pushToast;
}

export class SseManager {
  private readonly url: string;
  private readonly createEventSource: EventSourceFactory;
  private readonly notify: typeof pushToast;
  private queryClient: QueryClient | null = null;
  private source: EventSourceLike | null = null;
  private active = false;
  private reconnectAttempt = 0;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private listenersBound = false;

  constructor(options: SseManagerOptions = {}) {
    this.url = options.url ?? DEFAULT_SSE_URL;
    this.createEventSource = options.eventSourceFactory ?? defaultEventSourceFactory;
    this.notify = options.notify ?? pushToast;
  }

  public start(queryClient: QueryClient): void {
    this.queryClient = queryClient;
    if (this.active) {
      return;
    }
    this.active = true;
    this.bindBrowserListeners();
    this.connect();
  }

  public stop(): void {
    this.active = false;
    this.clearReconnectTimer();
    this.unbindBrowserListeners();
    this.closeSource();
    this.reconnectAttempt = 0;
    realtimeStore.setConnectionState('idle');
  }

  private bindBrowserListeners(): void {
    if (this.listenersBound || typeof document === 'undefined' || typeof window === 'undefined') {
      return;
    }
    document.addEventListener('visibilitychange', this.handleVisibilityChange);
    window.addEventListener('online', this.handleWindowOnline);
    this.listenersBound = true;
  }

  private unbindBrowserListeners(): void {
    if (!this.listenersBound || typeof document === 'undefined' || typeof window === 'undefined') {
      return;
    }
    document.removeEventListener('visibilitychange', this.handleVisibilityChange);
    window.removeEventListener('online', this.handleWindowOnline);
    this.listenersBound = false;
  }

  private handleVisibilityChange = (): void => {
    if (!this.active || document.visibilityState !== 'visible') return;
    if (!this.source || this.source.readyState === 2) {
      this.reconnectAttempt = 0;
      this.clearReconnectTimer();
      this.connect();
    }
    this.calibrateCaches();
  };

  private handleWindowOnline = (): void => {
    if (!this.active) return;
    this.reconnectAttempt = 0;
    this.clearReconnectTimer();
    this.closeSource();
    this.connect();
    this.calibrateCaches();
  };

  private calibrateCaches(): void {
    if (!this.queryClient) return;
    void this.queryClient.invalidateQueries({ queryKey: queryKeys.overview });
    void this.queryClient.invalidateQueries({ queryKey: queryKeys.approvalsAll });
  }

  private clearReconnectTimer(): void {
    if (this.reconnectTimer !== null) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
  }

  private closeSource(): void {
    if (this.source) {
      this.source.onerror = null;
      this.source.onopen = null;
      this.source.close();
      this.source = null;
    }
  }

  private connect(): void {
    if (!this.active) return;
    this.closeSource();
    realtimeStore.setConnectionState(this.reconnectAttempt > 0 ? 'reconnecting' : 'connecting');

    const es = this.createEventSource(this.url);
    this.source = es;

    es.onopen = () => {
      const wasReconnect = this.reconnectAttempt > 0;
      this.reconnectAttempt = 0;
      realtimeStore.setConnectionState('connected');
      if (wasReconnect) {
        this.calibrateCaches();
      }
    };

    es.onerror = () => {
      if (!this.active) return;
      this.closeSource();
      realtimeStore.setConnectionState('reconnecting');
      const delay =
        RECONNECT_BACKOFF_MS[Math.min(this.reconnectAttempt, RECONNECT_BACKOFF_MS.length - 1)];
      this.reconnectAttempt += 1;
      this.clearReconnectTimer();
      this.reconnectTimer = setTimeout(() => {
        this.reconnectTimer = null;
        this.connect();
      }, delay);
    };

    es.addEventListener('connected', (ev) => {
      const data = this.parseJson<SseConnectedEvent>(ev.data);
      if (data) this.handleConnected(data);
    });

    es.addEventListener('approval.created', (ev) => {
      const data = this.parseJson<SseApprovalCreatedEvent>(ev.data);
      if (data) this.handleApprovalCreated(data);
    });

    es.addEventListener('approval.decided', (ev) => {
      const data = this.parseJson<SseApprovalDecidedEvent>(ev.data);
      if (data) this.handleApprovalDecided(data);
    });

    es.addEventListener('session.updated', (ev) => {
      const data = this.parseJson<SseSessionUpdatedEvent>(ev.data);
      if (data) this.handleSessionUpdated(data);
    });

    es.addEventListener('mapping.updated', (ev) => {
      const data = this.parseJson<SseMappingUpdatedEvent>(ev.data);
      if (data) this.handleMappingUpdated(data);
    });

    es.addEventListener('traffic.tick', (ev) => {
      const data = this.parseJson<SseTrafficTickEvent>(ev.data);
      if (data) this.handleTrafficTick(data);
    });
  }

  private parseJson<T>(raw: string): T | null {
    try {
      return JSON.parse(raw) as T;
    } catch {
      return null;
    }
  }

  public handleConnected(event: SseConnectedEvent): void {
    realtimeStore.syncServerClock(event.server_now_ms);
    realtimeStore.setPendingApprovalCount(event.pending_approval_count);
    realtimeStore.setConnectionState('connected');
    this.patchOverviewPendingCount(event.pending_approval_count);
  }

  public handleApprovalCreated(event: SseApprovalCreatedEvent): void {
    realtimeStore.setPendingApprovalCount(event.pending_approval_count);
    this.patchOverviewPendingCount(event.pending_approval_count);

    if (this.queryClient) {
      void this.queryClient.invalidateQueries({ queryKey: queryKeys.approvalsAll });
      void this.queryClient.invalidateQueries({
        queryKey: queryKeys.sessionDetail(event.session_id),
      });
    }

    const typeLabel = APPROVAL_TYPE_LABELS[event.request_type] ?? event.request_type;
    this.notify({
      title: `新待审批工单：${typeLabel}`,
      description: `标识「${event.identity_name}」发起请求，当前待审批 ${event.pending_approval_count} 条`,
      variant: 'warning',
      actionLabel: '前往审批中心',
      actionHref: '/approvals',
      durationMs: 7000,
    });
  }

  public handleApprovalDecided(event: SseApprovalDecidedEvent): void {
    realtimeStore.setPendingApprovalCount(event.pending_approval_count);
    this.patchOverviewPendingCount(event.pending_approval_count);

    if (this.queryClient) {
      void this.queryClient.invalidateQueries({ queryKey: queryKeys.approvalsAll });
      void this.queryClient.invalidateQueries({
        queryKey: queryKeys.sessionDetail(event.session_id),
      });
      void this.queryClient.invalidateQueries({ queryKey: queryKeys.sessionsAll });
    }
  }

  public handleSessionUpdated(event: SseSessionUpdatedEvent): void {
    if (!this.queryClient) return;
    const node = { ...event.map_node, status: event.session_status };

    this.queryClient.setQueryData<OverviewResponse | undefined>(queryKeys.overview, (prev) => {
      if (!prev) return prev;
      const existingIdx = prev.map_nodes.findIndex((n) => n.session_id === node.session_id);
      const nextNodes = [...prev.map_nodes];
      let onlineDelta = 0;

      if (existingIdx >= 0) {
        const wasOnline = isSessionOnline(nextNodes[existingIdx].status);
        const nowOnline = isSessionOnline(node.status);
        if (!wasOnline && nowOnline) onlineDelta = 1;
        if (wasOnline && !nowOnline) onlineDelta = -1;
        nextNodes[existingIdx] = node;
      } else {
        if (isSessionOnline(node.status)) onlineDelta = 1;
        nextNodes.unshift(node);
      }

      const activeMappingsTotal = nextNodes.reduce(
        (sum, item) => sum + (isSessionOnline(item.status) ? item.active_mappings : 0),
        0,
      );

      return {
        ...prev,
        summary: {
          ...prev.summary,
          online_sessions: Math.max(0, prev.summary.online_sessions + onlineDelta),
          active_mappings: activeMappingsTotal,
        },
        map_nodes: nextNodes,
      };
    });

    this.queryClient.setQueryData<SessionDetail | undefined>(
      queryKeys.sessionDetail(node.session_id),
      (prev) => {
        if (!prev) return prev;
        return {
          ...prev,
          status: event.session_status,
          expires_at_ms: node.expires_at_ms,
          rtt_ms: node.rtt_ms,
          active_mappings: node.active_mappings,
          active_conns: node.active_conns,
          terminate_reason: event.terminate_reason ?? prev.terminate_reason,
        };
      },
    );

    void this.queryClient.invalidateQueries({ queryKey: queryKeys.sessionsAll });
    void this.queryClient.invalidateQueries({ queryKey: queryKeys.identitiesAll });
  }

  public handleMappingUpdated(event: SseMappingUpdatedEvent): void {
    if (!this.queryClient) return;

    this.queryClient.setQueryData<SessionDetail | undefined>(
      queryKeys.sessionDetail(event.session_id),
      (prev) => {
        if (!prev) return prev;
        const idx = prev.mappings.findIndex((m) => m.id === event.mapping_id);
        if (idx === -1) return prev;
        const nextMappings = [...prev.mappings];
        nextMappings[idx] = {
          ...nextMappings[idx],
          status: event.status,
          public_port: event.public_port,
          target_health: event.target_health,
        };
        const listeningCount = nextMappings.filter((m) => m.status === 'listening').length;
        return {
          ...prev,
          active_mappings: listeningCount,
          mappings: nextMappings,
        };
      },
    );

    this.queryClient.setQueryData<OverviewResponse | undefined>(queryKeys.overview, (prev) => {
      if (!prev) return prev;
      const detail = this.queryClient?.getQueryData<SessionDetail>(
        queryKeys.sessionDetail(event.session_id),
      );
      if (!detail) return prev;
      const nextNodes = prev.map_nodes.map((node) =>
        node.session_id === event.session_id
          ? { ...node, active_mappings: detail.active_mappings }
          : node,
      );
      const totalActiveMappings = nextNodes.reduce(
        (sum, n) => sum + (isSessionOnline(n.status) ? n.active_mappings : 0),
        0,
      );
      return {
        ...prev,
        summary: {
          ...prev.summary,
          active_mappings: totalActiveMappings,
        },
        map_nodes: nextNodes,
      };
    });
  }

  public handleTrafficTick(event: SseTrafficTickEvent): void {
    // In-place merge into external realtimeStore without invalidating React Query skeletons.
    realtimeStore.applyTrafficTick(event);
  }

  private patchOverviewPendingCount(count: number): void {
    if (!this.queryClient) return;
    this.queryClient.setQueryData<OverviewResponse | undefined>(queryKeys.overview, (prev) => {
      if (!prev) return prev;
      if (prev.summary.pending_approvals === count) return prev;
      return {
        ...prev,
        summary: {
          ...prev.summary,
          pending_approvals: count,
        },
      };
    });
  }
}

export const sseManager = new SseManager();
