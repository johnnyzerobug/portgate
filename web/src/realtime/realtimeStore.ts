import { useSyncExternalStore } from 'react';
import type { SseTrafficTickEvent } from '@/types/api';

export type SseConnectionState = 'idle' | 'connecting' | 'connected' | 'reconnecting';

export interface LiveSessionMetrics {
  rtt_ms: number;
  active_conns: number;
}

export interface LiveMappingMetrics {
  active_conns: number;
  bytes_in: number;
  bytes_out: number;
}

export interface RealtimeState {
  connectionState: SseConnectionState;
  pendingApprovalCount: number | null;
  serverClockOffsetMs: number;
  globalRxBps: number | null;
  globalTxBps: number | null;
  lastTickAtMs: number | null;
  sessionMetrics: Record<string, LiveSessionMetrics>;
  mappingMetrics: Record<string, LiveMappingMetrics>;
}

const INITIAL_STATE: RealtimeState = {
  connectionState: 'idle',
  pendingApprovalCount: null,
  serverClockOffsetMs: 0,
  globalRxBps: null,
  globalTxBps: null,
  lastTickAtMs: null,
  sessionMetrics: {},
  mappingMetrics: {},
};

type Listener = () => void;

class RealtimeStore {
  private state: RealtimeState = { ...INITIAL_STATE };
  private listeners = new Set<Listener>();

  public subscribe = (listener: Listener): (() => void) => {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  };

  public getSnapshot = (): RealtimeState => this.state;

  private update(patch: Partial<RealtimeState>): void {
    this.state = { ...this.state, ...patch };
    for (const listener of this.listeners) {
      listener();
    }
  }

  public setConnectionState(connectionState: SseConnectionState): void {
    if (this.state.connectionState === connectionState) return;
    this.update({ connectionState });
  }

  public setPendingApprovalCount(count: number): void {
    if (this.state.pendingApprovalCount === count) return;
    this.update({ pendingApprovalCount: Math.max(0, count) });
  }

  public syncServerClock(serverNowMs: number): void {
    if (!Number.isFinite(serverNowMs) || serverNowMs <= 0) return;
    const offset = serverNowMs - Date.now();
    this.update({ serverClockOffsetMs: offset });
  }

  public applyTrafficTick(event: SseTrafficTickEvent): void {
    const nextSessionMetrics: Record<string, LiveSessionMetrics> = {
      ...this.state.sessionMetrics,
    };
    const nextMappingMetrics: Record<string, LiveMappingMetrics> = {
      ...this.state.mappingMetrics,
    };

    for (const sess of event.sessions ?? []) {
      nextSessionMetrics[sess.session_id] = {
        rtt_ms: sess.rtt_ms,
        active_conns: sess.active_conns,
      };
      for (const mapping of sess.mappings ?? []) {
        nextMappingMetrics[mapping.mapping_id] = {
          active_conns: mapping.active_conns,
          bytes_in: mapping.bytes_in,
          bytes_out: mapping.bytes_out,
        };
      }
    }

    const offset =
      Number.isFinite(event.server_now_ms) && event.server_now_ms > 0
        ? event.server_now_ms - Date.now()
        : this.state.serverClockOffsetMs;

    this.update({
      serverClockOffsetMs: offset,
      globalRxBps: event.global_rx_bps,
      globalTxBps: event.global_tx_bps,
      lastTickAtMs: event.server_now_ms || Date.now(),
      sessionMetrics: nextSessionMetrics,
      mappingMetrics: nextMappingMetrics,
    });
  }

  public getServerNowMs(): number {
    return Date.now() + this.state.serverClockOffsetMs;
  }

  public reset(): void {
    this.state = {
      ...INITIAL_STATE,
      sessionMetrics: {},
      mappingMetrics: {},
    };
    for (const listener of this.listeners) {
      listener();
    }
  }
}

export const realtimeStore = new RealtimeStore();

export function useSseConnectionState(): SseConnectionState {
  return useSyncExternalStore(
    realtimeStore.subscribe,
    () => realtimeStore.getSnapshot().connectionState,
    () => realtimeStore.getSnapshot().connectionState,
  );
}

export function usePendingApprovalCount(fallback = 0): number {
  const count = useSyncExternalStore(
    realtimeStore.subscribe,
    () => realtimeStore.getSnapshot().pendingApprovalCount,
    () => realtimeStore.getSnapshot().pendingApprovalCount,
  );
  return count ?? fallback;
}

export function useServerClockOffsetMs(): number {
  return useSyncExternalStore(
    realtimeStore.subscribe,
    () => realtimeStore.getSnapshot().serverClockOffsetMs,
    () => realtimeStore.getSnapshot().serverClockOffsetMs,
  );
}

export function useGlobalTrafficRates(fallbackRx: number, fallbackTx: number): {
  rxBps: number;
  txBps: number;
} {
  const rx = useSyncExternalStore(
    realtimeStore.subscribe,
    () => realtimeStore.getSnapshot().globalRxBps,
    () => realtimeStore.getSnapshot().globalRxBps,
  );
  const tx = useSyncExternalStore(
    realtimeStore.subscribe,
    () => realtimeStore.getSnapshot().globalTxBps,
    () => realtimeStore.getSnapshot().globalTxBps,
  );
  return {
    rxBps: rx ?? fallbackRx,
    txBps: tx ?? fallbackTx,
  };
}

export function useLiveSessionMetrics(sessionId: string): LiveSessionMetrics | undefined {
  return useSyncExternalStore(
    realtimeStore.subscribe,
    () => realtimeStore.getSnapshot().sessionMetrics[sessionId],
    () => realtimeStore.getSnapshot().sessionMetrics[sessionId],
  );
}

export function useLiveMappingMetrics(mappingId: string): LiveMappingMetrics | undefined {
  return useSyncExternalStore(
    realtimeStore.subscribe,
    () => realtimeStore.getSnapshot().mappingMetrics[mappingId],
    () => realtimeStore.getSnapshot().mappingMetrics[mappingId],
  );
}
