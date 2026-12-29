import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import {
  Activity,
  ArrowDownUp,
  BellRing,
  Fingerprint,
  HardDrive,
  Layers,
  Network,
  Radio,
  RefreshCw,
} from 'lucide-react';
import { fetchOverview } from '@/api/endpoints';
import { getErrorMessage } from '@/api/client';
import { queryKeys } from '@/api/queryKeys';
import type { MapSessionNode } from '@/types/api';
import {
  realtimeStore,
  useGlobalTrafficRates,
  usePendingApprovalCount,
} from '@/realtime/realtimeStore';
import { OfflineTopologyMap } from '@/components/map/OfflineTopologyMap';
import { SessionMapDrawer } from '@/components/map/SessionMapDrawer';
import { Button } from '@/components/ui/button';
import { Card, CardContent } from '@/components/ui/card';
import { SessionStatusBadge } from '@/components/ui/status-badges';
import { ServerCountdown } from '@/components/ui/countdown';
import { cn, formatBps, formatBytes, formatGeoLocation } from '@/lib/utils';

function LiveThroughputCard({ fallbackRx, fallbackTx }: { fallbackRx: number; fallbackTx: number }) {
  const { rxBps, txBps } = useGlobalTrafficRates(fallbackRx, fallbackTx);

  return (
    <Card className="bg-slate-900/80">
      <CardContent className="p-3.5">
        <div className="flex items-center justify-between text-[11px] text-slate-400">
          <span>实时吞吐</span>
          <ArrowDownUp className="h-3.5 w-3.5 text-sky-400" />
        </div>
        <div className="mt-1.5 space-y-0.5 font-mono text-xs tabular-nums">
          <div className="flex items-center justify-between">
            <span className="text-slate-400">入站</span>
            <span data-testid="live-rx-bps" className="font-semibold text-emerald-300">
              {formatBps(rxBps)}
            </span>
          </div>
          <div className="flex items-center justify-between">
            <span className="text-slate-400">出站</span>
            <span data-testid="live-tx-bps" className="font-semibold text-sky-300">
              {formatBps(txBps)}
            </span>
          </div>
        </div>
      </CardContent>
    </Card>
  );
}

export function OverviewPage() {
  const [selectedSessionId, setSelectedSessionId] = useState<string | null>(null);

  const { data, isLoading, isError, error, refetch, isFetching } = useQuery({
    queryKey: queryKeys.overview,
    queryFn: fetchOverview,
  });

  useEffect(() => {
    if (data) {
      realtimeStore.setPendingApprovalCount(data.summary.pending_approvals);
    }
  }, [data]);

  const pendingApprovals = usePendingApprovalCount(data?.summary.pending_approvals ?? 0);

  const selectedNode: MapSessionNode | null =
    data?.map_nodes.find((n) => n.session_id === selectedSessionId) ?? null;

  if (isLoading) {
    return (
      <div className="space-y-4">
        <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
          {Array.from({ length: 8 }).map((_, idx) => (
            <div
              key={idx}
              className="h-24 animate-pulse rounded-lg border border-slate-800 bg-slate-900/60"
            />
          ))}
        </div>
        <div className="h-[460px] animate-pulse rounded-lg border border-slate-800 bg-slate-900/60" />
      </div>
    );
  }

  if (isError || !data) {
    return (
      <Card className="border-rose-500/30 bg-rose-950/20">
        <CardContent className="flex flex-col items-center justify-center gap-3 py-10 text-center">
          <div className="text-sm font-medium text-rose-200">无法加载总览态势数据</div>
          <p className="text-xs text-slate-400">{getErrorMessage(error)}</p>
          <Button variant="outline" size="sm" onClick={() => void refetch()}>
            <RefreshCw className="h-3.5 w-3.5" />
            重新加载
          </Button>
        </CardContent>
      </Card>
    );
  }

  const { summary, server_node: serverNode, map_nodes: mapNodes } = data;
  const poolUsagePct =
    summary.port_pool_total > 0
      ? Math.min(100, Math.round((summary.port_pool_used / summary.port_pool_total) * 100))
      : 0;

  return (
    <div className="space-y-5">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold tracking-tight text-slate-50">
            总览与全球地理拓扑
          </h1>
          <p className="text-xs text-slate-400">
            网关主机 <code className="font-mono text-slate-200">{serverNode.public_host}</code> ·
            服务端版本 <span className="font-mono text-slate-300">{serverNode.version}</span>
          </p>
        </div>
        <Button
          type="button"
          variant="outline"
          size="sm"
          disabled={isFetching}
          onClick={() => void refetch()}
        >
          <RefreshCw className={cn('h-3.5 w-3.5', isFetching && 'animate-spin')} />
          校准快照
        </Button>
      </div>

      {/* 8 Global KPI Cards */}
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <Card className="bg-slate-900/80">
          <CardContent className="p-3.5">
            <div className="flex items-center justify-between text-[11px] text-slate-400">
              <span>标识总数</span>
              <Fingerprint className="h-3.5 w-3.5 text-sky-400" />
            </div>
            <div className="mt-1.5 font-mono text-2xl font-semibold tabular-nums text-slate-50">
              {summary.identity_total}
            </div>
            <Link to="/identities" className="mt-1 inline-block text-[11px] text-sky-400 hover:underline">
              管理标识与交付包 →
            </Link>
          </CardContent>
        </Card>

        <Card className="bg-slate-900/80">
          <CardContent className="p-3.5">
            <div className="flex items-center justify-between text-[11px] text-slate-400">
              <span>在线会话</span>
              <Radio className="h-3.5 w-3.5 text-emerald-400" />
            </div>
            <div className="mt-1.5 font-mono text-2xl font-semibold tabular-nums text-emerald-300">
              {summary.online_sessions}
            </div>
            <Link to="/sessions" className="mt-1 inline-block text-[11px] text-slate-400 hover:text-slate-200">
              查看全部并行会话 →
            </Link>
          </CardContent>
        </Card>

        <Link to="/approvals" className="block">
          <Card
            className={cn(
              'h-full transition-colors',
              pendingApprovals > 0
                ? 'border-amber-500/50 bg-amber-950/20 hover:bg-amber-950/30'
                : 'bg-slate-900/80 hover:border-slate-700',
            )}
          >
            <CardContent className="p-3.5">
              <div className="flex items-center justify-between text-[11px] text-slate-400">
                <span>待审批工单</span>
                <BellRing
                  className={cn(
                    'h-3.5 w-3.5',
                    pendingApprovals > 0 ? 'text-amber-400' : 'text-slate-500',
                  )}
                />
              </div>
              <div className="mt-1.5 flex items-baseline gap-2">
                <span
                  data-testid="overview-pending-count"
                  className={cn(
                    'font-mono text-2xl font-semibold tabular-nums',
                    pendingApprovals > 0 ? 'text-amber-300' : 'text-slate-50',
                  )}
                >
                  {pendingApprovals}
                </span>
                {pendingApprovals > 0 && (
                  <span className="rounded bg-amber-500/20 px-1.5 py-0.5 text-[10px] font-medium text-amber-300">
                    需立即处理
                  </span>
                )}
              </div>
              <div className="mt-1 text-[11px] text-amber-400/90">直达审批中心 →</div>
            </CardContent>
          </Card>
        </Link>

        <Card className="bg-slate-900/80">
          <CardContent className="p-3.5">
            <div className="flex items-center justify-between text-[11px] text-slate-400">
              <span>活跃映射</span>
              <Layers className="h-3.5 w-3.5 text-sky-400" />
            </div>
            <div className="mt-1.5 font-mono text-2xl font-semibold tabular-nums text-slate-50">
              {summary.active_mappings}
            </div>
            <div className="mt-1 text-[11px] text-slate-500">TCP / UDP 公网监听中</div>
          </CardContent>
        </Card>

        <Card className="bg-slate-900/80">
          <CardContent className="p-3.5">
            <div className="flex items-center justify-between text-[11px] text-slate-400">
              <span>活跃并发连接</span>
              <Activity className="h-3.5 w-3.5 text-emerald-400" />
            </div>
            <div className="mt-1.5 font-mono text-2xl font-semibold tabular-nums text-slate-50">
              {summary.active_conns}
            </div>
            <div className="mt-1 text-[11px] text-slate-500">实时穿透数据子流与 NAT 流</div>
          </CardContent>
        </Card>

        <Card className="bg-slate-900/80">
          <CardContent className="p-3.5">
            <div className="flex items-center justify-between text-[11px] text-slate-400">
              <span>端口池使用率</span>
              <Network className="h-3.5 w-3.5 text-violet-400" />
            </div>
            <div className="mt-1.5 flex items-baseline justify-between">
              <span className="font-mono text-xl font-semibold tabular-nums text-slate-50">
                {poolUsagePct}%
              </span>
              <span className="font-mono text-[11px] tabular-nums text-slate-400">
                {summary.port_pool_used} / {summary.port_pool_total}
              </span>
            </div>
            <div className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-slate-800">
              <div
                className={cn(
                  'h-full rounded-full transition-all',
                  poolUsagePct >= 85 ? 'bg-rose-500' : poolUsagePct >= 65 ? 'bg-amber-400' : 'bg-sky-500',
                )}
                style={{ width: `${poolUsagePct}%` }}
              />
            </div>
          </CardContent>
        </Card>

        <LiveThroughputCard fallbackRx={summary.rx_bps} fallbackTx={summary.tx_bps} />

        <Card className="bg-slate-900/80">
          <CardContent className="p-3.5">
            <div className="flex items-center justify-between text-[11px] text-slate-400">
              <span>累计转发流量</span>
              <HardDrive className="h-3.5 w-3.5 text-slate-400" />
            </div>
            <div className="mt-1.5 space-y-0.5 font-mono text-xs tabular-nums">
              <div className="flex items-center justify-between">
                <span className="text-slate-400">总入站</span>
                <span className="font-semibold text-slate-100">
                  {formatBytes(summary.bytes_in_total)}
                </span>
              </div>
              <div className="flex items-center justify-between">
                <span className="text-slate-400">总出站</span>
                <span className="font-semibold text-slate-100">
                  {formatBytes(summary.bytes_out_total)}
                </span>
              </div>
            </div>
          </CardContent>
        </Card>
      </div>

      {/* Interactive Offline Vector World Map */}
      <OfflineTopologyMap
        serverNode={serverNode}
        nodes={mapNodes}
        selectedSessionId={selectedSessionId}
        onSelectSession={(node) => setSelectedSessionId(node.session_id)}
      />

      {/* Quick Live Sessions Summary Table */}
      <Card>
        <div className="flex items-center justify-between border-b border-slate-800 px-4 py-3">
          <div className="text-sm font-semibold text-slate-100">近期活跃与待审会话</div>
          <Link to="/sessions" className="text-xs text-sky-400 hover:underline">
            查看全部会话 →
          </Link>
        </div>
        <div className="divide-y divide-slate-800/70">
          {mapNodes.length === 0 ? (
            <div className="px-4 py-8 text-center text-xs text-slate-500">
              暂无在线或近期会话记录
            </div>
          ) : (
            mapNodes.slice(0, 8).map((node) => (
              <div
                key={node.session_id}
                onClick={() => setSelectedSessionId(node.session_id)}
                className="flex cursor-pointer flex-wrap items-center justify-between gap-3 px-4 py-2.5 text-xs transition-colors hover:bg-slate-800/40"
              >
                <div className="flex min-w-0 items-center gap-2.5">
                  <SessionStatusBadge status={node.status} />
                  <span className="truncate font-medium text-slate-100">{node.identity_name}</span>
                  {node.session_remark && (
                    <span className="truncate text-slate-400">({node.session_remark})</span>
                  )}
                </div>
                <div className="flex flex-wrap items-center gap-4 font-mono text-[11px] tabular-nums text-slate-400">
                  <span>{node.remote_ip}</span>
                  <span className="font-sans">{formatGeoLocation(node)}</span>
                  <span>{node.active_mappings} 映射</span>
                  <span>{node.active_conns} 连接</span>
                  <ServerCountdown expiresAtMs={node.expires_at_ms} />
                </div>
              </div>
            ))
          )}
        </div>
      </Card>

      {/* Right Detail Drawer */}
      <SessionMapDrawer node={selectedNode} onClose={() => setSelectedSessionId(null)} />
    </div>
  );
}
