import { useState } from 'react';
import { Link } from 'react-router-dom';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import {
  Activity,
  ExternalLink,
  Globe,
  Layers,
  MapPin,
  Power,
  Wifi,
} from 'lucide-react';
import { disconnectSession } from '@/api/endpoints';
import { getErrorMessage } from '@/api/client';
import { queryKeys } from '@/api/queryKeys';
import type { MapSessionNode } from '@/types/api';
import { isSessionNonTerminal } from '@/types/protocol';
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetFooter,
  SheetHeader,
  SheetTitle,
} from '@/components/ui/sheet';
import { Button } from '@/components/ui/button';
import { SessionStatusBadge } from '@/components/ui/status-badges';
import { ServerCountdown } from '@/components/ui/countdown';
import { ConfirmDialog } from '@/components/ui/confirm-dialog';
import { pushToast } from '@/components/ui/toast-store';
import { useLiveSessionMetrics } from '@/realtime/realtimeStore';
import { formatGeoLocation, formatTimestamp } from '@/lib/utils';

export interface SessionMapDrawerProps {
  node: MapSessionNode | null;
  onClose: () => void;
}

export function SessionMapDrawer({ node, onClose }: SessionMapDrawerProps) {
  const queryClient = useQueryClient();
  const [confirmOpen, setConfirmOpen] = useState(false);
  const live = useLiveSessionMetrics(node?.session_id ?? '');

  const disconnectMutation = useMutation({
    mutationFn: (reason?: string) => {
      if (!node) throw new Error('未选中会话');
      return disconnectSession(node.session_id, reason ? { reason } : undefined);
    },
    onSuccess: (res) => {
      pushToast({
        title: '会话已强制断开',
        description: `已释放 ${res.released_ports_count} 个公网端口并转入冷却隔离`,
        variant: 'success',
      });
      setConfirmOpen(false);
      onClose();
      void queryClient.invalidateQueries({ queryKey: queryKeys.overview });
      void queryClient.invalidateQueries({ queryKey: queryKeys.sessionsAll });
    },
    onError: (err) => {
      pushToast({
        title: '强制断开失败',
        description: getErrorMessage(err),
        variant: 'destructive',
      });
    },
  });

  const activeConns = live?.active_conns ?? node?.active_conns ?? 0;
  const rttMs = live?.rtt_ms ?? node?.rtt_ms ?? 0;
  const canDisconnect = node ? isSessionNonTerminal(node.status) : false;

  return (
    <>
      <Sheet open={Boolean(node)} onOpenChange={(open) => !open && onClose()}>
        <SheetContent data-testid="session-map-drawer">
          {node && (
            <>
              <SheetHeader>
                <div className="flex items-center gap-2">
                  <SheetTitle className="truncate">{node.identity_name}</SheetTitle>
                  <SessionStatusBadge status={node.status} />
                </div>
                <SheetDescription>
                  {node.session_remark || `会话 ID: ${node.session_id}`}
                </SheetDescription>
              </SheetHeader>

              <div className="mt-4 space-y-4 overflow-y-auto pr-1">
                <div className="grid grid-cols-2 gap-2.5">
                  <div className="rounded-md border border-slate-800 bg-slate-950/60 p-3">
                    <div className="flex items-center gap-1.5 text-[11px] text-slate-400">
                      <Layers className="h-3.5 w-3.5 text-sky-400" />
                      <span>活跃映射</span>
                    </div>
                    <div className="mt-1 font-mono text-xl font-semibold tabular-nums text-slate-100">
                      {node.active_mappings}
                    </div>
                  </div>
                  <div className="rounded-md border border-slate-800 bg-slate-950/60 p-3">
                    <div className="flex items-center gap-1.5 text-[11px] text-slate-400">
                      <Activity className="h-3.5 w-3.5 text-emerald-400" />
                      <span>活跃连接</span>
                    </div>
                    <div className="mt-1 font-mono text-xl font-semibold tabular-nums text-emerald-300">
                      {activeConns}
                    </div>
                  </div>
                </div>

                <div className="divide-y divide-slate-800/80 rounded-md border border-slate-800 bg-slate-950/50 text-xs">
                  <div className="flex items-center justify-between px-3 py-2.5">
                    <span className="text-slate-400">剩余倒计时（服务端校准）</span>
                    <ServerCountdown expiresAtMs={node.expires_at_ms} showIcon />
                  </div>
                  <div className="flex items-center justify-between px-3 py-2.5">
                    <span className="text-slate-400">到期时间</span>
                    <span className="font-mono tabular-nums text-slate-200">
                      {formatTimestamp(node.expires_at_ms)}
                    </span>
                  </div>
                  <div className="flex items-center justify-between px-3 py-2.5">
                    <span className="flex items-center gap-1.5 text-slate-400">
                      <Globe className="h-3.5 w-3.5" />
                      来源公网 IP
                    </span>
                    <span className="font-mono text-slate-200">{node.remote_ip}</span>
                  </div>
                  <div className="flex items-center justify-between px-3 py-2.5">
                    <span className="flex items-center gap-1.5 text-slate-400">
                      <MapPin className="h-3.5 w-3.5" />
                      地理归属
                    </span>
                    <span className="text-slate-200">{formatGeoLocation(node)}</span>
                  </div>
                  <div className="flex items-center justify-between px-3 py-2.5">
                    <span className="flex items-center gap-1.5 text-slate-400">
                      <Wifi className="h-3.5 w-3.5" />
                      隧道 RTT 延迟
                    </span>
                    <span className="font-mono tabular-nums text-slate-200">{rttMs} ms</span>
                  </div>
                </div>
              </div>

              <SheetFooter>
                {canDisconnect && (
                  <Button
                    type="button"
                    variant="destructive"
                    onClick={() => setConfirmOpen(true)}
                  >
                    <Power className="h-3.5 w-3.5" />
                    强制断开
                  </Button>
                )}
                <Button asChild>
                  <Link to={`/sessions/${node.session_id}`} onClick={onClose}>
                    查看完整详情
                    <ExternalLink className="h-3.5 w-3.5" />
                  </Link>
                </Button>
              </SheetFooter>
            </>
          )}
        </SheetContent>
      </Sheet>

      {node && (
        <ConfirmDialog
          open={confirmOpen}
          onOpenChange={setConfirmOpen}
          title="强制断开会话"
          description={`即将立即中断标识「${node.identity_name}」的当前会话，关闭其全部公网监听端口并将端口转入冷却隔离期。`}
          confirmLabel="确认强制断开"
          impact={{
            onlineSessions: 1,
            activeMappings: node.active_mappings,
            activeConnections: activeConns,
            note: '客户端将收到终止通知并停止自动重连。',
          }}
          reasonLabel="断开说明（可选）"
          reasonPlaceholder="例如：现场作业已结束或发现异常访问"
          loading={disconnectMutation.isPending}
          onConfirm={(reason) => disconnectMutation.mutate(reason)}
        />
      )}
    </>
  );
}
