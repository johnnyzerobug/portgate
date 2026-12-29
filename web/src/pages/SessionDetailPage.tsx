import { useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  ArrowLeft,
  Check,
  ClipboardList,
  Clock,
  Copy,
  Pause,
  Play,
  Power,
  Shield,
  Trash2,
} from 'lucide-react';
import {
  adjustSessionTtl,
  deleteMapping,
  disconnectSession,
  fetchSessionDetail,
  fetchSystemSettings,
  toggleMapping,
} from '@/api/endpoints';
import { getErrorMessage } from '@/api/client';
import { queryKeys } from '@/api/queryKeys';
import type { SocketMappingItem } from '@/types/api';
import {
  isSessionNonTerminal,
  PLATFORM_LABELS,
  TERMINATE_REASON_LABELS,
  type AdjustTtlMode,
} from '@/types/protocol';
import {
  copyTextToClipboard,
  formatBytes,
  formatDurationSec,
  formatGeoLocation,
  formatPublicAddress,
  formatTimestamp,
  fromDatetimeLocalValue,
  toDatetimeLocalValue,
} from '@/lib/utils';
import { useLiveMappingMetrics, useLiveSessionMetrics } from '@/realtime/realtimeStore';
import { AccessRuleManager } from '@/components/access/AccessRuleManager';
import { ApprovalDiffView } from '@/components/approvals/ApprovalDiffView';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetHeader,
  SheetTitle,
} from '@/components/ui/sheet';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import {
  ApprovalStatusBadge,
  ApprovalTypeBadge,
  MappingStatusBadge,
  ProtocolBadge,
  SessionStatusBadge,
  TargetHealthBadge,
} from '@/components/ui/status-badges';
import { ServerCountdown } from '@/components/ui/countdown';
import { ConfirmDialog } from '@/components/ui/confirm-dialog';
import { pushToast } from '@/components/ui/toast-store';

/**
 * Isolated telemetry cell so `traffic.tick` updates connections & byte counts
 * in-place without re-rendering the outer session page skeleton or table.
 */
function MappingLiveMetricsCells({ mapping }: { mapping: SocketMappingItem }) {
  const live = useLiveMappingMetrics(mapping.id);
  const activeConns = live?.active_conns ?? mapping.active_conns;
  const bytesIn = live?.bytes_in ?? mapping.bytes_in;
  const bytesOut = live?.bytes_out ?? mapping.bytes_out;

  return (
    <>
      <TableCell className="font-mono tabular-nums text-emerald-300">{activeConns}</TableCell>
      <TableCell className="font-mono text-[11px] tabular-nums text-slate-300">
        <div>↓ {formatBytes(bytesIn)}</div>
        <div className="text-slate-400">↑ {formatBytes(bytesOut)}</div>
      </TableCell>
    </>
  );
}

export function SessionDetailPage() {
  const { id = '' } = useParams();
  const queryClient = useQueryClient();

  const [disconnectOpen, setDisconnectOpen] = useState(false);
  const [ttlOpen, setTtlOpen] = useState(false);
  const [ttlMode, setTtlMode] = useState<AdjustTtlMode>('extend_sec');
  const [ttlExtendSec, setTtlExtendSec] = useState(3600);
  const [ttlDatetime, setTtlDatetime] = useState('');
  const [ttlNote, setTtlNote] = useState('');

  const [deletingMapping, setDeletingMapping] = useState<SocketMappingItem | null>(null);
  const [whitelistMapping, setWhitelistMapping] = useState<SocketMappingItem | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const { data, isLoading, isError, error } = useQuery({
    queryKey: queryKeys.sessionDetail(id),
    queryFn: () => fetchSessionDetail(id),
    enabled: Boolean(id),
  });

  const { data: settings } = useQuery({
    queryKey: queryKeys.systemSettings,
    queryFn: fetchSystemSettings,
    staleTime: 60_000,
  });

  const liveSession = useLiveSessionMetrics(id);

  const refresh = () => {
    void queryClient.invalidateQueries({ queryKey: queryKeys.sessionDetail(id) });
    void queryClient.invalidateQueries({ queryKey: queryKeys.sessionsAll });
    void queryClient.invalidateQueries({ queryKey: queryKeys.overview });
  };

  const disconnectMutation = useMutation({
    mutationFn: (reason?: string) =>
      disconnectSession(id, reason ? { reason } : undefined),
    onSuccess: (res) => {
      pushToast({
        title: '会话已强制断开',
        description: `释放 ${res.released_ports_count} 个公网端口并进入冷却隔离`,
        variant: 'success',
      });
      setDisconnectOpen(false);
      refresh();
    },
    onError: (err) =>
      pushToast({ title: '强断失败', description: getErrorMessage(err), variant: 'destructive' }),
  });

  const ttlMutation = useMutation({
    mutationFn: () => {
      if (ttlMode === 'extend_sec') {
        return adjustSessionTtl(id, {
          mode: 'extend_sec',
          value: ttlExtendSec,
          note: ttlNote.trim() || undefined,
        });
      }
      const targetMs = fromDatetimeLocalValue(ttlDatetime);
      if (!targetMs) {
        throw new Error('请选择有效的目标到期时间');
      }
      return adjustSessionTtl(id, {
        mode: 'set_expires_at_ms',
        value: targetMs,
        note: ttlNote.trim() || undefined,
      });
    },
    onSuccess: (res) => {
      pushToast({
        title: '会话到期时间已更新',
        description: `新到期时间：${formatTimestamp(res.expires_at_ms)}`,
        variant: 'success',
      });
      setTtlOpen(false);
      setTtlNote('');
      refresh();
    },
    onError: (err) =>
      pushToast({ title: '调整时长失败', description: getErrorMessage(err), variant: 'destructive' }),
  });

  const toggleMappingMutation = useMutation({
    mutationFn: ({ mappingId, paused }: { mappingId: string; paused: boolean }) =>
      toggleMapping(mappingId, { paused }),
    onSuccess: (updated) => {
      pushToast({
        title: updated.status === 'paused_by_admin' ? '映射已停用（保留端口粘性）' : '映射已恢复监听',
        variant: 'success',
      });
      refresh();
    },
    onError: (err) =>
      pushToast({ title: '切换映射状态失败', description: getErrorMessage(err), variant: 'destructive' }),
  });

  const deleteMappingMutation = useMutation({
    mutationFn: (mappingId: string) => deleteMapping(mappingId),
    onSuccess: () => {
      pushToast({
        title: '已删除单条映射',
        description: '公网端口已停止监听并转入冷却期',
        variant: 'default',
      });
      setDeletingMapping(null);
      refresh();
    },
    onError: (err) =>
      pushToast({ title: '删除映射失败', description: getErrorMessage(err), variant: 'destructive' }),
  });

  if (isLoading) {
    return <div className="p-8 text-center text-xs text-slate-500">加载会话详情中...</div>;
  }

  if (isError || !data) {
    return (
      <Card className="border-rose-500/30 bg-rose-950/20">
        <CardContent className="space-y-3 py-8 text-center">
          <div className="text-sm text-rose-200">加载会话详情失败：{getErrorMessage(error)}</div>
          <Button asChild variant="outline" size="sm">
            <Link to="/sessions">返回会话列表</Link>
          </Button>
        </CardContent>
      </Card>
    );
  }

  const publicHost = data.public_host || settings?.public_host || window.location.hostname;
  const activeConns = liveSession?.active_conns ?? data.active_conns;
  const rttMs = liveSession?.rtt_ms ?? data.rtt_ms;
  const canControl = isSessionNonTerminal(data.status);

  const sessionRules = data.access_rules.filter((r) => r.scope_type === 'session');
  const getMappingRuleCount = (mappingId: string) =>
    data.access_rules.filter((r) => r.scope_type === 'mapping' && r.scope_id === mappingId).length;

  const handleCopySingleAddress = async (mapping: SocketMappingItem) => {
    if (!mapping.public_port) return;
    const addr = formatPublicAddress(publicHost, mapping.public_port);
    const ok = await copyTextToClipboard(addr);
    if (ok) {
      setCopiedId(mapping.id);
      pushToast({ title: `已复制 ${addr}`, variant: 'success', durationMs: 2500 });
      setTimeout(() => setCopiedId(null), 1800);
    }
  };

  const handleCopyFullManifest = async () => {
    const activeItems = data.mappings.filter((m) => m.public_port && m.status === 'listening');
    if (activeItems.length === 0) {
      pushToast({ title: '当前无可复制的公网监听地址', variant: 'warning' });
      return;
    }
    const header = [
      `# PortGate 公网访问清单 · ${data.identity_name}${data.session_remark ? ` (${data.session_remark})` : ''}`,
      `# 到期时间: ${formatTimestamp(data.expires_at_ms)}`,
    ];
    const lines = activeItems.map((m) => {
      const pub = formatPublicAddress(publicHost, m.public_port);
      const target = `${m.target_ip}:${m.target_port}`;
      const note = m.remark ? ` # ${m.remark}` : '';
      return `[${m.protocol.toUpperCase()}] ${pub} -> ${target}${note}`;
    });
    const ok = await copyTextToClipboard([...header, ...lines].join('\n'));
    if (ok) {
      pushToast({
        title: `已复制整次会话全部公网访问清单（${activeItems.length} 条）`,
        variant: 'success',
      });
    }
  };

  const openTtlDialog = () => {
    setTtlMode('extend_sec');
    setTtlExtendSec(3600);
    setTtlDatetime(toDatetimeLocalValue(data.expires_at_ms ?? Date.now() + 3600_000));
    setTtlNote('');
    setTtlOpen(true);
  };

  return (
    <div className="space-y-5">
      {/* Header */}
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="space-y-1">
          <Link
            to="/sessions"
            className="inline-flex items-center gap-1 text-xs text-slate-400 hover:text-sky-400"
          >
            <ArrowLeft className="h-3.5 w-3.5" />
            返回会话列表
          </Link>
          <div className="flex flex-wrap items-center gap-2">
            <h1 className="text-lg font-semibold text-slate-50">
              <Link to={`/identities/${data.identity_id}`} className="hover:text-sky-400">
                {data.identity_name}
              </Link>
            </h1>
            <SessionStatusBadge status={data.status} />
            {data.terminate_reason && (
              <span className="text-xs text-rose-300">
                （终止原因：{TERMINATE_REASON_LABELS[data.terminate_reason] ?? data.terminate_reason}）
              </span>
            )}
          </div>
          <p className="text-xs text-slate-400">
            {data.session_remark ? `${data.session_remark} · ` : ''}
            主机 <code className="font-mono text-slate-200">{data.hostname || '—'}</code> ·{' '}
            {PLATFORM_LABELS[data.platform]} ({data.arch}) v{data.client_version} · 实例{' '}
            <code className="font-mono text-slate-300">{data.instance_id}</code>
          </p>
        </div>

        {canControl && (
          <div className="flex flex-wrap items-center gap-2">
            <Button type="button" variant="outline" size="sm" onClick={openTtlDialog}>
              <Clock className="h-3.5 w-3.5" />
              调整到期时间
            </Button>
            <Button
              type="button"
              variant="destructive"
              size="sm"
              onClick={() => setDisconnectOpen(true)}
            >
              <Power className="h-3.5 w-3.5" />
              强制断开会话
            </Button>
          </div>
        )}
      </div>

      {/* Session Telemetry & Metadata Cards */}
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-5">
        <Card>
          <CardContent className="p-3">
            <div className="text-[11px] text-slate-400">服务端校准倒计时</div>
            <div className="mt-1 text-base font-semibold">
              <ServerCountdown expiresAtMs={data.expires_at_ms} showIcon />
            </div>
            <div className="mt-0.5 font-mono text-[10px] text-slate-500">
              到期 {formatTimestamp(data.expires_at_ms)}
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-3">
            <div className="text-[11px] text-slate-400">来源 IP / 地理归属</div>
            <div className="mt-1 font-mono text-xs font-medium text-slate-100">{data.remote_ip}</div>
            <div className="mt-0.5 text-[11px] text-slate-400">{formatGeoLocation(data)}</div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-3">
            <div className="text-[11px] text-slate-400">活跃映射 / 连接</div>
            <div className="mt-1 font-mono text-base font-semibold tabular-nums text-slate-100">
              {data.active_mappings} / <span className="text-emerald-300">{activeConns}</span>
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-3">
            <div className="text-[11px] text-slate-400">隧道 RTT / 凭证版本</div>
            <div className="mt-1 font-mono text-sm font-semibold tabular-nums text-slate-100">
              {rttMs} ms · v{data.secret_version}
            </div>
            <div className="mt-0.5 text-[10px] text-slate-500">
              心跳 {formatTimestamp(data.last_heartbeat_at_ms)}
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-3">
            <div className="text-[11px] text-slate-400">续期次数 / 累计授权</div>
            <div className="mt-1 font-mono text-sm font-semibold tabular-nums text-slate-100">
              {data.renew_count} 次 · {formatDurationSec(data.total_granted_sec)}
            </div>
          </CardContent>
        </Card>
      </div>

      {/* Tabs: Mappings | Session Whitelist | Approvals */}
      <Tabs defaultValue="mappings">
        <TabsList>
          <TabsTrigger value="mappings">Socket 映射 ({data.mappings.length})</TabsTrigger>
          <TabsTrigger value="whitelist">会话级白名单 ({sessionRules.length})</TabsTrigger>
          <TabsTrigger value="approvals">审批记录 ({data.approvals.length})</TabsTrigger>
        </TabsList>

        <TabsContent value="mappings">
          <Card>
            <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-2 space-y-0">
              <div>
                <CardTitle>Socket 映射明细表</CardTitle>
                <CardDescription>
                  支持单条停用（保留公网端口粘性）、恢复、删除及单映射级来源 IP 白名单控制
                </CardDescription>
              </div>
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => void handleCopyFullManifest()}
              >
                <ClipboardList className="h-3.5 w-3.5 text-sky-400" />
                一键复制整次会话公网访问清单
              </Button>
            </CardHeader>

            {data.mappings.length === 0 ? (
              <CardContent className="py-8 text-center text-xs text-slate-500">
                当前会话暂无 Socket 映射规则
              </CardContent>
            ) : (
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>协议</TableHead>
                    <TableHead>内网目标</TableHead>
                    <TableHead>公网访问地址</TableHead>
                    <TableHead>映射状态 / 健康度</TableHead>
                    <TableHead>并发连接</TableHead>
                    <TableHead>累计流量</TableHead>
                    <TableHead className="text-right">操作</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {data.mappings.map((m) => {
                    const pubAddr = formatPublicAddress(publicHost, m.public_port);
                    const isListening = m.status === 'listening';
                    const isPaused = m.status === 'paused_by_admin';
                    const canToggle = canControl && (isListening || isPaused);
                    const ruleCount = getMappingRuleCount(m.id);

                    return (
                      <TableRow key={m.id}>
                        <TableCell>
                          <ProtocolBadge protocol={m.protocol} />
                        </TableCell>
                        <TableCell>
                          <code className="font-mono text-xs text-slate-100">
                            {m.target_ip}:{m.target_port}
                          </code>
                          {m.remark && (
                            <div className="text-[11px] text-slate-400">{m.remark}</div>
                          )}
                        </TableCell>
                        <TableCell>
                          {m.public_port ? (
                            <div className="inline-flex items-center gap-1.5">
                              <code className="rounded bg-slate-950 px-2 py-0.5 font-mono text-xs text-sky-300">
                                {pubAddr}
                              </code>
                              <Button
                                type="button"
                                variant="ghost"
                                size="icon-sm"
                                aria-label={`复制 ${pubAddr}`}
                                onClick={() => void handleCopySingleAddress(m)}
                              >
                                {copiedId === m.id ? (
                                  <Check className="h-3.5 w-3.5 text-emerald-400" />
                                ) : (
                                  <Copy className="h-3.5 w-3.5 text-slate-400" />
                                )}
                              </Button>
                            </div>
                          ) : (
                            <span className="text-xs text-slate-500">未分配</span>
                          )}
                        </TableCell>
                        <TableCell>
                          <div className="flex flex-wrap items-center gap-1.5">
                            <MappingStatusBadge status={m.status} />
                            <TargetHealthBadge
                              health={m.target_health}
                              message={m.target_health_msg}
                            />
                          </div>
                        </TableCell>
                        <MappingLiveMetricsCells mapping={m} />
                        <TableCell className="text-right">
                          <div className="inline-flex items-center gap-1">
                            <Button
                              type="button"
                              variant="ghost"
                              size="sm"
                              title="管理该映射来源 IP 白名单"
                              onClick={() => setWhitelistMapping(m)}
                            >
                              <Shield className="h-3.5 w-3.5 text-sky-400" />
                              白名单{ruleCount > 0 ? `(${ruleCount})` : ''}
                            </Button>
                            {canToggle && (
                              <Button
                                type="button"
                                variant="ghost"
                                size="icon-sm"
                                title={isListening ? '停用映射' : '恢复映射'}
                                disabled={toggleMappingMutation.isPending}
                                onClick={() =>
                                  toggleMappingMutation.mutate({
                                    mappingId: m.id,
                                    paused: isListening,
                                  })
                                }
                              >
                                {isListening ? (
                                  <Pause className="h-3.5 w-3.5 text-amber-400" />
                                ) : (
                                  <Play className="h-3.5 w-3.5 text-emerald-400" />
                                )}
                              </Button>
                            )}
                            {m.status !== 'released' && (
                              <Button
                                type="button"
                                variant="ghost"
                                size="icon-sm"
                                title="删除映射并回收端口"
                                onClick={() => setDeletingMapping(m)}
                              >
                                <Trash2 className="h-3.5 w-3.5 text-rose-400" />
                              </Button>
                            )}
                          </div>
                        </TableCell>
                      </TableRow>
                    );
                  })}
                </TableBody>
              </Table>
            )}
          </Card>
        </TabsContent>

        <TabsContent value="whitelist">
          <Card>
            <CardContent className="p-4">
              <AccessRuleManager
                scopeType="session"
                scopeId={data.id}
                initialRules={sessionRules}
                title="会话级来源 IP 白名单"
                description="匹配优先级：单映射白名单 → 会话白名单 → 全局白名单。若当前会话配置了至少一条规则，将覆盖全局默认规则。"
                onChanged={refresh}
              />
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="approvals">
          <Card>
            <CardContent className="space-y-3 p-4">
              {data.approvals.length === 0 ? (
                <div className="py-6 text-center text-xs text-slate-500">
                  该会话暂无关联审批工单
                </div>
              ) : (
                data.approvals.map((app) => (
                  <div
                    key={app.id}
                    className="space-y-2 rounded-md border border-slate-800 bg-slate-950/60 p-3"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                      <div className="flex items-center gap-2">
                        <ApprovalTypeBadge type={app.request_type} />
                        <ApprovalStatusBadge status={app.status} />
                      </div>
                      <span className="font-mono text-[11px] text-slate-400">
                        {formatTimestamp(app.created_at_ms)}
                      </span>
                    </div>
                    <ApprovalDiffView item={app} />
                    {app.decision_note && (
                      <div className="text-xs text-slate-400">批复备注：{app.decision_note}</div>
                    )}
                  </div>
                ))
              )}
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>

      {/* Per-mapping Whitelist Drawer */}
      <Sheet open={Boolean(whitelistMapping)} onOpenChange={(open) => !open && setWhitelistMapping(null)}>
        <SheetContent>
          {whitelistMapping && (
            <>
              <SheetHeader>
                <SheetTitle>单映射来源白名单</SheetTitle>
                <SheetDescription>
                  [{whitelistMapping.protocol.toUpperCase()}] {whitelistMapping.target_ip}:
                  {whitelistMapping.target_port}
                  {whitelistMapping.public_port
                    ? ` (公网 :${whitelistMapping.public_port})`
                    : ''}
                </SheetDescription>
              </SheetHeader>
              <div className="mt-4 overflow-y-auto">
                <AccessRuleManager
                  scopeType="mapping"
                  scopeId={whitelistMapping.id}
                  description="单映射白名单拥有最高优先级，启用后仅放行此处配置的来源 CIDR。"
                  onChanged={refresh}
                />
              </div>
            </>
          )}
        </SheetContent>
      </Sheet>

      {/* Adjust TTL Modal */}
      <Dialog open={ttlOpen} onOpenChange={setTtlOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>手动调整会话到期时间</DialogTitle>
            <DialogDescription>
              调整后服务端权威到期时间将即时下推至客户端，覆盖原倒计时。
            </DialogDescription>
          </DialogHeader>

          <div className="space-y-4">
            <div className="flex gap-2">
              <Button
                type="button"
                size="sm"
                variant={ttlMode === 'extend_sec' ? 'default' : 'outline'}
                onClick={() => setTtlMode('extend_sec')}
              >
                按秒数延长/缩短
              </Button>
              <Button
                type="button"
                size="sm"
                variant={ttlMode === 'set_expires_at_ms' ? 'default' : 'outline'}
                onClick={() => setTtlMode('set_expires_at_ms')}
              >
                指定绝对到期时刻
              </Button>
            </div>

            {ttlMode === 'extend_sec' ? (
              <div className="space-y-2">
                <Label htmlFor="ttl-extend-input">增减秒数（正数延长，负数缩短）</Label>
                <Input
                  id="ttl-extend-input"
                  type="number"
                  value={ttlExtendSec}
                  onChange={(e) => setTtlExtendSec(Number(e.target.value))}
                />
                <div className="flex flex-wrap gap-1.5">
                  {[
                    { label: '-30 分钟', val: -1800 },
                    { label: '+1 小时', val: 3600 },
                    { label: '+2 小时', val: 7200 },
                    { label: '+4 小时', val: 14400 },
                  ].map((p) => (
                    <Button
                      key={p.label}
                      type="button"
                      size="sm"
                      variant="outline"
                      onClick={() => setTtlExtendSec(p.val)}
                    >
                      {p.label}
                    </Button>
                  ))}
                </div>
              </div>
            ) : (
              <div className="space-y-1.5">
                <Label htmlFor="ttl-absolute-input">目标到期时间</Label>
                <Input
                  id="ttl-absolute-input"
                  type="datetime-local"
                  value={ttlDatetime}
                  onChange={(e) => setTtlDatetime(e.target.value)}
                />
              </div>
            )}

            <div className="space-y-1.5">
              <Label htmlFor="ttl-note-input">变更备注（可选）</Label>
              <Input
                id="ttl-note-input"
                value={ttlNote}
                onChange={(e) => setTtlNote(e.target.value)}
                placeholder="例如：现场延长调试窗口"
                maxLength={255}
              />
            </div>
          </div>

          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => setTtlOpen(false)}>
              取消
            </Button>
            <Button
              type="button"
              disabled={ttlMutation.isPending}
              onClick={() => ttlMutation.mutate()}
            >
              {ttlMutation.isPending ? '更新中...' : '确认调整'}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Disconnect Session Confirm */}
      <ConfirmDialog
        open={disconnectOpen}
        onOpenChange={setDisconnectOpen}
        title="确认强制断开会话"
        description={`即将立刻中断标识「${data.identity_name}」的当前会话，关闭全部公网端口监听并转入冷却隔离。`}
        confirmLabel="确认强制断开"
        impact={{
          onlineSessions: 1,
          activeMappings: data.active_mappings,
          activeConnections: activeConns,
        }}
        reasonLabel="强断原因（可选）"
        loading={disconnectMutation.isPending}
        onConfirm={(reason) => disconnectMutation.mutate(reason)}
      />

      {/* Delete Mapping Confirm */}
      <ConfirmDialog
        open={Boolean(deletingMapping)}
        onOpenChange={(open) => !open && setDeletingMapping(null)}
        title="确认删除单条 Socket 映射"
        description={
          deletingMapping
            ? `即将删除映射 [${deletingMapping.protocol.toUpperCase()}] ${deletingMapping.target_ip}:${deletingMapping.target_port}，立即中断其所有活跃连接并释放公网端口入冷却期。`
            : ''
        }
        confirmLabel="确认删除映射"
        impact={
          deletingMapping
            ? {
                activeMappings: 1,
                activeConnections: deletingMapping.active_conns,
              }
            : undefined
        }
        loading={deleteMappingMutation.isPending}
        onConfirm={() => {
          if (deletingMapping) {
            deleteMappingMutation.mutate(deletingMapping.id);
          }
        }}
      />
    </div>
  );
}
