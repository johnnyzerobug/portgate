import { useEffect, useState, type FormEvent } from 'react';
import { Link } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Network, Plus, Save, Trash2 } from 'lucide-react';
import {
  fetchPortPoolConfig,
  fetchPortPoolLeases,
  updatePortPoolConfig,
} from '@/api/endpoints';
import { getErrorMessage } from '@/api/client';
import { queryKeys } from '@/api/queryKeys';
import type { PortRange } from '@/types/api';
import {
  LEASE_STATUSES,
  LEASE_STATUS_LABELS,
  MAPPING_PROTOCOLS,
  type LeaseStatus,
  type MappingProtocol,
} from '@/types/protocol';
import { validatePortPoolConfig } from '@/lib/validation';
import { formatDurationSec, formatTimestamp } from '@/lib/utils';
import { AccessRuleManager } from '@/components/access/AccessRuleManager';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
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
import { LeaseStatusBadge, ProtocolBadge } from '@/components/ui/status-badges';
import { ServerCountdown } from '@/components/ui/countdown';
import { Pagination } from '@/components/ui/pagination';
import { pushToast } from '@/components/ui/toast-store';

export function PortPoolPage() {
  const queryClient = useQueryClient();

  const [ranges, setRanges] = useState<PortRange[]>([{ start: 20000, end: 29999 }]);
  const [reservedInput, setReservedInput] = useState('');
  const [cooldownSec, setCooldownSec] = useState(600);
  const [configError, setConfigError] = useState<string | null>(null);

  const [leasePage, setLeasePage] = useState(1);
  const [leaseStatus, setLeaseStatus] = useState<LeaseStatus | 'all'>('all');
  const [leaseProtocol, setLeaseProtocol] = useState<MappingProtocol | 'all'>('all');

  const { data: config, isLoading: configLoading } = useQuery({
    queryKey: queryKeys.portPoolConfig,
    queryFn: fetchPortPoolConfig,
  });

  useEffect(() => {
    if (config) {
      setRanges(config.ranges.length ? config.ranges : [{ start: 20000, end: 29999 }]);
      setReservedInput(config.reserved_ports.join(', '));
      setCooldownSec(config.cooldown_sec);
    }
  }, [config]);

  const leaseParams = {
    page: leasePage,
    page_size: 20,
    ...(leaseStatus !== 'all' ? { status: leaseStatus } : {}),
    ...(leaseProtocol !== 'all' ? { protocol: leaseProtocol } : {}),
  };

  const { data: leases, isLoading: leasesLoading } = useQuery({
    queryKey: queryKeys.portPoolLeases(leaseParams),
    queryFn: () => fetchPortPoolLeases(leaseParams),
  });

  const saveConfigMutation = useMutation({
    mutationFn: updatePortPoolConfig,
    onSuccess: () => {
      pushToast({
        title: '端口池配置已保存并即时生效',
        description: '新配置仅约束后续新分配，不影响已分配租约',
        variant: 'success',
      });
      setConfigError(null);
      void queryClient.invalidateQueries({ queryKey: queryKeys.portPoolConfig });
      void queryClient.invalidateQueries({ queryKey: queryKeys.overview });
    },
    onError: (err) => setConfigError(getErrorMessage(err)),
  });

  const handleSaveConfig = (e: FormEvent) => {
    e.preventDefault();
    const reservedList = reservedInput
      .split(/[\s,，]+/)
      .map((s) => s.trim())
      .filter(Boolean)
      .map((s) => Number(s));

    if (reservedList.some((n) => !Number.isInteger(n))) {
      setConfigError('保留端口列表包含非整数项，请使用英文逗号或空格分隔端口号');
      return;
    }

    const validationErr = validatePortPoolConfig({
      ranges,
      reserved_ports: reservedList,
      cooldown_sec: cooldownSec,
    });
    if (validationErr) {
      setConfigError(validationErr);
      return;
    }

    setConfigError(null);
    saveConfigMutation.mutate({
      ranges,
      reserved_ports: Array.from(new Set(reservedList)).sort((a, b) => a - b),
      cooldown_sec: cooldownSec,
    });
  };

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-lg font-semibold tracking-tight text-slate-50">端口池与安全策略</h1>
        <p className="text-xs text-slate-400">
          配置公网自动分配端口区间、排除保留端口、冷却隔离时长，查看实时租约与全局默认来源白名单
        </p>
      </div>

      {/* Pool Stats */}
      {config && (
        <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
          <Card>
            <CardContent className="p-3.5">
              <div className="text-[11px] text-slate-400">端口池总容量</div>
              <div className="mt-1 font-mono text-2xl font-semibold tabular-nums text-slate-100">
                {config.stats.total}
              </div>
            </CardContent>
          </Card>
          <Card>
            <CardContent className="p-3.5">
              <div className="text-[11px] text-slate-400">已分配监听中</div>
              <div className="mt-1 font-mono text-2xl font-semibold tabular-nums text-emerald-300">
                {config.stats.allocated}
              </div>
            </CardContent>
          </Card>
          <Card>
            <CardContent className="p-3.5">
              <div className="text-[11px] text-slate-400">冷却隔离中</div>
              <div className="mt-1 font-mono text-2xl font-semibold tabular-nums text-amber-300">
                {config.stats.cooling}
              </div>
            </CardContent>
          </Card>
          <Card>
            <CardContent className="p-3.5">
              <div className="text-[11px] text-slate-400">当前可分配</div>
              <div className="mt-1 font-mono text-2xl font-semibold tabular-nums text-sky-300">
                {config.stats.available}
              </div>
            </CardContent>
          </Card>
        </div>
      )}

      {/* Config + Global Whitelist */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-1.5">
              <Network className="h-4 w-4 text-sky-400" />
              <span>端口池区间与冷却配置</span>
            </CardTitle>
            <CardDescription>
              释放的端口进入冷却期，期间仅原会话断网恢复可认领，防止外部访问者串线至下一现场。
            </CardDescription>
          </CardHeader>
          <CardContent>
            {configLoading ? (
              <div className="py-6 text-center text-xs text-slate-500">加载配置中...</div>
            ) : (
              <form onSubmit={handleSaveConfig} className="space-y-4">
                {configError && (
                  <div
                    role="alert"
                    className="rounded-md border border-rose-500/40 bg-rose-950/30 px-3 py-2 text-xs text-rose-200"
                  >
                    {configError}
                  </div>
                )}

                <div className="space-y-2">
                  <div className="flex items-center justify-between">
                    <Label>允许分配的端口区间</Label>
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      onClick={() => setRanges((prev) => [...prev, { start: 30000, end: 30999 }])}
                    >
                      <Plus className="h-3 w-3" />
                      添加区间
                    </Button>
                  </div>

                  <div className="space-y-2">
                    {ranges.map((r, idx) => (
                      <div key={idx} className="flex items-center gap-2">
                        <Input
                          type="number"
                          aria-label={`区间 ${idx + 1} 起始端口`}
                          value={r.start}
                          onChange={(e) =>
                            setRanges((prev) =>
                              prev.map((item, i) =>
                                i === idx ? { ...item, start: Number(e.target.value) } : item,
                              ),
                            )
                          }
                        />
                        <span className="text-slate-500">—</span>
                        <Input
                          type="number"
                          aria-label={`区间 ${idx + 1} 结束端口`}
                          value={r.end}
                          onChange={(e) =>
                            setRanges((prev) =>
                              prev.map((item, i) =>
                                i === idx ? { ...item, end: Number(e.target.value) } : item,
                              ),
                            )
                          }
                        />
                        {ranges.length > 1 && (
                          <Button
                            type="button"
                            variant="ghost"
                            size="icon-sm"
                            aria-label="删除端口区间"
                            onClick={() => setRanges((prev) => prev.filter((_, i) => i !== idx))}
                          >
                            <Trash2 className="h-3.5 w-3.5 text-rose-400" />
                          </Button>
                        )}
                      </div>
                    ))}
                  </div>
                </div>

                <div className="space-y-1.5">
                  <Label htmlFor="reserved-ports-input">排除保留端口（逗号分隔）</Label>
                  <Input
                    id="reserved-ports-input"
                    value={reservedInput}
                    onChange={(e) => setReservedInput(e.target.value)}
                    placeholder="例如：22222, 25565, 27017"
                  />
                </div>

                <div className="space-y-1.5">
                  <Label htmlFor="cooldown-sec-input">端口释放冷却时长（60-86400 秒）</Label>
                  <Input
                    id="cooldown-sec-input"
                    type="number"
                    min={60}
                    max={86400}
                    value={cooldownSec}
                    onChange={(e) => setCooldownSec(Number(e.target.value))}
                  />
                  <p className="text-[11px] text-slate-500">
                    当前设置：{formatDurationSec(cooldownSec)}
                  </p>
                </div>

                <Button type="submit" disabled={saveConfigMutation.isPending}>
                  <Save className="h-3.5 w-3.5" />
                  {saveConfigMutation.isPending ? '保存中...' : '保存端口池配置'}
                </Button>
              </form>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>全局默认来源 IP 白名单</CardTitle>
            <CardDescription>
              当单映射与会话级均未配置白名单时，自动应用此处全局默认 CIDR 规则；三级均空则默认放行。
            </CardDescription>
          </CardHeader>
          <CardContent>
            <AccessRuleManager scopeType="global" />
          </CardContent>
        </Card>
      </div>

      {/* Live Leases Table */}
      <Card>
        <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-2 space-y-0">
          <div>
            <CardTitle>当前端口租约与冷却视图</CardTitle>
            <CardDescription>实时展示所有已占用与冷却隔离中的 TCP / UDP 公网端口</CardDescription>
          </div>
          <div className="flex items-center gap-2">
            <select
              aria-label="筛选租约状态"
              value={leaseStatus}
              onChange={(e) => {
                setLeaseStatus(e.target.value as LeaseStatus | 'all');
                setLeasePage(1);
              }}
              className="h-8 rounded-md border border-slate-700/80 bg-slate-950/70 px-2.5 text-xs text-slate-100"
            >
              <option value="all">全部状态</option>
              {LEASE_STATUSES.map((st) => (
                <option key={st} value={st}>
                  {LEASE_STATUS_LABELS[st]}
                </option>
              ))}
            </select>

            <select
              aria-label="筛选租约协议"
              value={leaseProtocol}
              onChange={(e) => {
                setLeaseProtocol(e.target.value as MappingProtocol | 'all');
                setLeasePage(1);
              }}
              className="h-8 rounded-md border border-slate-700/80 bg-slate-950/70 px-2.5 text-xs text-slate-100"
            >
              <option value="all">全部协议</option>
              {MAPPING_PROTOCOLS.map((p) => (
                <option key={p} value={p}>
                  {p.toUpperCase()}
                </option>
              ))}
            </select>
          </div>
        </CardHeader>

        {leasesLoading ? (
          <div className="p-8 text-center text-xs text-slate-500">加载端口租约中...</div>
        ) : !leases || leases.items.length === 0 ? (
          <div className="p-8 text-center text-xs text-slate-500">暂无符合条件的端口租约</div>
        ) : (
          <>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>公网端口</TableHead>
                  <TableHead>协议</TableHead>
                  <TableHead>租约状态</TableHead>
                  <TableHead>所属标识 / 会话</TableHead>
                  <TableHead>分配时间</TableHead>
                  <TableHead>冷却截止 / 倒计时</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {leases.items.map((lease) => (
                  <TableRow key={`${lease.protocol}-${lease.port}`}>
                    <TableCell className="font-mono font-semibold text-sky-300">
                      :{lease.port}
                    </TableCell>
                    <TableCell>
                      <ProtocolBadge protocol={lease.protocol} />
                    </TableCell>
                    <TableCell>
                      <LeaseStatusBadge status={lease.status} />
                    </TableCell>
                    <TableCell>
                      <Link
                        to={`/identities/${lease.identity_id}`}
                        className="font-medium text-slate-100 hover:text-sky-400"
                      >
                        {lease.identity_name || lease.identity_id.slice(0, 8)}
                      </Link>
                      {lease.session_id && (
                        <div>
                          <Link
                            to={`/sessions/${lease.session_id}`}
                            className="font-mono text-[11px] text-slate-400 hover:text-sky-300"
                          >
                            会话 {lease.session_id.slice(0, 8)}
                          </Link>
                        </div>
                      )}
                    </TableCell>
                    <TableCell className="font-mono text-[11px] tabular-nums text-slate-400">
                      {formatTimestamp(lease.allocated_at_ms)}
                    </TableCell>
                    <TableCell>
                      {lease.status === 'cooling' && lease.cooldown_until_ms ? (
                        <ServerCountdown
                          expiresAtMs={lease.cooldown_until_ms}
                          expiredText="冷却已结束"
                        />
                      ) : (
                        <span className="text-slate-500">—</span>
                      )}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>

            <Pagination
              page={leases.page}
              pageSize={leases.page_size}
              total={leases.total}
              onPageChange={setLeasePage}
            />
          </>
        )}
      </Card>
    </div>
  );
}
