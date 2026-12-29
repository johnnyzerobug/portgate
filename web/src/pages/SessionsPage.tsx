import { useState } from 'react';
import { Link } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { Activity, ExternalLink, Search } from 'lucide-react';
import { fetchSessions } from '@/api/endpoints';
import { getErrorMessage } from '@/api/client';
import { queryKeys } from '@/api/queryKeys';
import {
  PLATFORMS,
  PLATFORM_LABELS,
  SESSION_STATUSES,
  SESSION_STATUS_LABELS,
  type Platform,
  type SessionStatus,
} from '@/types/protocol';
import { formatGeoLocation } from '@/lib/utils';
import { useLiveSessionMetrics } from '@/realtime/realtimeStore';
import { Button } from '@/components/ui/button';
import { Card, CardContent } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { SessionStatusBadge } from '@/components/ui/status-badges';
import { ServerCountdown } from '@/components/ui/countdown';
import { Pagination } from '@/components/ui/pagination';
import { EmptyState } from '@/components/ui/empty-state';

function LiveSessionConnCell({
  sessionId,
  fallbackMappings,
  fallbackConns,
  fallbackRtt,
}: {
  sessionId: string;
  fallbackMappings: number;
  fallbackConns: number;
  fallbackRtt: number;
}) {
  const live = useLiveSessionMetrics(sessionId);
  const conns = live?.active_conns ?? fallbackConns;
  const rtt = live?.rtt_ms ?? fallbackRtt;

  return (
    <div className="font-mono text-xs tabular-nums">
      <div className="text-slate-100">
        {fallbackMappings} 映射 · <span className="text-emerald-300">{conns}</span> 连接
      </div>
      <div className="text-[11px] text-slate-500">RTT {rtt} ms</div>
    </div>
  );
}

export function SessionsPage() {
  const [page, setPage] = useState(1);
  const [keyword, setKeyword] = useState('');
  const [statusFilter, setStatusFilter] = useState<SessionStatus | 'all'>('all');
  const [platformFilter, setPlatformFilter] = useState<Platform | 'all'>('all');

  const queryParams = {
    page,
    page_size: 20,
    ...(keyword.trim() ? { keyword: keyword.trim() } : {}),
    ...(statusFilter !== 'all' ? { status: statusFilter } : {}),
    ...(platformFilter !== 'all' ? { platform: platformFilter } : {}),
  };

  const { data, isLoading, isError, error } = useQuery({
    queryKey: queryKeys.sessions(queryParams),
    queryFn: () => fetchSessions(queryParams),
  });

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-lg font-semibold tracking-tight text-slate-50">会话与映射管理</h1>
        <p className="text-xs text-slate-400">
          查看各标识并行运行会话、来源地理归属、服务端校准倒计时，下钻精细控制每条 Socket 映射与白名单
        </p>
      </div>

      {/* Filters */}
      <Card>
        <CardContent className="flex flex-wrap items-center gap-2.5 p-3">
          <div className="relative min-w-[220px] flex-1">
            <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-slate-500" />
            <Input
              aria-label="搜索会话备注、主机名或 IP"
              className="pl-8"
              placeholder="搜索标识名、会话备注、主机名或来源 IP..."
              value={keyword}
              onChange={(e) => {
                setKeyword(e.target.value);
                setPage(1);
              }}
            />
          </div>

          <select
            aria-label="筛选会话状态"
            value={statusFilter}
            onChange={(e) => {
              setStatusFilter(e.target.value as SessionStatus | 'all');
              setPage(1);
            }}
            className="h-8 rounded-md border border-slate-700/80 bg-slate-950/70 px-2.5 text-xs text-slate-100"
          >
            <option value="all">全部会话状态</option>
            {SESSION_STATUSES.map((st) => (
              <option key={st} value={st}>
                {SESSION_STATUS_LABELS[st]}
              </option>
            ))}
          </select>

          <select
            aria-label="筛选客户端平台"
            value={platformFilter}
            onChange={(e) => {
              setPlatformFilter(e.target.value as Platform | 'all');
              setPage(1);
            }}
            className="h-8 rounded-md border border-slate-700/80 bg-slate-950/70 px-2.5 text-xs text-slate-100"
          >
            <option value="all">全部平台</option>
            {PLATFORMS.map((p) => (
              <option key={p} value={p}>
                {PLATFORM_LABELS[p]}
              </option>
            ))}
          </select>
        </CardContent>
      </Card>

      {/* Sessions Table */}
      <Card>
        {isLoading ? (
          <div className="p-8 text-center text-xs text-slate-500">加载会话列表中...</div>
        ) : isError ? (
          <div className="p-8 text-center text-xs text-rose-300">
            加载会话失败：{getErrorMessage(error)}
          </div>
        ) : !data || data.items.length === 0 ? (
          <EmptyState
            icon={<Activity className="h-5 w-5 text-sky-400" />}
            title="暂无符合条件的会话"
            description="现场客户端接入后将在此实时显示并行会话及其映射状态。"
          />
        ) : (
          <>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>状态</TableHead>
                  <TableHead>所属标识 / 会话备注</TableHead>
                  <TableHead>主机与客户端</TableHead>
                  <TableHead>来源 IP / 位置</TableHead>
                  <TableHead>实时负载</TableHead>
                  <TableHead>剩余倒计时</TableHead>
                  <TableHead className="text-right">详情</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {data.items.map((sess) => (
                  <TableRow key={sess.id}>
                    <TableCell>
                      <SessionStatusBadge status={sess.status} />
                    </TableCell>
                    <TableCell>
                      <Link
                        to={`/identities/${sess.identity_id}`}
                        className="font-semibold text-slate-100 hover:text-sky-400"
                      >
                        {sess.identity_name}
                      </Link>
                      <div className="text-[11px] text-slate-400">
                        {sess.session_remark || `实例 ${sess.instance_id.slice(0, 8)}`}
                      </div>
                    </TableCell>
                    <TableCell>
                      <div className="font-mono text-xs text-slate-200">{sess.hostname || '—'}</div>
                      <div className="text-[11px] text-slate-400">
                        {PLATFORM_LABELS[sess.platform]} {sess.arch} · v{sess.client_version}
                      </div>
                    </TableCell>
                    <TableCell>
                      <div className="font-mono text-xs text-slate-200">{sess.remote_ip}</div>
                      <div className="text-[11px] text-slate-400">{formatGeoLocation(sess)}</div>
                    </TableCell>
                    <TableCell>
                      <LiveSessionConnCell
                        sessionId={sess.id}
                        fallbackMappings={sess.active_mappings}
                        fallbackConns={sess.active_conns}
                        fallbackRtt={sess.rtt_ms}
                      />
                    </TableCell>
                    <TableCell>
                      <ServerCountdown expiresAtMs={sess.expires_at_ms} showIcon />
                    </TableCell>
                    <TableCell className="text-right">
                      <Button asChild variant="outline" size="sm">
                        <Link to={`/sessions/${sess.id}`}>
                          管理映射
                          <ExternalLink className="h-3 w-3" />
                        </Link>
                      </Button>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>

            <Pagination
              page={data.page}
              pageSize={data.page_size}
              total={data.total}
              onPageChange={setPage}
            />
          </>
        )}
      </Card>
    </div>
  );
}
