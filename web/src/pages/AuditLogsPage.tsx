import { Fragment, useState } from 'react';
import { Link } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { ChevronDown, ChevronRight, FileText, Search } from 'lucide-react';
import { fetchAuditLogs, fetchIdentities } from '@/api/endpoints';
import { getErrorMessage } from '@/api/client';
import { queryKeys } from '@/api/queryKeys';
import {
  AUDIT_EVENT_LABELS,
  AUDIT_EVENT_TYPES,
  type AuditEventType,
} from '@/types/protocol';
import { formatTimestamp, fromDatetimeLocalValue } from '@/lib/utils';
import { Card, CardContent } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { Badge } from '@/components/ui/badge';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { Pagination } from '@/components/ui/pagination';
import { EmptyState } from '@/components/ui/empty-state';

function formatDetailJson(raw: string): string {
  try {
    return JSON.stringify(JSON.parse(raw), null, 2);
  } catch {
    return raw || '{}';
  }
}

export function AuditLogsPage() {
  const [page, setPage] = useState(1);
  const [keyword, setKeyword] = useState('');
  const [identityId, setIdentityId] = useState('');
  const [eventType, setEventType] = useState<AuditEventType | 'all'>('all');
  const [fromInput, setFromInput] = useState('');
  const [toInput, setToInput] = useState('');
  const [expandedId, setExpandedId] = useState<string | null>(null);

  const { data: identitiesData } = useQuery({
    queryKey: queryKeys.identities({ page: 1, page_size: 100 }),
    queryFn: () => fetchIdentities({ page: 1, page_size: 100 }),
    staleTime: 60_000,
  });

  const fromMs = fromDatetimeLocalValue(fromInput) ?? undefined;
  const toMs = fromDatetimeLocalValue(toInput) ?? undefined;

  const queryParams = {
    page,
    page_size: 20,
    ...(keyword.trim() ? { keyword: keyword.trim() } : {}),
    ...(identityId ? { identity_id: identityId } : {}),
    ...(eventType !== 'all' ? { event_type: eventType } : {}),
    ...(fromMs ? { from_ms: fromMs } : {}),
    ...(toMs ? { to_ms: toMs } : {}),
  };

  const { data, isLoading, isError, error } = useQuery({
    queryKey: queryKeys.auditLogs(queryParams),
    queryFn: () => fetchAuditLogs(queryParams),
  });

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-lg font-semibold tracking-tight text-slate-50">审计日志</h1>
        <p className="text-xs text-slate-400">
          全量记录 16 类管理操作与隧道生命周期事件，脱敏存储且禁止记录任何明文凭证或转发载荷
        </p>
      </div>

      {/* Filters */}
      <Card>
        <CardContent className="grid grid-cols-1 gap-2.5 p-3 sm:grid-cols-2 lg:grid-cols-5">
          <div className="relative">
            <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-slate-500" />
            <Input
              aria-label="搜索审计关键字"
              className="pl-8"
              placeholder="搜索操作者、来源 IP 或详情..."
              value={keyword}
              onChange={(e) => {
                setKeyword(e.target.value);
                setPage(1);
              }}
            />
          </div>

          <select
            aria-label="按标识筛选审计日志"
            value={identityId}
            onChange={(e) => {
              setIdentityId(e.target.value);
              setPage(1);
            }}
            className="h-8 rounded-md border border-slate-700/80 bg-slate-950/70 px-2.5 text-xs text-slate-100"
          >
            <option value="">全部标识</option>
            {identitiesData?.items.map((item) => (
              <option key={item.id} value={item.id}>
                {item.name}
              </option>
            ))}
          </select>

          <select
            aria-label="按事件类型筛选审计日志"
            value={eventType}
            onChange={(e) => {
              setEventType(e.target.value as AuditEventType | 'all');
              setPage(1);
            }}
            className="h-8 rounded-md border border-slate-700/80 bg-slate-950/70 px-2.5 text-xs text-slate-100"
          >
            <option value="all">全部 16 类审计事件</option>
            {AUDIT_EVENT_TYPES.map((ev) => (
              <option key={ev} value={ev}>
                {AUDIT_EVENT_LABELS[ev]} ({ev})
              </option>
            ))}
          </select>

          <Input
            aria-label="开始时间"
            type="datetime-local"
            value={fromInput}
            onChange={(e) => {
              setFromInput(e.target.value);
              setPage(1);
            }}
          />

          <Input
            aria-label="结束时间"
            type="datetime-local"
            value={toInput}
            onChange={(e) => {
              setToInput(e.target.value);
              setPage(1);
            }}
          />
        </CardContent>
      </Card>

      {/* Logs Table */}
      <Card>
        {isLoading ? (
          <div className="p-8 text-center text-xs text-slate-500">加载审计日志中...</div>
        ) : isError ? (
          <div className="p-8 text-center text-xs text-rose-300">
            加载审计日志失败：{getErrorMessage(error)}
          </div>
        ) : !data || data.items.length === 0 ? (
          <EmptyState
            icon={<FileText className="h-5 w-5 text-slate-400" />}
            title="暂无符合条件的审计记录"
            description="尝试放宽时间范围或事件类型筛选条件。"
          />
        ) : (
          <>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead className="w-8" />
                  <TableHead>发生时间</TableHead>
                  <TableHead>事件类型</TableHead>
                  <TableHead>操作主体</TableHead>
                  <TableHead>来源 IP</TableHead>
                  <TableHead>关联对象</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {data.items.map((log) => {
                  const isExpanded = expandedId === log.id;
                  return (
                    <Fragment key={log.id}>
                      <TableRow
                        className="cursor-pointer"
                        onClick={() => setExpandedId(isExpanded ? null : log.id)}
                      >
                        <TableCell>
                          {isExpanded ? (
                            <ChevronDown className="h-3.5 w-3.5 text-sky-400" />
                          ) : (
                            <ChevronRight className="h-3.5 w-3.5 text-slate-500" />
                          )}
                        </TableCell>
                        <TableCell className="whitespace-nowrap font-mono text-[11px] tabular-nums text-slate-300">
                          {formatTimestamp(log.created_at_ms)}
                        </TableCell>
                        <TableCell>
                          <div className="flex flex-wrap items-center gap-1.5">
                            <Badge variant="outline" className="font-mono text-[10px]">
                              {log.event_type}
                            </Badge>
                            <span className="text-slate-200">
                              {AUDIT_EVENT_LABELS[log.event_type] ?? log.event_type}
                            </span>
                          </div>
                        </TableCell>
                        <TableCell>
                          <Badge variant="secondary" className="mr-1.5 text-[10px]">
                            {log.actor_type}
                          </Badge>
                          <span className="text-slate-200">{log.actor_name}</span>
                        </TableCell>
                        <TableCell className="font-mono text-xs text-slate-300">
                          {log.remote_ip || '—'}
                        </TableCell>
                        <TableCell className="space-x-2 text-xs">
                          {log.identity_id && (
                            <Link
                              to={`/identities/${log.identity_id}`}
                              onClick={(e) => e.stopPropagation()}
                              className="text-sky-400 hover:underline"
                            >
                              标识:{log.identity_name || log.identity_id.slice(0, 8)}
                            </Link>
                          )}
                          {log.session_id && (
                            <Link
                              to={`/sessions/${log.session_id}`}
                              onClick={(e) => e.stopPropagation()}
                              className="font-mono text-slate-300 hover:text-sky-400"
                            >
                              会话:{log.session_id.slice(0, 8)}
                            </Link>
                          )}
                          {!log.identity_id && !log.session_id && (
                            <span className="text-slate-500">—</span>
                          )}
                        </TableCell>
                      </TableRow>
                      {isExpanded && (
                        <TableRow className="bg-slate-950/80 hover:bg-slate-950/80">
                          <TableCell colSpan={6} className="p-3">
                            <div className="text-[11px] font-medium text-slate-400">
                              脱敏事件详情 JSON
                            </div>
                            <pre className="mt-1.5 max-h-64 overflow-auto rounded border border-slate-800 bg-slate-900/90 p-3 font-mono text-[11px] text-sky-200">
                              {formatDetailJson(log.detail_json)}
                            </pre>
                          </TableCell>
                        </TableRow>
                      )}
                    </Fragment>
                  );
                })}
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
