import { useState } from 'react';
import { Link } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  Check,
  CheckSquare,
  Clock,
  Globe,
  Laptop,
  MapPin,
  SlidersHorizontal,
  X,
} from 'lucide-react';
import {
  approveApprovalRequest,
  fetchApprovals,
  rejectApprovalRequest,
} from '@/api/endpoints';
import { getErrorMessage } from '@/api/client';
import { queryKeys } from '@/api/queryKeys';
import type { ApprovalRequestItem } from '@/types/api';
import {
  APPROVAL_STATUSES,
  APPROVAL_STATUS_LABELS,
  APPROVAL_TYPES,
  APPROVAL_TYPE_LABELS,
  type ApprovalStatus,
  type ApprovalType,
} from '@/types/protocol';
import { formatDurationSec, formatGeoLocation, formatTimestamp } from '@/lib/utils';
import { ApprovalDiffView } from '@/components/approvals/ApprovalDiffView';
import { Button } from '@/components/ui/button';
import { Card, CardContent } from '@/components/ui/card';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import { Input } from '@/components/ui/input';
import { Textarea } from '@/components/ui/textarea';
import { Label } from '@/components/ui/label';
import { ApprovalStatusBadge, ApprovalTypeBadge } from '@/components/ui/status-badges';
import { Pagination } from '@/components/ui/pagination';
import { EmptyState } from '@/components/ui/empty-state';
import { pushToast } from '@/components/ui/toast-store';

const DURATION_PRESETS = [
  { label: '30 分钟', sec: 1800 },
  { label: '2 小时', sec: 7200 },
  { label: '4 小时', sec: 14400 },
  { label: '8 小时', sec: 28800 },
];

export function ApprovalsPage() {
  const queryClient = useQueryClient();
  const [page, setPage] = useState(1);
  const [statusFilter, setStatusFilter] = useState<ApprovalStatus | 'all'>('pending');
  const [typeFilter, setTypeFilter] = useState<ApprovalType | 'all'>('all');

  // Adjust-duration & approve modal state
  const [adjustingItem, setAdjustingItem] = useState<ApprovalRequestItem | null>(null);
  const [grantedSec, setGrantedSec] = useState<number>(7200);
  const [approveNote, setApproveNote] = useState('');

  // Reject modal state
  const [rejectingItem, setRejectingItem] = useState<ApprovalRequestItem | null>(null);
  const [rejectNote, setRejectNote] = useState('');

  const queryParams = {
    page,
    page_size: 20,
    ...(statusFilter !== 'all' ? { status: statusFilter } : {}),
    ...(typeFilter !== 'all' ? { request_type: typeFilter } : {}),
  };

  const { data, isLoading, isError, error } = useQuery({
    queryKey: queryKeys.approvals(queryParams),
    queryFn: () => fetchApprovals(queryParams),
  });

  const invalidateAll = () => {
    void queryClient.invalidateQueries({ queryKey: queryKeys.approvalsAll });
    void queryClient.invalidateQueries({ queryKey: queryKeys.overview });
    void queryClient.invalidateQueries({ queryKey: queryKeys.sessionsAll });
  };

  const approveMutation = useMutation({
    mutationFn: (input: { id: string; granted_duration_sec?: number; decision_note?: string }) =>
      approveApprovalRequest(input.id, {
        ...(input.granted_duration_sec !== undefined
          ? { granted_duration_sec: input.granted_duration_sec }
          : {}),
        ...(input.decision_note ? { decision_note: input.decision_note } : {}),
      }),
    onSuccess: () => {
      pushToast({
        title: '审批工单已批准',
        description: '公网端口与会话时长已即时同步至现场客户端',
        variant: 'success',
      });
      setAdjustingItem(null);
      setApproveNote('');
      invalidateAll();
    },
    onError: (err) => {
      pushToast({
        title: '批准失败',
        description: getErrorMessage(err),
        variant: 'destructive',
      });
    },
  });

  const rejectMutation = useMutation({
    mutationFn: (input: { id: string; decision_note?: string }) =>
      rejectApprovalRequest(input.id, {
        ...(input.decision_note ? { decision_note: input.decision_note } : {}),
      }),
    onSuccess: () => {
      pushToast({
        title: '审批工单已拒绝',
        description: '已将拒绝结果与原因通知现场客户端',
        variant: 'default',
      });
      setRejectingItem(null);
      setRejectNote('');
      invalidateAll();
    },
    onError: (err) => {
      pushToast({
        title: '拒绝操作失败',
        description: getErrorMessage(err),
        variant: 'destructive',
      });
    },
  });

  const openAdjustDialog = (item: ApprovalRequestItem) => {
    setAdjustingItem(item);
    setGrantedSec(item.requested_duration_sec ?? 3600);
    setApproveNote('');
  };

  const openRejectDialog = (item: ApprovalRequestItem) => {
    setRejectingItem(item);
    setRejectNote('');
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold tracking-tight text-slate-50">审批中心</h1>
          <p className="text-xs text-slate-400">
            集中裁决“需要审批”标识的新建会话、映射增量变更与会话续期请求
          </p>
        </div>

        {/* Filters */}
        <div className="flex flex-wrap items-center gap-2">
          <select
            aria-label="筛选工单状态"
            value={statusFilter}
            onChange={(e) => {
              setStatusFilter(e.target.value as ApprovalStatus | 'all');
              setPage(1);
            }}
            className="h-8 rounded-md border border-slate-700/80 bg-slate-900 px-2.5 text-xs text-slate-100"
          >
            <option value="all">全部状态</option>
            {APPROVAL_STATUSES.map((st) => (
              <option key={st} value={st}>
                {APPROVAL_STATUS_LABELS[st]}
              </option>
            ))}
          </select>

          <select
            aria-label="筛选工单类型"
            value={typeFilter}
            onChange={(e) => {
              setTypeFilter(e.target.value as ApprovalType | 'all');
              setPage(1);
            }}
            className="h-8 rounded-md border border-slate-700/80 bg-slate-900 px-2.5 text-xs text-slate-100"
          >
            <option value="all">全部类型</option>
            {APPROVAL_TYPES.map((t) => (
              <option key={t} value={t}>
                {APPROVAL_TYPE_LABELS[t]}
              </option>
            ))}
          </select>
        </div>
      </div>

      {isLoading ? (
        <div className="space-y-3">
          {Array.from({ length: 3 }).map((_, i) => (
            <div
              key={i}
              className="h-36 animate-pulse rounded-lg border border-slate-800 bg-slate-900/60"
            />
          ))}
        </div>
      ) : isError ? (
        <Card className="border-rose-500/30 bg-rose-950/20">
          <CardContent className="py-8 text-center text-xs text-rose-200">
            加载审批队列失败：{getErrorMessage(error)}
          </CardContent>
        </Card>
      ) : !data || data.items.length === 0 ? (
        <Card>
          <EmptyState
            icon={<CheckSquare className="h-5 w-5 text-emerald-400" />}
            title="暂无符合条件的审批工单"
            description="当现场“需要审批”标识发起新会话、增量映射变更或续期申请时，工单将实时推送至此。"
          />
        </Card>
      ) : (
        <div className="space-y-3">
          {data.items.map((item) => {
            const isPending = item.status === 'pending';
            return (
              <Card
                key={item.id}
                data-testid={`approval-card-${item.id}`}
                className={
                  isPending ? 'border-amber-500/35 bg-slate-900/90' : 'border-slate-800/80'
                }
              >
                <CardContent className="space-y-3 p-4">
                  {/* Top metadata row */}
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div className="space-y-1.5">
                      <div className="flex flex-wrap items-center gap-2">
                        <ApprovalTypeBadge type={item.request_type} />
                        <ApprovalStatusBadge status={item.status} />
                        <Link
                          to={`/identities/${item.identity_id}`}
                          className="text-sm font-semibold text-slate-50 hover:text-sky-400"
                        >
                          {item.identity_name}
                        </Link>
                        {item.session_remark && (
                          <span className="text-xs text-slate-400">· {item.session_remark}</span>
                        )}
                      </div>

                      <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-[11px] text-slate-400">
                        <span className="inline-flex items-center gap-1 font-mono">
                          <Globe className="h-3 w-3 text-slate-500" />
                          {item.remote_ip}
                        </span>
                        <span className="inline-flex items-center gap-1">
                          <MapPin className="h-3 w-3 text-slate-500" />
                          {formatGeoLocation(item)}
                        </span>
                        <span className="inline-flex items-center gap-1 font-mono">
                          <Laptop className="h-3 w-3 text-slate-500" />
                          {item.hostname || '未知主机'}
                        </span>
                        {item.requested_duration_sec !== null && (
                          <span className="inline-flex items-center gap-1 text-sky-300">
                            <Clock className="h-3 w-3" />
                            申请时长：{formatDurationSec(item.requested_duration_sec)}
                          </span>
                        )}
                        <span>提交于 {formatTimestamp(item.created_at_ms)}</span>
                      </div>
                    </div>

                    {/* Action buttons */}
                    {isPending ? (
                      <div className="flex flex-wrap items-center gap-2">
                        <Button
                          type="button"
                          variant="success"
                          size="sm"
                          disabled={approveMutation.isPending}
                          onClick={() => approveMutation.mutate({ id: item.id })}
                        >
                          <Check className="h-3.5 w-3.5" />
                          一键批准
                        </Button>
                        <Button
                          type="button"
                          variant="outline"
                          size="sm"
                          onClick={() => openAdjustDialog(item)}
                        >
                          <SlidersHorizontal className="h-3.5 w-3.5" />
                          调时批准
                        </Button>
                        <Button
                          type="button"
                          variant="destructive"
                          size="sm"
                          onClick={() => openRejectDialog(item)}
                        >
                          <X className="h-3.5 w-3.5" />
                          拒绝
                        </Button>
                      </div>
                    ) : (
                      <div className="text-right text-[11px] text-slate-400">
                        {item.granted_duration_sec !== null && (
                          <div>批准时长：{formatDurationSec(item.granted_duration_sec)}</div>
                        )}
                        {item.decided_at_ms && <div>裁决于 {formatTimestamp(item.decided_at_ms)}</div>}
                      </div>
                    )}
                  </div>

                  {/* Structured payload / diff view */}
                  <ApprovalDiffView item={item} />

                  {/* Decision note for decided tickets */}
                  {item.decision_note && (
                    <div className="rounded bg-slate-950/70 px-3 py-1.5 text-xs text-slate-300">
                      审批备注：{item.decision_note}
                    </div>
                  )}
                </CardContent>
              </Card>
            );
          })}

          <Card>
            <Pagination
              page={data.page}
              pageSize={data.page_size}
              total={data.total}
              onPageChange={setPage}
            />
          </Card>
        </div>
      )}

      {/* Adjust Duration & Approve Modal */}
      <Dialog open={Boolean(adjustingItem)} onOpenChange={(open) => !open && setAdjustingItem(null)}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>调整时长并批准</DialogTitle>
            <DialogDescription>
              {adjustingItem
                ? `标识「${adjustingItem.identity_name}」· 原申请时长 ${
                    adjustingItem.requested_duration_sec
                      ? formatDurationSec(adjustingItem.requested_duration_sec)
                      : '默认'
                  }`
                : ''}
            </DialogDescription>
          </DialogHeader>

          <div className="space-y-4">
            <div className="space-y-2">
              <Label htmlFor="granted-duration-input">批准时长（秒）</Label>
              <Input
                id="granted-duration-input"
                type="number"
                min={60}
                value={grantedSec}
                onChange={(e) => setGrantedSec(Number(e.target.value))}
              />
              <div className="flex flex-wrap gap-1.5">
                {DURATION_PRESETS.map((preset) => (
                  <Button
                    key={preset.sec}
                    type="button"
                    size="sm"
                    variant={grantedSec === preset.sec ? 'default' : 'outline'}
                    onClick={() => setGrantedSec(preset.sec)}
                  >
                    {preset.label}
                  </Button>
                ))}
              </div>
              <p className="text-[11px] text-slate-400">
                折合：{formatDurationSec(grantedSec)}
              </p>
            </div>

            <div className="space-y-1.5">
              <Label htmlFor="approve-note-input">批复备注（可选）</Label>
              <Textarea
                id="approve-note-input"
                value={approveNote}
                onChange={(e) => setApproveNote(e.target.value)}
                placeholder="例如：仅临时放行 2 小时用于远程排查"
                maxLength={255}
              />
            </div>
          </div>

          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => setAdjustingItem(null)}>
              取消
            </Button>
            <Button
              type="button"
              variant="success"
              disabled={approveMutation.isPending || !Number.isInteger(grantedSec) || grantedSec < 60}
              onClick={() => {
                if (!adjustingItem) return;
                approveMutation.mutate({
                  id: adjustingItem.id,
                  granted_duration_sec: grantedSec,
                  decision_note: approveNote.trim() || undefined,
                });
              }}
            >
              {approveMutation.isPending ? '提交中...' : '确认批准'}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Reject Modal */}
      <Dialog open={Boolean(rejectingItem)} onOpenChange={(open) => !open && setRejectingItem(null)}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>拒绝审批工单</DialogTitle>
            <DialogDescription>
              {rejectingItem
                ? `拒绝标识「${rejectingItem.identity_name}」的${APPROVAL_TYPE_LABELS[rejectingItem.request_type]}申请，拒绝原因将即时展示在现场客户端。`
                : ''}
            </DialogDescription>
          </DialogHeader>

          <div className="space-y-1.5">
            <Label htmlFor="reject-note-input">拒绝原因</Label>
            <Textarea
              id="reject-note-input"
              value={rejectNote}
              onChange={(e) => setRejectNote(e.target.value)}
              placeholder="请输入拒绝说明（例如：非维护窗口时段、目标端口不在授权清单内）"
              maxLength={255}
            />
          </div>

          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => setRejectingItem(null)}>
              取消
            </Button>
            <Button
              type="button"
              variant="destructive"
              disabled={rejectMutation.isPending}
              onClick={() => {
                if (!rejectingItem) return;
                rejectMutation.mutate({
                  id: rejectingItem.id,
                  decision_note: rejectNote.trim() || undefined,
                });
              }}
            >
              {rejectMutation.isPending ? '处理中...' : '确认拒绝'}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
