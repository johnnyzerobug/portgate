import { useState } from 'react';
import { Link } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  Ban,
  CheckCircle2,
  ExternalLink,
  Fingerprint,
  Pencil,
  Plus,
  Search,
  Trash2,
} from 'lucide-react';
import {
  createIdentity,
  deleteIdentity,
  fetchIdentities,
  toggleIdentityStatus,
  updateIdentity,
} from '@/api/endpoints';
import { getErrorMessage } from '@/api/client';
import { queryKeys } from '@/api/queryKeys';
import type { IdentityItem, IdentityMutationRequest } from '@/types/api';
import {
  ALLOWED_PROTOCOL_LABELS,
  APPROVAL_MODES,
  APPROVAL_MODE_LABELS,
  IDENTITY_STATUSES,
  IDENTITY_STATUS_LABELS,
  type ApprovalMode,
  type IdentityStatus,
} from '@/types/protocol';
import { formatDurationSec, formatTimestamp } from '@/lib/utils';
import { IdentityFormDialog } from '@/components/identities/IdentityFormDialog';
import { Button } from '@/components/ui/button';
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
import { ApprovalModeBadge, IdentityStatusBadge } from '@/components/ui/status-badges';
import { ConfirmDialog } from '@/components/ui/confirm-dialog';
import { Pagination } from '@/components/ui/pagination';
import { EmptyState } from '@/components/ui/empty-state';
import { pushToast } from '@/components/ui/toast-store';

export function IdentitiesPage() {
  const queryClient = useQueryClient();
  const [page, setPage] = useState(1);
  const [keyword, setKeyword] = useState('');
  const [groupTag, setGroupTag] = useState('');
  const [approvalMode, setApprovalMode] = useState<ApprovalMode | 'all'>('all');
  const [statusFilter, setStatusFilter] = useState<IdentityStatus | 'all'>('all');

  const [formOpen, setFormOpen] = useState(false);
  const [editingItem, setEditingItem] = useState<IdentityItem | null>(null);
  const [formServerError, setFormServerError] = useState<string | null>(null);

  const [toggleTarget, setToggleTarget] = useState<IdentityItem | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<IdentityItem | null>(null);

  const queryParams = {
    page,
    page_size: 20,
    ...(keyword.trim() ? { keyword: keyword.trim() } : {}),
    ...(groupTag.trim() ? { group_tag: groupTag.trim() } : {}),
    ...(approvalMode !== 'all' ? { approval_mode: approvalMode } : {}),
    ...(statusFilter !== 'all' ? { status: statusFilter } : {}),
  };

  const { data, isLoading, isError, error } = useQuery({
    queryKey: queryKeys.identities(queryParams),
    queryFn: () => fetchIdentities(queryParams),
  });

  const invalidateAll = () => {
    void queryClient.invalidateQueries({ queryKey: queryKeys.identitiesAll });
    void queryClient.invalidateQueries({ queryKey: queryKeys.overview });
  };

  const createMutation = useMutation({
    mutationFn: (payload: IdentityMutationRequest) => createIdentity(payload),
    onSuccess: (created) => {
      pushToast({
        title: `已创建标识「${created.name}」`,
        description: '可进入标识详情页下载各平台带标识交付包',
        variant: 'success',
      });
      setFormOpen(false);
      setFormServerError(null);
      invalidateAll();
    },
    onError: (err) => setFormServerError(getErrorMessage(err)),
  });

  const updateMutation = useMutation({
    mutationFn: ({ id, payload }: { id: string; payload: IdentityMutationRequest }) =>
      updateIdentity(id, payload),
    onSuccess: () => {
      pushToast({ title: '标识策略已更新', variant: 'success' });
      setFormOpen(false);
      setEditingItem(null);
      setFormServerError(null);
      invalidateAll();
    },
    onError: (err) => setFormServerError(getErrorMessage(err)),
  });

  const toggleMutation = useMutation({
    mutationFn: ({ id, status }: { id: string; status: IdentityStatus }) =>
      toggleIdentityStatus(id, { status }),
    onSuccess: (res) => {
      pushToast({
        title: res.status === 'disabled' ? '标识已禁用' : '标识已重新启用',
        description:
          res.disconnected_sessions > 0
            ? `已立即强断 ${res.disconnected_sessions} 个在线会话并回收端口`
            : undefined,
        variant: res.status === 'disabled' ? 'warning' : 'success',
      });
      setToggleTarget(null);
      invalidateAll();
    },
    onError: (err) =>
      pushToast({ title: '状态切换失败', description: getErrorMessage(err), variant: 'destructive' }),
  });

  const deleteMutation = useMutation({
    mutationFn: (id: string) => deleteIdentity(id),
    onSuccess: (res) => {
      pushToast({
        title: '标识已永久删除',
        description:
          res.disconnected_sessions > 0
            ? `已级联断开 ${res.disconnected_sessions} 个活跃会话`
            : undefined,
        variant: 'default',
      });
      setDeleteTarget(null);
      invalidateAll();
    },
    onError: (err) =>
      pushToast({ title: '删除标识失败', description: getErrorMessage(err), variant: 'destructive' }),
  });

  const handleOpenCreate = () => {
    setEditingItem(null);
    setFormServerError(null);
    setFormOpen(true);
  };

  const handleOpenEdit = (item: IdentityItem) => {
    setEditingItem(item);
    setFormServerError(null);
    setFormOpen(true);
  };

  const handleSubmitForm = (payload: IdentityMutationRequest) => {
    if (editingItem) {
      updateMutation.mutate({ id: editingItem.id, payload });
    } else {
      createMutation.mutate(payload);
    }
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold tracking-tight text-slate-50">标识管理</h1>
          <p className="text-xs text-slate-400">
            维护现场逻辑归属、自动/审批模式与资源配额，按平台生成带标识客户端交付包
          </p>
        </div>
        <Button type="button" onClick={handleOpenCreate}>
          <Plus className="h-3.5 w-3.5" />
          新建标识
        </Button>
      </div>

      {/* Filters */}
      <Card>
        <CardContent className="flex flex-wrap items-center gap-2.5 p-3">
          <div className="relative min-w-[200px] flex-1">
            <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-slate-500" />
            <Input
              aria-label="搜索标识名称或备注"
              className="pl-8"
              placeholder="搜索标识名称或备注..."
              value={keyword}
              onChange={(e) => {
                setKeyword(e.target.value);
                setPage(1);
              }}
            />
          </div>

          <Input
            aria-label="按分组标签筛选"
            className="w-40"
            placeholder="分组标签..."
            value={groupTag}
            onChange={(e) => {
              setGroupTag(e.target.value);
              setPage(1);
            }}
          />

          <select
            aria-label="筛选审批模式"
            value={approvalMode}
            onChange={(e) => {
              setApprovalMode(e.target.value as ApprovalMode | 'all');
              setPage(1);
            }}
            className="h-8 rounded-md border border-slate-700/80 bg-slate-950/70 px-2.5 text-xs text-slate-100"
          >
            <option value="all">全部审批模式</option>
            {APPROVAL_MODES.map((m) => (
              <option key={m} value={m}>
                {APPROVAL_MODE_LABELS[m]}
              </option>
            ))}
          </select>

          <select
            aria-label="筛选标识状态"
            value={statusFilter}
            onChange={(e) => {
              setStatusFilter(e.target.value as IdentityStatus | 'all');
              setPage(1);
            }}
            className="h-8 rounded-md border border-slate-700/80 bg-slate-950/70 px-2.5 text-xs text-slate-100"
          >
            <option value="all">全部状态</option>
            {IDENTITY_STATUSES.map((st) => (
              <option key={st} value={st}>
                {IDENTITY_STATUS_LABELS[st]}
              </option>
            ))}
          </select>
        </CardContent>
      </Card>

      {/* Table */}
      <Card>
        {isLoading ? (
          <div className="p-8 text-center text-xs text-slate-500">加载标识列表中...</div>
        ) : isError ? (
          <div className="p-8 text-center text-xs text-rose-300">
            加载标识失败：{getErrorMessage(error)}
          </div>
        ) : !data || data.items.length === 0 ? (
          <EmptyState
            icon={<Fingerprint className="h-5 w-5 text-sky-400" />}
            title="暂无客户端标识"
            description="创建一个标识以配置审批模式与配额，随后即可生成带标识交付包发往现场。"
            action={
              <Button type="button" onClick={handleOpenCreate}>
                <Plus className="h-3.5 w-3.5" />
                新建首个标识
              </Button>
            }
          />
        ) : (
          <>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>标识名称 / 分组</TableHead>
                  <TableHead>审批策略</TableHead>
                  <TableHead>实时在线</TableHead>
                  <TableHead>配额上限</TableHead>
                  <TableHead>总有效期</TableHead>
                  <TableHead>状态</TableHead>
                  <TableHead className="text-right">操作</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {data.items.map((item) => (
                  <TableRow key={item.id}>
                    <TableCell>
                      <div className="flex flex-col gap-0.5">
                        <div className="flex items-center gap-2">
                          <Link
                            to={`/identities/${item.id}`}
                            className="font-semibold text-slate-100 hover:text-sky-400"
                          >
                            {item.name}
                          </Link>
                          {item.group_tag && (
                            <Badge variant="outline" className="text-[10px]">
                              {item.group_tag}
                            </Badge>
                          )}
                        </div>
                        {item.remark && (
                          <span className="max-w-xs truncate text-[11px] text-slate-400">
                            {item.remark}
                          </span>
                        )}
                      </div>
                    </TableCell>
                    <TableCell>
                      <div className="space-y-1">
                        <ApprovalModeBadge mode={item.approval_mode} />
                        <div className="text-[11px] text-slate-400">
                          {ALLOWED_PROTOCOL_LABELS[item.allowed_protocols]}
                        </div>
                      </div>
                    </TableCell>
                    <TableCell className="font-mono tabular-nums">
                      <div className="text-emerald-300">
                        {item.online_session_count} / {item.max_concurrent_sessions} 会话
                      </div>
                      <div className="text-[11px] text-slate-400">
                        {item.active_mapping_count} 活跃映射
                      </div>
                    </TableCell>
                    <TableCell className="text-[11px] text-slate-300">
                      <div>单会话 ≤ {item.max_mappings_per_session} 映射</div>
                      <div className="text-slate-400">
                        单次 {formatDurationSec(item.max_single_duration_sec)} / 累计{' '}
                        {formatDurationSec(item.max_total_duration_sec)}
                      </div>
                    </TableCell>
                    <TableCell className="font-mono text-[11px] tabular-nums text-slate-300">
                      {item.total_expires_at_ms ? formatTimestamp(item.total_expires_at_ms) : '长期有效'}
                    </TableCell>
                    <TableCell>
                      <IdentityStatusBadge status={item.status} />
                    </TableCell>
                    <TableCell className="text-right">
                      <div className="inline-flex items-center gap-1">
                        <Button asChild variant="ghost" size="icon-sm" title="查看详情与下载交付包">
                          <Link to={`/identities/${item.id}`}>
                            <ExternalLink className="h-3.5 w-3.5" />
                          </Link>
                        </Button>
                        <Button
                          type="button"
                          variant="ghost"
                          size="icon-sm"
                          title="编辑策略"
                          onClick={() => handleOpenEdit(item)}
                        >
                          <Pencil className="h-3.5 w-3.5" />
                        </Button>
                        <Button
                          type="button"
                          variant="ghost"
                          size="icon-sm"
                          title={item.status === 'enabled' ? '禁用标识' : '启用标识'}
                          onClick={() => {
                            if (item.status === 'enabled') {
                              setToggleTarget(item);
                            } else {
                              toggleMutation.mutate({ id: item.id, status: 'enabled' });
                            }
                          }}
                        >
                          {item.status === 'enabled' ? (
                            <Ban className="h-3.5 w-3.5 text-amber-400" />
                          ) : (
                            <CheckCircle2 className="h-3.5 w-3.5 text-emerald-400" />
                          )}
                        </Button>
                        <Button
                          type="button"
                          variant="ghost"
                          size="icon-sm"
                          title="删除标识"
                          onClick={() => setDeleteTarget(item)}
                        >
                          <Trash2 className="h-3.5 w-3.5 text-rose-400" />
                        </Button>
                      </div>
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

      <IdentityFormDialog
        open={formOpen}
        onOpenChange={setFormOpen}
        editing={editingItem}
        loading={createMutation.isPending || updateMutation.isPending}
        serverError={formServerError}
        onSubmit={handleSubmitForm}
      />

      {/* High-risk disable confirmation */}
      <ConfirmDialog
        open={Boolean(toggleTarget)}
        onOpenChange={(open) => !open && setToggleTarget(null)}
        title="确认禁用标识"
        description={
          toggleTarget
            ? `禁用标识「${toggleTarget.name}」后，该标识将无法建立新连接，且名下全部在线会话将立刻被服务端强制切断。`
            : ''
        }
        confirmLabel="确认禁用并切断"
        impact={
          toggleTarget
            ? {
                onlineSessions: toggleTarget.online_session_count,
                activeMappings: toggleTarget.active_mapping_count,
                note: '所有已释放公网端口将进入冷却隔离期。',
              }
            : undefined
        }
        loading={toggleMutation.isPending}
        onConfirm={() => {
          if (toggleTarget) {
            toggleMutation.mutate({ id: toggleTarget.id, status: 'disabled' });
          }
        }}
      />

      {/* High-risk delete confirmation */}
      <ConfirmDialog
        open={Boolean(deleteTarget)}
        onOpenChange={(open) => !open && setDeleteTarget(null)}
        title="确认永久删除标识"
        description={
          deleteTarget
            ? `即将永久删除标识「${deleteTarget.name}」及其关联会话记录，并立刻强断名下全部在线隧道。此操作不可撤销。`
            : ''
        }
        confirmLabel="确认永久删除"
        requireConfirmText={deleteTarget?.name}
        impact={
          deleteTarget
            ? {
                onlineSessions: deleteTarget.online_session_count,
                activeMappings: deleteTarget.active_mapping_count,
                note: '已分发的该标识交付包将全部失效。',
              }
            : undefined
        }
        loading={deleteMutation.isPending}
        onConfirm={() => {
          if (deleteTarget) {
            deleteMutation.mutate(deleteTarget.id);
          }
        }}
      />
    </div>
  );
}
