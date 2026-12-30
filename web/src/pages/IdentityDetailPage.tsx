import { useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  ArrowLeft,
  Ban,
  Check,
  CheckCircle2,
  Copy,
  Download,
  KeyRound,
  Pencil,
  Terminal,
  Trash2,
} from 'lucide-react';
import {
  createLinuxBootstrap,
  deleteIdentity,
  downloadIdentityPackage,
  fetchIdentityDetail,
  rotateIdentitySecret,
  toggleIdentityStatus,
  updateIdentity,
} from '@/api/endpoints';
import { getErrorMessage } from '@/api/client';
import { queryKeys } from '@/api/queryKeys';
import type { IdentityMutationRequest, LinuxBootstrapResponse } from '@/types/api';
import {
  ALLOWED_PROTOCOL_LABELS,
  PLATFORM_LABELS,
  type Arch,
  type Platform,
} from '@/types/protocol';
import {
  copyTextToClipboard,
  formatDurationSec,
  formatGeoLocation,
  formatTimestamp,
} from '@/lib/utils';
import { IdentityFormDialog } from '@/components/identities/IdentityFormDialog';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import {
  ApprovalModeBadge,
  IdentityStatusBadge,
  SessionStatusBadge,
} from '@/components/ui/status-badges';
import { ServerCountdown } from '@/components/ui/countdown';
import { ConfirmDialog } from '@/components/ui/confirm-dialog';
import { pushToast } from '@/components/ui/toast-store';

interface DeliveryTarget {
  platform: Platform;
  arch: Arch;
  label: string;
  subtitle: string;
}

const DELIVERY_TARGETS: DeliveryTarget[] = [
  { platform: 'linux', arch: 'amd64', label: 'Linux · amd64', subtitle: 'x86_64 静态 CLI 交付包' },
  { platform: 'linux', arch: 'arm64', label: 'Linux · arm64', subtitle: 'ARM64 静态 CLI 交付包' },
  {
    platform: 'macos',
    arch: 'arm64',
    label: 'macOS · arm64',
    subtitle: 'Apple Silicon 原生签名包',
  },
  {
    platform: 'macos',
    arch: 'universal',
    label: 'macOS · universal',
    subtitle: 'Universal 通用签名包',
  },
  {
    platform: 'windows',
    arch: 'amd64',
    label: 'Windows · amd64',
    subtitle: 'x64 轻量原生客户端包',
  },
];

export function IdentityDetailPage() {
  const { id = '' } = useParams();
  const navigate = useNavigate();
  const queryClient = useQueryClient();

  const [editOpen, setEditOpen] = useState(false);
  const [editError, setEditError] = useState<string | null>(null);
  const [rotateConfirmOpen, setRotateConfirmOpen] = useState(false);
  const [disableConfirmOpen, setDisableConfirmOpen] = useState(false);
  const [deleteConfirmOpen, setDeleteConfirmOpen] = useState(false);

  const [downloadingKey, setDownloadingKey] = useState<string | null>(null);
  const [bootstrapArch, setBootstrapArch] = useState<'amd64' | 'arm64'>('amd64');
  const [bootstrapResult, setBootstrapResult] = useState<LinuxBootstrapResponse | null>(null);
  const [copiedCmd, setCopiedCmd] = useState(false);

  const { data, isLoading, isError, error } = useQuery({
    queryKey: queryKeys.identityDetail(id),
    queryFn: () => fetchIdentityDetail(id),
    enabled: Boolean(id),
  });

  const refresh = () => {
    void queryClient.invalidateQueries({ queryKey: queryKeys.identityDetail(id) });
    void queryClient.invalidateQueries({ queryKey: queryKeys.identitiesAll });
    void queryClient.invalidateQueries({ queryKey: queryKeys.overview });
  };

  const updateMutation = useMutation({
    mutationFn: (payload: IdentityMutationRequest) => updateIdentity(id, payload),
    onSuccess: () => {
      pushToast({ title: '标识策略已更新', variant: 'success' });
      setEditOpen(false);
      setEditError(null);
      refresh();
    },
    onError: (err) => setEditError(getErrorMessage(err)),
  });

  const rotateMutation = useMutation({
    mutationFn: () => rotateIdentitySecret(id),
    onSuccess: (res) => {
      pushToast({
        title: `凭证已轮换至版本 v${res.secret_version}`,
        description: `旧交付包立即失效，已踢断 ${res.disconnected_sessions} 个旧凭证会话`,
        variant: 'warning',
      });
      setRotateConfirmOpen(false);
      setBootstrapResult(null);
      refresh();
    },
    onError: (err) =>
      pushToast({ title: '凭证轮换失败', description: getErrorMessage(err), variant: 'destructive' }),
  });

  const toggleMutation = useMutation({
    mutationFn: (status: 'enabled' | 'disabled') => toggleIdentityStatus(id, { status }),
    onSuccess: (res) => {
      pushToast({
        title: res.status === 'disabled' ? '标识已禁用' : '标识已重新启用',
        description:
          res.disconnected_sessions > 0
            ? `已强断 ${res.disconnected_sessions} 个在线会话`
            : undefined,
        variant: res.status === 'disabled' ? 'warning' : 'success',
      });
      setDisableConfirmOpen(false);
      refresh();
    },
    onError: (err) =>
      pushToast({ title: '状态切换失败', description: getErrorMessage(err), variant: 'destructive' }),
  });

  const deleteMutation = useMutation({
    mutationFn: () => deleteIdentity(id),
    onSuccess: () => {
      pushToast({ title: '标识已删除', variant: 'default' });
      void queryClient.invalidateQueries({ queryKey: queryKeys.identitiesAll });
      void queryClient.invalidateQueries({ queryKey: queryKeys.overview });
      navigate('/identities', { replace: true });
    },
    onError: (err) =>
      pushToast({ title: '删除失败', description: getErrorMessage(err), variant: 'destructive' }),
  });

  const bootstrapMutation = useMutation({
    mutationFn: (arch: 'amd64' | 'arm64') => createLinuxBootstrap(id, { arch }),
    onSuccess: (res) => {
      setBootstrapResult(res);
      setCopiedCmd(false);
      pushToast({
        title: '已生成 Linux 一次性引导命令',
        description: '令牌 10 分钟内有效且首次拉取后自动焚毁',
        variant: 'success',
      });
    },
    onError: (err) =>
      pushToast({
        title: '生成引导命令失败',
        description: getErrorMessage(err),
        variant: 'destructive',
      }),
  });

  const handleDownloadPackage = async (platform: Platform, arch: Arch) => {
    const key = `${platform}-${arch}`;
    setDownloadingKey(key);
    try {
      const res = await downloadIdentityPackage(id, platform, arch);
      pushToast({
        title: `交付包已开始下载：${res.filename}`,
        description: res.sha256 ? `SHA-256: ${res.sha256.slice(0, 16)}...` : undefined,
        variant: 'success',
      });
    } catch (err) {
      pushToast({
        title: '下载交付包失败',
        description: getErrorMessage(err),
        variant: 'destructive',
      });
    } finally {
      setDownloadingKey(null);
    }
  };

  const handleCopyBootstrap = async () => {
    if (!bootstrapResult) return;
    const ok = await copyTextToClipboard(bootstrapResult.command);
    if (ok) {
      setCopiedCmd(true);
      pushToast({ title: '已复制 Linux 引导命令', variant: 'success' });
      setTimeout(() => setCopiedCmd(false), 2000);
    }
  };

  if (isLoading) {
    return <div className="p-8 text-center text-xs text-slate-500">加载标识详情中...</div>;
  }

  if (isError || !data) {
    return (
      <Card className="border-rose-500/30 bg-rose-950/20">
        <CardContent className="space-y-3 py-8 text-center">
          <div className="text-sm text-rose-200">加载标识详情失败：{getErrorMessage(error)}</div>
          <Button asChild variant="outline" size="sm">
            <Link to="/identities">返回标识列表</Link>
          </Button>
        </CardContent>
      </Card>
    );
  }

  const totalActiveConns = data.active_sessions.reduce((sum, s) => sum + s.active_conns, 0);
  const artifactMap = new Map(
    data.available_artifacts.map((a) => [`${a.platform}:${a.arch}`, a] as const),
  );

  return (
    <div className="space-y-5">
      {/* Header */}
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="space-y-1">
          <Link
            to="/identities"
            className="inline-flex items-center gap-1 text-xs text-slate-400 hover:text-sky-400"
          >
            <ArrowLeft className="h-3.5 w-3.5" />
            返回标识列表
          </Link>
          <div className="flex flex-wrap items-center gap-2">
            <h1 className="text-lg font-semibold text-slate-50">{data.name}</h1>
            <IdentityStatusBadge status={data.status} />
            <ApprovalModeBadge mode={data.approval_mode} />
            {data.group_tag && <Badge variant="outline">{data.group_tag}</Badge>}
            <Badge variant="secondary" className="font-mono">
              凭证 v{data.secret_version}
            </Badge>
          </div>
          {data.remark && <p className="text-xs text-slate-400">{data.remark}</p>}
        </div>

        {/* High-risk & edit actions */}
        <div className="flex flex-wrap items-center gap-2">
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={() => {
              setEditError(null);
              setEditOpen(true);
            }}
          >
            <Pencil className="h-3.5 w-3.5" />
            编辑策略
          </Button>
          <Button
            type="button"
            variant="warning"
            size="sm"
            onClick={() => setRotateConfirmOpen(true)}
          >
            <KeyRound className="h-3.5 w-3.5" />
            轮换凭证
          </Button>
          {data.status === 'enabled' ? (
            <Button
              type="button"
              variant="destructive"
              size="sm"
              onClick={() => setDisableConfirmOpen(true)}
            >
              <Ban className="h-3.5 w-3.5" />
              禁用标识
            </Button>
          ) : (
            <Button
              type="button"
              variant="success"
              size="sm"
              disabled={toggleMutation.isPending}
              onClick={() => toggleMutation.mutate('enabled')}
            >
              <CheckCircle2 className="h-3.5 w-3.5" />
              重新启用
            </Button>
          )}
          <Button
            type="button"
            variant="outline"
            size="sm"
            className="border-rose-500/40 text-rose-300 hover:bg-rose-950/50"
            onClick={() => setDeleteConfirmOpen(true)}
          >
            <Trash2 className="h-3.5 w-3.5" />
            删除标识
          </Button>
        </div>
      </div>

      {/* Policy & Quotas Grid */}
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-6">
        <Card>
          <CardContent className="p-3">
            <div className="text-[11px] text-slate-400">并发会话配额</div>
            <div className="mt-1 font-mono text-base font-semibold tabular-nums text-slate-100">
              {data.online_session_count} / {data.max_concurrent_sessions}
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-3">
            <div className="text-[11px] text-slate-400">单会话映射上限</div>
            <div className="mt-1 font-mono text-base font-semibold tabular-nums text-slate-100">
              {data.max_mappings_per_session} 条
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-3">
            <div className="text-[11px] text-slate-400">允许传输协议</div>
            <div className="mt-1 text-sm font-semibold text-sky-300">
              {ALLOWED_PROTOCOL_LABELS[data.allowed_protocols]}
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-3">
            <div className="text-[11px] text-slate-400">单次 / 累计时长</div>
            <div className="mt-1 text-xs font-medium text-slate-100">
              {formatDurationSec(data.max_single_duration_sec)} /{' '}
              {formatDurationSec(data.max_total_duration_sec)}
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-3">
            <div className="text-[11px] text-slate-400">单隧道限速</div>
            <div className="mt-1 font-mono text-sm font-semibold text-slate-100">
              {data.bandwidth_limit_kbps > 0 ? `${data.bandwidth_limit_kbps} KB/s` : '不限速'}
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-3">
            <div className="text-[11px] text-slate-400">标识总有效期</div>
            <div className="mt-1 font-mono text-xs text-slate-200">
              {data.total_expires_at_ms ? formatTimestamp(data.total_expires_at_ms) : '长期有效'}
            </div>
          </CardContent>
        </Card>
      </div>

      {/* Platform Package Downloads + Linux One-Time Bootstrap */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        <Card className="lg:col-span-2">
          <CardHeader>
            <CardTitle>分平台带标识交付包下载（零篡改预签名本体）</CardTitle>
            <CardDescription>
              服务端在内存中即时打包预签名客户端本体与同级{' '}
              <code className="font-mono text-slate-300">portgate-bootstrap.json</code>
              （保障代码签名完整）；下载后请先完整解压，并在解压目录直接运行客户端即可自动导入标识。
            </CardDescription>
          </CardHeader>
          <CardContent className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
            {DELIVERY_TARGETS.map((target) => {
              const artifact = artifactMap.get(`${target.platform}:${target.arch}`);
              const key = `${target.platform}-${target.arch}`;
              const disabled =
                data.status !== 'enabled' || !artifact || downloadingKey === key;

              return (
                <div
                  key={key}
                  className="flex items-center justify-between gap-3 rounded-md border border-slate-800 bg-slate-950/60 p-3"
                >
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <span className="text-xs font-semibold text-slate-100">{target.label}</span>
                      {artifact ? (
                        <Badge variant="success" className="font-mono text-[10px]">
                          v{artifact.version}
                        </Badge>
                      ) : (
                        <Badge variant="secondary" className="text-[10px]">
                          未上传制品
                        </Badge>
                      )}
                    </div>
                    <div className="mt-0.5 text-[11px] text-slate-400">{target.subtitle}</div>
                  </div>
                  <Button
                    type="button"
                    size="sm"
                    variant={artifact ? 'default' : 'outline'}
                    disabled={disabled}
                    onClick={() => void handleDownloadPackage(target.platform, target.arch)}
                  >
                    <Download className="h-3.5 w-3.5" />
                    {downloadingKey === key ? '打包中...' : '下载 ZIP'}
                  </Button>
                </div>
              );
            })}
          </CardContent>
        </Card>

        {/* Linux 10-minute One-Time Bootstrap Command */}
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-1.5">
              <Terminal className="h-4 w-4 text-sky-400" />
              <span>Linux 一次性引导命令</span>
            </CardTitle>
            <CardDescription>
              生成 10 分钟有效且用后即焚的一次性引导命令，自动拉取客户端并写入 0600 权限配置。
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            <div className="flex items-center gap-2">
              <select
                aria-label="选择 Linux 架构"
                value={bootstrapArch}
                onChange={(e) => setBootstrapArch(e.target.value as 'amd64' | 'arm64')}
                className="h-8 flex-1 rounded-md border border-slate-700/80 bg-slate-950/70 px-2.5 text-xs text-slate-100"
              >
                <option value="amd64">Linux x86_64 (amd64)</option>
                <option value="arm64">Linux ARM64 (arm64)</option>
              </select>
              <Button
                type="button"
                size="sm"
                disabled={data.status !== 'enabled' || bootstrapMutation.isPending}
                onClick={() => bootstrapMutation.mutate(bootstrapArch)}
              >
                {bootstrapMutation.isPending ? '生成中...' : '生成命令'}
              </Button>
            </div>

            {bootstrapResult ? (
              <div className="space-y-2 rounded-md border border-sky-500/35 bg-slate-950/90 p-3">
                <div className="flex items-center justify-between text-[11px]">
                  <span className="text-sky-300">一次性引导命令</span>
                  <span className="text-slate-400">
                    剩余 <ServerCountdown expiresAtMs={bootstrapResult.expires_at_ms} />
                  </span>
                </div>
                <pre className="overflow-x-auto whitespace-pre-wrap break-all rounded bg-slate-900 p-2 font-mono text-[11px] text-emerald-300">
                  {bootstrapResult.command}
                </pre>
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  className="w-full"
                  onClick={() => void handleCopyBootstrap()}
                >
                  {copiedCmd ? (
                    <>
                      <Check className="h-3.5 w-3.5 text-emerald-400" />
                      已复制命令
                    </>
                  ) : (
                    <>
                      <Copy className="h-3.5 w-3.5" />
                      一键复制引导命令
                    </>
                  )}
                </Button>
              </div>
            ) : (
              <div className="rounded-md border border-dashed border-slate-800 px-3 py-5 text-center text-[11px] text-slate-500">
                点击“生成命令”获取一次性 Linux 引导安装命令
              </div>
            )}
          </CardContent>
        </Card>
      </div>

      {/* Parallel Active Sessions Drill-down */}
      <Card>
        <CardHeader>
          <CardTitle>名下并行会话 ({data.active_sessions.length})</CardTitle>
          <CardDescription>
            同一标识交付包可在多台设备同时启动，各自生成独立实例 ID 互不顶号。
          </CardDescription>
        </CardHeader>
        {data.active_sessions.length === 0 ? (
          <CardContent className="py-8 text-center text-xs text-slate-500">
            当前标识暂无活跃或待审会话
          </CardContent>
        ) : (
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>状态</TableHead>
                <TableHead>会话备注 / 主机名</TableHead>
                <TableHead>平台 / 版本</TableHead>
                <TableHead>来源 IP / 地理归属</TableHead>
                <TableHead>映射 / 连接</TableHead>
                <TableHead>剩余倒计时</TableHead>
                <TableHead className="text-right">操作</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {data.active_sessions.map((sess) => (
                <TableRow key={sess.id}>
                  <TableCell>
                    <SessionStatusBadge status={sess.status} />
                  </TableCell>
                  <TableCell>
                    <div className="font-medium text-slate-100">
                      {sess.session_remark || '未填写备注'}
                    </div>
                    <div className="font-mono text-[11px] text-slate-400">{sess.hostname}</div>
                  </TableCell>
                  <TableCell className="text-xs">
                    {PLATFORM_LABELS[sess.platform]} ({sess.arch}) · v{sess.client_version}
                  </TableCell>
                  <TableCell>
                    <div className="font-mono text-xs">{sess.remote_ip}</div>
                    <div className="text-[11px] text-slate-400">{formatGeoLocation(sess)}</div>
                  </TableCell>
                  <TableCell className="font-mono tabular-nums">
                    {sess.active_mappings} 映射 / {sess.active_conns} 连接
                  </TableCell>
                  <TableCell>
                    <ServerCountdown expiresAtMs={sess.expires_at_ms} />
                  </TableCell>
                  <TableCell className="text-right">
                    <Button asChild size="sm" variant="outline">
                      <Link to={`/sessions/${sess.id}`}>下钻管理</Link>
                    </Button>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        )}
      </Card>

      {/* Edit Dialog */}
      <IdentityFormDialog
        open={editOpen}
        onOpenChange={setEditOpen}
        editing={data}
        loading={updateMutation.isPending}
        serverError={editError}
        onSubmit={(payload) => updateMutation.mutate(payload)}
      />

      {/* Rotate Secret Confirm */}
      <ConfirmDialog
        open={rotateConfirmOpen}
        onOpenChange={setRotateConfirmOpen}
        title="确认轮换标识凭证"
        description={`轮换标识「${data.name}」的设备凭证后，版本将升级至 v${data.secret_version + 1}，所有旧交付包立即失效，且使用旧凭证的在线会话将被服务端立刻踢断。`}
        confirmLabel="确认轮换凭证"
        variant="warning"
        impact={{
          onlineSessions: data.online_session_count,
          activeMappings: data.active_mapping_count,
          activeConnections: totalActiveConns,
          note: '轮换完成后请重新下载带标识交付包并分发给现场人员。',
        }}
        loading={rotateMutation.isPending}
        onConfirm={() => rotateMutation.mutate()}
      />

      {/* Disable Identity Confirm */}
      <ConfirmDialog
        open={disableConfirmOpen}
        onOpenChange={setDisableConfirmOpen}
        title="确认禁用标识"
        description={`禁用标识「${data.name}」将立刻切断其名下全部在线隧道，所有已分配公网端口转入冷却期。`}
        confirmLabel="确认禁用并切断"
        impact={{
          onlineSessions: data.online_session_count,
          activeMappings: data.active_mapping_count,
          activeConnections: totalActiveConns,
        }}
        loading={toggleMutation.isPending}
        onConfirm={() => toggleMutation.mutate('disabled')}
      />

      {/* Delete Identity Confirm */}
      <ConfirmDialog
        open={deleteConfirmOpen}
        onOpenChange={setDeleteConfirmOpen}
        title="确认永久删除标识"
        description={`即将永久删除标识「${data.name}」，并强制断开该标识下全部在线会话。审计历史记录将被保留。`}
        confirmLabel="确认永久删除"
        requireConfirmText={data.name}
        impact={{
          onlineSessions: data.online_session_count,
          activeMappings: data.active_mapping_count,
          activeConnections: totalActiveConns,
        }}
        loading={deleteMutation.isPending}
        onConfirm={() => deleteMutation.mutate()}
      />
    </div>
  );
}
