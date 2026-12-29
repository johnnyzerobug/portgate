import { useEffect, useState, type FormEvent } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Globe, KeyRound, Package, Save, Shield, Upload } from 'lucide-react';
import {
  changeAdminPassword,
  fetchSystemArtifacts,
  fetchSystemSettings,
  updateSystemSettings,
  uploadClientArtifact,
  uploadGeoipDatabase,
} from '@/api/endpoints';
import { getErrorMessage } from '@/api/client';
import { queryKeys } from '@/api/queryKeys';
import {
  GEOIP_STATUS_LABELS,
  PLATFORMS,
  PLATFORM_LABELS,
  type Arch,
  type Platform,
} from '@/types/protocol';
import { VALIDATION_LIMITS, validateAdminPassword } from '@/lib/validation';
import { formatBytes, formatTimestamp } from '@/lib/utils';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Switch } from '@/components/ui/switch';
import { Badge } from '@/components/ui/badge';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { pushToast } from '@/components/ui/toast-store';

function getValidArchsForPlatform(platform: Platform): Arch[] {
  if (platform === 'macos') {
    return ['arm64', 'universal', 'amd64'];
  }
  return ['amd64', 'arm64'];
}

export function SettingsPage() {
  const queryClient = useQueryClient();

  // General system settings state
  const [publicHost, setPublicHost] = useState('');
  const [proxyHeaders, setProxyHeaders] = useState('');
  const [enableQuic, setEnableQuic] = useState(true);

  // GeoIP upload state
  const [geoipFile, setGeoipFile] = useState<File | null>(null);
  const [geoipError, setGeoipError] = useState<string | null>(null);

  // Artifact upload state
  const [artPlatform, setArtPlatform] = useState<Platform>('linux');
  const [artArch, setArtArch] = useState<Arch>('amd64');
  const [artVersion, setArtVersion] = useState('0.2.0');
  const [artFile, setArtFile] = useState<File | null>(null);
  const [artError, setArtError] = useState<string | null>(null);

  // Password change state
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [pwdError, setPwdError] = useState<string | null>(null);

  const { data: settings } = useQuery({
    queryKey: queryKeys.systemSettings,
    queryFn: fetchSystemSettings,
  });

  const { data: artifacts = [] } = useQuery({
    queryKey: queryKeys.systemArtifacts,
    queryFn: fetchSystemArtifacts,
  });

  useEffect(() => {
    if (settings) {
      setPublicHost(settings.public_host);
      setProxyHeaders(settings.trusted_proxy_headers.join(', '));
      setEnableQuic(settings.enable_quic);
    }
  }, [settings]);

  const settingsMutation = useMutation({
    mutationFn: updateSystemSettings,
    onSuccess: () => {
      pushToast({ title: '系统参数已更新并即时生效', variant: 'success' });
      void queryClient.invalidateQueries({ queryKey: queryKeys.systemSettings });
      void queryClient.invalidateQueries({ queryKey: queryKeys.overview });
    },
    onError: (err) =>
      pushToast({ title: '保存系统设置失败', description: getErrorMessage(err), variant: 'destructive' }),
  });

  const geoipMutation = useMutation({
    mutationFn: (file: File) => uploadGeoipDatabase(file),
    onSuccess: (res) => {
      pushToast({
        title: '离线 GeoIP 城市库热更新成功',
        description: `当前状态：${GEOIP_STATUS_LABELS[res.geoip_city_status]}`,
        variant: 'success',
      });
      setGeoipFile(null);
      setGeoipError(null);
      void queryClient.invalidateQueries({ queryKey: queryKeys.systemSettings });
    },
    onError: (err) => setGeoipError(getErrorMessage(err)),
  });

  const artifactMutation = useMutation({
    mutationFn: uploadClientArtifact,
    onSuccess: (created) => {
      pushToast({
        title: `已登记客户端制品 ${created.platform}/${created.arch} v${created.version}`,
        description: `SHA-256: ${created.sha256.slice(0, 16)}...`,
        variant: 'success',
      });
      setArtFile(null);
      setArtError(null);
      void queryClient.invalidateQueries({ queryKey: queryKeys.systemArtifacts });
    },
    onError: (err) => setArtError(getErrorMessage(err)),
  });

  const passwordMutation = useMutation({
    mutationFn: changeAdminPassword,
    onSuccess: () => {
      pushToast({
        title: '管理员密码已修改',
        description: '其他设备的历史登录会话已被自动吊销',
        variant: 'success',
      });
      setCurrentPassword('');
      setNewPassword('');
      setConfirmPassword('');
      setPwdError(null);
    },
    onError: (err) => setPwdError(getErrorMessage(err)),
  });

  const handleSaveSettings = (e: FormEvent) => {
    e.preventDefault();
    const headers = proxyHeaders
      .split(/[\s,，]+/)
      .map((h) => h.trim())
      .filter(Boolean);
    settingsMutation.mutate({
      public_host: publicHost.trim(),
      trusted_proxy_headers: headers,
      enable_quic: enableQuic,
    });
  };

  const handleUploadGeoip = (e: FormEvent) => {
    e.preventDefault();
    if (!geoipFile) {
      setGeoipError('请先选择 .mmdb 或 .mmdb.gz 离线数据库文件');
      return;
    }
    const lower = geoipFile.name.toLowerCase();
    if (!lower.endsWith('.mmdb') && !lower.endsWith('.mmdb.gz')) {
      setGeoipError('仅支持 .mmdb 或 .mmdb.gz 格式的 MaxMindDB 数据库');
      return;
    }
    if (geoipFile.size > VALIDATION_LIMITS.GEOIP_MAX_BYTES) {
      setGeoipError('文件大小超过 128 MiB 上限');
      return;
    }
    setGeoipError(null);
    geoipMutation.mutate(geoipFile);
  };

  const handleUploadArtifact = (e: FormEvent) => {
    e.preventDefault();
    if (!artVersion.trim()) {
      setArtError('请输入客户端版本号');
      return;
    }
    if (!artFile) {
      setArtError('请选择预签名客户端二进制或安装包文件');
      return;
    }
    if (artArch === 'universal' && artPlatform !== 'macos') {
      setArtError('universal 架构仅适用于 macOS 平台');
      return;
    }
    setArtError(null);
    artifactMutation.mutate({
      platform: artPlatform,
      arch: artArch,
      version: artVersion.trim(),
      file: artFile,
    });
  };

  const handleChangePassword = (e: FormEvent) => {
    e.preventDefault();
    if (!currentPassword) {
      setPwdError('请输入当前密码');
      return;
    }
    const err = validateAdminPassword(newPassword);
    if (err) {
      setPwdError(err);
      return;
    }
    if (newPassword !== confirmPassword) {
      setPwdError('两次输入的新密码不一致');
      return;
    }
    setPwdError(null);
    passwordMutation.mutate({
      current_password: currentPassword,
      new_password: newPassword,
    });
  };

  const validArchs = getValidArchsForPlatform(artPlatform);

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-lg font-semibold tracking-tight text-slate-50">系统设置</h1>
        <p className="text-xs text-slate-400">
          维护公网展示域名、可信反代 IP 头、QUIC 传输开关、离线 GeoIP 城市库、预签名客户端制品与管理员安全
        </p>
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        {/* General Settings */}
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-1.5">
              <Shield className="h-4 w-4 text-sky-400" />
              <span>网关与接入参数</span>
            </CardTitle>
            <CardDescription>配置公网回显地址、反代真实 IP 提取头及 UDP 443 QUIC 加速</CardDescription>
          </CardHeader>
          <CardContent>
            <form onSubmit={handleSaveSettings} className="space-y-4">
              <div className="space-y-1.5">
                <Label htmlFor="settings-public-host">公网展示域名 / IP</Label>
                <Input
                  id="settings-public-host"
                  value={publicHost}
                  onChange={(e) => setPublicHost(e.target.value)}
                  placeholder="例如：gate.example.com 或 203.0.113.10"
                />
              </div>

              <div className="space-y-1.5">
                <Label htmlFor="settings-proxy-headers">可信反向代理来源 IP 请求头（逗号分隔）</Label>
                <Input
                  id="settings-proxy-headers"
                  value={proxyHeaders}
                  onChange={(e) => setProxyHeaders(e.target.value)}
                  placeholder="例如：CF-Connecting-IP, X-Real-IP, X-Forwarded-For"
                />
              </div>

              <div className="flex items-center justify-between rounded-md border border-slate-800 bg-slate-950/60 px-3 py-2.5">
                <div>
                  <div className="text-xs font-medium text-slate-100">启用 QUIC (UDP 443) 加速</div>
                  <div className="text-[11px] text-slate-400">
                    客户端将优先探测 QUIC，超时 1.5s 自动无缝回落至 TCP 443 TLS 主干
                  </div>
                </div>
                <Switch
                  aria-label="启用 QUIC 加速开关"
                  checked={enableQuic}
                  onCheckedChange={setEnableQuic}
                />
              </div>

              <Button type="submit" disabled={settingsMutation.isPending}>
                <Save className="h-3.5 w-3.5" />
                {settingsMutation.isPending ? '保存中...' : '保存网关参数'}
              </Button>
            </form>
          </CardContent>
        </Card>

        {/* Offline GeoIP City Database */}
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-1.5">
              <Globe className="h-4 w-4 text-emerald-400" />
              <span>离线 GeoIP 城市级数据库</span>
            </CardTitle>
            <CardDescription>
              完全离线解析公网会话位置；未上传城市库时自动使用服务端内置国家级库兜底。
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-slate-800 bg-slate-950/60 px-3 py-2.5 text-xs">
              <div>
                <div className="text-slate-400">当前生效状态</div>
                <div className="mt-1 flex items-center gap-2">
                  <Badge
                    variant={
                      settings?.geoip_city_status === 'active'
                        ? 'success'
                        : settings?.geoip_city_status === 'failed'
                          ? 'destructive'
                          : 'secondary'
                    }
                  >
                    {settings ? GEOIP_STATUS_LABELS[settings.geoip_city_status] : '加载中...'}
                  </Badge>
                </div>
              </div>
              <div className="text-right">
                <div className="text-slate-400">最近更新时间</div>
                <div className="mt-1 font-mono text-[11px] text-slate-200">
                  {formatTimestamp(settings?.geoip_updated_at_ms)}
                </div>
              </div>
            </div>

            <form onSubmit={handleUploadGeoip} className="space-y-3">
              {geoipError && (
                <div
                  role="alert"
                  className="rounded border border-rose-500/40 bg-rose-950/30 px-3 py-2 text-xs text-rose-200"
                >
                  {geoipError}
                </div>
              )}
              <div className="space-y-1.5">
                <Label htmlFor="geoip-file-input">上传离线库文件（.mmdb / .mmdb.gz，最大 128 MiB）</Label>
                <Input
                  id="geoip-file-input"
                  type="file"
                  accept=".mmdb,.gz"
                  onChange={(e) => {
                    setGeoipFile(e.target.files?.[0] ?? null);
                    setGeoipError(null);
                  }}
                />
              </div>
              <Button type="submit" variant="outline" disabled={geoipMutation.isPending}>
                <Upload className="h-3.5 w-3.5" />
                {geoipMutation.isPending ? '校验并热替换中...' : '上传并热更新 GeoIP 库'}
              </Button>
            </form>
          </CardContent>
        </Card>
      </div>

      {/* Pre-signed Client Artifacts */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-1.5">
            <Package className="h-4 w-4 text-sky-400" />
            <span>预签名客户端分发制品库</span>
          </CardTitle>
          <CardDescription>
            上传各平台已签名/公证的客户端本体，服务端自动计算 SHA-256 并在动态打包带标识 ZIP 时原样封装。
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <form
            onSubmit={handleUploadArtifact}
            className="grid grid-cols-1 gap-3 rounded-md border border-slate-800 bg-slate-950/60 p-3 sm:grid-cols-2 lg:grid-cols-5"
          >
            <div className="space-y-1">
              <Label htmlFor="art-platform">平台</Label>
              <select
                id="art-platform"
                value={artPlatform}
                onChange={(e) => {
                  const nextPlatform = e.target.value as Platform;
                  setArtPlatform(nextPlatform);
                  const allowed = getValidArchsForPlatform(nextPlatform);
                  if (!allowed.includes(artArch)) {
                    setArtArch(allowed[0]);
                  }
                }}
                className="h-8 w-full rounded-md border border-slate-700/80 bg-slate-900 px-2.5 text-xs text-slate-100"
              >
                {PLATFORMS.map((p) => (
                  <option key={p} value={p}>
                    {PLATFORM_LABELS[p]}
                  </option>
                ))}
              </select>
            </div>

            <div className="space-y-1">
              <Label htmlFor="art-arch">架构</Label>
              <select
                id="art-arch"
                value={artArch}
                onChange={(e) => setArtArch(e.target.value as Arch)}
                className="h-8 w-full rounded-md border border-slate-700/80 bg-slate-900 px-2.5 text-xs text-slate-100"
              >
                {validArchs.map((a) => (
                  <option key={a} value={a}>
                    {a}
                  </option>
                ))}
              </select>
            </div>

            <div className="space-y-1">
              <Label htmlFor="art-version">版本号</Label>
              <Input
                id="art-version"
                value={artVersion}
                onChange={(e) => setArtVersion(e.target.value)}
                placeholder="例如：0.2.0"
              />
            </div>

            <div className="space-y-1">
              <Label htmlFor="art-file">预签名制品文件</Label>
              <Input
                id="art-file"
                type="file"
                onChange={(e) => {
                  setArtFile(e.target.files?.[0] ?? null);
                  setArtError(null);
                }}
              />
            </div>

            <div className="flex items-end">
              <Button type="submit" className="w-full" disabled={artifactMutation.isPending}>
                <Upload className="h-3.5 w-3.5" />
                {artifactMutation.isPending ? '上传中...' : '登记制品'}
              </Button>
            </div>

            {artError && (
              <div role="alert" className="text-xs text-rose-400 sm:col-span-2 lg:col-span-5">
                {artError}
              </div>
            )}
          </form>

          {artifacts.length === 0 ? (
            <div className="py-6 text-center text-xs text-slate-500">
              尚未上传任何预签名客户端制品
            </div>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>平台 / 架构</TableHead>
                  <TableHead>版本</TableHead>
                  <TableHead>体积</TableHead>
                  <TableHead>SHA-256 校验和</TableHead>
                  <TableHead>状态</TableHead>
                  <TableHead>上传时间</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {artifacts.map((art) => (
                  <TableRow key={art.id}>
                    <TableCell className="font-medium text-slate-100">
                      {PLATFORM_LABELS[art.platform]} / <span className="font-mono">{art.arch}</span>
                    </TableCell>
                    <TableCell className="font-mono text-sky-300">v{art.version}</TableCell>
                    <TableCell className="font-mono tabular-nums">
                      {formatBytes(art.file_size)}
                    </TableCell>
                    <TableCell className="font-mono text-[11px] text-slate-400">
                      {art.sha256}
                    </TableCell>
                    <TableCell>
                      <Badge variant={art.is_active ? 'success' : 'secondary'}>
                        {art.is_active ? '当前分发' : '历史版本'}
                      </Badge>
                    </TableCell>
                    <TableCell className="font-mono text-[11px] tabular-nums text-slate-400">
                      {formatTimestamp(art.uploaded_at_ms)}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>

      {/* Admin Password Change */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-1.5">
            <KeyRound className="h-4 w-4 text-amber-400" />
            <span>管理员密码修改</span>
          </CardTitle>
          <CardDescription>
            密码长度不少于 10 位，修改成功后自动吊销其他设备的历史管理员登录态。
          </CardDescription>
        </CardHeader>
        <CardContent>
          <form onSubmit={handleChangePassword} className="max-w-lg space-y-3">
            {pwdError && (
              <div
                role="alert"
                className="rounded border border-rose-500/40 bg-rose-950/30 px-3 py-2 text-xs text-rose-200"
              >
                {pwdError}
              </div>
            )}
            <div className="space-y-1.5">
              <Label htmlFor="current-pwd">当前密码</Label>
              <Input
                id="current-pwd"
                type="password"
                value={currentPassword}
                onChange={(e) => setCurrentPassword(e.target.value)}
                autoComplete="current-password"
              />
            </div>
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div className="space-y-1.5">
                <Label htmlFor="new-pwd">新密码（至少 10 位）</Label>
                <Input
                  id="new-pwd"
                  type="password"
                  value={newPassword}
                  onChange={(e) => setNewPassword(e.target.value)}
                  autoComplete="new-password"
                />
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="confirm-pwd">确认新密码</Label>
                <Input
                  id="confirm-pwd"
                  type="password"
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  autoComplete="new-password"
                />
              </div>
            </div>
            <Button type="submit" variant="warning" disabled={passwordMutation.isPending}>
              {passwordMutation.isPending ? '更新中...' : '修改管理员密码'}
            </Button>
          </form>
        </CardContent>
      </Card>
    </div>
  );
}
