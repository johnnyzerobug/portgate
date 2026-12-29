import { useState, type FormEvent } from 'react';
import { useNavigate } from 'react-router-dom';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { Shield, ShieldCheck } from 'lucide-react';
import { setupAdmin } from '@/api/endpoints';
import { getErrorMessage } from '@/api/client';
import { queryKeys } from '@/api/queryKeys';
import { validateAdminPassword, validateAdminUsername } from '@/lib/validation';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { pushToast } from '@/components/ui/toast-store';

export function SetupPage() {
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const [username, setUsername] = useState('admin');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const setupMutation = useMutation({
    mutationFn: () => setupAdmin({ username: username.trim(), password }),
    onSuccess: async () => {
      pushToast({
        title: '管理员初始化完成',
        description: '已自动登录 PortGate 管理控制台',
        variant: 'success',
      });
      await queryClient.invalidateQueries({ queryKey: queryKeys.authStatus });
      navigate('/', { replace: true });
    },
    onError: (err) => {
      setErrorMsg(getErrorMessage(err));
    },
  });

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault();
    const userErr = validateAdminUsername(username.trim());
    if (userErr) {
      setErrorMsg(userErr);
      return;
    }
    const pwdErr = validateAdminPassword(password);
    if (pwdErr) {
      setErrorMsg(pwdErr);
      return;
    }
    if (password !== confirmPassword) {
      setErrorMsg('两次输入的密码不一致');
      return;
    }
    setErrorMsg(null);
    setupMutation.mutate();
  };

  return (
    <div className="flex min-h-screen items-center justify-center bg-[radial-gradient(ellipse_at_top,_rgba(14,165,233,0.12)_0%,_rgba(9,13,22,1)_60%)] p-4">
      <Card className="w-full max-w-md border-slate-800/90 bg-slate-900/90 shadow-2xl">
        <CardHeader className="space-y-2 border-b border-slate-800/80 pb-4 text-center">
          <div className="mx-auto flex h-11 w-11 items-center justify-center rounded-xl border border-sky-500/40 bg-sky-500/15 text-sky-400">
            <Shield className="h-5 w-5" />
          </div>
          <CardTitle className="text-lg">初始化 PortGate 管理员</CardTitle>
          <CardDescription>
            首次启动检测到系统尚未创建管理员账户，请设置唯一超级管理员凭据（密码至少 10 位）。
          </CardDescription>
        </CardHeader>

        <CardContent className="pt-5">
          <form onSubmit={handleSubmit} className="space-y-4">
            {errorMsg && (
              <div
                role="alert"
                className="rounded-md border border-rose-500/40 bg-rose-950/35 px-3 py-2 text-xs text-rose-200"
              >
                {errorMsg}
              </div>
            )}

            <div className="space-y-1.5">
              <Label htmlFor="setup-username">管理员用户名</Label>
              <Input
                id="setup-username"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder="3-32 位字母、数字、_ - ."
                autoComplete="username"
                autoFocus
              />
            </div>

            <div className="space-y-1.5">
              <Label htmlFor="setup-password">管理员密码（至少 10 位）</Label>
              <Input
                id="setup-password"
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="请输入不少于 10 位的高强度密码"
                autoComplete="new-password"
              />
            </div>

            <div className="space-y-1.5">
              <Label htmlFor="setup-confirm-password">确认管理员密码</Label>
              <Input
                id="setup-confirm-password"
                type="password"
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                placeholder="请再次输入管理员密码"
                autoComplete="new-password"
              />
            </div>

            <Button type="submit" className="w-full" size="lg" disabled={setupMutation.isPending}>
              <ShieldCheck className="h-4 w-4" />
              {setupMutation.isPending ? '正在初始化...' : '创建管理员并进入控制台'}
            </Button>
          </form>
        </CardContent>
      </Card>
    </div>
  );
}
