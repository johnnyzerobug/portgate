import { useState, type FormEvent } from 'react';
import { useNavigate } from 'react-router-dom';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { AlertTriangle, Lock, Shield } from 'lucide-react';
import { loginAdmin } from '@/api/endpoints';
import { ApiError, getErrorMessage } from '@/api/client';
import { queryKeys } from '@/api/queryKeys';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';

export function LoginPage() {
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [errorState, setErrorState] = useState<{
    message: string;
    isLocked: boolean;
    traceId?: string;
  } | null>(null);

  const loginMutation = useMutation({
    mutationFn: () => loginAdmin({ username: username.trim(), password }),
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: queryKeys.authStatus });
      navigate('/', { replace: true });
    },
    onError: (err) => {
      if (err instanceof ApiError) {
        setErrorState({
          message: err.message,
          isLocked: err.isAccountLocked,
          traceId: err.traceId || undefined,
        });
      } else {
        setErrorState({
          message: getErrorMessage(err),
          isLocked: false,
        });
      }
    },
  });

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault();
    if (!username.trim() || !password) {
      setErrorState({ message: '请输入管理员用户名和密码', isLocked: false });
      return;
    }
    setErrorState(null);
    loginMutation.mutate();
  };

  return (
    <div className="flex min-h-screen items-center justify-center bg-[radial-gradient(ellipse_at_top,_rgba(14,165,233,0.12)_0%,_rgba(9,13,22,1)_60%)] p-4">
      <Card className="w-full max-w-md border-slate-800/90 bg-slate-900/90 shadow-2xl">
        <CardHeader className="space-y-2 border-b border-slate-800/80 pb-4 text-center">
          <div className="mx-auto flex h-11 w-11 items-center justify-center rounded-xl border border-sky-500/40 bg-sky-500/15 text-sky-400">
            <Shield className="h-5 w-5" />
          </div>
          <CardTitle className="text-lg">PortGate 管理控制台</CardTitle>
          <CardDescription>
            受控 TCP/UDP 内网穿透控制面 · 请输入管理员凭据登录
          </CardDescription>
        </CardHeader>

        <CardContent className="pt-5">
          <form onSubmit={handleSubmit} className="space-y-4">
            {errorState && (
              <div
                role="alert"
                data-testid={errorState.isLocked ? 'account-locked-alert' : 'login-error-alert'}
                className={
                  errorState.isLocked
                    ? 'flex items-start gap-2.5 rounded-md border border-amber-500/50 bg-amber-950/35 px-3 py-2.5 text-xs text-amber-200'
                    : 'rounded-md border border-rose-500/40 bg-rose-950/35 px-3 py-2.5 text-xs text-rose-200'
                }
              >
                {errorState.isLocked && (
                  <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
                )}
                <div className="space-y-1">
                  {errorState.isLocked && (
                    <div className="font-semibold text-amber-300">账户已触发安全锁定</div>
                  )}
                  <div>{errorState.message}</div>
                  {errorState.traceId && (
                    <div className="font-mono text-[10px] text-slate-400">
                      Trace ID: {errorState.traceId}
                    </div>
                  )}
                </div>
              </div>
            )}

            <div className="space-y-1.5">
              <Label htmlFor="login-username">用户名</Label>
              <Input
                id="login-username"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder="请输入管理员用户名"
                autoComplete="username"
                autoFocus
              />
            </div>

            <div className="space-y-1.5">
              <Label htmlFor="login-password">密码</Label>
              <Input
                id="login-password"
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="请输入管理员密码"
                autoComplete="current-password"
              />
            </div>

            <Button type="submit" className="w-full" size="lg" disabled={loginMutation.isPending}>
              <Lock className="h-4 w-4" />
              {loginMutation.isPending ? '验证中...' : '登录控制台'}
            </Button>
          </form>
        </CardContent>
      </Card>
    </div>
  );
}
