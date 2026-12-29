import { useState } from 'react';
import { NavLink, Outlet, useNavigate } from 'react-router-dom';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import {
  Activity,
  CheckSquare,
  FileText,
  Fingerprint,
  Globe,
  LogOut,
  Menu,
  Network,
  Radio,
  Settings,
  Shield,
  X,
} from 'lucide-react';
import { logoutAdmin } from '@/api/endpoints';
import { queryKeys } from '@/api/queryKeys';
import type { AdminProfile } from '@/types/api';
import { usePendingApprovalCount, useSseConnectionState } from '@/realtime/realtimeStore';
import { Button } from '@/components/ui/button';
import { pushToast } from '@/components/ui/toast-store';
import { cn } from '@/lib/utils';

export interface AppShellProps {
  admin: AdminProfile | null;
}

interface NavItem {
  to: string;
  label: string;
  icon: typeof Globe;
  end?: boolean;
  showPendingBadge?: boolean;
}

const NAV_ITEMS: NavItem[] = [
  { to: '/', label: '总览与拓扑', icon: Globe, end: true },
  { to: '/approvals', label: '审批中心', icon: CheckSquare, showPendingBadge: true },
  { to: '/identities', label: '标识管理', icon: Fingerprint },
  { to: '/sessions', label: '会话与映射', icon: Activity },
  { to: '/port-pool', label: '端口池与白名单', icon: Network },
  { to: '/audit-logs', label: '审计日志', icon: FileText },
  { to: '/settings', label: '系统设置', icon: Settings },
];

export function AppShell({ admin }: AppShellProps) {
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const pendingCount = usePendingApprovalCount(0);
  const sseState = useSseConnectionState();

  const logoutMutation = useMutation({
    mutationFn: logoutAdmin,
    onSuccess: () => {
      queryClient.clear();
      pushToast({ title: '已安全退出管理控制台', variant: 'default' });
      navigate('/login', { replace: true });
    },
  });

  const sseIndicator =
    sseState === 'connected'
      ? { color: 'bg-emerald-400', label: '实时通道已连接' }
      : sseState === 'reconnecting'
        ? { color: 'bg-amber-400 animate-pulse', label: '实时通道重连中' }
        : { color: 'bg-slate-500', label: '实时通道连接中' };

  const sidebarContent = (
    <div className="flex h-full flex-col">
      {/* Brand Header */}
      <div className="flex h-14 items-center justify-between border-b border-slate-800/90 px-4">
        <div className="flex items-center gap-2.5">
          <div className="flex h-8 w-8 items-center justify-center rounded-lg border border-sky-500/40 bg-sky-500/15 text-sky-400 shadow-inner">
            <Shield className="h-4 w-4" />
          </div>
          <div>
            <div className="text-sm font-bold tracking-tight text-slate-50">PortGate</div>
            <div className="text-[10px] font-medium uppercase tracking-widest text-slate-400">
              Control Plane
            </div>
          </div>
        </div>
        <button
          type="button"
          aria-label="关闭导航菜单"
          onClick={() => setMobileMenuOpen(false)}
          className="rounded p-1 text-slate-400 hover:bg-slate-800 hover:text-slate-100 lg:hidden"
        >
          <X className="h-4 w-4" />
        </button>
      </div>

      {/* Navigation Links */}
      <nav aria-label="主导航" className="flex-1 space-y-1 overflow-y-auto px-2.5 py-3">
        {NAV_ITEMS.map((item) => {
          const Icon = item.icon;
          return (
            <NavLink
              key={item.to}
              to={item.to}
              end={item.end}
              onClick={() => setMobileMenuOpen(false)}
              className={({ isActive }) =>
                cn(
                  'group flex items-center justify-between rounded-md px-3 py-2 text-xs font-medium transition-colors',
                  isActive
                    ? 'bg-sky-500/15 text-sky-300 ring-1 ring-inset ring-sky-500/30'
                    : 'text-slate-400 hover:bg-slate-800/70 hover:text-slate-100',
                )
              }
            >
              <span className="flex items-center gap-2.5">
                <Icon className="h-4 w-4 shrink-0" />
                <span>{item.label}</span>
              </span>
              {item.showPendingBadge && pendingCount > 0 && (
                <span
                  data-testid="sidebar-pending-badge"
                  className="inline-flex min-w-[1.25rem] items-center justify-center rounded-full bg-amber-500 px-1.5 py-0.5 font-mono text-[10px] font-bold leading-none text-slate-950"
                >
                  {pendingCount}
                </span>
              )}
            </NavLink>
          );
        })}
      </nav>

      {/* Footer: SSE status + Admin account */}
      <div className="border-t border-slate-800/90 p-3">
        <div
          data-testid="sse-status-indicator"
          className="mb-2.5 flex items-center gap-2 rounded-md border border-slate-800 bg-slate-950/70 px-2.5 py-1.5 text-[11px] text-slate-300"
        >
          <Radio className="h-3.5 w-3.5 text-slate-400" />
          <span className={cn('h-2 w-2 rounded-full', sseIndicator.color)} />
          <span className="truncate">{sseIndicator.label}</span>
        </div>

        <div className="flex items-center justify-between gap-2 rounded-md bg-slate-900/60 px-2.5 py-2">
          <div className="min-w-0">
            <div className="truncate text-xs font-medium text-slate-100">
              {admin?.username ?? '管理员'}
            </div>
            <div className="text-[10px] text-slate-500">单公网控制台</div>
          </div>
          <Button
            type="button"
            variant="ghost"
            size="icon-sm"
            aria-label="退出登录"
            title="退出登录"
            disabled={logoutMutation.isPending}
            onClick={() => {
              void queryClient.cancelQueries({ queryKey: queryKeys.authStatus });
              logoutMutation.mutate();
            }}
          >
            <LogOut className="h-3.5 w-3.5 text-slate-400 hover:text-rose-400" />
          </Button>
        </div>
      </div>
    </div>
  );

  return (
    <div className="flex min-h-screen bg-background text-foreground">
      {/* Desktop Sidebar */}
      <aside className="hidden w-56 shrink-0 border-r border-slate-800/90 bg-slate-950/90 lg:block">
        <div className="sticky top-0 h-screen">{sidebarContent}</div>
      </aside>

      {/* Mobile Sidebar Overlay */}
      {mobileMenuOpen && (
        <div className="fixed inset-0 z-50 flex lg:hidden">
          <div
            className="fixed inset-0 bg-slate-950/75 backdrop-blur-xs"
            onClick={() => setMobileMenuOpen(false)}
          />
          <aside className="relative z-10 w-60 border-r border-slate-800 bg-slate-950">
            {sidebarContent}
          </aside>
        </div>
      )}

      {/* Main Content */}
      <div className="flex min-w-0 flex-1 flex-col">
        {/* Mobile Header */}
        <header className="flex h-12 items-center justify-between border-b border-slate-800/90 bg-slate-950/90 px-4 lg:hidden">
          <div className="flex items-center gap-2">
            <Button
              type="button"
              variant="ghost"
              size="icon-sm"
              aria-label="打开导航菜单"
              onClick={() => setMobileMenuOpen(true)}
            >
              <Menu className="h-4 w-4" />
            </Button>
            <span className="text-sm font-semibold text-slate-100">PortGate</span>
          </div>
          {pendingCount > 0 && (
            <NavLink
              to="/approvals"
              className="rounded-full bg-amber-500/20 px-2.5 py-0.5 text-[11px] font-medium text-amber-300"
            >
              待审批 {pendingCount}
            </NavLink>
          )}
        </header>

        <main className="mx-auto w-full max-w-[1440px] flex-1 p-4 sm:p-6">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
