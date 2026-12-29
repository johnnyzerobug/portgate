import { useEffect } from 'react';
import { BrowserRouter, Navigate, Route, Routes, useNavigate } from 'react-router-dom';
import { QueryClient, QueryClientProvider, useQuery, useQueryClient } from '@tanstack/react-query';
import { Shield } from 'lucide-react';
import { fetchAuthStatus } from '@/api/endpoints';
import { setUnauthorizedHandler } from '@/api/client';
import { queryKeys } from '@/api/queryKeys';
import { RealtimeProvider } from '@/realtime/RealtimeProvider';
import { AppShell } from '@/components/layout/AppShell';
import { TooltipProvider } from '@/components/ui/tooltip';
import { Toaster } from '@/components/ui/toaster';
import { SetupPage } from '@/pages/SetupPage';
import { LoginPage } from '@/pages/LoginPage';
import { OverviewPage } from '@/pages/OverviewPage';
import { ApprovalsPage } from '@/pages/ApprovalsPage';
import { IdentitiesPage } from '@/pages/IdentitiesPage';
import { IdentityDetailPage } from '@/pages/IdentityDetailPage';
import { SessionsPage } from '@/pages/SessionsPage';
import { SessionDetailPage } from '@/pages/SessionDetailPage';
import { PortPoolPage } from '@/pages/PortPoolPage';
import { AuditLogsPage } from '@/pages/AuditLogsPage';
import { SettingsPage } from '@/pages/SettingsPage';

function createQueryClient(): QueryClient {
  return new QueryClient({
    defaultOptions: {
      queries: {
        retry: 1,
        refetchOnWindowFocus: false,
        staleTime: 10_000,
      },
    },
  });
}

const defaultQueryClient = createQueryClient();

export function AppRoutes() {
  const navigate = useNavigate();
  const queryClient = useQueryClient();

  useEffect(() => {
    setUnauthorizedHandler(() => {
      queryClient.setQueryData(queryKeys.authStatus, (prev: unknown) => {
        if (prev && typeof prev === 'object') {
          return { ...(prev as Record<string, unknown>), authenticated: false, admin: null };
        }
        return prev;
      });
      navigate('/login', { replace: true });
    });
    return () => setUnauthorizedHandler(null);
  }, [navigate, queryClient]);

  const { data: auth, isLoading } = useQuery({
    queryKey: queryKeys.authStatus,
    queryFn: fetchAuthStatus,
    staleTime: 30_000,
    retry: false,
  });

  if (isLoading || !auth) {
    return (
      <div className="flex min-h-screen flex-col items-center justify-center gap-3 bg-background text-slate-400">
        <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-sky-500/40 bg-sky-500/15 text-sky-400">
          <Shield className="h-5 w-5 animate-pulse" />
        </div>
        <div className="text-xs">正在连接 PortGate 控制面...</div>
      </div>
    );
  }

  return (
    <RealtimeProvider enabled={auth.initialized && auth.authenticated}>
      <Routes>
        <Route
          path="/setup"
          element={
            !auth.initialized ? (
              <SetupPage />
            ) : auth.authenticated ? (
              <Navigate to="/" replace />
            ) : (
              <Navigate to="/login" replace />
            )
          }
        />

        <Route
          path="/login"
          element={
            !auth.initialized ? (
              <Navigate to="/setup" replace />
            ) : auth.authenticated ? (
              <Navigate to="/" replace />
            ) : (
              <LoginPage />
            )
          }
        />

        <Route
          path="/"
          element={
            !auth.initialized ? (
              <Navigate to="/setup" replace />
            ) : !auth.authenticated ? (
              <Navigate to="/login" replace />
            ) : (
              <AppShell admin={auth.admin} />
            )
          }
        >
          <Route index element={<OverviewPage />} />
          <Route path="approvals" element={<ApprovalsPage />} />
          <Route path="identities" element={<IdentitiesPage />} />
          <Route path="identities/:id" element={<IdentityDetailPage />} />
          <Route path="sessions" element={<SessionsPage />} />
          <Route path="sessions/:id" element={<SessionDetailPage />} />
          <Route path="port-pool" element={<PortPoolPage />} />
          <Route path="audit-logs" element={<AuditLogsPage />} />
          <Route path="settings" element={<SettingsPage />} />
        </Route>

        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </RealtimeProvider>
  );
}

export function App() {
  return (
    <QueryClientProvider client={defaultQueryClient}>
      <TooltipProvider delayDuration={200}>
        <BrowserRouter>
          <AppRoutes />
          <Toaster />
        </BrowserRouter>
      </TooltipProvider>
    </QueryClientProvider>
  );
}

export default App;
