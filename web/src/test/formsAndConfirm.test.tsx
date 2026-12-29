import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { ConfirmDialog } from '@/components/ui/confirm-dialog';
import { IdentityFormDialog } from '@/components/identities/IdentityFormDialog';
import { AccessRuleManager } from '@/components/access/AccessRuleManager';
import { SetupPage } from '@/pages/SetupPage';
import { LoginPage } from '@/pages/LoginPage';
import { validateCidr, validateIdentityForm } from '@/lib/validation';
import { setCsrfToken } from '@/api/client';

describe('High-risk ConfirmDialog, IdentityFormDialog, Whitelist & Auth validations', () => {
  const fetchMock = vi.fn<typeof fetch>();

  beforeEach(() => {
    vi.stubGlobal('fetch', fetchMock);
    setCsrfToken('csrf-form-test');
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    setCsrfToken(null);
  });

  it('displays impacted sessions/connections and enforces confirm text in high-risk ConfirmDialog', async () => {
    const user = userEvent.setup();
    const onConfirm = vi.fn();

    render(
      <ConfirmDialog
        open
        onOpenChange={() => {}}
        title="确认永久删除标识"
        description="将断开全部在线会话"
        confirmLabel="确认删除"
        requireConfirmText="A厂交付组"
        reasonLabel="操作原因"
        impact={{
          onlineSessions: 3,
          activeMappings: 8,
          activeConnections: 19,
        }}
        onConfirm={onConfirm}
      />,
    );

    const impactBox = screen.getByTestId('confirm-impact-summary');
    expect(within(impactBox).getByText('3')).toBeInTheDocument();
    expect(within(impactBox).getByText('8')).toBeInTheDocument();
    expect(within(impactBox).getByText('19')).toBeInTheDocument();

    const confirmBtn = screen.getByRole('button', { name: '确认删除' });
    expect(confirmBtn).toBeDisabled();

    await user.type(screen.getByLabelText(/操作原因/), '项目交付结束');
    await user.type(screen.getByPlaceholderText('A厂交付组'), 'A厂交付组');

    expect(confirmBtn).toBeEnabled();
    await user.click(confirmBtn);
    expect(onConfirm).toHaveBeenCalledWith('项目交付结束');
  });

  it('validates IdentityFormDialog fields before submission and submits valid payload', async () => {
    const user = userEvent.setup();
    const onSubmit = vi.fn();

    render(
      <IdentityFormDialog
        open
        onOpenChange={() => {}}
        onSubmit={onSubmit}
      />,
    );

    // Submitting with empty name must fail validation
    await user.click(screen.getByRole('button', { name: '创建标识' }));
    expect(onSubmit).not.toHaveBeenCalled();
    expect(screen.getByText(/标识名称长度需为/)).toBeInTheDocument();

    // Fill valid identity name + set total duration smaller than single duration -> should fail
    await user.type(screen.getByLabelText(/标识名称/), '华南运维组');
    const totalInput = screen.getByLabelText(/单会话累计最长有效时长/);
    await user.clear(totalInput);
    await user.type(totalInput, '3600');
    await user.click(screen.getByRole('button', { name: '创建标识' }));
    expect(onSubmit).not.toHaveBeenCalled();
    expect(screen.getByText(/累计最长有效时长不可小于单次最大时长/)).toBeInTheDocument();

    // Fix total duration -> submits cleanly
    await user.clear(totalInput);
    await user.type(totalInput, '86400');
    await user.click(screen.getByRole('button', { name: '创建标识' }));
    expect(onSubmit).toHaveBeenCalledWith(
      expect.objectContaining({
        name: '华南运维组',
        approval_mode: 'manual',
        allowed_protocols: 'both',
        max_single_duration_sec: 28800,
        max_total_duration_sec: 86400,
      }),
    );
  });

  it('strictly validates IPv4/IPv6 CIDR in AccessRuleManager and submits valid CIDR rules', async () => {
    // Unit-level CIDR boundary assertions
    expect(validateCidr('203.0.113.10/32')).toBeNull();
    expect(validateCidr('10.0.0.0/8')).toBeNull();
    expect(validateCidr('2001:db8::/32')).toBeNull();
    expect(validateCidr('203.0.113.10')).not.toBeNull();
    expect(validateCidr('203.0.113.10/33')).not.toBeNull();
    expect(validateCidr('999.0.0.1/24')).not.toBeNull();
    expect(validateCidr('2001:db8::/129')).not.toBeNull();
    expect(validateCidr(' 10.0.0.0/24 ')).not.toBeNull();

    // Unit-level Identity form validation edge cases
    const badErrors = validateIdentityForm({
      name: '   ',
      group_tag: 'x'.repeat(33),
      remark: '',
      approval_mode: 'auto',
      max_concurrent_sessions: 0,
      max_mappings_per_session: 0,
      allowed_protocols: 'tcp',
      max_single_duration_sec: 30,
      max_total_duration_sec: 10,
      bandwidth_limit_kbps: -5,
      total_expires_at_ms: null,
    });
    expect(badErrors.name).toBeTruthy();
    expect(badErrors.group_tag).toBeTruthy();
    expect(badErrors.max_concurrent_sessions).toBeTruthy();
    expect(badErrors.max_mappings_per_session).toBeTruthy();
    expect(badErrors.max_single_duration_sec).toBeTruthy();
    expect(badErrors.bandwidth_limit_kbps).toBeTruthy();

    const user = userEvent.setup();
    const queryClient = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });

    fetchMock
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ data: [], trace_id: 'tr-1' }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        }),
      )
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            data: {
              id: 'rule-10',
              scope_type: 'global',
              scope_id: '',
              cidr: '203.0.113.0/24',
              enabled: true,
              remark: '总部出口',
              created_at_ms: Date.now(),
            },
            trace_id: 'tr-2',
          }),
          {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          },
        ),
      )
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ data: [], trace_id: 'tr-3' }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        }),
      );

    render(
      <QueryClientProvider client={queryClient}>
        <AccessRuleManager scopeType="global" />
      </QueryClientProvider>,
    );

    const cidrInput = screen.getByLabelText('来源白名单 CIDR');
    await user.type(cidrInput, '203.0.113.99');
    await user.click(screen.getByRole('button', { name: /添加规则/ }));
    expect(screen.getByRole('alert')).toHaveTextContent(/CIDR 格式/);

    await user.clear(cidrInput);
    await user.type(cidrInput, '203.0.113.0/24');
    await user.type(screen.getByLabelText('白名单备注'), '总部出口');
    await user.click(screen.getByRole('button', { name: /添加规则/ }));

    const postCall = fetchMock.mock.calls.find(
      ([url, init]) => url === '/api/v1/access-rules' && init?.method === 'POST',
    );
    expect(postCall).toBeDefined();
    expect(JSON.parse(String(postCall?.[1]?.body))).toEqual({
      scope_type: 'global',
      cidr: '203.0.113.0/24',
      remark: '总部出口',
    });
  });

  it('enforces >= 10 char admin password on SetupPage and shows AUTH_ACCOUNT_LOCKED on LoginPage', async () => {
    const user = userEvent.setup();
    const queryClient = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });

    const { unmount } = render(
      <QueryClientProvider client={queryClient}>
        <MemoryRouter>
          <SetupPage />
        </MemoryRouter>
      </QueryClientProvider>,
    );

    await user.type(screen.getByLabelText(/管理员密码（至少 10 位）/), 'short123');
    await user.type(screen.getByLabelText(/确认管理员密码/), 'short123');
    await user.click(screen.getByRole('button', { name: /创建管理员/ }));
    expect(screen.getByRole('alert')).toHaveTextContent(/至少为 10 位/);
    unmount();

    fetchMock.mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          code: 'AUTH_ACCOUNT_LOCKED',
          message: '连续输错 5 次，已锁定 15 分钟',
          trace_id: 'tr-lock-99',
        }),
        { status: 429, headers: { 'Content-Type': 'application/json' } },
      ),
    );

    render(
      <QueryClientProvider client={queryClient}>
        <MemoryRouter>
          <LoginPage />
        </MemoryRouter>
      </QueryClientProvider>,
    );

    await user.type(screen.getByLabelText('用户名'), 'admin');
    await user.type(screen.getByLabelText('密码'), 'wrong-password-123');
    await user.click(screen.getByRole('button', { name: /登录控制台/ }));

    const lockedAlert = await screen.findByTestId('account-locked-alert');
    expect(lockedAlert).toHaveTextContent('账户已触发安全锁定');
    expect(lockedAlert).toHaveTextContent('连续输错 5 次，已锁定 15 分钟');
  });
});
