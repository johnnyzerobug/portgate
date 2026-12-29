import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { ApprovalsPage } from '@/pages/ApprovalsPage';
import { setCsrfToken } from '@/api/client';
import type { ApprovalRequestItem } from '@/types/api';

function jsonResponse(data: unknown, status = 200): Response {
  return new Response(JSON.stringify({ data, trace_id: 'tr-app-test' }), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

const DELTA_TICKET: ApprovalRequestItem = {
  id: 'app-delta-1',
  identity_id: 'id-factory-a',
  identity_name: 'A厂交付组',
  session_id: 'sess-100',
  session_remark: '二号车间网关',
  hostname: 'workshop-gw-02',
  remote_ip: '203.0.113.55',
  geo_source: 'geoip',
  geo_country: 'China',
  geo_city: 'Hangzhou',
  request_type: 'mapping_delta',
  status: 'pending',
  requested_duration_sec: 14400,
  granted_duration_sec: null,
  decision_note: '',
  payload: {
    added: [
      {
        local_rule_id: 'r-add',
        protocol: 'tcp',
        target_ip: '192.168.10.50',
        target_port: 8080,
        remark: 'HMI 面板',
      },
    ],
    modified: [
      {
        local_rule_id: 'r-mod',
        before: {
          protocol: 'tcp',
          target_ip: '192.168.10.10',
          target_port: 502,
          remark: '旧 PLC',
        },
        after: {
          protocol: 'tcp',
          target_ip: '192.168.10.11',
          target_port: 502,
          remark: '新 PLC',
        },
      },
    ],
    removed: [
      {
        local_rule_id: 'r-rem',
        protocol: 'udp',
        target_ip: '192.168.10.99',
        target_port: 161,
        public_port: 21088,
        remark: 'SNMP 监控',
      },
    ],
  },
  created_at_ms: Date.now() - 120_000,
  decided_at_ms: null,
};

describe('ApprovalsPage diff highlighting and approve / adjust-ttl / reject workflows', () => {
  const fetchMock = vi.fn<typeof fetch>();

  beforeEach(() => {
    vi.stubGlobal('fetch', fetchMock);
    setCsrfToken('csrf-approvals');
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    setCsrfToken(null);
  });

  function renderPage() {
    const queryClient = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    return render(
      <QueryClientProvider client={queryClient}>
        <MemoryRouter>
          <ApprovalsPage />
        </MemoryRouter>
      </QueryClientProvider>,
    );
  }

  it('highlights added/modified/removed diffs for mapping_delta and supports one-click approve', async () => {
    const user = userEvent.setup();
    fetchMock
      .mockResolvedValueOnce(
        jsonResponse({ items: [DELTA_TICKET], total: 1, page: 1, page_size: 20 }),
      )
      .mockResolvedValueOnce(jsonResponse({ ...DELTA_TICKET, status: 'approved' }))
      .mockResolvedValueOnce(jsonResponse({ items: [], total: 0, page: 1, page_size: 20 }));

    renderPage();

    const card = await screen.findByTestId('approval-card-app-delta-1');
    expect(within(card).getByText('A厂交付组')).toBeInTheDocument();
    expect(within(card).getByText('203.0.113.55')).toBeInTheDocument();

    const deltaBox = within(card).getByTestId('approval-delta-app-delta-1');
    expect(deltaBox.querySelector('[data-diff-kind="added"]')).toHaveTextContent(
      '192.168.10.50:8080',
    );
    expect(deltaBox.querySelector('[data-diff-kind="modified"]')).toHaveTextContent(
      '192.168.10.10:502',
    );
    expect(deltaBox.querySelector('[data-diff-kind="modified"]')).toHaveTextContent(
      '192.168.10.11:502',
    );
    expect(deltaBox.querySelector('[data-diff-kind="removed"]')).toHaveTextContent(
      '192.168.10.99:161',
    );

    await user.click(within(card).getByRole('button', { name: /一键批准/ }));

    expect(fetchMock).toHaveBeenCalledWith(
      '/api/v1/approvals/app-delta-1/approve',
      expect.objectContaining({
        method: 'POST',
        credentials: 'include',
      }),
    );
  });

  it('supports adjusting granted_duration_sec before approving', async () => {
    const user = userEvent.setup();
    fetchMock
      .mockResolvedValueOnce(
        jsonResponse({ items: [DELTA_TICKET], total: 1, page: 1, page_size: 20 }),
      )
      .mockResolvedValueOnce(
        jsonResponse({ ...DELTA_TICKET, status: 'approved', granted_duration_sec: 7200 }),
      )
      .mockResolvedValueOnce(jsonResponse({ items: [], total: 0, page: 1, page_size: 20 }));

    renderPage();

    const card = await screen.findByTestId('approval-card-app-delta-1');
    await user.click(within(card).getByRole('button', { name: /调时批准/ }));

    const dialog = await screen.findByRole('dialog');
    await user.click(within(dialog).getByRole('button', { name: '2 小时' }));
    await user.type(within(dialog).getByLabelText(/批复备注/), '仅放行两小时维护');
    await user.click(within(dialog).getByRole('button', { name: '确认批准' }));

    const approveCall = fetchMock.mock.calls.find(([url]) =>
      String(url).endsWith('/approvals/app-delta-1/approve'),
    );
    expect(approveCall).toBeDefined();
    expect(JSON.parse(String(approveCall?.[1]?.body))).toEqual({
      granted_duration_sec: 7200,
      decision_note: '仅放行两小时维护',
    });
  });

  it('supports rejecting an approval ticket with a reason', async () => {
    const user = userEvent.setup();
    fetchMock
      .mockResolvedValueOnce(
        jsonResponse({ items: [DELTA_TICKET], total: 1, page: 1, page_size: 20 }),
      )
      .mockResolvedValueOnce(
        jsonResponse({ ...DELTA_TICKET, status: 'rejected', decision_note: '非计划维护窗口' }),
      )
      .mockResolvedValueOnce(jsonResponse({ items: [], total: 0, page: 1, page_size: 20 }));

    renderPage();

    const card = await screen.findByTestId('approval-card-app-delta-1');
    await user.click(within(card).getByRole('button', { name: /^拒绝$/ }));

    const dialog = await screen.findByRole('dialog');
    await user.type(within(dialog).getByLabelText(/拒绝原因/), '非计划维护窗口');
    await user.click(within(dialog).getByRole('button', { name: '确认拒绝' }));

    const rejectCall = fetchMock.mock.calls.find(([url]) =>
      String(url).endsWith('/approvals/app-delta-1/reject'),
    );
    expect(rejectCall).toBeDefined();
    expect(JSON.parse(String(rejectCall?.[1]?.body))).toEqual({
      decision_note: '非计划维护窗口',
    });
  });
});
