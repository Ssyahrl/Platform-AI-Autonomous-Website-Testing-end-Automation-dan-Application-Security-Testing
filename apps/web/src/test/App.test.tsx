import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { fireEvent, render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { AppRoutes } from '../App';
import { MAIN_NAV_ITEMS } from '../config/navigation';
import { resetApiClientInternalState } from '../services/apiClient';

const TEST_QA_USER = {
  id: '11111111-1111-1111-1111-111111111111',
  email: 'nadia.qa@sentriq.local',
  full_name: 'Nadia Pratama',
  role: 'qa_engineer',
  is_owner: true,
  account_status: 'active',
  last_login_at: '2026-12-09T10:00:00Z',
};

function renderAt(initialRoute: string) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={[initialRoute]}>
        <AppRoutes />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe('SENTRIQ Authenticated Dashboard & Navigation', () => {
  beforeEach(() => {
    resetApiClientInternalState();
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = typeof input === 'string' ? input : input instanceof Request ? input.url : String(input);
      if (url.endsWith('/api/v1/auth/me')) {
        return new Response(JSON.stringify(TEST_QA_USER), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url.includes('/api/v1/audit-logs')) {
        return new Response(
          JSON.stringify({ items: [], pagination: { page: 1, limit: 20, total_items: 0, total_pages: 0 } }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url.includes('/api/v1/projects?')) {
        return new Response(
          JSON.stringify({ items: [], pagination: { page: 1, limit: 100, total_items: 0, total_pages: 0 } }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url.includes('/api/v1/approvals')) {
        return new Response(
          JSON.stringify({ items: [], pagination: { page: 1, limit: 20, total_items: 0, total_pages: 0 } }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url.endsWith('/api/v1/projects/proj-001')) {
        return new Response(
          JSON.stringify({
            id: 'proj-001',
            created_by: TEST_QA_USER.id,
            name: 'Checkout Security Suite',
            description: 'Live project detail',
            status: 'active',
            archived_at: null,
            created_at: '2026-12-10T00:00:00Z',
            updated_at: '2026-12-10T00:00:00Z',
            targets_count: 1,
            test_plans_count: 0,
            open_defects_count: 0,
            open_vulnerabilities_count: 0,
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url.endsWith('/api/v1/projects/proj-001/targets')) {
        return new Response(
          JSON.stringify({
            items: [
              {
                id: 'tgt-001',
                project_id: 'proj-001',
                target_type: 'web_url',
                name: 'Checkout Staging Web',
                web_url: 'https://staging.example.test',
                repo_url: null,
                default_branch: null,
                authorization_status: 'declared_authorized',
                authorization_note: 'Ticket #1',
                is_private_lab: false,
                private_lab_endpoints: [],
                has_auth_config: false,
                validation_status: 'valid',
                last_validated_at: null,
                created_at: '2026-12-10T00:00:00Z',
              },
            ],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url.endsWith('/api/v1/projects/proj-001/target-accounts')) {
        return new Response(JSON.stringify({ items: [] }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url.endsWith('/api/v1/projects/proj-001/test-email-provider')) {
        return new Response(JSON.stringify({ error: { code: 'RESOURCE_NOT_FOUND', message: 'not found', request_id: 'req-2' } }), {
          status: 404,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url.endsWith('/api/v1/reports/rep-001')) {
        return new Response(
          JSON.stringify({
            id: 'rep-001',
            project_id: 'proj-001',
            title: 'Consolidated QA & Security Report — Cycle #12',
            executive_summary: 'Live consolidated summary.',
            included_execution_ids: ['exec-002'],
            created_at: '2026-12-18T00:00:00Z',
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url.endsWith('/api/v1/settings/ai-models')) {
        return new Response(JSON.stringify({ items: [] }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      return new Response(JSON.stringify({ error: { code: 'NOT_FOUND', message: 'not found', request_id: 'req-1' } }), {
        status: 404,
        headers: { 'Content-Type': 'application/json' },
      });
    });
  });

  afterEach(() => {
    vi.restoreAllMocks();
    resetApiClientInternalState();
  });

  it('renders all 11 navigation menu items, authenticated user, and live mode without Demo Data banner on Dashboard', async () => {
    renderAt('/dashboard');

    expect(await screen.findByRole('heading', { name: 'Dashboard Overview' })).toBeInTheDocument();
    expect(screen.queryByText(/Demo Data/i)).not.toBeInTheDocument();
    expect(screen.getByText('nadia.qa@sentriq.local')).toBeInTheDocument();

    const sidebar = within(screen.getByLabelText('Main Navigation'));
    for (const item of MAIN_NAV_ITEMS) {
      expect(sidebar.getByText(item.label)).toBeInTheDocument();
    }
    expect(MAIN_NAV_ITEMS).toHaveLength(11);
  });

  it('renders live empty and error states with working Refresh retry on Dashboard', async () => {
    renderAt('/dashboard');

    await screen.findByRole('heading', { name: 'Dashboard Overview' });
    expect(await screen.findByText('No execution jobs recorded yet.')).toBeInTheDocument();
    expect(screen.getByText('No audit log events recorded yet.')).toBeInTheDocument();
    expect(screen.getByText('No projects created yet.')).toBeInTheDocument();

    const prevFetch = globalThis.fetch as unknown as ReturnType<typeof vi.fn>;
    const origImpl = prevFetch.getMockImplementation()!;
    prevFetch.mockImplementationOnce(async (input) => {
      const url = typeof input === 'string' ? input : input instanceof Request ? input.url : String(input);
      if (url.endsWith('/api/v1/auth/me')) {
        return origImpl(input);
      }
      return new Response(
        JSON.stringify({ error: { code: 'DB_ERROR', message: 'Dashboard API unavailable', request_id: 'req-d1' } }),
        { status: 500, headers: { 'Content-Type': 'application/json' } },
      );
    });
    fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
    expect(await screen.findByText(/Dashboard API unavailable/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
    expect(await screen.findByText('Total Projects')).toBeInTheDocument();
  });

  it('renders all 9 tabs on Project Detail and switches tabs cleanly', async () => {
    renderAt('/projects/proj-001');

    await screen.findByRole('tab', { name: 'Overview' });

    for (const tabName of [
      'Overview',
      'Targets',
      'Automation',
      'Security',
      'Source Audit',
      'Test Plans',
      'Executions',
      'Findings',
      'Reports',
    ]) {
      expect(screen.getByRole('tab', { name: tabName })).toBeInTheDocument();
    }

    fireEvent.click(screen.getByRole('tab', { name: 'Targets' }));
    expect(screen.getByText('Checkout Staging Web')).toBeInTheDocument();
  });

  it('navigates across all protected module routes cleanly', async () => {
    const routes: Array<[string, string]> = [
      ['/projects', 'Projects'],
      ['/automation', 'Automation Testing'],
      ['/security', 'Security Testing'],
      ['/source-audit', 'Source Code Audit'],
      ['/ai-assistant', 'AI Assistant'],
      ['/approvals', 'Approvals'],
      ['/executions', 'Test Executions'],
      ['/executions/exec-002', 'Execution exec-002'],
      ['/findings', 'Findings'],
      ['/reports', 'Reports'],
      ['/reports/rep-001', 'Consolidated QA & Security Report — Cycle #12'],
      ['/settings', 'Settings & Audit Logs'],
    ];

    for (const [path, heading] of routes) {
      const { unmount } = renderAt(path);
      expect(await screen.findByRole('heading', { name: heading })).toBeInTheDocument();
      unmount();
    }
  });
});
