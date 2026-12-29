import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { AuthProvider } from '../contexts/AuthContext';
import { SecurityPage } from '../pages/SecurityPage';
import { sentriqApiClient } from '../services/apiClient';

function makeUnifiedResponse(opts?: {
  page?: number;
  limit?: number;
  total?: number;
  items?: Array<Record<string, unknown>>;
}) {
  const page = opts?.page ?? 1;
  const limit = opts?.limit ?? 25;
  const total = opts?.total ?? 55;
  const items = opts?.items ?? [
    {
      id: `finding-${page}-1`,
      source_table: 'security_findings',
      execution_result_id: 'res-1',
      execution_job_id: 'job-exec-123',
      approval_id: 'app-456',
      execution_status: 'Completed',
      approval_status: 'Approved',
      tool: 'zap',
      rule_id: '10021',
      category: 'dast_passive',
      title: `Finding Page ${page}`,
      description: 'Desc',
      severity: 'High',
      confidence: 'High',
      verification_status: 'POTENTIAL',
      affected_asset: 'http://dummy-shop.lab:3000/',
      location: 'http://dummy-shop.lab:3000/',
      cwe_id: '693',
      owasp_category: null,
      evidence_snippet_redacted: '[REDACTED]',
      remediation: 'Fix',
      status: 'open',
      fingerprint: 'abc',
      duplicate_count: 2,
      created_at: '2026-12-20T12:00:00Z',
    },
  ];
  return {
    items,
    summary: {
      total,
      unverified_count: total,
      duplicate_groups: 3,
      by_severity: { High: total },
      by_tool: { zap: total, nuclei: 0, gitleaks: 0, semgrep: 0 },
      by_status: { open: total },
      by_verification_status: { POTENTIAL: total },
    },
    pagination: {
      page,
      limit,
      total,
      total_pages: total > 0 ? Math.ceil(total / limit) : 0,
    },
  };
}

function renderSecurityPage() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <AuthProvider>
          <SecurityPage />
        </AuthProvider>
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe('E7-T06-4 SecurityPage Server-Side Pagination, Filters & Links', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  function mockBaseMeta() {
    vi.spyOn(sentriqApiClient, 'listProjects').mockResolvedValue({
      items: [{ id: 'proj-alpha', name: 'Alpha Project', status: 'active' }],
    } as never);
    vi.spyOn(sentriqApiClient, 'listTargets').mockResolvedValue({ items: [] } as never);
    vi.spyOn(sentriqApiClient, 'listTestPlans').mockResolvedValue({ items: [] } as never);
  }

  it('loads page 1 with server-side sort defaults, displays backend total, and renders Execution & Approval links', async () => {
    mockBaseMeta();
    const listSpy = vi
      .spyOn(sentriqApiClient, 'listUnifiedSecurityFindings')
      .mockResolvedValue(makeUnifiedResponse({ page: 1, limit: 25, total: 55 }) as never);

    renderSecurityPage();

    await waitFor(() => expect(screen.getByText('Finding Page 1')).toBeInTheDocument());
    expect(listSpy).toHaveBeenCalledWith(
      'proj-alpha',
      expect.objectContaining({
        page: 1,
        limit: 25,
        sort_by: 'created_at',
        sort_dir: 'DESC',
      }),
    );
    expect(screen.getByText(/Showing page 1 of 3 \(55 total findings\)/i)).toBeInTheDocument();

    const execLink = screen.getByRole('link', { name: 'Execution' });
    expect(execLink).toHaveAttribute('href', '/executions/job-exec-123');
    const approvalLink = screen.getByRole('link', { name: 'Approval' });
    expect(approvalLink).toHaveAttribute('href', '/approvals?project_id=proj-alpha&approval_id=app-456');
  });

  it('omits Execution and Approval links when IDs are missing', async () => {
    mockBaseMeta();
    vi.spyOn(sentriqApiClient, 'listUnifiedSecurityFindings').mockResolvedValue(
      makeUnifiedResponse({
        total: 1,
        items: [
          {
            id: 'finding-nolinks',
            source_table: 'source_audit_findings',
            execution_result_id: 'res-2',
            execution_job_id: null,
            approval_id: null,
            tool: 'gitleaks',
            rule_id: 'hardcoded_secret',
            category: 'hardcoded_secret',
            title: 'No Link Finding',
            description: 'Desc',
            severity: 'Medium',
            confidence: 'needs_validation',
            verification_status: 'POTENTIAL',
            affected_asset: 'cfg.py',
            location: 'cfg.py:10',
            evidence_snippet_redacted: '[REDACTED]',
            remediation: 'Rotate',
            status: 'open',
            duplicate_count: 1,
            created_at: '2026-12-20T12:00:00Z',
          },
        ],
      }) as never,
    );

    renderSecurityPage();

    await waitFor(() => expect(screen.getByText('No Link Finding')).toBeInTheDocument());
    expect(screen.queryByRole('link', { name: 'Execution' })).not.toBeInTheDocument();
    expect(screen.queryByRole('link', { name: 'Approval' })).not.toBeInTheDocument();
  });

  it('requests page 2 when paginating and resets to page 1 when search filter changes', async () => {
    mockBaseMeta();
    const listSpy = vi.spyOn(sentriqApiClient, 'listUnifiedSecurityFindings').mockImplementation(
      async (_projId, params) => makeUnifiedResponse({ page: params?.page ?? 1, limit: params?.limit ?? 25, total: 55 }) as never,
    );

    renderSecurityPage();
    await waitFor(() => expect(screen.getByText('Finding Page 1')).toBeInTheDocument());

    const page2Btn = screen.getByRole('button', { name: 'Page 2' });
    fireEvent.click(page2Btn);
    await waitFor(() => expect(screen.getByText('Finding Page 2')).toBeInTheDocument());
    expect(listSpy).toHaveBeenLastCalledWith('proj-alpha', expect.objectContaining({ page: 2, limit: 25 }));

    const searchInput = screen.getByPlaceholderText('Search title, asset, rule...');
    fireEvent.change(searchInput, { target: { value: 'xss' } });
    await waitFor(() =>
      expect(listSpy).toHaveBeenLastCalledWith(
        'proj-alpha',
        expect.objectContaining({ page: 1, search: 'xss' }),
      ),
    );
  });

  it('renders loading, empty, and error states correctly', async () => {
    mockBaseMeta();
    let resolvePending: (val: unknown) => void = () => undefined;
    const listSpy = vi
      .spyOn(sentriqApiClient, 'listUnifiedSecurityFindings')
      .mockImplementationOnce(
        () => new Promise((resolve) => { resolvePending = resolve; }) as never,
      );

    renderSecurityPage();
    await waitFor(() => expect(screen.getByTestId('findings-loading')).toBeInTheDocument());

    // Empty state
    resolvePending(makeUnifiedResponse({ total: 0, items: [] }));
    await waitFor(() => expect(screen.getByText('No findings match the current filters.')).toBeInTheDocument());

    // Error state on refresh
    listSpy.mockRejectedValueOnce(new Error('Database timeout'));
    fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
    await waitFor(() => expect(screen.getByText('Database timeout')).toBeInTheDocument());
  });
});
