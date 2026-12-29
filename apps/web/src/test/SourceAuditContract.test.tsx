import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { AuthProvider } from '../contexts/AuthContext';
import { sentriqApiClient } from '../services/apiClient';

describe('E7-T06-3 P0-4 SourceAuditPlan API Contract', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('sends strictly OpenAPI-compliant CreateSourceAuditPlanRequest payload without top-level tools or scan_mode', async () => {
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      new Response(JSON.stringify({ id: 'plan-1', title: 'Audit Plan', module: 'source_audit', scan_mode: 'static_ai' }), {
        status: 201,
        headers: { 'Content-Type': 'application/json' },
      }),
    );

    await sentriqApiClient.createSourceAuditPlan('proj-1', {
      target_id: 'tgt-1',
      title: 'Main Branch Audit',
      parameters: {
        analyzers: ['gitleaks', 'semgrep'],
        audit_profile: 'standard',
        commit_sha: '0123456789abcdef0123456789abcdef01234567',
      },
    });

    expect(fetchSpy).toHaveBeenCalledTimes(1);
    const [url, init] = fetchSpy.mock.calls[0];
    expect(String(url)).toContain('/projects/proj-1/source-audit/plans');
    expect(init?.method).toBe('POST');

    const sentBody = JSON.parse(String(init?.body)) as Record<string, unknown>;
    expect(Object.keys(sentBody).sort()).toEqual(['parameters', 'target_id', 'title']);
    expect('tools' in sentBody).toBe(false);

    const params = sentBody.parameters as Record<string, unknown>;
    expect('scan_mode' in params).toBe(false);
    expect(params.analyzers).toEqual(['gitleaks', 'semgrep']);
    expect(params.audit_profile).toBe('standard');
    expect(params.commit_sha).toBe('0123456789abcdef0123456789abcdef01234567');
  });

  it('keeps SourceAuditPage modal submit wired to analyzers without top-level tools', async () => {
    const spy = vi.spyOn(sentriqApiClient, 'createSourceAuditPlan').mockResolvedValueOnce({
      id: 'plan-2',
    } as never);
    vi.spyOn(sentriqApiClient, 'listProjects').mockResolvedValue({
      items: [{ id: 'proj-1', name: 'Demo', status: 'active' }],
    } as never);
    vi.spyOn(sentriqApiClient, 'listTargets').mockResolvedValue({
      items: [{ id: 'tgt-repo', name: 'Repo', target_type: 'github_repo', repo_url: 'https://github.com/org/repo' }],
    } as never);
    vi.spyOn(sentriqApiClient, 'listTestPlans').mockResolvedValue({ items: [] } as never);
    vi.spyOn(sentriqApiClient, 'listSourceAuditFindings').mockResolvedValue({ items: [] } as never);

    const { SourceAuditPage } = await import('../pages/SourceAuditPage');
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter>
          <AuthProvider>
            <SourceAuditPage />
          </AuthProvider>
        </MemoryRouter>
      </QueryClientProvider>,
    );

    await waitFor(() => expect(screen.getByRole('button', { name: /\+ Create Audit Plan/i })).toBeEnabled());
    fireEvent.click(screen.getByRole('button', { name: /\+ Create Audit Plan/i }));
    await waitFor(() => expect(screen.getByText('Create Source-Code Audit Plan')).toBeInTheDocument());
    expect(screen.getByText('Gitleaks (Secrets)')).toBeInTheDocument();
    expect(screen.getByText('Semgrep (SAST)')).toBeInTheDocument();
    expect(screen.getByText('AI Audit Hybrid')).toBeInTheDocument();
    expect(spy).not.toHaveBeenCalled();
  });
});
