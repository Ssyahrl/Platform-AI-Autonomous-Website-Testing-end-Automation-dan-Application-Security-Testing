import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { AppRoutes } from '../App';
import { resetApiClientInternalState } from '../services/apiClient';
import type { ProjectDetail, ProjectTarget, TargetScope, UserProfile } from '../types/api';

const QA_OWNER: UserProfile = {
  id: '11111111-1111-4111-8111-111111111111',
  email: 'qa.owner@sentriq.local',
  full_name: 'QA Owner',
  role: 'qa_engineer',
  is_owner: true,
  account_status: 'active',
  last_login_at: '2026-12-11T04:00:00Z',
};

function renderAt(route: string) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={[route]}>
        <AppRoutes />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe('E3-T05 Projects, Targets, Authorized Private Lab Revoke, and Granular Scopes UI', () => {
  beforeEach(() => {
    resetApiClientInternalState();
  });

  afterEach(() => {
    vi.restoreAllMocks();
    resetApiClientInternalState();
  });

  it('supports editing project, registering web/repo targets, revoking Private Lab authorization, and saving granular scopes', async () => {
    let project: ProjectDetail = {
      id: 'proj-e305',
      created_by: QA_OWNER.id,
      name: 'Payment Portal QA',
      description: 'Initial scope',
      status: 'active',
      archived_at: null,
      created_at: '2026-12-11T03:00:00Z',
      updated_at: '2026-12-11T03:00:00Z',
      targets_count: 2,
      test_plans_count: 0,
      open_defects_count: 0,
      open_vulnerabilities_count: 0,
    };

    const targets: ProjectTarget[] = [
      {
        id: 'tgt-lab-1',
        project_id: 'proj-e305',
        target_type: 'web_url',
        name: 'Dummy Checkout Lab',
        web_url: 'http://dummy-shop.lab:3000',
        repo_url: null,
        default_branch: null,
        authorization_status: 'declared_authorized',
        authorization_note: 'Lab Ticket #10',
        is_private_lab: true,
        private_lab_endpoints: [{ host: 'dummy-shop.lab', ip: '172.29.0.10', port: 3000 }],
        has_auth_config: false,
        validation_status: 'valid',
        last_validated_at: null,
        created_at: '2026-12-11T03:05:00Z',
      },
      {
        id: 'tgt-repo-1',
        project_id: 'proj-e305',
        target_type: 'github_repo',
        name: 'Payment Go Repo',
        web_url: null,
        repo_url: 'https://github.com/sentriq-org/payment-api',
        default_branch: 'main',
        authorization_status: 'declared_authorized',
        authorization_note: 'RO Audit',
        is_private_lab: false,
        private_lab_endpoints: [],
        has_auth_config: true,
        validation_status: 'valid',
        last_validated_at: null,
        created_at: '2026-12-11T03:06:00Z',
      },
    ];

    let webScope: TargetScope = {
      id: 'scp-web-1',
      target_id: 'tgt-lab-1',
      allowed_hosts: ['dummy-shop.lab:3000'],
      include_paths: ['/*'],
      exclude_paths: [],
      allowed_methods: ['GET', 'POST'],
      allow_active_scan: false,
      max_requests_per_sec: 10,
      max_crawl_depth: 3,
      repo_max_size_mb: 100,
      repo_max_extracted_mb: 250,
      repo_max_file_count: 15000,
      repo_max_single_file_kb: 2048,
      repo_exclude_globs: ['node_modules/**', '.git/**'],
      privacy_level: 'standard',
      allow_auto_register: false,
      consent_policy: 'reject_all',
      updated_at: '2026-12-11T03:05:00Z',
    };

    let capturedScopeUpdate = null as Record<string, unknown> | null;
    let capturedTargetPatch = null as Record<string, unknown> | null;

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof Request ? input.url : String(input);
      const method = init?.method ?? 'GET';

      if (url.endsWith('/api/v1/auth/me')) {
        return new Response(JSON.stringify(QA_OWNER), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url.endsWith('/api/v1/projects/proj-e305') && method === 'GET') {
        return new Response(JSON.stringify(project), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url.endsWith('/api/v1/projects/proj-e305') && method === 'PATCH') {
        const body = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
        project = {
          ...project,
          name: String(body.name ?? project.name),
          description: String(body.description ?? project.description),
        };
        return new Response(JSON.stringify(project), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url.endsWith('/api/v1/projects/proj-e305/targets') && method === 'GET') {
        return new Response(JSON.stringify({ items: targets }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url.endsWith('/api/v1/projects/proj-e305/targets') && method === 'POST') {
        const body = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
        const created: ProjectTarget = {
          id: 'tgt-new-web',
          project_id: 'proj-e305',
          target_type: 'web_url',
          name: String(body.name),
          web_url: String(body.web_url),
          repo_url: null,
          default_branch: null,
          authorization_status: 'declared_authorized',
          authorization_note: String(body.authorization_note ?? ''),
          is_private_lab: false,
          private_lab_endpoints: [],
          has_auth_config: false,
          validation_status: 'valid',
          last_validated_at: null,
          created_at: '2026-12-11T03:15:00Z',
        };
        targets.push(created);
        return new Response(JSON.stringify(created), {
          status: 201,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url.endsWith('/api/v1/targets/tgt-lab-1') && method === 'PATCH') {
        capturedTargetPatch = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
        targets[0] = {
          ...targets[0],
          authorization_status: (capturedTargetPatch.authorization_status as ProjectTarget['authorization_status']) ?? targets[0].authorization_status,
        };
        return new Response(JSON.stringify({ target: targets[0], invalidated_approval_ids: [] }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url.endsWith('/api/v1/targets/tgt-lab-1/scope') && method === 'GET') {
        return new Response(JSON.stringify(webScope), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url.endsWith('/api/v1/targets/tgt-lab-1/scope') && method === 'PUT') {
        capturedScopeUpdate = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
        webScope = { ...webScope, ...(capturedScopeUpdate as Partial<TargetScope>) };
        return new Response(JSON.stringify({ scope: webScope, invalidated_approval_ids: [] }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url.endsWith('/api/v1/projects/proj-e305/target-accounts')) {
        return new Response(JSON.stringify({ items: [] }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url.endsWith('/api/v1/projects/proj-e305/test-email-provider')) {
        return new Response(JSON.stringify({ error: { code: 'RESOURCE_NOT_FOUND', message: 'none', request_id: 'r1' } }), {
          status: 404,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      return new Response(JSON.stringify({ error: { code: 'NOT_FOUND', message: 'not found', request_id: 'r2' } }), {
        status: 404,
        headers: { 'Content-Type': 'application/json' },
      });
    });

    renderAt('/projects/proj-e305?tab=targets');

    expect(await screen.findByText('Dummy Checkout Lab')).toBeInTheDocument();
    expect(screen.getByText('Payment Go Repo')).toBeInTheDocument();
    expect(screen.queryByText(/Demo Data/i)).not.toBeInTheDocument();

    // 1. Edit Project metadata
    fireEvent.click(screen.getByRole('button', { name: 'Edit Project' }));
    const editNameInput = await screen.findByLabelText('Edit Project Name');
    fireEvent.change(editNameInput, { target: { value: 'Payment Portal QA v2' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save Project Changes' }));
    expect(await screen.findByRole('heading', { name: 'Payment Portal QA v2' })).toBeInTheDocument();

    // 2. Revoke Authorized Private Lab authorization via one-click Revoke Lab
    fireEvent.click(screen.getByRole('button', { name: 'Revoke Lab' }));
    await waitFor(() => {
      expect(capturedTargetPatch).toEqual({ authorization_status: 'revoked' });
    });
    expect(await screen.findByText('revoked')).toBeInTheDocument();

    // 3. Edit granular scope (exclude_paths, max_requests_per_sec)
    const scopeButtons = screen.getAllByRole('button', { name: 'Scope' });
    fireEvent.click(scopeButtons[0]);
    const excludeInput = await screen.findByLabelText('Exclude Paths');
    fireEvent.change(excludeInput, { target: { value: '/logout, /admin/reset' } });
    const rpsInput = screen.getByLabelText('Max Requests Per Sec');
    fireEvent.change(rpsInput, { target: { value: '25' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save Scope' }));

    await waitFor(() => {
      expect(capturedScopeUpdate).not.toBeNull();
    });
    expect(capturedScopeUpdate?.exclude_paths).toEqual(['/logout', '/admin/reset']);
    expect(capturedScopeUpdate?.max_requests_per_sec).toBe(25);

    // 4. Register a new public web_url target
    fireEvent.click(screen.getByRole('button', { name: '+ Add Target' }));
    fireEvent.change(await screen.findByLabelText('Target Name'), {
      target: { value: 'Public Marketing Portal' },
    });
    fireEvent.change(screen.getByLabelText('Target URL'), {
      target: { value: 'https://marketing.example.test' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Save Target' }));
    expect(await screen.findByText('Public Marketing Portal')).toBeInTheDocument();
  });
});
