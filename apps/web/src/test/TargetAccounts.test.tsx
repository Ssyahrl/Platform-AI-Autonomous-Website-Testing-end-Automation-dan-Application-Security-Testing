import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { AppRoutes } from '../App';
import { resetApiClientInternalState } from '../services/apiClient';

const OWNER_USER = {
  id: '11111111-1111-4111-8111-111111111111',
  email: 'owner@sentriq.local',
  full_name: 'Owner QA',
  role: 'qa_engineer',
  is_owner: true,
  account_status: 'active',
  last_login_at: '2026-12-10T10:00:00Z',
};

function renderProjectTargets() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={['/projects/proj-live-1?tab=targets']}>
        <AppRoutes />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe('E3-T04 Live Target Accounts & Test Email Provider UI', () => {
  afterEach(() => {
    vi.restoreAllMocks();
    resetApiClientInternalState();
  });

  beforeEach(() => {
    resetApiClientInternalState();
  });

  it('displays live target accounts with masked passwords and runs email sandbox Test Connection', async () => {
    let tested = false;
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof Request ? input.url : String(input);
      const method = init?.method ?? 'GET';

      if (url.endsWith('/api/v1/auth/me')) {
        return new Response(JSON.stringify(OWNER_USER), { status: 200, headers: { 'Content-Type': 'application/json' } });
      }
      if (url.endsWith('/api/v1/projects/proj-live-1')) {
        return new Response(
          JSON.stringify({
            id: 'proj-live-1',
            created_by: OWNER_USER.id,
            name: 'Live Shop Project',
            description: 'Real API project',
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
      if (url.endsWith('/api/v1/projects/proj-live-1/targets')) {
        return new Response(
          JSON.stringify({
            items: [
              {
                id: 'tgt-live-1',
                project_id: 'proj-live-1',
                target_type: 'web_url',
                name: 'Shop Lab Target',
                web_url: 'http://shop.lab:3000',
                repo_url: null,
                default_branch: null,
                authorization_status: 'declared_authorized',
                authorization_note: 'Lab authorized',
                is_private_lab: true,
                private_lab_endpoints: [{ host: 'shop.lab', ip: '172.29.0.10', port: 3000 }],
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
      if (url.endsWith('/api/v1/projects/proj-live-1/test-email-provider') && method === 'GET') {
        return new Response(
          JSON.stringify({
            id: 'prov-1',
            project_id: 'proj-live-1',
            name: 'Lab Mailpit',
            provider_kind: 'mailpit',
            endpoint_url: 'http://mailpit.lab:8025',
            has_credentials: true,
            credentials_masked: '****9876',
            is_private_lab: true,
            private_lab_endpoints: [{ host: 'mailpit.lab', ip: '172.29.0.20', port: 8025 }],
            is_enabled: true,
            connection_status: tested ? 'connected' : 'not_tested',
            last_latency_ms: tested ? 14 : null,
            last_error: null,
            last_tested_at: tested ? '2026-12-10T11:00:00Z' : null,
            created_at: '2026-12-10T00:00:00Z',
            updated_at: '2026-12-10T00:00:00Z',
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url.endsWith('/api/v1/projects/proj-live-1/test-email-provider/test') && method === 'POST') {
        tested = true;
        return new Response(
          JSON.stringify({
            provider_id: 'prov-1',
            provider_kind: 'mailpit',
            connection_status: 'connected',
            reachable: true,
            latency_ms: 14,
            detail: 'mailpit sandbox verified (HTTP 200)',
            checked_at: '2026-12-10T11:00:00Z',
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url.endsWith('/api/v1/projects/proj-live-1/target-accounts')) {
        return new Response(
          JSON.stringify({
            items: [
              {
                id: 'acc-1',
                project_id: 'proj-live-1',
                target_id: 'tgt-live-1',
                email_provider_id: 'prov-1',
                created_by_execution_id: null,
                account_label: 'checkout_buyer_01',
                username: 'buyer01',
                email: 'buyer01@mailpit.lab',
                password_masked: '********',
                has_profile_data: true,
                account_origin: 'manual',
                registration_status: 'verified',
                blocked_reason: null,
                revoked_at: null,
                created_at: '2026-12-10T00:00:00Z',
                updated_at: '2026-12-10T00:00:00Z',
              },
            ],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      return new Response(JSON.stringify({ error: { code: 'NOT_FOUND', message: 'not found', request_id: 'r1' } }), {
        status: 404,
        headers: { 'Content-Type': 'application/json' },
      });
    });

    renderProjectTargets();

    expect(await screen.findByText('checkout_buyer_01')).toBeInTheDocument();
    expect(screen.getByText('****9876')).toBeInTheDocument();
    expect(screen.getByText('********')).toBeInTheDocument();
    expect(screen.getByText('not_tested')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Test Connection' }));
    await waitFor(() => {
      expect(screen.getByText('connected')).toBeInTheDocument();
    });
    expect(screen.getByText(/mailpit sandbox verified/i)).toBeInTheDocument();
  });
});
