import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { AppRoutes } from '../App';
import { resetApiClientInternalState } from '../services/apiClient';
import type { AIModelConfig, UserProfile } from '../types/api';

const OWNER_USER: UserProfile = {
  id: '11111111-1111-4111-8111-111111111111',
  email: 'owner@sentriq.local',
  full_name: 'Deployment Owner',
  role: 'qa_engineer',
  is_owner: true,
  account_status: 'active',
  last_login_at: '2026-12-10T10:00:00Z',
};

const INVITED_QA_USER: UserProfile = {
  id: '22222222-2222-4222-8222-222222222222',
  email: 'invited.qa@sentriq.local',
  full_name: 'Invited QA Engineer',
  role: 'qa_engineer',
  is_owner: false,
  account_status: 'active',
  last_login_at: '2026-12-10T10:05:00Z',
};

function renderSettings() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={['/settings?tab=ai-models']}>
        <AppRoutes />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe('BYOAI Settings -> AI Models Live Integration', () => {
  beforeEach(() => {
    resetApiClientInternalState();
  });

  afterEach(() => {
    vi.restoreAllMocks();
    resetApiClientInternalState();
  });

  it('shows Cloud and Local AI options to Owner, masks API keys, retains key on empty PATCH, and runs Test Connection', async () => {
    const models: AIModelConfig[] = [
      {
        id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
        name: 'Owner NVIDIA Cloud',
        provider_type: 'cloud',
        adapter_kind: 'nvidia_build',
        base_url: 'https://integrate.api.nvidia.com/v1',
        model_id: 'meta/llama-3.3-70b-instruct',
        has_api_key: true,
        api_key_masked: '****7f1c',
        max_context_tokens: 32768,
        temperature: 0.2,
        routing_tasks: [],
        connection_status: 'not_tested',
        last_latency_ms: null,
        last_error: null,
        last_tested_at: null,
        is_default: true,
        is_enabled: true,
        created_at: '2026-12-10T08:00:00Z',
        updated_at: '2026-12-10T08:00:00Z',
      },
    ];

    let capturedPatchBody: Record<string, unknown> | null = null;

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof Request ? input.url : String(input);
      const method = init?.method ?? 'GET';

      if (url.endsWith('/api/v1/auth/me')) {
        return new Response(JSON.stringify(OWNER_USER), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url.endsWith('/api/v1/settings/ai-models') && method === 'GET') {
        return new Response(JSON.stringify({ items: models }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url.endsWith(`/api/v1/settings/ai-models/${models[0].id}/test`) && method === 'POST') {
        models[0] = {
          ...models[0],
          connection_status: 'connected',
          last_latency_ms: 48,
          last_tested_at: '2026-12-10T08:10:00Z',
        };
        return new Response(
          JSON.stringify({
            config_id: models[0].id,
            reachable: true,
            connection_status: 'connected',
            provider_type: 'cloud',
            adapter_kind: 'nvidia_build',
            model_id: models[0].model_id,
            latency_ms: 48,
            detail: 'authenticated and model produced a completion',
            available_models: ['meta/llama-3.3-70b-instruct'],
            tested_at: '2026-12-10T08:10:00Z',
            config: models[0],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url.endsWith(`/api/v1/settings/ai-models/${models[0].id}`) && method === 'PATCH') {
        capturedPatchBody = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
        models[0] = {
          ...models[0],
          name: String(capturedPatchBody.name ?? models[0].name),
        };
        return new Response(JSON.stringify(models[0]), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      return new Response(JSON.stringify({ error: { code: 'NOT_FOUND', message: 'not found', request_id: 'r1' } }), {
        status: 404,
        headers: { 'Content-Type': 'application/json' },
      });
    });

    renderSettings();

    expect(await screen.findByText('Owner NVIDIA Cloud')).toBeInTheDocument();
    expect(screen.getByText('****7f1c')).toBeInTheDocument();
    expect(screen.queryByText(/Demo Data/i)).not.toBeInTheDocument();

    // Open Add AI Provider modal as Owner -> both Cloud and Local options are available.
    fireEvent.click(screen.getByRole('button', { name: '+ Add AI Provider' }));
    const providerSelect = (await screen.findByLabelText('Provider Type')) as HTMLSelectElement;
    const optionValues = Array.from(providerSelect.options).map((o) => o.value);
    expect(optionValues).toEqual([
      'openai',
      'gemini',
      'anthropic',
      'deepseek',
      'nvidia_build',
      'openai_compat',
      'ollama',
      'lmstudio',
      'vllm',
    ]);
    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));

    // Run Test Connection -> updates status to connected and displays latency.
    fireEvent.click(screen.getByRole('button', { name: 'Test Connection' }));
    expect(await screen.findByText(/authenticated and model produced a completion/i)).toBeInTheDocument();
    expect(screen.getAllByText(/48 ms/i).length).toBeGreaterThan(0);

    // Edit config without entering a new API key -> api_key is omitted so backend retains existing encrypted key.
    fireEvent.click(screen.getByRole('button', { name: 'Edit' }));
    const nameInput = await screen.findByLabelText('Profile Name');
    fireEvent.change(nameInput, { target: { value: 'Owner NVIDIA Primary' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save AI Provider' }));

    await waitFor(() => {
      expect(capturedPatchBody).not.toBeNull();
    });
    expect(capturedPatchBody).not.toHaveProperty('api_key');
    expect(await screen.findByText('Owner NVIDIA Primary')).toBeInTheDocument();
  });

  it('hides all Local AI options from Invited QA Engineers and shows explicit per-user empty state', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = typeof input === 'string' ? input : input instanceof Request ? input.url : String(input);
      if (url.endsWith('/api/v1/auth/me')) {
        return new Response(JSON.stringify(INVITED_QA_USER), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url.endsWith('/api/v1/settings/ai-models')) {
        return new Response(JSON.stringify({ items: [] }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      return new Response(JSON.stringify({ error: { code: 'NOT_FOUND', message: 'not found', request_id: 'r2' } }), {
        status: 404,
        headers: { 'Content-Type': 'application/json' },
      });
    });

    renderSettings();

    expect(
      await screen.findByText('No AI Providers configured on your account yet'),
    ).toBeInTheDocument();
    expect(
      screen.getByText(/Every QA Engineer must add their own Cloud AI provider and API Key/i),
    ).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: '+ Add AI Provider' }));
    const providerSelect = (await screen.findByLabelText('Provider Type')) as HTMLSelectElement;
    const optionValues = Array.from(providerSelect.options).map((o) => o.value);
    expect(optionValues).toEqual([
      'openai',
      'gemini',
      'anthropic',
      'deepseek',
      'nvidia_build',
      'openai_compat',
    ]);
    expect(optionValues).not.toContain('ollama');
    expect(optionValues).not.toContain('lmstudio');
    expect(optionValues).not.toContain('vllm');
  });

  it('shows honest error state rather than fabricated configurations when API fails', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = typeof input === 'string' ? input : input instanceof Request ? input.url : String(input);
      if (url.endsWith('/api/v1/auth/me')) {
        return new Response(JSON.stringify(INVITED_QA_USER), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      return new Response(
        JSON.stringify({ error: { code: 'INTERNAL_ERROR', message: 'Backend database offline', request_id: 'r3' } }),
        { status: 500, headers: { 'Content-Type': 'application/json' } },
      );
    });

    renderSettings();

    expect(await screen.findByText(/Backend database offline/i)).toBeInTheDocument();
    expect(screen.queryByText(/Ollama Local Coder/i)).not.toBeInTheDocument();
  });
});
