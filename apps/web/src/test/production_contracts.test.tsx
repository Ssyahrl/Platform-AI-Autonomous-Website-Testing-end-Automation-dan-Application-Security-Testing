import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { AuthProvider } from '../contexts/AuthContext';
import { ExecutionDetailPage } from '../pages/ExecutionDetailPage';
import { SourceAuditPage } from '../pages/SourceAuditPage';
import { resetApiClientInternalState } from '../services/apiClient';

const TEST_USER = {
  id: '11111111-1111-1111-1111-111111111111',
  email: 'qa@sentriq.local',
  full_name: 'QA Engineer',
  role: 'qa_engineer',
  is_owner: true,
  account_status: 'active',
  last_login_at: '2026-12-28T00:00:00Z',
};

function renderExecutionPage(execId = 'exec-001') {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={[`/executions/${execId}`]}>
        <AuthProvider>
          <Routes>
            <Route path="/executions/:executionId" element={<ExecutionDetailPage />} />
          </Routes>
        </AuthProvider>
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe('SENTRIQ v1 Production API/UI Contract Closure', () => {
  beforeEach(() => {
    resetApiClientInternalState();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('renders canonical AutonomousTurnDTO and TurnRecoverySnapshot fields in ExecutionDetailPage', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = typeof input === 'string' ? input : input instanceof Request ? input.url : String(input);
      if (url.endsWith('/api/v1/auth/me')) {
        return new Response(JSON.stringify(TEST_USER), { status: 200, headers: { 'Content-Type': 'application/json' } });
      }
      if (url.endsWith('/api/v1/executions/exec-001')) {
        return new Response(
          JSON.stringify({
            id: 'exec-001',
            project_id: 'proj-001',
            test_plan_id: 'plan-001',
            approval_id: 'app-001',
            module: 'automation',
            worker_type: 'playwright',
            status: 'Completed',
            plan_hash: 'a'.repeat(64),
            verified_plan_hash: 'a'.repeat(64),
            attempt_number: 1,
            target_contacted: true,
            created_at: '2026-12-28T00:00:00Z',
            updated_at: '2026-12-28T00:01:00Z',
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url.includes('/executions/exec-001/steps')) {
        return new Response(JSON.stringify({ items: [], total_steps: 0 }), { status: 200, headers: { 'Content-Type': 'application/json' } });
      }
      if (url.includes('/executions/exec-001/evidence')) {
        return new Response(JSON.stringify({ items: [] }), { status: 200, headers: { 'Content-Type': 'application/json' } });
      }
      if (url.endsWith('/executions/exec-001/turns/recovery')) {
        return new Response(
          JSON.stringify({
            execution_job_id: 'exec-001',
            attempt_number: 1,
            last_obs_seq: 7,
            last_cmd_seq: 6,
            incomplete_turns_found: 1,
            orphan_commands_found: [],
            invalid_obs_files: [],
            valid_unacked_obs_seqs: [],
            replay_blocked_seqs: [],
            ledger_rebuilt_from_db: false,
            divergence_detected: false,
            transitioned_failed: false,
            termination_reason: null,
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url.includes('/executions/exec-001/turns')) {
        return new Response(
          JSON.stringify({
            execution_job_id: 'exec-001',
            attempt_number: 1,
            items: [
              {
                seq: 3,
                project_id: 'proj-001',
                execution_job_id: 'exec-001',
                attempt_number: 1,
                session_id: null,
                agent_name: 'qa_agent',
                state: 'COMPLETED',
                termination_reason: null,
                replay_blocked: false,
                obs_seq: 3,
                obs_sha256: 'b'.repeat(64),
                observed_url_redacted: 'http://dummy-shop.lab:3000/',
                turn_state_hash: 'c'.repeat(64),
                cmd_seq: 3,
                cmd_action: 'click',
                cmd_target_redacted: 'button#submit',
                cmd_is_mutating: false,
                reasoning_step: 2,
                replan_count: 0,
                repeat_state_count: 0,
                llm_attempts: 1,
                tool_retry_count: 0,
                retry_of_seq: null,
                thought_summary_redacted: 'Click submit',
                verification_status: 'VERIFIED',
                provider_used: 'ollama',
                model_used: 'qwen3:4b',
                tokens_in: 10,
                tokens_out: 20,
                observed_at: '2026-12-28T00:00:10Z',
                cmd_issued_at: '2026-12-28T00:00:11Z',
                completed_at: '2026-12-28T00:00:12Z',
              },
            ],
            summary: { total_turns: 1, replay_blocked_count: 0, total_tokens_in: 10, total_tokens_out: 20, max_replan_count: 0, by_state: { COMPLETED: 1 } },
            pagination: { page: 1, limit: 100, total_items: 1, total_pages: 1 },
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      return new Response('{}', { status: 200, headers: { 'Content-Type': 'application/json' } });
    });

    renderExecutionPage();

    await waitFor(() => {
      expect(screen.getByText(/obs #7/i)).toBeTruthy();
      expect(screen.getByText(/cmd #6/i)).toBeTruthy();
      expect(screen.getByText('qa_agent')).toBeTruthy();
      expect(screen.getByText('COMPLETED')).toBeTruthy();
      expect(screen.getByText('click')).toBeTruthy();
      expect(screen.getByText('VERIFIED')).toBeTruthy();
    });
  });

  it('shows error state and Retry button when turns endpoint fails, then recovers on retry', async () => {
    let turnCalls = 0;
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = typeof input === 'string' ? input : input instanceof Request ? input.url : String(input);
      if (url.endsWith('/api/v1/auth/me')) {
        return new Response(JSON.stringify(TEST_USER), { status: 200, headers: { 'Content-Type': 'application/json' } });
      }
      if (url.endsWith('/api/v1/executions/exec-001')) {
        return new Response(
          JSON.stringify({
            id: 'exec-001', project_id: 'proj-001', test_plan_id: 'plan-001', approval_id: 'app-001',
            module: 'automation', worker_type: 'playwright', status: 'Completed', plan_hash: 'a'.repeat(64), verified_plan_hash: 'a'.repeat(64),
            attempt_number: 1, target_contacted: true, created_at: '2026-12-28T00:00:00Z', updated_at: '2026-12-28T00:01:00Z',
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url.includes('/executions/exec-001/turns/recovery')) {
        return new Response(JSON.stringify({ error: { code: 'INTERNAL_ERROR', message: 'recovery unavailable' } }), { status: 500, headers: { 'Content-Type': 'application/json' } });
      }
      if (url.includes('/executions/exec-001/turns')) {
        turnCalls++;
        if (turnCalls === 1) {
          return new Response(JSON.stringify({ error: { code: 'INTERNAL_ERROR', message: 'turn fetch failed' } }), { status: 500, headers: { 'Content-Type': 'application/json' } });
        }
        return new Response(
          JSON.stringify({
            execution_job_id: 'exec-001', attempt_number: 1, items: [],
            summary: { total_turns: 0, replay_blocked_count: 0, total_tokens_in: 0, total_tokens_out: 0, max_replan_count: 0, by_state: {} },
            pagination: { page: 1, limit: 100, total_items: 0, total_pages: 0 },
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      return new Response(JSON.stringify({ items: [] }), { status: 200, headers: { 'Content-Type': 'application/json' } });
    });

    renderExecutionPage();

    const retryBtn = await screen.findByRole('button', { name: 'Retry' });
    expect(screen.getByText(/turn fetch failed/i)).toBeTruthy();
    expect(screen.getByText(/recovery unavailable/i)).toBeTruthy();
    fireEvent.click(retryBtn);

    await waitFor(() => {
      expect(screen.getByText(/No autonomous turns recorded/i)).toBeTruthy();
    });
  });

  it('renders Offline SCA tag and AST Cross-File Context card in SourceAuditPage', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = typeof input === 'string' ? input : input instanceof Request ? input.url : String(input);
      if (url.endsWith('/api/v1/auth/me')) {
        return new Response(JSON.stringify(TEST_USER), { status: 200, headers: { 'Content-Type': 'application/json' } });
      }
      if (url.endsWith('/api/v1/projects') || url.includes('/api/v1/projects?')) {
        return new Response(
          JSON.stringify({ items: [{ id: 'proj-001', name: 'Demo', status: 'active' }] }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url.includes('/projects/proj-001/source-audit-findings')) {
        return new Response(
          JSON.stringify({
            items: [
              {
                id: 'sa-001',
                project_id: 'proj-001',
                execution_result_id: 'res-001',
                commit_sha: 'a'.repeat(40),
                analyzer_source: 'sca_offline',
                finding_category: 'dependency_risk',
                verdict: 'needs_validation',
                severity: null,
                title: 'Vulnerable dependency golang.org/x/crypto v0.25.0',
                rationale: '[sca_status=COMPLETED_WITH_LIMITATIONS] [ast_context lang=go complete=true]',
                file_path: 'go.mod',
                line_start: 5,
                line_end: 5,
                code_snippet_redacted: 'golang.org/x/crypto v0.25.0',
                remediation: 'Upgrade to >= 0.31.0',
                status: 'open',
              },
            ],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url.endsWith('/api/v1/source-audit-findings/sa-001/review')) {
        return new Response(
          JSON.stringify({
            finding_id: 'sa-001',
            verdict: 'needs_validation',
            severity: null,
            path_line_verified: true,
            rationale: 'Verified cross-file sanitizer.',
            deterministic_fallback: false,
            code_context: {
              language: 'go',
              enclosing_function: 'SearchHandler',
              related_files: ['sanitize.go'],
              sources: [{ file: 'handler.go', line: 6, symbol: 'r.URL.Query', kind: 'source' }],
              sinks: [],
              sanitizers: [{ file: 'sanitize.go', line: 5, symbol: 'html.EscapeString', kind: 'sanitizer' }],
              context_complete: true,
            },
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      return new Response(JSON.stringify({ items: [] }), { status: 200, headers: { 'Content-Type': 'application/json' } });
    });

    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter initialEntries={['/source-audit']}>
          <AuthProvider>
            <Routes>
              <Route path="/source-audit" element={<SourceAuditPage />} />
            </Routes>
          </AuthProvider>
        </MemoryRouter>
      </QueryClientProvider>,
    );

    await waitFor(() => {
      expect(screen.getByText('Offline SCA')).toBeTruthy();
    });
    fireEvent.click(screen.getByRole('button', { name: 'Inspect' }));
    await waitFor(() => {
      expect(screen.getByText('AST Context Enriched')).toBeTruthy();
    });
    fireEvent.click(screen.getByRole('button', { name: /Run 6-Phase AI Review/i }));
    await waitFor(() => {
      expect(screen.getByText('SearchHandler')).toBeTruthy();
      expect(screen.getByText('sanitize.go')).toBeTruthy();
    });
  });
});
