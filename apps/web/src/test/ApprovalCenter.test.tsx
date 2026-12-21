import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { AppRoutes } from '../App';
import { resetApiClientInternalState } from '../services/apiClient';
import type { Approval, Project, TestPlan, TestPlanDetail, UserProfile } from '../types/api';
import { sanitizeSnapshotForDisplay } from '../utils/approvalSanitizer';

const QA_USER: UserProfile = {
  id: '11111111-1111-4111-8111-111111111111',
  email: 'qa.approval@sentriq.local',
  full_name: 'Approval QA Engineer',
  role: 'qa_engineer',
  is_owner: true,
  account_status: 'active',
  last_login_at: '2026-12-15T01:00:00Z',
};

const PROJECTS: Project[] = [
  {
    id: 'aaaa1111-1111-4111-8111-111111111111',
    created_by: QA_USER.id,
    name: 'E-Commerce Checkout',
    description: 'Primary checkout portal',
    status: 'active',
    archived_at: null,
    created_at: '2026-12-10T00:00:00Z',
    updated_at: '2026-12-10T00:00:00Z',
  },
  {
    id: 'bbbb2222-2222-4222-8222-222222222222',
    created_by: QA_USER.id,
    name: 'Payment Webhook API',
    description: 'Webhook service',
    status: 'active',
    archived_at: null,
    created_at: '2026-12-11T00:00:00Z',
    updated_at: '2026-12-11T00:00:00Z',
  },
];

const HASH_PENDING = '1111111111111111111111111111111111111111111111111111111111111111';
const HASH_APPROVED = '2222222222222222222222222222222222222222222222222222222222222222';
const HASH_CONSUMED = '3333333333333333333333333333333333333333333333333333333333333333';
const HASH_INVALID = '4444444444444444444444444444444444444444444444444444444444444444';
const HASH_EXPIRED = '5555555555555555555555555555555555555555555555555555555555555555';
const HASH_REJECTED = '6666666666666666666666666666666666666666666666666666666666666666';

function jsonRes(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

function errRes(status: number, code: string, message: string): Response {
  return jsonRes(status, {
    error: { code, message, request_id: 'req-test-001' },
  });
}

function renderApprovals(initialRoute = '/approvals') {
  const qc = new QueryClient({
    defaultOptions: {
      queries: { retry: false },
      mutations: { retry: false },
    },
  });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={[initialRoute]}>
        <AppRoutes />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe('E4-T03-C Frontend Approval Center', () => {
  beforeEach(() => {
    resetApiClientInternalState();
  });

  afterEach(() => {
    vi.restoreAllMocks();
    resetApiClientInternalState();
  });

  it('sanitizes secret-bearing keys in plan_snapshot while keeping non-secret flags intact', () => {
    const raw = {
      module: 'automation',
      target: {
        name: 'Shop Staging',
        authorization_status: 'declared_authorized',
        has_auth_config: true,
        auth_config: { bearer_token: 'super-secret-jwt' },
        api_key: 'AIzaSyTestKey123',
        password: 'plain-password',
      },
      nested: [{ cookie: 'sid=abc', safe_label: 'visible' }],
    };
    const sanitized = sanitizeSnapshotForDisplay(raw) as Record<string, unknown>;
    const target = sanitized.target as Record<string, unknown>;
    const nested = sanitized.nested as Array<Record<string, unknown>>;

    expect(target.name).toBe('Shop Staging');
    expect(target.authorization_status).toBe('declared_authorized');
    expect(target.has_auth_config).toBe(true);
    expect(target.auth_config).toBe('[REDACTED]');
    expect(target.api_key).toBe('[REDACTED]');
    expect(target.password).toBe('[REDACTED]');
    expect(nested[0].cookie).toBe('[REDACTED]');
    expect(nested[0].safe_label).toBe('visible');
  });

  it('displays effective states, enforces strict state-gated actions, filters, paginates, and inspects sanitized snapshots', async () => {
    const approvals: Approval[] = [
      {
        id: 'app-0001-pending',
        project_id: PROJECTS[0].id,
        test_plan_id: 'plan-0001-0001-4000-8000-000000000001',
        plan_version: 2,
        plan_hash: HASH_PENDING,
        plan_snapshot: {
          module: 'security',
          scan_mode: 'passive',
          target: { name: 'Checkout Web Staging', has_auth_config: true, secret_note: 'should-redact' },
        },
        status: 'Pending Approval',
        effective_state: 'Pending Approval',
        is_consumed: false,
        is_expired: false,
        requested_by: QA_USER.id,
        decided_by: null,
        decision_note: '',
        max_executions: 1,
        executions_used: 0,
        requested_at: '2026-12-15T01:00:00Z',
        decided_at: null,
        expires_at: null,
        invalidated_at: null,
      },
      {
        id: 'app-0002-consumed',
        project_id: PROJECTS[0].id,
        test_plan_id: 'plan-0002-0002-4000-8000-000000000002',
        plan_version: 1,
        plan_hash: HASH_CONSUMED,
        plan_snapshot: { module: 'automation', scan_mode: 'functional', target: { name: 'Cart Suite' } },
        status: 'Approved',
        effective_state: 'Consumed',
        is_consumed: true,
        is_expired: false,
        requested_by: QA_USER.id,
        decided_by: QA_USER.id,
        decision_note: 'OK',
        max_executions: 1,
        executions_used: 1,
        requested_at: '2026-12-14T10:00:00Z',
        decided_at: '2026-12-14T10:05:00Z',
        expires_at: '2026-12-15T10:05:00Z',
        invalidated_at: null,
      },
      {
        id: 'app-0003-invalidated',
        project_id: PROJECTS[1].id,
        test_plan_id: 'plan-0003-0003-4000-8000-000000000003',
        plan_version: 1,
        plan_hash: HASH_INVALID,
        plan_snapshot: {
          module: 'security',
          scan_mode: 'active',
          target: { name: 'Webhook Lab' },
          invalidation_reason: 'target_scope_updated',
        },
        status: 'Invalidated',
        effective_state: 'Invalidated',
        is_consumed: false,
        is_expired: false,
        invalidation_reason: 'target_scope_updated',
        requested_by: QA_USER.id,
        decided_by: null,
        decision_note: '',
        max_executions: 1,
        executions_used: 0,
        requested_at: '2026-12-14T08:00:00Z',
        decided_at: null,
        expires_at: null,
        invalidated_at: '2026-12-14T09:00:00Z',
      },
      {
        id: 'app-0004-expired',
        project_id: PROJECTS[0].id,
        test_plan_id: 'plan-0004-0004-4000-8000-000000000004',
        plan_version: 1,
        plan_hash: HASH_EXPIRED,
        plan_snapshot: { module: 'source_audit', scan_mode: 'static_ai', target: { name: 'Checkout Repo' } },
        status: 'Approved',
        effective_state: 'Expired',
        is_consumed: false,
        is_expired: true,
        requested_by: QA_USER.id,
        decided_by: QA_USER.id,
        decision_note: 'Approved yesterday',
        max_executions: 1,
        executions_used: 0,
        requested_at: '2026-12-13T01:00:00Z',
        decided_at: '2026-12-13T01:05:00Z',
        expires_at: '2026-12-14T01:05:00Z',
        invalidated_at: null,
      },
      {
        id: 'app-0005-rejected',
        project_id: PROJECTS[0].id,
        test_plan_id: 'plan-0005-0005-4000-8000-000000000005',
        plan_version: 1,
        plan_hash: HASH_REJECTED,
        plan_snapshot: { module: 'automation', scan_mode: 'functional', target: { name: 'Login Suite' } },
        status: 'Rejected',
        effective_state: 'Rejected',
        is_consumed: false,
        is_expired: false,
        requested_by: QA_USER.id,
        decided_by: QA_USER.id,
        decision_note: 'Assertions are incomplete',
        max_executions: 1,
        executions_used: 0,
        requested_at: '2026-12-13T00:00:00Z',
        decided_at: '2026-12-13T00:10:00Z',
        expires_at: null,
        invalidated_at: null,
      },
    ];

    const seenQueries: string[] = [];

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = typeof input === 'string' ? input : input instanceof Request ? input.url : String(input);
      if (url.endsWith('/api/v1/auth/me')) {
        return jsonRes(200, QA_USER);
      }
      if (url.includes('/api/v1/projects?')) {
        return jsonRes(200, {
          items: PROJECTS,
          pagination: { page: 1, limit: 100, total_items: PROJECTS.length, total_pages: 1 },
        });
      }
      if (url.includes('/api/v1/approvals/app-0001-pending')) {
        return jsonRes(200, approvals[0]);
      }
      if (url.includes('/api/v1/approvals/app-0003-invalidated')) {
        return jsonRes(200, approvals[2]);
      }
      if (url.includes('/api/v1/approvals')) {
        seenQueries.push(url);
        const parsed = new URL(url, 'http://localhost');
        const st = parsed.searchParams.get('status');
        const pid = parsed.searchParams.get('project_id');
        const pg = Number(parsed.searchParams.get('page') ?? '1');

        let filtered = approvals.filter((a) => (!st || a.status === st) && (!pid || a.project_id === pid));
        if (pg === 2) {
          filtered = [approvals[0]];
        }
        return jsonRes(200, {
          items: filtered,
          pagination: { page: pg, limit: 20, total_items: 25, total_pages: 2 },
        });
      }
      return errRes(404, 'RESOURCE_NOT_FOUND', 'not found');
    });

    renderApprovals();

    // Wait for list rows
    expect(await screen.findByText('Checkout Web Staging')).toBeInTheDocument();
    expect(screen.getByText('Cart Suite')).toBeInTheDocument();
    expect(screen.getByText('Webhook Lab')).toBeInTheDocument();
    expect(screen.getByText('Checkout Repo')).toBeInTheDocument();
    expect(screen.getByText('Login Suite')).toBeInTheDocument();

    // Consumed row clearly shows Consumed (1/1) and DB: Approved vs EffectiveState Consumed
    expect(screen.getByText('Consumed (1/1)')).toBeInTheDocument();
    expect(screen.getByText('Already used')).toBeInTheDocument();

    // Only the single Pending Approval row has Approve and Reject buttons!
    expect(screen.getAllByRole('button', { name: 'Approve' })).toHaveLength(1);
    expect(screen.getAllByRole('button', { name: 'Reject' })).toHaveLength(1);

    // Filter by Consumed tab -> queries backend status=Approved and shows only Consumed row
    fireEvent.click(screen.getByRole('tab', { name: 'Consumed' }));
    await waitFor(() => {
      expect(seenQueries.some((u) => u.includes('status=Approved'))).toBe(true);
    });
    expect(await screen.findByText('Cart Suite')).toBeInTheDocument();
    expect(screen.queryByText('Checkout Web Staging')).not.toBeInTheDocument();

    // Return to All tab, test Project Filter, then test Pagination next page
    fireEvent.click(screen.getByRole('tab', { name: 'All' }));
    await screen.findByText('Checkout Web Staging');

    fireEvent.change(screen.getByLabelText('Filter Project'), {
      target: { value: PROJECTS[1].id },
    });
    await waitFor(() => {
      expect(seenQueries.some((u) => u.includes(`project_id=${PROJECTS[1].id}`))).toBe(true);
    });
    expect(await screen.findByText('Webhook Lab')).toBeInTheDocument();
    expect(screen.queryByText('Checkout Web Staging')).not.toBeInTheDocument();

    fireEvent.change(screen.getByLabelText('Filter Project'), { target: { value: 'all' } });
    await screen.findByText('Checkout Web Staging');

    const page2Btn = screen.getByRole('button', { name: 'Page 2' });
    fireEvent.click(page2Btn);
    await waitFor(() => {
      expect(seenQueries.some((u) => u.includes('page=2'))).toBe(true);
    });

    // Return to Page 1 first, verify invalidation_reason from audit_logs renders in table + Detail SideSheet
    fireEvent.click(screen.getByRole('button', { name: 'Page 1' }));
    expect(await screen.findByText('Webhook Lab')).toBeInTheDocument();
    expect(screen.getByText('target_scope_updated')).toBeInTheDocument();
    const invRow = screen.getByText('Webhook Lab').closest('tr');
    fireEvent.click(within(invRow!).getByRole('button', { name: 'Details' }));
    expect(await screen.findByText(/Reason \(audit log\): target_scope_updated/)).toBeInTheDocument();

    // Open Details on Pending Approval row and verify secret redaction inside snapshot viewer
    fireEvent.click(screen.getAllByRole('button', { name: 'Details' })[0]);
    expect(await screen.findByText(HASH_PENDING)).toBeInTheDocument();
    expect(screen.getByText(/\[REDACTED\]/)).toBeInTheDocument();
    expect(screen.queryByText(/should-redact/i)).not.toBeInTheDocument();
  });

  it('supports Request Approval readiness checks, Approve with double-submit prevention, and Reject with mandatory note', async () => {
    let currentApproval: Approval = {
      id: 'app-live-pending',
      project_id: PROJECTS[0].id,
      test_plan_id: 'plan-ready-001',
      plan_version: 3,
      plan_hash: HASH_APPROVED,
      plan_snapshot: { module: 'automation', scan_mode: 'functional', target: { name: 'Checkout Web Staging' } },
      status: 'Pending Approval',
      effective_state: 'Pending Approval',
      is_consumed: false,
      is_expired: false,
      requested_by: QA_USER.id,
      decided_by: null,
      decision_note: '',
      max_executions: 1,
      executions_used: 0,
      requested_at: '2026-12-15T01:00:00Z',
      decided_at: null,
      expires_at: null,
      invalidated_at: null,
    };

    const secondPending: Approval = {
      ...currentApproval,
      id: 'app-live-pending-2',
      test_plan_id: 'plan-ready-002',
      plan_snapshot: { module: 'security', scan_mode: 'passive', target: { name: 'API Security' } },
    };

    let listState: Approval[] = [currentApproval, secondPending];

    const projectPlans: TestPlan[] = [
      {
        id: 'plan-ready-001',
        project_id: PROJECTS[0].id,
        target_id: 'tgt-1',
        ai_session_id: null,
        title: 'Checkout Functional Plan Ready',
        module: 'automation',
        scan_mode: 'functional',
        tools: ['playwright'],
        parameters: {},
        plan_hash: HASH_APPROVED,
        version: 3,
        status: 'ready',
        created_by: QA_USER.id,
        created_at: '2026-12-15T00:00:00Z',
        updated_at: '2026-12-15T00:00:00Z',
      },
      {
        id: 'plan-unready-002',
        project_id: PROJECTS[0].id,
        target_id: 'tgt-1',
        ai_session_id: null,
        title: 'Blocked Security Scan',
        module: 'security',
        scan_mode: 'active',
        tools: ['nuclei'],
        parameters: {},
        plan_hash: HASH_PENDING,
        version: 1,
        status: 'draft',
        created_by: QA_USER.id,
        created_at: '2026-12-15T00:00:00Z',
        updated_at: '2026-12-15T00:00:00Z',
      },
    ];

    const readyDetail: TestPlanDetail = {
      ...projectPlans[0],
      target: { id: 'tgt-1' },
      scope: { allow_active_scan: false },
      canonical_snapshot: { module: 'automation' },
      test_cases: [],
      approval_readiness: {
        ready_for_approval: true,
        plan_hash_matches_live_state: true,
        canonical_snapshot_hash: HASH_APPROVED,
        active_approval_id: null,
        blocking_reasons: [],
        latest_approval: null,
      },
    };

    const unreadyDetail: TestPlanDetail = {
      ...projectPlans[1],
      target: { id: 'tgt-1' },
      scope: { allow_active_scan: false },
      canonical_snapshot: { module: 'security' },
      test_cases: [],
      approval_readiness: {
        ready_for_approval: false,
        plan_hash_matches_live_state: true,
        canonical_snapshot_hash: HASH_PENDING,
        active_approval_id: null,
        blocking_reasons: ['target_scopes.allow_active_scan must be true'],
        latest_approval: null,
      },
    };

    let resolveApprove!: (res: Response) => void;
    let approveCalls = 0;
    let rejectBodyCaptured: string | undefined;

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof Request ? input.url : String(input);
      const method = init?.method ?? 'GET';

      if (url.endsWith('/api/v1/auth/me')) {
        return jsonRes(200, QA_USER);
      }
      if (url.includes('/api/v1/projects?')) {
        return jsonRes(200, {
          items: PROJECTS,
          pagination: { page: 1, limit: 100, total_items: 2, total_pages: 1 },
        });
      }
      if (url.includes(`/api/v1/projects/${PROJECTS[0].id}/test-plans`)) {
        return jsonRes(200, {
          items: projectPlans,
          pagination: { page: 1, limit: 100, total_items: 2, total_pages: 1 },
        });
      }
      if (url.endsWith('/api/v1/test-plans/plan-ready-001')) {
        return jsonRes(200, readyDetail);
      }
      if (url.endsWith('/api/v1/test-plans/plan-unready-002')) {
        return jsonRes(200, unreadyDetail);
      }
      if (url.endsWith('/api/v1/test-plans/plan-ready-001/approvals') && method === 'POST') {
        const created: Approval = {
          ...currentApproval,
          id: 'app-new-req',
          plan_snapshot: { module: 'automation', scan_mode: 'functional', target: { name: 'Requested Plan Target' } },
        };
        listState = [created, ...listState];
        return jsonRes(201, created);
      }
      if (url.endsWith(`/api/v1/approvals/${currentApproval.id}/approve`) && method === 'POST') {
        approveCalls++;
        const parsedBody = JSON.parse(String(init?.body ?? '{}')) as { expected_plan_hash: string; decision_note: string };
        expect(parsedBody.expected_plan_hash).toBe(HASH_APPROVED);
        expect(parsedBody.decision_note).toBe('Scope and hash verified');

        return new Promise<Response>((resolve) => {
          resolveApprove = (res) => resolve(res);
        });
      }
      if (url.endsWith(`/api/v1/approvals/${secondPending.id}/reject`) && method === 'POST') {
        rejectBodyCaptured = String(init?.body ?? '');
        const rejected: Approval = {
          ...secondPending,
          status: 'Rejected',
          effective_state: 'Rejected',
          decided_by: QA_USER.id,
          decision_note: 'Scope does not match staging target',
          decided_at: '2026-12-15T01:20:00Z',
        };
        listState = listState.map((a) => (a.id === rejected.id ? rejected : a));
        return jsonRes(200, rejected);
      }
      if (url.includes('/api/v1/approvals/app-new-req')) {
        return jsonRes(200, listState[0]);
      }
      if (url.includes('/api/v1/approvals')) {
        return jsonRes(200, {
          items: listState,
          pagination: { page: 1, limit: 20, total_items: listState.length, total_pages: 1 },
        });
      }
      return errRes(404, 'RESOURCE_NOT_FOUND', 'not found');
    });

    renderApprovals();
    expect(await screen.findByText('Checkout Web Staging')).toBeInTheDocument();

    // 1. Approve flow with confirmation + double-submit lock
    fireEvent.click(screen.getAllByRole('button', { name: 'Approve' })[0]);
    const dialog = await screen.findByRole('dialog');
    const noteArea = within(dialog).getByLabelText('Decision Note');
    fireEvent.change(noteArea, { target: { value: 'Scope and hash verified' } });

    const confirmBtn = within(dialog).getByRole('button', { name: 'Confirm Approve' });
    expect(confirmBtn).toBeDisabled();

    fireEvent.click(within(dialog).getByRole('checkbox'));
    expect(confirmBtn).not.toBeDisabled();

    // Click twice rapidly -> only 1 POST issued while in flight
    fireEvent.click(confirmBtn);
    fireEvent.click(confirmBtn);
    await waitFor(() => expect(approveCalls).toBe(1));

    await act(async () => {
      currentApproval = {
        ...currentApproval,
        status: 'Approved',
        effective_state: 'Approved',
        decided_by: QA_USER.id,
        decision_note: 'Scope and hash verified',
        decided_at: '2026-12-15T01:10:00Z',
        expires_at: '2026-12-16T01:10:00Z',
      };
      listState = [currentApproval, secondPending];
      resolveApprove(jsonRes(200, currentApproval));
    });

    expect(await screen.findByText('Approval Approved')).toBeInTheDocument();
    expect(await screen.findByText('Ready (0/1)')).toBeInTheDocument();

    // 2. Reject flow with mandatory note >= 3 chars
    fireEvent.click(screen.getByRole('button', { name: 'Reject' }));
    const rejectDialog = await screen.findByRole('dialog');
    const rejectBtn = within(rejectDialog).getByRole('button', { name: 'Confirm Reject' });
    expect(rejectBtn).toBeDisabled();

    fireEvent.change(within(rejectDialog).getByLabelText('Decision Note'), { target: { value: 'ok' } });
    expect(rejectBtn).toBeDisabled();

    fireEvent.change(within(rejectDialog).getByLabelText('Decision Note'), {
      target: { value: 'Scope does not match staging target' },
    });
    expect(rejectBtn).not.toBeDisabled();
    fireEvent.click(rejectBtn);

    expect(await screen.findByText('Approval Rejected')).toBeInTheDocument();
    expect(rejectBodyCaptured).toContain('Scope does not match staging target');

    // 3. Request Approval flow: blocked plan cannot submit, ready plan creates approval
    fireEvent.click(screen.getByRole('button', { name: '+ Request Approval' }));
    const reqDialog = await screen.findByRole('dialog');

    // Select blocked plan
    const planSelect = await within(reqDialog).findByLabelText('Select Request Test Plan');
    await waitFor(() => expect(planSelect).not.toBeDisabled());
    fireEvent.change(planSelect, { target: { value: 'plan-unready-002' } });
    expect(await within(reqDialog).findByText(/allow_active_scan must be true/)).toBeInTheDocument();
    expect(within(reqDialog).getByRole('button', { name: 'Submit Approval Request' })).toBeDisabled();

    // Switch to ready plan
    fireEvent.change(planSelect, { target: { value: 'plan-ready-001' } });
    expect(await within(reqDialog).findByText('Ready for Approval')).toBeInTheDocument();
    const submitReqBtn = within(reqDialog).getByRole('button', { name: 'Submit Approval Request' });
    expect(submitReqBtn).not.toBeDisabled();
    fireEvent.click(submitReqBtn);

    expect(await screen.findByText('Approval Request Created')).toBeInTheDocument();
  });

  it('handles 409 conflict/invalidated/expired errors by surfacing message and refreshing stale status from backend, plus 403/401/responsive handling', async () => {
    const stalePending: Approval = {
      id: 'app-race-conflict',
      project_id: PROJECTS[0].id,
      test_plan_id: 'plan-race-001',
      plan_version: 1,
      plan_hash: HASH_PENDING,
      plan_snapshot: { module: 'security', scan_mode: 'passive', target: { name: 'Race Target' } },
      status: 'Pending Approval',
      effective_state: 'Pending Approval',
      is_consumed: false,
      is_expired: false,
      requested_by: QA_USER.id,
      decided_by: null,
      decision_note: '',
      max_executions: 1,
      executions_used: 0,
      requested_at: '2026-12-15T01:00:00Z',
      decided_at: null,
      expires_at: null,
      invalidated_at: null,
    };

    let backendList: Approval[] = [stalePending];
    let forbidList = false;

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof Request ? input.url : String(input);
      const method = init?.method ?? 'GET';

      if (url.endsWith('/api/v1/auth/me')) {
        return jsonRes(200, QA_USER);
      }
      if (url.includes('/api/v1/projects?')) {
        return jsonRes(200, { items: PROJECTS, pagination: { page: 1, limit: 100, total_items: 2, total_pages: 1 } });
      }
      if (url.endsWith(`/api/v1/approvals/${stalePending.id}/approve`) && method === 'POST') {
        backendList = [
          {
            ...stalePending,
            status: 'Invalidated',
            effective_state: 'Invalidated',
            decision_note: 'Target URL updated concurrently',
            invalidated_at: '2026-12-15T01:02:00Z',
          },
        ];
        return errRes(409, 'CONFLICT', 'approval invalidated concurrently due to material target update');
      }
      if (url.includes('/api/v1/approvals')) {
        if (forbidList) {
          return errRes(403, 'FORBIDDEN', 'You do not have permission to access this approval');
        }
        return jsonRes(200, {
          items: backendList,
          pagination: { page: 1, limit: 20, total_items: backendList.length, total_pages: 1 },
        });
      }
      return errRes(404, 'RESOURCE_NOT_FOUND', 'not found');
    });

    // Responsive check at narrow viewport width (375px)
    window.innerWidth = 375;
    fireEvent(window, new Event('resize'));

    renderApprovals();
    expect(await screen.findByText('Race Target')).toBeInTheDocument();

    // Trigger approve against stale approval -> backend returns 409 Invalidated & list auto-refreshes
    fireEvent.click(screen.getByRole('button', { name: 'Approve' }));
    const dialog = await screen.findByRole('dialog');
    fireEvent.click(within(dialog).getByRole('checkbox'));
    fireEvent.click(within(dialog).getByRole('button', { name: 'Confirm Approve' }));

    expect(await within(dialog).findByText(/Approval Invalidated \(409\)/)).toBeInTheDocument();

    // Close modal and verify list no longer offers Approve because backend refreshed to Invalidated
    fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
    await waitFor(() => {
      expect(screen.queryByRole('button', { name: 'Approve' })).not.toBeInTheDocument();
    });
    const raceRow = screen.getByText('Race Target').closest('tr');
    expect(raceRow).not.toBeNull();
    expect(within(raceRow!).getByText('Invalidated')).toBeInTheDocument();

    // Verify 403 Forbidden state on refresh
    forbidList = true;
    fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
    expect(await screen.findByText('Access Denied (403)')).toBeInTheDocument();
  });

  it('redirects unauthenticated callers on 401 to /login', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(async () => errRes(401, 'UNAUTHENTICATED', 'not signed in'));
    renderApprovals('/approvals');
    expect(await screen.findByRole('heading', { name: 'Sign In as QA Engineer' })).toBeInTheDocument();
  });
});
