import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { AppRoutes } from '../App';
import { resetApiClientInternalState } from '../services/apiClient';
import type {
  Approval,
  DefectDetail,
  ExecutionDetail,
  ExplorationObservation,
  Feature,
  Project,
  ProjectTarget,
  TestCase,
  TestCaseDetail,
  TestPlan,
  UserProfile,
} from '../types/api';
import { maskSensitiveTestData } from '../utils/testDataMasker';
import { inspectZipArchive } from '../utils/zipInspector';

const QA_USER: UserProfile = {
  id: '11111111-1111-4111-8111-111111111111',
  email: 'qa.e6t05@sentriq.local',
  full_name: 'QA Automation Lead',
  role: 'qa_engineer',
  is_owner: true,
  account_status: 'active',
  last_login_at: '2026-12-18T02:00:00Z',
};

const PROJ_ID = 'aaaa1111-1111-4111-8111-111111111111';
const TGT_ID = 'bbbb2222-2222-4222-8222-222222222222';
const FEAT_ID = 'cccc3333-3333-4333-8333-333333333333';
const EXP_ID = 'dddd4444-4444-4444-8444-444444444444';
const OBS_ID = 'eeee5555-5555-4555-8555-555555555555';
const TC1_ID = 'ffff6666-6666-4666-8666-666666666666';
const PLAN_ID = '11117777-7777-4777-8777-777777777777';
const APP_ID = '22228888-8888-4888-8888-888888888888';
const EXEC_ID = '33339999-9999-4999-8999-999999999999';
const TRACE_ID = '44440000-0000-4000-8000-000000000000';
const DEF_ID = '55551111-1111-4111-8111-111111111111';

function jsonRes(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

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

/** Builds a minimal valid uncompressed ZIP buffer containing one named text file. */
function makeMinimalZipBuffer(fileName: string, contentText: string): ArrayBuffer {
  const enc = new TextEncoder();
  const nameBytes = enc.encode(fileName);
  const dataBytes = enc.encode(contentText);

  const lfhLen = 30 + nameBytes.length;
  const cdLen = 46 + nameBytes.length;
  const totalLen = lfhLen + dataBytes.length + cdLen + 22;

  const buf = new ArrayBuffer(totalLen);
  const view = new DataView(buf);
  const u8 = new Uint8Array(buf);

  // Local file header
  view.setUint32(0, 0x04034b50, true);
  view.setUint16(4, 20, true);
  view.setUint16(8, 0, true); // STORE
  view.setUint32(18, dataBytes.length, true);
  view.setUint32(22, dataBytes.length, true);
  view.setUint16(26, nameBytes.length, true);
  u8.set(nameBytes, 30);
  u8.set(dataBytes, lfhLen);

  // Central directory entry
  const cdStart = lfhLen + dataBytes.length;
  view.setUint32(cdStart, 0x02014b50, true);
  view.setUint16(cdStart + 4, 20, true);
  view.setUint16(cdStart + 6, 20, true);
  view.setUint16(cdStart + 10, 0, true);
  view.setUint32(cdStart + 20, dataBytes.length, true);
  view.setUint32(cdStart + 24, dataBytes.length, true);
  view.setUint16(cdStart + 28, nameBytes.length, true);
  view.setUint32(cdStart + 42, 0, true);
  u8.set(nameBytes, cdStart + 46);

  // EOCD
  const eocdStart = cdStart + cdLen;
  view.setUint32(eocdStart, 0x06054b50, true);
  view.setUint16(eocdStart + 8, 1, true);
  view.setUint16(eocdStart + 10, 1, true);
  view.setUint32(eocdStart + 12, cdLen, true);
  view.setUint32(eocdStart + 16, cdStart, true);

  return buf;
}

describe('E6-T05 QA Spreadsheet (12-Col), Trace Viewer, Execute Flow & Defects Tab', () => {
  beforeEach(() => {
    resetApiClientInternalState();
    Object.defineProperty(URL, 'createObjectURL', {
      configurable: true,
      writable: true,
      value: vi.fn().mockReturnValue('blob:mock-preview'),
    });
    Object.defineProperty(URL, 'revokeObjectURL', {
      configurable: true,
      writable: true,
      value: vi.fn(),
    });
  });

  afterEach(() => {
    vi.restoreAllMocks();
    resetApiClientInternalState();
  });

  it('masks sensitive test_data secrets and parses Playwright trace.zip archive safely', async () => {
    const rawSecret = 'super-secret-password-9988';
    const tokenVal = 'ghp_1234567890abcdef';
    const masked = maskSensitiveTestData({
      username: 'qa_tester',
      password: rawSecret,
      api_token: tokenVal,
      nested: { note: `Bearer ${tokenVal}` },
    });
    const serialized = JSON.stringify(masked);
    expect(serialized).not.toContain(rawSecret);
    expect(serialized).not.toContain(tokenVal);
    expect(masked.password).toBe('[REDACTED_SECRET]');
    expect(masked.api_token).toBe('[REDACTED_SECRET]');
    expect(masked.username).toBe('qa_tester');

    const zipBuf = makeMinimalZipBuffer('trace.trace', `{"type":"action","api_key":"${tokenVal}","url":"/checkout"}`);
    const summary = await inspectZipArchive(zipBuf);
    expect(summary.valid).toBe(true);
    expect(summary.entryCount).toBe(1);
    expect(summary.entries[0]?.name).toBe('trace.trace');
    expect(summary.entries[0]?.previewText).toContain('/checkout');
  });

  it('renders 12-col QA Spreadsheet, supports review & automation plan creation, and executes from Approval Center', async () => {
    const project: Project = {
      id: PROJ_ID,
      created_by: QA_USER.id,
      name: 'Shop Lab E6T05',
      description: 'Live QA automation project',
      status: 'active',
      archived_at: null,
      created_at: '2026-12-18T00:00:00Z',
      updated_at: '2026-12-18T00:00:00Z',
    };
    const target: ProjectTarget = {
      id: TGT_ID,
      project_id: PROJ_ID,
      target_type: 'web_url',
      name: 'Dummy Shop',
      web_url: 'http://dummy-shop.lab:3000',
      repo_url: null,
      default_branch: null,
      authorization_status: 'declared_authorized',
      authorization_note: 'Lab verified',
      is_private_lab: true,
      private_lab_endpoints: [{ host: 'dummy-shop.lab', ip: '172.29.0.55', port: 3000 }],
      has_auth_config: false,
      validation_status: 'valid',
      last_validated_at: null,
      created_at: '2026-12-18T00:05:00Z',
    };
    const feature: Feature = {
      id: FEAT_ID,
      project_id: PROJ_ID,
      exploration_id: EXP_ID,
      source_observation_id: OBS_ID,
      name: 'Checkout Flow',
      description: 'Cart & checkout',
      test_cases_count: 1,
      created_at: '2026-12-18T00:10:00Z',
      updated_at: '2026-12-18T00:10:00Z',
    };

    const rawSecret = 'top-secret-pass-7744';
    let testCase: TestCase = {
      id: TC1_ID,
      project_id: PROJ_ID,
      target_id: TGT_ID,
      feature_id: FEAT_ID,
      test_plan_id: null,
      observation_id: OBS_ID,
      test_case_code: 'TC-CHK-001',
      classification: 'Positive',
      title: 'Complete checkout with valid card',
      objective: 'Verify order confirmation',
      source_type: 'observed',
      review_status: 'ai_suggested',
      priority: 'High',
      preconditions: 'User logged in',
      test_data: { email: 'buyer@sentriq.local', password: rawSecret },
      steps: [{ action: 'click', target: '#submit-order' }],
      expected_result: 'Order confirmation banner displayed',
      assertions: [{ type: 'url_contains', value: '/orders' }],
      dependencies: [],
      assignee_1: 'Nadia',
      assignee_2: 'Budi',
      notes: 'Observed in exploration run #1',
      is_enabled: true,
      order_index: 1,
      latest_execution_status: 'PASS',
      latest_execution_case_id: '88881111-1111-4111-8111-111111111111',
      created_by: QA_USER.id,
      created_at: '2026-12-18T01:00:00Z',
      updated_at: '2026-12-18T01:15:00Z',
    };

    const obs: ExplorationObservation = {
      id: OBS_ID,
      project_id: PROJ_ID,
      exploration_id: EXP_ID,
      observation_type: 'form',
      observed_url: 'http://dummy-shop.lab:3000/checkout',
      page_title: 'Checkout Page',
      dom_selector_candidates: [{ selector: '#submit-order' }],
      form_fields: [{ name: 'card_number' }],
      observation_notes: 'Detected checkout submit button',
      screenshot_evidence_id: null,
      dom_snapshot_evidence_id: null,
      observed_at: '2026-12-18T00:12:00Z',
    };

    let approval: Approval = {
      id: APP_ID,
      project_id: PROJ_ID,
      test_plan_id: PLAN_ID,
      plan_version: 1,
      plan_hash: 'a'.repeat(64),
      plan_snapshot: { title: 'Functional Suite (1 cases)', module: 'automation', scan_mode: 'functional', target_name: 'Dummy Shop' },
      status: 'Approved',
      effective_state: 'Approved',
      requested_by: QA_USER.id,
      decided_by: QA_USER.id,
      decision_note: 'Approved for E6-T05',
      invalidation_reason: null,
      max_executions: 1,
      executions_used: 0,
      is_consumed: false,
      is_expired: false,
      requested_at: '2026-12-18T01:20:00Z',
      decided_at: '2026-12-18T01:21:00Z',
      expires_at: '2026-12-19T01:21:00Z',
      invalidated_at: null,
    };

    let executeCalled = false;
    let planCreated = false;

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const method = (init?.method ?? 'GET').toUpperCase();

      if (url.endsWith('/auth/me')) return jsonRes(200, QA_USER);
      if (url.includes('/projects?') || url.endsWith('/projects')) {
        return jsonRes(200, { items: [project], pagination: { page: 1, limit: 50, total_items: 1, total_pages: 1 } });
      }
      if (url.endsWith(`/projects/${PROJ_ID}/targets`)) return jsonRes(200, { items: [target] });
      if (url.includes(`/projects/${PROJ_ID}/features`)) {
        return jsonRes(200, { items: [feature], pagination: { page: 1, limit: 100, total_items: 1, total_pages: 1 } });
      }
      if (url.includes(`/projects/${PROJ_ID}/test-cases`)) {
        return jsonRes(200, {
          items: [testCase],
          summary: {
            classification_summary: { Positive: 1, Negative: 0, Boundary: 0 },
            review_summary: {
              approved: testCase.review_status === 'approved' ? 1 : 0,
              ai_suggested: testCase.review_status === 'ai_suggested' ? 1 : 0,
              rejected: 0,
            },
            execution_summary: { PASS: 1 },
          },
          pagination: { page: 1, limit: 20, total_items: 1, total_pages: 1 },
        });
      }
      if (url.endsWith(`/test-cases/${TC1_ID}/review`) && method === 'POST') {
        testCase = { ...testCase, review_status: 'approved' };
        const detail: TestCaseDetail = {
          ...testCase,
          feature_name: 'Checkout Flow',
          test_plan_title: null,
          observation: null,
          latest_review: { decision: 'approved', reviewed_by: QA_USER.id, reviewed_at: '2026-12-18T01:20:00Z', review_note: '' },
          executions_count: 0,
          executions: [],
        };
        return jsonRes(200, detail);
      }
      if (url.includes(`/projects/${PROJ_ID}/explorations`)) {
        return jsonRes(200, {
          items: [
            {
              id: EXP_ID,
              project_id: PROJ_ID,
              target_id: TGT_ID,
              execution_job_id: EXEC_ID,
              status: 'Completed',
              pages_visited: 4,
              forms_detected: 2,
              summary: 'Observed checkout',
              blocked_reason: null,
              created_by: QA_USER.id,
              started_at: '2026-12-18T00:10:00Z',
              finished_at: '2026-12-18T00:13:00Z',
              created_at: '2026-12-18T00:10:00Z',
            },
          ],
          pagination: { page: 1, limit: 20, total_items: 1, total_pages: 1 },
        });
      }
      if (url.includes(`/explorations/${EXP_ID}/observations`)) {
        return jsonRes(200, { items: [obs], pagination: { page: 1, limit: 20, total_items: 1, total_pages: 1 } });
      }
      if (url.includes(`/projects/${PROJ_ID}/test-plans`)) {
        const plans: TestPlan[] = planCreated
          ? [
              {
                id: PLAN_ID,
                project_id: PROJ_ID,
                target_id: TGT_ID,
                ai_session_id: null,
                title: 'Functional Suite (1 cases)',
                module: 'automation',
                scan_mode: 'functional',
                tools: ['playwright'],
                parameters: { timeout_seconds: 600 },
                plan_hash: 'a'.repeat(64),
                version: 1,
                status: 'ready',
                created_by: QA_USER.id,
                created_at: '2026-12-18T01:19:00Z',
                updated_at: '2026-12-18T01:19:00Z',
              },
            ]
          : [];
        return jsonRes(200, { items: plans, pagination: { page: 1, limit: 50, total_items: plans.length, total_pages: plans.length ? 1 : 0 } });
      }
      if (url.endsWith(`/projects/${PROJ_ID}/automation/plans`) && method === 'POST') {
        planCreated = true;
        return jsonRes(201, {
          id: PLAN_ID,
          project_id: PROJ_ID,
          target_id: TGT_ID,
          ai_session_id: null,
          title: 'Functional Suite (1 cases)',
          module: 'automation',
          scan_mode: 'functional',
          tools: ['playwright'],
          parameters: { timeout_seconds: 600 },
          plan_hash: 'a'.repeat(64),
          version: 1,
          status: 'ready',
          created_by: QA_USER.id,
          created_at: '2026-12-18T01:19:00Z',
          updated_at: '2026-12-18T01:19:00Z',
          target_name: 'Dummy Shop',
          latest_approval: null,
          latest_effective_approval_state: null,
          test_cases: [],
        });
      }
      if (url.endsWith(`/test-plans/${PLAN_ID}/approvals`) && method === 'POST') {
        return jsonRes(201, approval);
      }
      if (url.includes('/approvals?') || url.endsWith('/approvals')) {
        return jsonRes(200, { items: [approval], pagination: { page: 1, limit: 20, total_items: 1, total_pages: 1 } });
      }
      if (url.endsWith(`/approvals/${APP_ID}/execute`) && method === 'POST') {
        executeCalled = true;
        approval = { ...approval, executions_used: 1, is_consumed: true, effective_state: 'Consumed' };
        return jsonRes(202, {
          execution_id: EXEC_ID,
          attempt_number: 1,
          status: 'Queued',
          verified_plan_hash: 'a'.repeat(64),
        });
      }
      if (url.endsWith(`/executions/${EXEC_ID}`)) {
        const execDetail: ExecutionDetail = {
          id: EXEC_ID,
          parent_execution_id: null,
          attempt_number: 1,
          project_id: PROJ_ID,
          test_plan_id: PLAN_ID,
          approval_id: APP_ID,
          verified_plan_hash: 'a'.repeat(64),
          target_contacted: false,
          module: 'automation',
          worker_type: 'playwright',
          status: 'Completed',
          worker_id: 'pw-1',
          last_heartbeat_at: '2026-12-18T01:22:00Z',
          failure_classification: null,
          timeout_seconds: 600,
          error_message: null,
          queued_at: '2026-12-18T01:21:05Z',
          started_at: '2026-12-18T01:21:06Z',
          finished_at: '2026-12-18T01:22:00Z',
          result: {
            id: 'res-1',
            execution_job_id: EXEC_ID,
            outcome: 'Passed',
            summary_metrics: {},
            ai_analysis_session_id: null,
            ai_summary: 'All passed',
            duration_ms: 900,
            created_at: '2026-12-18T01:22:00Z',
          },
        };
        return jsonRes(200, execDetail);
      }
      if (url.includes(`/executions/${EXEC_ID}/steps`)) {
        return jsonRes(200, { execution_job_id: EXEC_ID, browser_session: null, items: [] });
      }
      if (url.endsWith(`/executions/${EXEC_ID}/evidence`)) {
        return jsonRes(200, { items: [] });
      }

      return jsonRes(404, { error: { code: 'NOT_FOUND', message: `Unmocked ${method} ${url}`, request_id: 'req-1' } });
    });

    const { container } = renderAt('/automation');

    // Verify all 12 QA Spreadsheet columns render.
    expect(await screen.findByText('TC-CHK-001')).toBeInTheDocument();
    for (const colHeader of [
      'No',
      'Test Case ID',
      'Feature',
      'Test Case',
      'Actual Result',
      'Expected Result',
      'Evidence',
      'Test Data',
      'Test Date',
      'Assignee 1',
      'Assignee 2',
      'NOTES',
    ]) {
      expect(screen.getAllByText(colHeader).length).toBeGreaterThan(0);
    }

    // Verify secret in test_data is masked in DOM.
    expect(container.textContent).not.toContain(rawSecret);
    expect(container.textContent).toContain('[REDACTED_SECRET]');
    expect(screen.getByText('Checkout Flow')).toBeInTheDocument();
    expect(screen.getByText('Nadia')).toBeInTheDocument();
    expect(screen.getByText('Budi')).toBeInTheDocument();

    // Approve test case in spreadsheet row.
    const approveBtn = screen.getByRole('button', { name: 'Approve' });
    fireEvent.click(approveBtn);
    await waitFor(() => {
      expect(screen.getByText(/TC-CHK-001 marked as approved/i)).toBeInTheDocument();
    });

    // Select test case checkbox and open Build Automation Plan modal.
    const checkboxes = screen.getAllByRole('checkbox');
    fireEvent.click(checkboxes[1]);
    const buildBtn = screen.getByRole('button', { name: /Build Plan & Request Approval \(1\)/i });
    expect(buildBtn).not.toBeDisabled();
    fireEvent.click(buildBtn);

    const createPlanBtn = await screen.findByRole('button', { name: 'Create Automation Plan' });
    fireEvent.click(createPlanBtn);

    // Navigated to Approval Center where Execute Now appears beside Ready (0/1).
    expect(await screen.findByText('Ready (0/1)')).toBeInTheDocument();
    const executeBtn = screen.getByRole('button', { name: 'Execute Now' });
    fireEvent.click(executeBtn);

    await waitFor(() => {
      expect(executeCalled).toBe(true);
      expect(screen.getByText(`Execution ${EXEC_ID}`)).toBeInTheDocument();
    });
  });

  it('inspects Playwright trace.zip in EvidenceTraceViewerModal and manages Functional Defects tab', async () => {
    const zipBytes = makeMinimalZipBuffer('trace.trace', '{"type":"before","url":"/checkout","token":"ghp_SecretMustNotLeak123"}');
    const defectDetail: DefectDetail = {
      id: DEF_ID,
      project_id: PROJ_ID,
      execution_result_id: 'res-1',
      test_case_id: TC1_ID,
      test_case_execution_id: 'tce-1',
      source_type: 'automated',
      title: 'Checkout submit failed with 500',
      description: 'Submit timed out',
      defect_type: 'api',
      priority: 'Blocker',
      expected_behavior: 'Returns 201 order created',
      actual_behavior: 'HTTP 500 returned',
      step_index: 2,
      status: 'open',
      triage_note: '',
      ai_recommendation: '',
      created_by: QA_USER.id,
      updated_by: QA_USER.id,
      triaged_at: null,
      resolved_at: null,
      created_at: '2026-12-18T01:30:00Z',
      updated_at: '2026-12-18T01:30:00Z',
      test_case_code: 'TC-CHK-001',
      test_case_title: 'Complete checkout',
      evidence: [
        {
          id: TRACE_ID,
          execution_result_id: 'res-1',
          evidence_type: 'playwright_trace',
          file_name: 'trace.zip',
          mime_type: 'application/zip',
          size_bytes: zipBytes.byteLength,
          sha256_digest: 'b'.repeat(64),
          related_finding_type: 'defect',
          related_finding_id: DEF_ID,
          created_at: '2026-12-18T01:30:00Z',
        },
      ],
    };

    let patched = false;

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const method = (init?.method ?? 'GET').toUpperCase();

      if (url.endsWith('/auth/me')) return jsonRes(200, QA_USER);
      if (url.includes('/projects?')) {
        return jsonRes(200, {
          items: [
            {
              id: PROJ_ID,
              created_by: QA_USER.id,
              name: 'Shop Lab E6T05',
              description: '',
              status: 'active',
              archived_at: null,
              created_at: '2026-12-18T00:00:00Z',
              updated_at: '2026-12-18T00:00:00Z',
            },
          ],
          pagination: { page: 1, limit: 50, total_items: 1, total_pages: 1 },
        });
      }
      if (url.includes(`/projects/${PROJ_ID}/defects`)) {
        return jsonRes(200, {
          items: [defectDetail],
          summary: { open: patched ? 0 : 1, triaged: patched ? 1 : 0 },
          pagination: { page: 1, limit: 20, total_items: 1, total_pages: 1 },
        });
      }
      if (url.endsWith(`/defects/${DEF_ID}`) && method === 'GET') {
        return jsonRes(200, defectDetail);
      }
      if (url.endsWith(`/defects/${DEF_ID}`) && method === 'PATCH') {
        patched = true;
        return jsonRes(200, { ...defectDetail, status: 'triaged', triage_note: 'Reproduced on staging' });
      }
      if (url.endsWith(`/evidence/${TRACE_ID}/download`)) {
        return new Response(zipBytes, { status: 200, headers: { 'Content-Type': 'application/zip' } });
      }
      return jsonRes(404, { error: { code: 'NOT_FOUND', message: `Unmocked ${method} ${url}`, request_id: 'req-2' } });
    });

    renderAt('/findings');

    expect(await screen.findByText('Checkout submit failed with 500')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Details' }));

    expect(await screen.findByText('Linked Evidence Artifacts (1)')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Preview' }));

    const tracePreview = await screen.findByTestId('evidence-trace-preview');
    expect(tracePreview.textContent).toContain('trace.trace');
    expect(tracePreview.textContent).toContain('/checkout');
    expect(tracePreview.textContent).not.toContain('ghp_SecretMustNotLeak123');
    expect(tracePreview.textContent).toContain('[REDACTED]');

    // Triage update saves via PATCH /defects/{id}.
    fireEvent.click(screen.getByRole('button', { name: 'Save Triage Update' }));
    await waitFor(() => {
      expect(patched).toBe(true);
    });
  });

  it('downloads CSV and XLSX exports via authenticated Blob anchors in DefectsPanel and QATestCaseSpreadsheet', async () => {
    const project: Project = {
      id: PROJ_ID,
      created_by: QA_USER.id,
      name: 'Shop Lab E6T05',
      description: '',
      status: 'active',
      archived_at: null,
      created_at: '2026-12-18T00:00:00Z',
      updated_at: '2026-12-18T00:00:00Z',
    };

    const clickedDownloads: Array<{ download: string; target: string; href: string }> = [];
    const origClick = HTMLAnchorElement.prototype.click;
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (this: HTMLAnchorElement) {
      clickedDownloads.push({
        download: this.getAttribute('download') ?? '',
        target: this.getAttribute('target') ?? '',
        href: this.getAttribute('href') ?? '',
      });
    });

    const requestedUrls: string[] = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      requestedUrls.push(url);

      if (url.endsWith('/auth/me')) return jsonRes(200, QA_USER);
      if (url.includes('/projects?')) {
        return jsonRes(200, { items: [project], pagination: { page: 1, limit: 50, total_items: 1, total_pages: 1 } });
      }
      if (url.includes(`/projects/${PROJ_ID}/defects/export?`)) {
        const isXlsx = url.includes('format=xlsx');
        return new Response(isXlsx ? new Uint8Array([0x50, 0x4b, 0x03, 0x04]) : 'id,title\nd1,Bug\n', {
          status: 200,
          headers: {
            'Content-Type': isXlsx
              ? 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'
              : 'text/csv; charset=utf-8',
            'Content-Disposition': `attachment; filename="defects-${PROJ_ID}.${isXlsx ? 'xlsx' : 'csv'}"`,
          },
        });
      }
      if (url.includes(`/projects/${PROJ_ID}/defects`)) {
        return jsonRes(200, { items: [], summary: {}, pagination: { page: 1, limit: 20, total_items: 0, total_pages: 1 } });
      }
      if (url.includes(`/projects/${PROJ_ID}/test-cases/export?`)) {
        const isXlsx = url.includes('format=xlsx');
        return new Response(isXlsx ? new Uint8Array([0x50, 0x4b, 0x03, 0x04]) : 'id,test_case_code\nt1,TC-1\n', {
          status: 200,
          headers: {
            'Content-Type': isXlsx
              ? 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'
              : 'text/csv; charset=utf-8',
            'Content-Disposition': `attachment; filename="test-cases-${PROJ_ID}.${isXlsx ? 'xlsx' : 'csv'}"`,
          },
        });
      }
      if (url.endsWith(`/projects/${PROJ_ID}/targets`)) return jsonRes(200, { items: [] });
      if (url.includes(`/projects/${PROJ_ID}/features`)) {
        return jsonRes(200, { items: [], pagination: { page: 1, limit: 100, total_items: 0, total_pages: 1 } });
      }
      if (url.includes(`/projects/${PROJ_ID}/test-cases`)) {
        return jsonRes(200, {
          items: [],
          summary: { classification_summary: {}, review_summary: {}, execution_summary: {} },
          pagination: { page: 1, limit: 20, total_items: 0, total_pages: 1 },
        });
      }
      if (url.includes(`/projects/${PROJ_ID}/explorations`)) {
        return jsonRes(200, { items: [], pagination: { page: 1, limit: 20, total_items: 0, total_pages: 1 } });
      }
      if (url.includes(`/projects/${PROJ_ID}/test-plans`)) {
        return jsonRes(200, { items: [], pagination: { page: 1, limit: 20, total_items: 0, total_pages: 1 } });
      }
      return jsonRes(404, { error: { code: 'NOT_FOUND', message: `Unmocked ${url}`, request_id: 'req-exp' } });
    });

    const findingsView = renderAt('/findings');
    expect(await screen.findByText('No functional defects found')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Export CSV' }));
    fireEvent.click(screen.getByRole('button', { name: 'Export XLSX' }));

    await waitFor(() => {
      expect(clickedDownloads.some((d) => d.download === `defects-${PROJ_ID}.csv` && d.target === '' && d.href === 'blob:mock-preview')).toBe(true);
      expect(clickedDownloads.some((d) => d.download === `defects-${PROJ_ID}.xlsx` && d.target === '' && d.href === 'blob:mock-preview')).toBe(true);
    });
    findingsView.unmount();

    renderAt('/automation');
    expect(await screen.findByText('QA Test Case Spreadsheet (12 Columns)')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Export CSV' }));
    fireEvent.click(screen.getByRole('button', { name: 'Export XLSX' }));

    await waitFor(() => {
      expect(clickedDownloads.some((d) => d.download === `test-cases-${PROJ_ID}.csv` && d.target === '')).toBe(true);
      expect(clickedDownloads.some((d) => d.download === `test-cases-${PROJ_ID}.xlsx` && d.target === '')).toBe(true);
    });
    expect(requestedUrls.some((u) => u.includes('/defects/export?'))).toBe(true);
    expect(requestedUrls.some((u) => u.includes('/test-cases/export?'))).toBe(true);
    void origClick;
  });
});
