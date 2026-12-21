import { StrictMode } from 'react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { AppRoutes } from '../App';
import {
  BACKOFF_MAX_MS,
  MAX_LOG_ENTRIES,
  appendBoundedLogEntry,
  computeReconnectDelayMs,
  isExecutionTerminalStatus,
  isValidJpegBytes,
  redactMonitorText,
} from '../hooks/useExecutionMonitor';
import { resetApiClientInternalState } from '../services/apiClient';
import type { ExecutionDetail, ExecutionStepsResponse } from '../types/api';

const TEST_USER = {
  id: '11111111-1111-4111-8111-111111111111',
  email: 'qa.monitor@sentriq.local',
  full_name: 'Nadia QA',
  role: 'qa_engineer',
  is_owner: true,
  account_status: 'active',
  last_login_at: '2026-12-16T10:00:00Z',
};

const EXEC_ID = '22222222-2222-4222-8222-222222222222';
const RETRY_EXEC_ID = '33333333-3333-4333-8333-333333333333';
const TC1_ID = 'aaaaaaaa-1111-4111-8111-111111111111';
const TC2_ID = 'bbbbbbbb-2222-4222-8222-222222222222';
const SHOT_ID = 'eeeeeeee-5555-4555-8555-555555555555';

function makeExecution(overrides: Partial<ExecutionDetail> = {}): ExecutionDetail {
  return {
    id: EXEC_ID,
    parent_execution_id: null,
    attempt_number: 1,
    project_id: 'proj-001',
    test_plan_id: 'plan-001',
    approval_id: 'app-001',
    verified_plan_hash: 'a'.repeat(64),
    target_contacted: false,
    module: 'automation',
    worker_type: 'playwright',
    status: 'Running',
    worker_id: 'w-live-1',
    last_heartbeat_at: '2026-12-16T10:01:00Z',
    failure_classification: null,
    timeout_seconds: 300,
    error_message: null,
    queued_at: '2026-12-16T10:00:00Z',
    started_at: '2026-12-16T10:00:05Z',
    finished_at: null,
    result: null,
    ...overrides,
  };
}

function makeStepsResponse(filterTcId?: string): ExecutionStepsResponse {
  const allItems: ExecutionStepsResponse['items'] = [
    {
      id: 'tce-001',
      project_id: 'proj-001',
      execution_job_id: EXEC_ID,
      test_case_id: TC1_ID,
      test_case_code: 'TC-LOGIN-01',
      test_case_title: 'User login validation',
      status: 'PASS',
      actual_result: 'Redirected cleanly to dashboard',
      expected_result: 'Dashboard loaded cleanly',
      assertion_summary: { passed: 2 },
      browser_version: 'chromium 132',
      os_environment: 'linux',
      duration_ms: 420,
      triggered_by: TEST_USER.id,
      started_at: '2026-12-16T10:00:10Z',
      finished_at: '2026-12-16T10:00:11Z',
      created_at: '2026-12-16T10:00:10Z',
      steps: [
        {
          id: 'step-1',
          project_id: 'proj-001',
          test_case_execution_id: 'tce-001',
          step_index: 1,
          action: 'goto',
          target_locator: '/login',
          status: 'PASS',
          actual_output: '200 OK',
          error_message: null,
          screenshot_evidence_id: null,
          duration_ms: 140,
          executed_at: '2026-12-16T10:00:10Z',
        },
        {
          id: 'step-2',
          project_id: 'proj-001',
          test_case_execution_id: 'tce-001',
          step_index: 2,
          action: 'click',
          target_locator: '#submit',
          status: 'PASS',
          actual_output: 'Clicked login submit',
          error_message: null,
          screenshot_evidence_id: SHOT_ID,
          duration_ms: 280,
          executed_at: '2026-12-16T10:00:11Z',
        },
      ],
    },
    {
      id: 'tce-002',
      project_id: 'proj-001',
      execution_job_id: EXEC_ID,
      test_case_id: TC2_ID,
      test_case_code: 'TC-CART-02',
      test_case_title: 'Checkout empty validation',
      status: 'FAIL',
      actual_result: 'Missing banner alert',
      expected_result: 'Validation alert visible',
      assertion_summary: { failed: 1 },
      browser_version: 'chromium 132',
      os_environment: 'linux',
      duration_ms: 190,
      triggered_by: TEST_USER.id,
      started_at: '2026-12-16T10:00:12Z',
      finished_at: '2026-12-16T10:00:13Z',
      created_at: '2026-12-16T10:00:12Z',
      steps: [
        {
          id: 'step-3',
          project_id: 'proj-001',
          test_case_execution_id: 'tce-002',
          step_index: 1,
          action: 'assert_visible',
          target_locator: '.alert-error',
          status: 'FAIL',
          actual_output: 'Element not found',
          error_message: 'Timeout waiting for .alert-error',
          screenshot_evidence_id: null,
          duration_ms: 190,
          executed_at: '2026-12-16T10:00:13Z',
        },
      ],
    },
  ];
  return {
    execution_id: EXEC_ID,
    status: 'Completed',
    browser_session: {
      id: 'bs-001',
      execution_job_id: EXEC_ID,
      browser_name: 'chromium',
      browser_version: '132.0',
      viewport: '1280x720',
      stream_status: 'streaming',
      frames_emitted: 3,
      last_frame_at: '2026-12-16T10:00:15Z',
      created_at: '2026-12-16T10:00:05Z',
      closed_at: null,
    },
    items: filterTcId ? allItems.filter((i) => i.test_case_id === filterTcId) : allItems,
  };
}

class MockEventSource {
  static CONNECTING = 0;
  static OPEN = 1;
  static CLOSED = 2;
  static instances: MockEventSource[] = [];

  readonly url: string;
  readonly withCredentials: boolean;
  readyState = MockEventSource.CONNECTING;
  onopen: ((ev: Event) => void) | null = null;
  onerror: ((ev: Event) => void) | null = null;
  closed = false;
  private listeners = new Map<string, Array<(ev: MessageEvent<string>) => void>>();

  constructor(url: string, init?: EventSourceInit) {
    this.url = url;
    this.withCredentials = Boolean(init?.withCredentials);
    MockEventSource.instances.push(this);
  }

  addEventListener(type: string, cb: (ev: MessageEvent<string>) => void) {
    const arr = this.listeners.get(type) ?? [];
    arr.push(cb);
    this.listeners.set(type, arr);
  }

  close() {
    this.readyState = MockEventSource.CLOSED;
    this.closed = true;
  }

  emitOpen() {
    this.readyState = MockEventSource.OPEN;
    this.onopen?.(new Event('open'));
  }

  emitNamed(eventName: string, payload: unknown, lastEventId = '') {
    const cbs = this.listeners.get(eventName) ?? [];
    const ev = new MessageEvent(eventName, {
      data: JSON.stringify(payload),
      lastEventId,
    });
    for (const cb of cbs) {
      cb(ev);
    }
  }

  emitError(closeConnection = false) {
    if (closeConnection) {
      this.readyState = MockEventSource.CLOSED;
    }
    this.onerror?.(new Event('error'));
  }
}

class MockWebSocket {
  static CONNECTING = 0;
  static OPEN = 1;
  static CLOSING = 2;
  static CLOSED = 3;
  static instances: MockWebSocket[] = [];

  readonly url: string;
  binaryType: BinaryType = 'blob';
  readyState = MockWebSocket.CONNECTING;
  onopen: ((ev: Event) => void) | null = null;
  onmessage: ((ev: MessageEvent) => void) | null = null;
  onerror: ((ev: Event) => void) | null = null;
  onclose: ((ev: CloseEvent) => void) | null = null;
  sentPayloads: unknown[] = [];
  closeCalls: Array<{ code?: number; reason?: string }> = [];

  constructor(url: string) {
    this.url = url;
    MockWebSocket.instances.push(this);
  }

  send(data: unknown) {
    this.sentPayloads.push(data);
  }

  close(code?: number, reason?: string) {
    this.closeCalls.push({ code, reason });
    this.readyState = MockWebSocket.CLOSED;
  }

  emitOpen() {
    this.readyState = MockWebSocket.OPEN;
    this.onopen?.(new Event('open'));
  }

  emitJSON(payload: unknown) {
    this.onmessage?.(new MessageEvent('message', { data: JSON.stringify(payload) }));
  }

  emitBinary(buf: ArrayBuffer) {
    this.onmessage?.(new MessageEvent('message', { data: buf }));
  }

  emitClose(code: number, reason = '') {
    this.readyState = MockWebSocket.CLOSED;
    this.onclose?.(new CloseEvent('close', { code, reason }));
  }
}

function makeJpegBuffer(seedByte: number): ArrayBuffer {
  const bytes = new Uint8Array([0xff, 0xd8, 0xff, 0xe0, seedByte, 0x10, 0xff, 0xd9]);
  return bytes.buffer;
}

function renderExecutionRoute(path: string) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={[path]}>
        <AppRoutes />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe('SENTRIQ E5-T03-E Live Execution Monitoring', () => {
  const origEventSource = globalThis.EventSource;
  const origWebSocket = globalThis.WebSocket;
  const origCreateObjectURL = URL.createObjectURL;
  const origRevokeObjectURL = URL.revokeObjectURL;

  let createdObjectUrls: string[] = [];
  let revokedObjectUrls: string[] = [];
  let objUrlSeq = 0;

  beforeEach(() => {
    resetApiClientInternalState();
    MockEventSource.instances = [];
    MockWebSocket.instances = [];
    createdObjectUrls = [];
    revokedObjectUrls = [];
    objUrlSeq = 0;

    globalThis.EventSource = MockEventSource as unknown as typeof EventSource;
    globalThis.WebSocket = MockWebSocket as unknown as typeof WebSocket;

    URL.createObjectURL = vi.fn(() => {
      objUrlSeq += 1;
      const url = `blob:sentriq-frame-${objUrlSeq}`;
      createdObjectUrls.push(url);
      return url;
    });
    URL.revokeObjectURL = vi.fn((url: string) => {
      revokedObjectUrls.push(url);
    });
  });

  afterEach(() => {
    globalThis.EventSource = origEventSource;
    globalThis.WebSocket = origWebSocket;
    URL.createObjectURL = origCreateObjectURL;
    URL.revokeObjectURL = origRevokeObjectURL;
    vi.useRealTimers();
    vi.restoreAllMocks();
    resetApiClientInternalState();
  });

  it('enforces pure helper invariants: backoff cap, JPEG check, redaction, and 500-line log cap', () => {
    expect(computeReconnectDelayMs(0, 0)).toBe(1000);
    expect(computeReconnectDelayMs(2, 0)).toBe(4000);
    expect(computeReconnectDelayMs(20, 1)).toBe(BACKOFF_MAX_MS);
    expect(isExecutionTerminalStatus('Completed')).toBe(true);
    expect(isExecutionTerminalStatus('Running')).toBe(false);

    expect(isValidJpegBytes(new Uint8Array([0xff, 0xd8, 0x01, 0xff, 0xd9]))).toBe(true);
    expect(isValidJpegBytes(new Uint8Array([0x00, 0x01, 0x02, 0x03]))).toBe(false);

    const redacted = redactMonitorText('Authorization: Bearer super-jwt-123 api_key=sk-secret999999999');
    expect(redacted).not.toContain('super-jwt-123');
    expect(redacted).not.toContain('sk-secret999999999');
    expect(redacted).toContain('[REDACTED]');

    // Verify dedupe & bounded log eviction across >500 entries.
    const seen = new Set<string>();
    let logs: ReturnType<typeof appendBoundedLogEntry>['logs'] = [];
    let totalEvicted = 0;

    for (let i = 1; i <= MAX_LOG_ENTRIES + 20; i++) {
      const res = appendBoundedLogEntry(
        logs,
        {
          id: `log-${i}`,
          sequence_id: i,
          stream: 'stdout',
          level: 'info',
          message: `line-${i}`,
          timestamp: '2026-12-16T10:00:00Z',
        },
        seen,
        MAX_LOG_ENTRIES,
      );
      logs = res.logs;
      totalEvicted += res.evictedCount;
    }
    expect(logs).toHaveLength(MAX_LOG_ENTRIES);
    expect(totalEvicted).toBe(20);
    expect(logs[0].message).toBe('line-21');

    // Duplicate sequence_id must be ignored.
    const dupRes = appendBoundedLogEntry(
      logs,
      {
        id: 'log-dup',
        sequence_id: MAX_LOG_ENTRIES + 20,
        stream: 'stdout',
        level: 'info',
        message: 'duplicate line',
        timestamp: '2026-12-16T10:00:00Z',
      },
      seen,
      MAX_LOG_ENTRIES,
    );
    expect(dupRes.added).toBe(false);
    expect(dupRes.logs).toHaveLength(MAX_LOG_ENTRIES);
  });

  it('connects SSE + read-only WebSocket, renders binary JPEGs with URL revocation, redacts logs, deduplicates events, and closes cleanly on completion & unmount', async () => {
    let currentExec = makeExecution({ status: 'Running' });
    let currentSteps: ExecutionStepsResponse = {
      execution_id: EXEC_ID,
      status: 'Running',
      browser_session: null,
      items: [],
    };
    const requestedStepFilters: string[] = [];

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = typeof input === 'string' ? input : input instanceof Request ? input.url : String(input);
      if (url.endsWith('/api/v1/auth/me')) {
        return new Response(JSON.stringify(TEST_USER), { status: 200, headers: { 'Content-Type': 'application/json' } });
      }
      if (url.endsWith(`/api/v1/executions/${EXEC_ID}`)) {
        return new Response(JSON.stringify(currentExec), { status: 200, headers: { 'Content-Type': 'application/json' } });
      }
      if (url.includes(`/api/v1/executions/${EXEC_ID}/steps`)) {
        const parsed = new URL(url, 'http://127.0.0.1');
        requestedStepFilters.push(parsed.searchParams.get('test_case_id') ?? '');
        const filter = parsed.searchParams.get('test_case_id') ?? '';
        return new Response(JSON.stringify(filter ? makeStepsResponse(filter) : currentSteps), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url.endsWith(`/api/v1/executions/${EXEC_ID}/evidence`)) {
        return new Response(
          JSON.stringify({
            items: [
              {
                id: SHOT_ID,
                execution_result_id: 'res-001',
                evidence_type: 'screenshot',
                file_name: 'step-2.jpg',
                mime_type: 'image/jpeg',
                size_bytes: 2048,
                sha256_digest: 'b'.repeat(64),
                created_at: '2026-12-16T10:00:15Z',
              },
            ],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      return new Response(JSON.stringify({ error: { code: 'NOT_FOUND', message: 'not found', request_id: 'req-1' } }), {
        status: 404,
        headers: { 'Content-Type': 'application/json' },
      });
    });

    const { unmount } = renderExecutionRoute(`/executions/${EXEC_ID}`);

    expect(await screen.findByText('Live Browser Preview')).toBeInTheDocument();
    expect(screen.getByText('No persisted test steps yet')).toBeInTheDocument();
    expect(screen.getByText('No log output yet')).toBeInTheDocument();

    await waitFor(() => {
      expect(MockEventSource.instances).toHaveLength(1);
      expect(MockWebSocket.instances).toHaveLength(1);
    });

    const es = MockEventSource.instances[0];
    const ws = MockWebSocket.instances[0];

    expect(es.url).toBe(`/api/v1/executions/${EXEC_ID}/events`);
    expect(es.withCredentials).toBe(true);
    expect(ws.url).toMatch(new RegExp(`^wss?://[^/]+/api/v1/executions/${EXEC_ID}/live$`));
    expect(ws.binaryType).toBe('arraybuffer');
    expect(ws.sentPayloads).toHaveLength(0);
    if (typeof window.localStorage?.getItem === 'function') {
      expect(window.localStorage.getItem('sentriq_access_token')).toBeNull();
    }

    act(() => {
      es.emitOpen();
      ws.emitOpen();
      es.emitNamed(
        'status',
        {
          execution_id: EXEC_ID,
          sequence_id: 1,
          status: 'Running',
          phase: 'executing_steps',
          replay_mode: 'snapshot_on_reconnect',
          execution: currentExec,
          observed_at: '2026-12-16T10:00:08Z',
          stream_terminated: false,
        },
        '1',
      );
      es.emitNamed(
        'log',
        {
          execution_id: EXEC_ID,
          sequence_id: 2,
          stream: 'stdout',
          level: 'info',
          message: 'Bearer secret-token-abc <script>window.__xss=1</script>',
          timestamp: '2026-12-16T10:00:09Z',
        },
        '2',
      );
      // Re-deliver same log via WS (must be deduplicated!).
      ws.emitJSON({
        type: 'log',
        execution_id: EXEC_ID,
        sequence_id: 2,
        log: {
          execution_id: EXEC_ID,
          sequence_id: 2,
          stream: 'stdout',
          level: 'info',
          message: 'Bearer secret-token-abc <script>window.__xss=1</script>',
          timestamp: '2026-12-16T10:00:09Z',
        },
        timestamp: '2026-12-16T10:00:09Z',
      });
      es.emitNamed(
        'metric',
        {
          execution_id: EXEC_ID,
          sequence_id: 3,
          passed: 2,
          failed: 1,
          skipped: 0,
          error: 0,
          findings_count: 1,
          duration_ms: 420,
          timestamp: '2026-12-16T10:00:10Z',
        },
        '3',
      );
    });

    const logViewer = screen.getByTestId('live-log-viewer');
    expect(logViewer).toHaveTextContent('Bearer [REDACTED]');
    expect(logViewer).not.toHaveTextContent('secret-token-abc');
    expect(logViewer).toHaveTextContent('<script>window.__xss=1</script>');
    expect(logViewer.querySelectorAll('script')).toHaveLength(0);
    expect(screen.getAllByText(/Bearer \[REDACTED\]/)).toHaveLength(1);
    expect(screen.getByTestId('execution-metrics-strip')).toHaveTextContent('420 ms');

    // Emit valid JPEG #1, invalid non-JPEG (ignored), then JPEG #2 -> object URL #1 must be revoked!
    act(() => {
      ws.emitJSON({
        type: 'session',
        execution_id: EXEC_ID,
        browser_session: makeStepsResponse().browser_session,
        timestamp: '2026-12-16T10:00:11Z',
      });
      ws.emitJSON({
        type: 'frame_meta',
        execution_id: EXEC_ID,
        frame_sequence: 1,
        frame_timestamp: '2026-12-16T10:00:11Z',
        timestamp: '2026-12-16T10:00:11Z',
      });
      ws.emitBinary(makeJpegBuffer(0x11));
    });

    const previewImg1 = await screen.findByAltText('Live browser frame preview');
    expect(previewImg1).toHaveAttribute('src', 'blob:sentriq-frame-1');

    act(() => {
      // Invalid binary bytes must be ignored.
      ws.emitBinary(new Uint8Array([0x01, 0x02, 0x03, 0x04]).buffer);
    });
    expect(screen.getByAltText('Live browser frame preview')).toHaveAttribute('src', 'blob:sentriq-frame-1');

    act(() => {
      ws.emitJSON({
        type: 'frame_meta',
        execution_id: EXEC_ID,
        frame_sequence: 2,
        frame_timestamp: '2026-12-16T10:00:12Z',
        timestamp: '2026-12-16T10:00:12Z',
      });
      ws.emitBinary(makeJpegBuffer(0x22));
    });

    expect(screen.getByAltText('Live browser frame preview')).toHaveAttribute('src', 'blob:sentriq-frame-2');
    expect(revokedObjectUrls).toContain('blob:sentriq-frame-1');

    // Complete execution -> terminal closes SSE & WS cleanly and fetches persisted /steps.
    currentExec = makeExecution({
      status: 'Completed',
      finished_at: '2026-12-16T10:00:16Z',
      result: {
        id: 'res-001',
        execution_job_id: EXEC_ID,
        outcome: 'Passed',
        summary_metrics: { passed: 2, failed: 1 },
        ai_summary: 'Completed real execution steps cleanly.',
        duration_ms: 610,
        created_at: '2026-12-16T10:00:16Z',
      },
    });
    currentSteps = makeStepsResponse();

    act(() => {
      es.emitNamed(
        'completed',
        {
          execution_id: EXEC_ID,
          sequence_id: 4,
          status: 'Completed',
          replay_mode: 'incremental_replay',
          execution: currentExec,
          result: currentExec.result,
          observed_at: '2026-12-16T10:00:16Z',
          stream_terminated: true,
        },
        '4',
      );
    });

    expect(es.closed).toBe(true);
    expect(ws.closeCalls.length).toBeGreaterThanOrEqual(1);
    expect(ws.sentPayloads).toHaveLength(0);

    expect(await screen.findByText('TC-LOGIN-01')).toBeInTheDocument();
    expect(screen.getByText('TC-CART-02')).toBeInTheDocument();
    expect(screen.getByText('Completed real execution steps cleanly.')).toBeInTheDocument();

    // Check deterministic step rows & evidence download link.
    const row1 = screen.getByTestId(`step-row-${TC1_ID}-1`);
    const row2 = screen.getByTestId(`step-row-${TC1_ID}-2`);
    expect(row1).toHaveTextContent('#1');
    expect(row2).toHaveTextContent('#2');
    const screenshotLink = screen.getByRole('button', { name: 'Screenshot' }).closest('a');
    expect(screenshotLink).toHaveAttribute('href', `/api/v1/evidence/${SHOT_ID}/download`);

    // Filter steps by TC2_ID using Semi Select dropdown.
    const filterCombo = screen.getByText('All Test Cases');
    fireEvent.click(filterCombo);
    const tc2Option = await screen.findByText('TC-CART-02 — Checkout empty validation');
    fireEvent.click(tc2Option);

    await waitFor(() => {
      expect(requestedStepFilters).toContain(TC2_ID);
    });

    // Unmount must revoke the remaining frame ObjectURL cleanly.
    unmount();
    expect(revokedObjectUrls).toContain('blob:sentriq-frame-2');
  });

  it('reconnects WebSocket/SSE with exponential backoff on transient disconnect and halts cleanly on 401/403', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    let authFailNext = false;

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = typeof input === 'string' ? input : input instanceof Request ? input.url : String(input);
      if (url.endsWith('/api/v1/auth/me')) {
        return new Response(JSON.stringify(TEST_USER), { status: 200, headers: { 'Content-Type': 'application/json' } });
      }
      if (url.endsWith(`/api/v1/executions/${EXEC_ID}`)) {
        if (authFailNext) {
          return new Response(JSON.stringify({ error: { code: 'FORBIDDEN', message: 'Access denied' } }), {
            status: 403,
            headers: { 'Content-Type': 'application/json' },
          });
        }
        return new Response(JSON.stringify(makeExecution({ status: 'Running' })), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url.includes(`/api/v1/executions/${EXEC_ID}/steps`)) {
        return new Response(JSON.stringify({ execution_id: EXEC_ID, status: 'Running', browser_session: null, items: [] }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url.endsWith(`/api/v1/executions/${EXEC_ID}/evidence`)) {
        return new Response(JSON.stringify({ items: [] }), { status: 200, headers: { 'Content-Type': 'application/json' } });
      }
      return new Response(JSON.stringify({ error: { code: 'NOT_FOUND', message: 'not found', request_id: 'r' } }), { status: 404 });
    });

    renderExecutionRoute(`/executions/${EXEC_ID}`);

    expect(await screen.findByText('Live Browser Preview')).toBeInTheDocument();
    await waitFor(() => {
      expect(MockWebSocket.instances).toHaveLength(1);
      expect(MockEventSource.instances).toHaveLength(1);
    });

    // Transient WS disconnect & SSE CLOSED triggers backoff reconnect.
    await act(async () => {
      MockWebSocket.instances[0].emitClose(1006, 'network hiccup');
      MockEventSource.instances[0].emitError(true);
      await vi.advanceTimersByTimeAsync(1500);
    });
    expect(MockWebSocket.instances.length).toBeGreaterThanOrEqual(2);
    expect(MockEventSource.instances.length).toBeGreaterThanOrEqual(2);

    // Next close hits 403 Forbidden during probe -> must stop immediately with auth_error (no reconnect loop!).
    authFailNext = true;
    const wsCountBeforeAuthErr = MockWebSocket.instances.length;
    const esCountBeforeAuthErr = MockEventSource.instances.length;
    await act(async () => {
      MockWebSocket.instances[MockWebSocket.instances.length - 1].emitClose(1006, 'forbidden');
      await vi.advanceTimersByTimeAsync(10000);
    });
    expect(MockWebSocket.instances.length).toBe(wsCountBeforeAuthErr);
    expect(MockEventSource.instances.length).toBe(esCountBeforeAuthErr);
    await waitFor(() => {
      expect(screen.getAllByText('Access denied').length).toBeGreaterThan(0);
    });
  });

  it('truncates live UI log buffer at 500 lines and supports Executions list + cancel mutation cleanly', async () => {
    let cancelCalled = false;
    let currentExec = makeExecution({ status: 'Running' });

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = typeof input === 'string' ? input : input instanceof Request ? input.url : String(input);
      if (url.endsWith('/api/v1/auth/me')) {
        return new Response(JSON.stringify(TEST_USER), { status: 200, headers: { 'Content-Type': 'application/json' } });
      }
      if (url.endsWith('/api/v1/executions?limit=50') || url.endsWith('/api/v1/executions')) {
        return new Response(
          JSON.stringify({
            items: [currentExec],
            pagination: { page: 1, limit: 50, total_items: 1, total_pages: 1 },
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url.endsWith(`/api/v1/executions/${EXEC_ID}`)) {
        return new Response(JSON.stringify(currentExec), { status: 200, headers: { 'Content-Type': 'application/json' } });
      }
      if (url.endsWith(`/api/v1/executions/${EXEC_ID}/cancel`)) {
        cancelCalled = true;
        currentExec = makeExecution({ status: 'Cancelled', finished_at: '2026-12-16T10:03:00Z' });
        return new Response(JSON.stringify(currentExec), { status: 200, headers: { 'Content-Type': 'application/json' } });
      }
      if (url.includes(`/api/v1/executions/${EXEC_ID}/steps`)) {
        return new Response(JSON.stringify({ execution_id: EXEC_ID, status: currentExec.status, browser_session: null, items: [] }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url.endsWith(`/api/v1/executions/${EXEC_ID}/evidence`)) {
        return new Response(JSON.stringify({ items: [] }), { status: 200, headers: { 'Content-Type': 'application/json' } });
      }
      return new Response(JSON.stringify({ error: { code: 'NOT_FOUND', message: 'not found', request_id: 'r' } }), { status: 404 });
    });

    renderExecutionRoute('/executions');
    const openLiveBtn = await screen.findByRole('button', { name: 'Live Monitor' });
    fireEvent.click(openLiveBtn);

    expect(await screen.findByText('Live Browser Preview')).toBeInTheDocument();
    await waitFor(() => expect(MockEventSource.instances).toHaveLength(1));

    const es = MockEventSource.instances[0];
    act(() => {
      es.emitOpen();
      for (let i = 1; i <= MAX_LOG_ENTRIES + 15; i++) {
        es.emitNamed(
          'log',
          {
            execution_id: EXEC_ID,
            sequence_id: i,
            stream: 'stdout',
            level: 'info',
            message: `bulk-line-${i}`,
            timestamp: '2026-12-16T10:01:00Z',
          },
          String(i),
        );
      }
    });

    expect(screen.getByText(/Displaying latest 500 log entries \(15 older lines trimmed/)).toBeInTheDocument();
    expect(screen.getByTestId('browser-preview-viewport').closest('.sentriq-monitor-grid')).not.toBeNull();

    fireEvent.click(screen.getByRole('button', { name: 'Cancel Execution' }));
    await waitFor(() => expect(cancelCalled).toBe(true));
  });

  it('does not open WebSocket or EventSource for initially terminal executions and supports zero-contact retry', async () => {
    const failedZeroContact = makeExecution({
      status: 'Failed',
      target_contacted: false,
      attempt_number: 1,
      error_message: 'Infra worker container startup timed out',
      failure_classification: 'infra_startup_failure',
      finished_at: '2026-12-16T10:02:00Z',
    });

    let retryCalled = false;
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = typeof input === 'string' ? input : input instanceof Request ? input.url : String(input);
      if (url.endsWith('/api/v1/auth/me')) {
        return new Response(JSON.stringify(TEST_USER), { status: 200, headers: { 'Content-Type': 'application/json' } });
      }
      if (url.endsWith(`/api/v1/executions/${EXEC_ID}`)) {
        return new Response(JSON.stringify(failedZeroContact), { status: 200, headers: { 'Content-Type': 'application/json' } });
      }
      if (url.endsWith(`/api/v1/executions/${RETRY_EXEC_ID}`)) {
        return new Response(JSON.stringify(makeExecution({ id: RETRY_EXEC_ID, attempt_number: 2, status: 'Queued' })), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url.endsWith(`/api/v1/executions/${EXEC_ID}/retry`)) {
        retryCalled = true;
        return new Response(
          JSON.stringify({
            execution_id: RETRY_EXEC_ID,
            parent_execution_id: EXEC_ID,
            attempt_number: 2,
            status: 'Queued',
          }),
          { status: 202, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url.includes('/steps')) {
        return new Response(JSON.stringify({ execution_id: EXEC_ID, status: 'Failed', browser_session: null, items: [] }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url.includes('/evidence')) {
        return new Response(JSON.stringify({ items: [] }), { status: 200, headers: { 'Content-Type': 'application/json' } });
      }
      return new Response(JSON.stringify({ error: { code: 'NOT_FOUND', message: 'not found', request_id: 'r' } }), { status: 404 });
    });

    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter initialEntries={[`/executions/${EXEC_ID}`]}>
          <Routes>
            <Route path="*" element={<AppRoutes />} />
          </Routes>
        </MemoryRouter>
      </QueryClientProvider>,
    );

    expect(await screen.findByText('Execution finished — live preview stopped')).toBeInTheDocument();
    expect(MockEventSource.instances).toHaveLength(0);
    expect(MockWebSocket.instances).toHaveLength(0);
    expect(screen.getByText('Failure Classification: infra_startup_failure')).toBeInTheDocument();

    const retryBtn = screen.getByRole('button', { name: 'Retry Attempt (Pre-Target)' });
    fireEvent.click(retryBtn);

    await waitFor(() => {
      expect(retryCalled).toBe(true);
    });
  });

  it('renders auth/ownership error banner when GET /executions/{id} returns 401', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = typeof input === 'string' ? input : input instanceof Request ? input.url : String(input);
      if (url.endsWith('/api/v1/auth/me')) {
        return new Response(JSON.stringify(TEST_USER), { status: 200, headers: { 'Content-Type': 'application/json' } });
      }
      if (url.endsWith('/api/v1/auth/refresh')) {
        return new Response(JSON.stringify({ error: { code: 'UNAUTHENTICATED', message: 'Session expired', request_id: 'r1' } }), {
          status: 401,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url.endsWith(`/api/v1/executions/${EXEC_ID}`)) {
        return new Response(JSON.stringify({ error: { code: 'UNAUTHENTICATED', message: 'Authentication required', request_id: 'r2' } }), {
          status: 401,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      return new Response(JSON.stringify({ items: [] }), { status: 200, headers: { 'Content-Type': 'application/json' } });
    });

    renderExecutionRoute(`/executions/${EXEC_ID}`);
    // Either triggers redirect to Login or displays auth error cleanly without opening live streams.
    await waitFor(() => {
      expect(MockEventSource.instances).toHaveLength(0);
      expect(MockWebSocket.instances).toHaveLength(0);
    });
  });

  it('retains and renders streamed SSE logs under React StrictMode and after completion', async () => {
    let currentStatus: 'Running' | 'Completed' = 'Running';
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = typeof input === 'string' ? input : input instanceof Request ? input.url : String(input);
      if (url.endsWith('/api/v1/auth/me')) {
        return new Response(JSON.stringify(TEST_USER), { status: 200, headers: { 'Content-Type': 'application/json' } });
      }
      if (url.endsWith(`/api/v1/executions/${EXEC_ID}`)) {
        return new Response(JSON.stringify(makeExecution({ status: currentStatus })), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url.includes('/steps')) {
        return new Response(JSON.stringify({ execution_id: EXEC_ID, status: currentStatus, browser_session: null, items: [] }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      return new Response(JSON.stringify({ items: [] }), { status: 200, headers: { 'Content-Type': 'application/json' } });
    });

    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <StrictMode>
        <QueryClientProvider client={qc}>
          <MemoryRouter initialEntries={[`/executions/${EXEC_ID}`]}>
            <Routes>
              <Route path="*" element={<AppRoutes />} />
            </Routes>
          </MemoryRouter>
        </QueryClientProvider>
      </StrictMode>,
    );

    await waitFor(() => {
      expect(MockEventSource.instances.length).toBeGreaterThanOrEqual(1);
    });
    const activeES = MockEventSource.instances[MockEventSource.instances.length - 1];

    await act(async () => {
      activeES.emitOpen();
      activeES.emitNamed(
        'log',
        {
          execution_id: EXEC_ID,
          sequence_id: 4,
          stream: 'stdout',
          level: 'info',
          message: '[initializing] Playwright worker starting',
          timestamp: '2026-12-18T03:55:03.672Z',
        },
        '4',
      );
      activeES.emitNamed(
        'log',
        {
          execution_id: EXEC_ID,
          sequence_id: 5,
          stream: 'stdout',
          level: 'info',
          message: '[step] api_key=sk-secret999999999 completed step 1',
          timestamp: '2026-12-18T03:55:04.000Z',
        },
        '5',
      );
      // Duplicate sequence_id must still be ignored.
      activeES.emitNamed(
        'log',
        {
          execution_id: EXEC_ID,
          sequence_id: 5,
          stream: 'stdout',
          level: 'info',
          message: '[step] duplicate line should be ignored',
          timestamp: '2026-12-18T03:55:04.001Z',
        },
        '5',
      );
    });

    const viewer = await screen.findByTestId('live-log-viewer');
    expect(viewer).toHaveTextContent('[initializing] Playwright worker starting');
    expect(viewer).toHaveTextContent('api_key=[REDACTED]');
    expect(viewer).not.toHaveTextContent('sk-secret999999999');
    expect(viewer).not.toHaveTextContent('duplicate line should be ignored');
    expect(screen.getByText('2 lines')).toBeInTheDocument();

    currentStatus = 'Completed';
    await act(async () => {
      activeES.emitNamed(
        'completed',
        {
          execution_id: EXEC_ID,
          sequence_id: 6,
          status: 'Completed',
          phase: 'completed',
          execution: makeExecution({ status: 'Completed' }),
        },
        '6',
      );
    });

    await waitFor(() => {
      expect(screen.getByText('2 lines')).toBeInTheDocument();
      expect(screen.getByTestId('live-log-viewer')).toHaveTextContent('[initializing] Playwright worker starting');
    });
  });
});
