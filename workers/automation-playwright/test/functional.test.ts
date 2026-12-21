import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import Ajv2020 from 'ajv/dist/2020';
import addFormats from 'ajv-formats';
import { HeartbeatWriter, LiveFrameWriter, LiveStepWriter } from '../src/ipc';
import { runFunctionalExecutor } from '../src/functional-executor';
import type { BrowserSession } from '../src/browser';
import { SecretRedactor } from '../src/redactor';
import {
  StepResolutionError,
  isMethodPermittedInScope,
  resolveAndValidateFunctionalURL,
  resolveStepInputValue,
} from '../src/step-resolver';
import type { AuthSecretBundle, JobSpecScenario, JobSpecScope, WorkerResultPayload } from '../src/types';

function loadSchema(name: string) {
  const schemaPath = path.resolve(__dirname, `../../../../packages/contracts/schemas/${name}`);
  const raw = JSON.parse(fs.readFileSync(schemaPath, 'utf8'));
  const ajv = new Ajv2020({ strict: false, allErrors: true });
  addFormats(ajv);
  return ajv.compile(raw);
}

const SCOPE: JobSpecScope = {
  allowed_hosts: ['dummy-shop.lab:3000'],
  include_paths: ['/*'],
  exclude_paths: ['/logout'],
  allowed_methods: ['GET', 'POST'],
  allow_active_scan: false,
};

test('resolveStepInputValue resolves Vault secrets, test_data, and scalar step.value safely', () => {
  const acctID = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
  const bundle: AuthSecretBundle = {
    target_auth: { type: 'bearer', token: 'tok_secret_value_1' },
    target_accounts: {
      [acctID]: {
        account_id: acctID,
        email: 'qa_demo@dummy.lab',
        username: 'qa_demo',
        password: 'SentriqDemo#2026',
        profile_data: { city: 'Jakarta' },
      },
    },
    value_refs: {
      'account.password': 'SentriqDemo#2026',
    },
  };
  const scenario: JobSpecScenario = {
    test_case_id: '11111111-1111-4111-8111-111111111111',
    code: 'TC-001',
    title: 'Login + Feedback',
    classification: 'Positive',
    test_data: { invalid_email: 'not-an-email', rating: 5, nested: { city: 'Bandung' } },
    category: 'ui',
    steps: [{ step_index: 1, action: 'goto', target: '/login', expected: 'Login rendered' }],
  };
  const params = { target_account_id: acctID };

  assert.deepEqual(
    resolveStepInputValue({ action: 'fill', target: '#pw', value_ref: 'account.password', expected: 'ok' }, scenario, bundle, params),
    { value: 'SentriqDemo#2026', isSecret: true, sourceLabel: 'secret:account.password' },
  );
  assert.deepEqual(
    resolveStepInputValue({ action: 'fill', target: '#user', value_ref: 'account.username', expected: 'ok' }, scenario, bundle, params),
    { value: 'qa_demo', isSecret: true, sourceLabel: 'secret:account.username' },
  );
  assert.deepEqual(
    resolveStepInputValue({ action: 'fill', target: '#city', value_ref: 'account.profile.city', expected: 'ok' }, scenario, bundle, params),
    { value: 'Jakarta', isSecret: true, sourceLabel: 'secret:account.profile.city' },
  );
  assert.deepEqual(
    resolveStepInputValue({ action: 'fill', target: '#tok', value_ref: 'target.auth.token', expected: 'ok' }, scenario, bundle, params),
    { value: 'tok_secret_value_1', isSecret: true, sourceLabel: 'secret:target.auth.token' },
  );
  assert.deepEqual(
    resolveStepInputValue({ action: 'fill', target: '#email', value_ref: 'test_data.invalid_email', expected: 'ok' }, scenario, bundle, params),
    { value: 'not-an-email', isSecret: false, sourceLabel: 'test_data.invalid_email' },
  );
  assert.deepEqual(
    resolveStepInputValue({ action: 'fill', target: '#rating', value_ref: 'test_data.rating', expected: 'ok' }, scenario, bundle, params),
    { value: '5', isSecret: false, sourceLabel: 'test_data.rating' },
  );
  assert.deepEqual(
    resolveStepInputValue({ action: 'fill', target: '#qty', value: 11, expected: 'ok' }, scenario, bundle, params),
    { value: '11', isSecret: false, sourceLabel: 'literal' },
  );

  assert.throws(
    () =>
      resolveStepInputValue(
        { action: 'fill', target: '#x', value_ref: 'test_data.missing', expected: 'ok' },
        scenario,
        bundle,
        params,
      ),
    StepResolutionError,
  );
  assert.throws(
    () =>
      resolveStepInputValue(
        { action: 'fill', target: '#x', value_ref: 'env.SECRET', expected: 'ok' },
        scenario,
        bundle,
        params,
      ),
    StepResolutionError,
  );
});

test('resolveAndValidateFunctionalURL enforces scope, cross-origin, exclude_paths, and allowed methods', () => {
  const origin = 'http://dummy-shop.lab:3000';
  const base = 'http://dummy-shop.lab:3000/';

  assert.deepEqual(resolveAndValidateFunctionalURL('/login', base, origin, SCOPE), {
    allowed: true,
    url: 'http://dummy-shop.lab:3000/login',
  });
  assert.equal(resolveAndValidateFunctionalURL('/logout', base, origin, SCOPE).allowed, false);
  assert.equal(resolveAndValidateFunctionalURL('/__test/reset', base, origin, SCOPE).allowed, false);
  assert.equal(resolveAndValidateFunctionalURL('http://evil.example.com/login', base, origin, SCOPE).allowed, false);
  assert.equal(resolveAndValidateFunctionalURL('http://qa:pw@dummy-shop.lab:3000/', base, origin, SCOPE).allowed, false);

  assert.equal(isMethodPermittedInScope(SCOPE, 'GET'), true);
  assert.equal(isMethodPermittedInScope(SCOPE, 'POST'), true);
  assert.equal(isMethodPermittedInScope(SCOPE, 'DELETE'), false);
});

test('LiveStepWriter emits valid monotonically sequenced and redacted step telemetry JSON', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'pw-step-ipc-'));
  try {
    const redactor = new SecretRedactor(['SentriqDemo#2026']);
    const stepPath = path.join(tmp, 'live', 'step.json');
    const writer = new LiveStepWriter(
      stepPath,
      '11111111-1111-4111-8111-111111111111',
      'pw-worker-1',
      1,
      redactor,
    );

    writer.emitStep({
      testCaseID: '22222222-2222-4222-8222-222222222222',
      stepIndex: 1,
      action: 'fill',
      targetLocator: '#login-password',
      status: 'PASS',
      actualOutput: 'Filled #login-password with SentriqDemo#2026',
      errorMessage: null,
      durationMs: 25,
    });
    const parsed1 = JSON.parse(fs.readFileSync(stepPath, 'utf8'));
    assert.equal(parsed1.sequence, 1);
    assert.equal(parsed1.attempt_number, 1);
    assert.equal(parsed1.status, 'PASS');
    assert.equal(String(parsed1.actual_output).includes('SentriqDemo#2026'), false);

    writer.emitStep({
      testCaseID: '22222222-2222-4222-8222-222222222222',
      stepIndex: 2,
      action: 'click',
      targetLocator: '[data-testid="login-submit"]',
      status: 'FAIL',
      actualOutput: 'Expected dashboard',
      errorMessage: 'Assertion failed with SentriqDemo#2026',
      durationMs: 110,
    });
    const parsed2 = JSON.parse(fs.readFileSync(stepPath, 'utf8'));
    assert.equal(parsed2.sequence, 2);
    assert.equal(parsed2.status, 'FAIL');
    assert.equal(String(parsed2.error_message).includes('SentriqDemo#2026'), false);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('JobSpec and WorkerResult schemas validate positive/negative/boundary functional payloads', () => {
  const validateJobSpec = loadSchema('job-spec.v1.schema.json');
  const validateWorkerResult = loadSchema('worker-result.v1.schema.json');

  const sampleJobSpec = {
    schema_version: '1.0',
    execution_id: '11111111-1111-4111-8111-111111111111',
    plan_hash: 'a'.repeat(64),
    worker_type: 'playwright',
    module: 'automation',
    target: {
      url: 'http://dummy-shop.lab:3000/',
      is_private_lab: true,
      private_lab_endpoints: [{ host: 'dummy-shop.lab', ip: '172.29.0.67', port: 3000 }],
      auth_secret_file: '/work/secrets/auth.json',
    },
    scope: {
      allowed_hosts: ['dummy-shop.lab:3000'],
      include_paths: ['/*'],
      exclude_paths: ['/logout'],
      allowed_methods: ['GET', 'POST'],
    },
    timeout_seconds: 120,
    parameters: { scan_mode: 'functional', target_account_id: '99999999-9999-4999-8999-999999999999' },
    scenarios: [
      {
        test_case_id: '22222222-2222-4222-8222-222222222222',
        code: 'TC-POS-001',
        title: 'Valid Login + Checkout',
        classification: 'Positive',
        test_data: { product_id: 'prod-scanner', quantity: '2' },
        assertions: [{ type: 'url_contains', value: '/dashboard' }],
        category: 'ui',
        steps: [
          { step_index: 1, action: 'goto', target: '/login', expected: 'Login rendered' },
          { step_index: 2, action: 'fill', target: '#login-password', value_ref: 'account.password', expected: 'Password filled' },
          { step_index: 3, action: 'select', target: '#co-product', value_ref: 'test_data.product_id', expected: 'Selected product' },
          { step_index: 4, action: 'check', target: '#agree', expected: 'Checked terms' },
          { step_index: 5, action: 'uncheck', target: '#agree', expected: 'Unchecked terms' },
          { step_index: 6, action: 'click', target: '[data-testid="login-submit"]', expected: 'Submitted login' },
        ],
      },
    ],
  };
  assert.equal(validateJobSpec(sampleJobSpec), true, JSON.stringify(validateJobSpec.errors));

  const sampleResult: WorkerResultPayload = {
    schema_version: '1.0',
    execution_id: '11111111-1111-4111-8111-111111111111',
    outcome: 'Failed',
    duration_ms: 1450,
    metrics: { scenarios_total: 2, scenarios_executed: 2, passed: 1, failed: 1, skipped: 0, error: 0 },
    items: [
      {
        test_case_id: '22222222-2222-4222-8222-222222222222',
        scenario_code: 'TC-POS-001',
        status: 'PASS',
        actual_result: 'Executed 2 step(s); verified 1/1 assertion(s).',
        expected_result: 'Redirected to /dashboard',
        assertion_summary: { classification: 'Positive', total: 1, passed: 1, failed: 0 },
        browser_version: 'chromium-136.0',
        os_environment: 'linux-x64',
        duration_ms: 900,
        steps: [
          {
            step_index: 1,
            action: 'goto',
            target_locator: '/login',
            status: 'PASS',
            actual_output: 'HTTP 200',
            error_message: null,
            screenshot_relative_path: 'screenshots/TC-POS-001-step-01.png',
            duration_ms: 400,
          },
        ],
      },
      {
        test_case_id: '33333333-3333-4333-8333-333333333333',
        scenario_code: 'TC-NEG-001',
        status: 'FAIL',
        actual_result: 'Expected dashboard URL, stayed on /login',
        expected_result: 'Dashboard rendered',
        assertion_summary: { classification: 'Negative', total: 1, passed: 0, failed: 1 },
        browser_version: 'chromium-136.0',
        os_environment: 'linux-x64',
        duration_ms: 550,
        steps: [
          {
            step_index: 1,
            action: 'assert_url',
            target_locator: '/dashboard',
            status: 'FAIL',
            actual_output: 'URL is /login',
            error_message: 'Expected URL containing /dashboard',
            screenshot_relative_path: 'screenshots/TC-NEG-001-step-01.png',
            duration_ms: 50,
          },
        ],
      },
    ],
    artifacts: [
      { evidence_type: 'screenshot', relative_path: 'screenshots/TC-POS-001-step-01.png', mime_type: 'image/png' },
      { evidence_type: 'screenshot', relative_path: 'screenshots/TC-NEG-001-step-01.png', mime_type: 'image/png' },
    ],
    failure_classification: 'assertion_failure',
    error_detail: null,
  };
  assert.equal(validateWorkerResult(sampleResult), true, JSON.stringify(validateWorkerResult.errors));
});

test('runFunctionalExecutor records playwright_trace ZIP, keeps screenshot counts accurate, and redacts stdout progress logs', async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'sq-pw-trace-'));
  const origWrite = process.stdout.write.bind(process.stdout);
  let capturedStdout = '';
  (process.stdout as unknown as { write: (chunk: string | Uint8Array) => boolean }).write = (chunk) => {
    capturedStdout += typeof chunk === 'string' ? chunk : Buffer.from(chunk).toString('utf8');
    return true;
  };

  try {
    let tracingStarted = false;
    let tracingStoppedPath = '';
    const redactor = new SecretRedactor(['SentriqDemo#2026']);
    const heartbeat = new HeartbeatWriter(
      path.join(tmp, 'heartbeat.json'),
      '11111111-1111-4111-8111-111111111111',
      'pw-test-1',
      1,
      5000,
      redactor,
    );
    const frameWriter = new LiveFrameWriter(path.join(tmp, 'live', 'frame.jpg'));
    const stepWriter = new LiveStepWriter(
      path.join(tmp, 'live', 'step.json'),
      '11111111-1111-4111-8111-111111111111',
      'pw-test-1',
      1,
      redactor,
    );

    const mockPage = {
      url: () => 'http://dummy-shop.lab:3000/login',
      on: () => {},
      mainFrame: () => ({}),
      goto: async () => ({ status: () => 200, headers: () => ({}) }),
      title: async () => 'Dummy Login',
      screenshot: async () => Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
      evaluate: async () => {},
      waitForLoadState: async () => {},
    };
    const mockContext = {
      tracing: {
        start: async () => {
          tracingStarted = true;
        },
        stop: async (opts?: { path?: string }) => {
          if (opts?.path) {
            tracingStoppedPath = opts.path;
            fs.mkdirSync(path.dirname(opts.path), { recursive: true });
            fs.writeFileSync(opts.path, Buffer.from('PK\x03\x04mocktracezip'));
          }
        },
      },
      newPage: async () => mockPage,
      route: async () => {},
      close: async () => {},
    };
    const mockSession = {
      browser: {
        newContext: async () => mockContext,
      },
      context: mockContext,
      page: mockPage,
      browserVersion: 'chromium-test',
      close: async () => {},
    } as unknown as BrowserSession;

    const { payload } = await runFunctionalExecutor({
      session: mockSession,
      spec: {
        schema_version: '1.0',
        execution_id: '11111111-1111-4111-8111-111111111111',
        plan_hash: 'a'.repeat(64),
        worker_type: 'playwright',
        module: 'automation',
        target: {
          url: 'http://dummy-shop.lab:3000/',
          is_private_lab: false,
          private_lab_endpoints: [],
        },
        scope: SCOPE,
        timeout_seconds: 60,
        parameters: { scan_mode: 'functional' },
        scenarios: [
          {
            test_case_id: '22222222-2222-4222-8222-222222222222',
            code: 'TC-TRACE-01',
            title: 'Verify trace capture with SentriqDemo#2026',
            classification: 'Positive',
            category: 'ui',
            steps: [{ step_index: 1, action: 'goto', target: '/login', expected: 'Login rendered' }],
          },
        ],
      },
      authBundle: {},
      outDir: tmp,
      heartbeat,
      frameWriter,
      stepWriter,
      redactor,
      isAborted: () => false,
    });

    assert.equal(tracingStarted, true);
    assert.equal(tracingStoppedPath.endsWith(path.join('traces', 'trace.zip')), true);
    assert.equal(payload.outcome, 'Passed');
    assert.equal(payload.metrics.screenshots_captured, 1);

    const traceArt = payload.artifacts.find((a) => a.evidence_type === 'playwright_trace');
    assert.ok(traceArt, 'expected playwright_trace artifact in payload.artifacts');
    assert.equal(traceArt.relative_path, 'traces/trace.zip');
    assert.equal(traceArt.mime_type, 'application/zip');

    assert.equal(capturedStdout.includes('[executing_case]'), true);
    assert.equal(capturedStdout.includes('[step]'), true);
    assert.equal(capturedStdout.includes('[case]'), true);
    assert.equal(capturedStdout.includes('[trace]'), true);
    assert.equal(capturedStdout.includes('SentriqDemo#2026'), false);
  } finally {
    (process.stdout as unknown as { write: typeof process.stdout.write }).write = origWrite;
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
