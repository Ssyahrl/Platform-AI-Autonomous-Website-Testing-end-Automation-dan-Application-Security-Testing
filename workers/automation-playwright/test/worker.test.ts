import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import Ajv2020 from 'ajv/dist/2020';
import addFormats from 'ajv-formats';
import {
  HeartbeatWriter,
  LiveFrameWriter,
  readBoundedFileNoSymlink,
  writeFileAtomicNoSymlink,
} from '../src/ipc';
import { SecretRedactor } from '../src/redactor';
import {
  SpecValidationError,
  UnsupportedExecutionModeError,
  buildProxyCredentials,
  validateJobSpec,
  validateRestrictedNoProxy,
} from '../src/spec';
import type { WorkerResultPayload } from '../src/types';

function loadSchemaValidator() {
  const schemaPath = path.resolve(__dirname, '../../../../packages/contracts/schemas/worker-result.v1.schema.json');
  const raw = JSON.parse(fs.readFileSync(schemaPath, 'utf8'));
  const ajv = new Ajv2020({ strict: false, allErrors: true });
  addFormats(ajv);
  return ajv.compile(raw);
}

function makeBaseSpec(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    schema_version: '1.0',
    execution_id: '11111111-1111-4111-8111-111111111111',
    plan_hash: 'a'.repeat(64),
    worker_type: 'playwright',
    attempt_number: 1,
    worker_id: 'pw-worker-1',
    module: 'exploration',
    heartbeat_interval_seconds: 10,
    runtime: {
      proxy_url: 'http://sentriq-egress-proxy:3128',
      proxy_token_file: '/work/secrets/proxy.token',
      heartbeat_path: '/work/out/heartbeat.json',
      result_path: '/work/out/result.json',
      output_dir: '/work/out',
    },
    target: {
      url: 'http://dummy-shop.lab:3000/',
      is_private_lab: true,
      private_lab_endpoints: [{ host: 'dummy-shop.lab', ip: '172.29.0.62', port: 3000 }],
      auth_secret_file: '/work/secrets/auth.json',
    },
    scope: {
      allowed_hosts: ['dummy-shop.lab:3000'],
      include_paths: ['/*'],
      exclude_paths: [],
      allowed_methods: ['GET', 'POST'],
      allow_active_scan: false,
    },
    timeout_seconds: 600,
    parameters: {
      scan_mode: 'exploration',
      timeout_seconds: 600,
    },
    ...overrides,
  };
}

test('validateJobSpec accepts valid exploration and functional automation specs', () => {
  const { spec: expSpec, mode: expMode } = validateJobSpec(makeBaseSpec());
  assert.equal(expMode.module, 'exploration');
  assert.equal(expMode.scanMode, 'exploration');
  assert.equal(expSpec.execution_id, '11111111-1111-4111-8111-111111111111');

  const { mode: autoMode } = validateJobSpec(
    makeBaseSpec({
      module: 'automation',
      parameters: { scan_mode: 'functional', timeout_seconds: 600 },
      scenarios: [
        {
          test_case_id: '22222222-2222-4222-8222-222222222222',
          code: 'TC-001',
          title: 'Login test',
          category: 'Positive',
          steps: [{ step_index: 1, action: 'goto', target: '/login', expected: 'Login rendered' }],
        },
      ],
    }),
  );
  assert.equal(autoMode.module, 'automation');
  assert.equal(autoMode.scanMode, 'functional');
});

test('validateJobSpec fails closed on unsupported worker, module, scan_mode, or bypass settings', () => {
  assert.throws(
    () => validateJobSpec(makeBaseSpec({ worker_type: 'zap' })),
    UnsupportedExecutionModeError,
  );
  assert.throws(
    () => validateJobSpec(makeBaseSpec({ module: 'security', parameters: { scan_mode: 'active' } })),
    UnsupportedExecutionModeError,
  );
  assert.throws(
    () => validateJobSpec(makeBaseSpec({ module: 'automation', parameters: { scan_mode: 'auto_registration' } })),
    UnsupportedExecutionModeError,
  );
  assert.throws(
    () => validateJobSpec(makeBaseSpec({ module: 'automation', parameters: { scan_mode: 'functional' }, scenarios: [] })),
    SpecValidationError,
  );
  assert.throws(
    () =>
      validateJobSpec(
        makeBaseSpec({
          target: {
            url: 'http://user:pass@dummy-shop.lab:3000/',
            is_private_lab: true,
            private_lab_endpoints: [],
          },
        }),
      ),
    SpecValidationError,
  );
  assert.throws(
    () =>
      validateJobSpec(
        makeBaseSpec({
          runtime: {
            proxy_token_file: '/etc/passwd',
          },
        }),
      ),
    SpecValidationError,
  );
  assert.throws(() => validateRestrictedNoProxy('localhost,dummy-shop.lab'), SpecValidationError);
  assert.throws(() => validateRestrictedNoProxy('*'), SpecValidationError);
  assert.equal(validateRestrictedNoProxy('localhost, 127.0.0.1'), 'localhost,127.0.0.1');
});

test('buildProxyCredentials extracts execution_id and rawToken cleanly and rejects bad tokens', () => {
  const { spec } = validateJobSpec(makeBaseSpec());
  const creds = buildProxyCredentials(
    spec,
    { NO_PROXY: 'localhost,127.0.0.1' },
    '11111111-1111-4111-8111-111111111111:secret_proxy_lease_token_123456\n',
  );
  assert.equal(creds.server, 'http://sentriq-egress-proxy:3128');
  assert.equal(creds.username, '11111111-1111-4111-8111-111111111111');
  assert.equal(creds.password, 'secret_proxy_lease_token_123456');
  assert.equal(creds.bypass, 'localhost,127.0.0.1');

  assert.throws(
    () =>
      buildProxyCredentials(
        spec,
        {},
        '99999999-9999-4999-8999-999999999999:secret_proxy_lease_token_123456',
      ),
    SpecValidationError,
  );
});

test('SecretRedactor scrubs loaded credential literals and patterns', () => {
  const redactor = new SecretRedactor([
    'super_secret_password_987',
    { target_accounts: { primary: { token: 'tok_live_abcdef12345' } } },
  ]);
  const msg = 'Login failed for super_secret_password_987 using Bearer tok_live_abcdef12345 and https://qa:hunter2@dummy-shop.lab/login';
  const out = redactor.redact(msg);
  assert.equal(out.includes('super_secret_password_987'), false);
  assert.equal(out.includes('tok_live_abcdef12345'), false);
  assert.equal(out.includes('hunter2'), false);
});

test('IPC writers enforce atomic write, no symlinks, JPEG bounds, and heartbeat format', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'pw-ipc-test-'));
  try {
    const redactor = new SecretRedactor(['leak_me_12345']);
    const hbPath = path.join(tmp, 'heartbeat.json');
    const hb = new HeartbeatWriter(
      hbPath,
      '11111111-1111-4111-8111-111111111111',
      'pw-1',
      1,
      5000,
      redactor,
    );
    hb.emit('navigating_target', 'Contacting target with leak_me_12345');
    hb.stop();

    const parsedHB = JSON.parse(fs.readFileSync(hbPath, 'utf8'));
    assert.equal(parsedHB.execution_id, '11111111-1111-4111-8111-111111111111');
    assert.equal(parsedHB.worker_id, 'pw-1');
    assert.equal(parsedHB.phase, 'navigating_target');
    assert.equal(String(parsedHB.message).includes('leak_me_12345'), false);

    // Symlink rejection.
    const realFile = path.join(tmp, 'secret.txt');
    const symFile = path.join(tmp, 'link.txt');
    fs.writeFileSync(realFile, 'abc');
    fs.symlinkSync(realFile, symFile);
    assert.throws(() => readBoundedFileNoSymlink(symFile, 1024), /Symlink rejected/);
    assert.throws(() => writeFileAtomicNoSymlink(symFile, 'x'), /Refusing to overwrite symlink/);

    // Live frame JPEG validation & rate throttling.
    const frameWriter = new LiveFrameWriter(path.join(tmp, 'live', 'frame.jpg'));
    assert.equal(frameWriter.writeJpegFrame(Buffer.from('not-a-jpeg')), false);
    const fakeJpg = Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0xff, 0xd9]);
    assert.equal(frameWriter.writeJpegFrame(fakeJpg), true);
    // Immediate 2nd emit within 250ms is throttled cleanly.
    assert.equal(frameWriter.writeJpegFrame(fakeJpg), false);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('Worker exploration and automation payloads satisfy worker-result.v1.schema.json', () => {
  const validate = loadSchemaValidator();

  const explorePayload: WorkerResultPayload = {
    schema_version: '1.0',
    execution_id: '11111111-1111-4111-8111-111111111111',
    outcome: 'Passed',
    duration_ms: 350,
    metrics: { runtime_foundation: true, pages_visited: 1, forms_detected: 0 },
    items: [
      {
        status: 'COMPLETED',
        pages_visited: 1,
        forms_detected: 0,
        summary: 'Minimal navigation succeeded.',
        blocked_reason: null,
        observations: [
          {
            observation_type: 'route',
            observed_url: 'http://dummy-shop.lab:3000/',
            page_title: 'Dummy Shop',
            dom_selector_candidates: [],
            form_fields: [],
            observation_notes: 'B2 minimal runtime navigation',
            observed_at: '2026-12-17T11:30:00Z',
          },
        ],
      },
    ],
    artifacts: [],
    failure_classification: null,
    error_detail: null,
  };
  assert.equal(validate(explorePayload), true, JSON.stringify(validate.errors));

  const autoPayload: WorkerResultPayload = {
    schema_version: '1.0',
    execution_id: '11111111-1111-4111-8111-111111111111',
    outcome: 'Passed',
    duration_ms: 420,
    metrics: { runtime_foundation: true, scenarios_count: 1 },
    items: [
      {
        test_case_id: '22222222-2222-4222-8222-222222222222',
        scenario_code: 'TC-001',
        status: 'PASS',
        actual_result: 'Navigated via proxy',
        expected_result: 'Target reachable',
        assertion_summary: { runtime_baseline_navigation: true },
        browser_version: 'chromium-136.0',
        os_environment: 'linux-x64',
        duration_ms: 420,
        steps: [
          {
            step_index: 1,
            action: 'goto',
            target_locator: 'http://dummy-shop.lab:3000/',
            status: 'PASS',
            actual_output: 'HTTP 200',
            error_message: null,
            screenshot_relative_path: null,
            duration_ms: 420,
          },
        ],
      },
    ],
    artifacts: [],
    failure_classification: null,
    error_detail: null,
  };
  assert.equal(validate(autoPayload), true, JSON.stringify(validate.errors));
});
