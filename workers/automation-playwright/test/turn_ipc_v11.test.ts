import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import Ajv2020 from 'ajv/dist/2020';
import addFormats from 'ajv-formats';
import { TurnIPCClient, TurnIPCError, validateTurnCommand, MAX_IPC_OBS_BYTES } from '../src/ipc';
import { SecretRedactor } from '../src/redactor';
import { SpecValidationError, validateJobSpec } from '../src/spec';
import type { JobSpec } from '../src/types';

function loadAjvValidator(schemaFileName: string) {
  const schemaPath = path.resolve(__dirname, '../../../../packages/contracts/schemas', schemaFileName);
  const raw = JSON.parse(fs.readFileSync(schemaPath, 'utf8'));
  const ajv = new Ajv2020({ strict: false, allErrors: true });
  addFormats(ajv);
  return ajv.compile(raw);
}

function makeBaseV11Spec(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    schema_version: '1.1',
    execution_id: '11111111-1111-4111-8111-111111111111',
    plan_hash: 'a'.repeat(64),
    worker_type: 'playwright',
    attempt_number: 1,
    worker_id: 'pw-worker-1',
    module: 'automation',
    heartbeat_interval_seconds: 10,
    runtime: {
      proxy_url: 'http://sentriq-egress-proxy:3128',
      proxy_token_file: '/work/secrets/proxy.token',
      heartbeat_path: '/work/out/heartbeat.json',
      result_path: '/work/out/result.json',
      output_dir: '/work/out',
      control_dir: '/work/control',
      ipc_dir: '/work/out/ipc',
    },
    target: {
      url: 'http://dummy-shop.lab:3000/',
      is_private_lab: true,
      private_lab_endpoints: [{ host: 'dummy-shop.lab', ip: '172.29.0.10', port: 3000 }],
      auth_secret_file: '/work/secrets/auth.json',
    },
    scope: {
      allowed_hosts: ['dummy-shop.lab:3000'],
      include_paths: ['/*'],
      exclude_paths: ['/logout'],
      allowed_methods: ['GET', 'POST'],
      allow_active_scan: false,
    },
    autonomous_envelope: {
      mode: 'autonomous_hybrid',
      allowed_hosts: ['dummy-shop.lab:3000'],
      include_paths: ['/*'],
      exclude_paths: ['/logout'],
      allowed_methods: ['GET', 'POST'],
      mutation_policy: 'form_test_bounded',
      max_pages: 25,
      max_reasoning_steps: 20,
      max_replans: 3,
      repeat_state_limit: 2,
      authorized_account_ids: ['88888888-8888-4888-8888-888888888888'],
    },
    discovery_mode: 'comprehensive_dom_ax',
    timeout_seconds: 600,
    parameters: {
      scan_mode: 'functional',
      timeout_seconds: 600,
    },
    ...overrides,
  };
}

test('WC-01 schemas v1.0 and v1.1 validate examples and enforce strict immutability separation', () => {
  const validateJobV10 = loadAjvValidator('job-spec.v1.schema.json');
  const validateJobV11 = loadAjvValidator('job-spec.v1_1.schema.json');
  const validateResV10 = loadAjvValidator('worker-result.v1.schema.json');
  const validateResV11 = loadAjvValidator('worker-result.v1_1.schema.json');

  const v11Spec = makeBaseV11Spec();
  assert.equal(validateJobV11(v11Spec), true, JSON.stringify(validateJobV11.errors));
  // v1.0 schema MUST reject v1.1 payload
  assert.equal(validateJobV10(v11Spec), false);

  // Worker validator explicit dispatch: v1.0 rejects v1.1 fields, v1.1 allows autonomous 0-scenario & Edge Case!
  assert.throws(
    () =>
      validateJobSpec(
        makeBaseV11Spec({
          schema_version: '1.0',
          scenarios: [
            {
              code: 'TC-1',
              title: 'Edge',
              classification: 'Edge Case',
              category: 'validation',
              steps: [{ action: 'goto', target: '/', expected: 'ok' }],
            },
          ],
        }),
      ),
    SpecValidationError,
  );

  const { spec } = validateJobSpec(
    makeBaseV11Spec({
      scenarios: [
        {
          code: 'TC-EDGE',
          title: 'Edge case scenario',
          classification: 'Edge Case',
          category: 'validation',
          steps: [{ action: 'goto', target: '/', expected: 'ok' }],
        },
      ],
    }),
  );
  assert.equal(spec.schema_version, '1.1');
  assert.equal(spec.runtime?.control_dir, '/work/control');

  // Result v1.1 schema validates Blocked + inventory, while v1.0 schema strictly rejects Blocked.
  const res11Raw = JSON.parse(
    fs.readFileSync(path.resolve(__dirname, '../../../../packages/contracts/schemas/worker-result.v1_1.schema.json'), 'utf8'),
  );
  const exampleRes11 = res11Raw.examples[0];
  assert.equal(validateResV11(exampleRes11), true, JSON.stringify(validateResV11.errors));
  assert.equal(validateResV10(exampleRes11), false);
});

test('Worker TurnIPCClient enforces atomic writes, .tmp* ignore, monotonic cursor, quota, and no symlinks', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'sentriq-worker-ipc-'));
  try {
    const controlDir = path.join(root, 'control');
    const ipcDir = path.join(root, 'ipc');
    fs.mkdirSync(controlDir, { recursive: true, mode: 0o755 });
    fs.mkdirSync(ipcDir, { recursive: true, mode: 0o750 });

    const { spec } = validateJobSpec(makeBaseV11Spec());
    const redactor = new SecretRedactor(['TopSecretToken12345']);
    const client = new TurnIPCClient(controlDir, ipcDir, spec, redactor, 10, 4096);

    // Atomic observation write redacts secret material and leaves no .tmp*.
    const writtenPath = client.writeObservationAtomic({
      observed_url: 'http://dummy-shop.lab:3000/login',
      page_title: 'Login TopSecretToken12345',
      turn_state_hash: 'b'.repeat(64),
      observation_type: 'ready',
      summary: 'Ready TopSecretToken12345',
      observed_at: new Date().toISOString(),
    });
    assert.equal(path.basename(writtenPath), 'obs_1.json');
    const obsText = fs.readFileSync(writtenPath, 'utf8');
    assert.equal(obsText.includes('TopSecretToken12345'), false);

    // Reject single obs exceeding 256 KiB.
    assert.throws(
      () =>
        client.writeObservationAtomic({
          observed_url: 'http://dummy-shop.lab:3000/',
          page_title: 'Huge',
          turn_state_hash: 'b'.repeat(64),
          observation_type: 'action_result',
          summary: 'X'.repeat(MAX_IPC_OBS_BYTES + 100),
          observed_at: new Date().toISOString(),
        }),
      (err: unknown) => err instanceof TurnIPCError && err.code === 'ERR_IPC_QUOTA_EXCEEDED',
    );

    // Ignore partial .tmp* in controlDir without failing, then read valid cmd_1.json!
    fs.writeFileSync(path.join(controlDir, '.tmp-cmd_1.json-123'), '{partial');
    assert.equal(client.pollNextCommand(), null);

    // Out-of-order cmd_2.json before cmd_1.json MUST fail ERR_IPC_SEQUENCE_VIOLATION.
    const validCmd1 = {
      schema_version: '1.0',
      execution_id: spec.execution_id,
      attempt_number: 1,
      seq: 1,
      expected_obs_seq: 1,
      action: 'goto',
      target_url: 'http://dummy-shop.lab:3000/products',
      method: 'GET',
      issued_at: new Date().toISOString(),
    };
    const cmd2Path = path.join(controlDir, 'cmd_2.json');
    fs.writeFileSync(cmd2Path, JSON.stringify({ ...validCmd1, seq: 2 }));
    assert.throws(
      () => client.pollNextCommand(),
      (err: unknown) => err instanceof TurnIPCError && err.code === 'ERR_IPC_SEQUENCE_VIOLATION',
    );
    fs.unlinkSync(cmd2Path);

    // Write cmd_1.json -> validated & consumed!
    fs.writeFileSync(path.join(controlDir, 'cmd_1.json'), JSON.stringify(validCmd1));
    const got1 = client.pollNextCommand({
      reasoningStep: 0,
      currentPages: 1,
      replanCount: 0,
      repeatStateCount: 0,
    });
    assert.equal(got1?.seq, 1);
    assert.equal(got1?.action, 'goto');

    // Symlink attack in controlDir for cmd_2.json MUST be rejected!
    const secretTarget = path.join(root, 'secret.txt');
    fs.writeFileSync(secretTarget, 'secret');
    fs.symlinkSync(secretTarget, path.join(controlDir, 'cmd_2.json'));
    assert.throws(
      () => client.pollNextCommand(),
      (err: unknown) => err instanceof TurnIPCError && err.code === 'ERR_IPC_SECURITY_VIOLATION',
    );
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('Worker validateTurnCommand blocks envelope/scope expansion BEFORE Playwright API execution', () => {
  const { spec } = validateJobSpec(
    makeBaseV11Spec({
      autonomous_envelope: {
        mode: 'autonomous_discovery',
        allowed_hosts: ['dummy-shop.lab:3000'],
        include_paths: ['/*'],
        exclude_paths: ['/logout'],
        allowed_methods: ['GET'],
        mutation_policy: 'read_only',
        max_pages: 5,
        max_reasoning_steps: 2,
        max_replans: 0,
        repeat_state_limit: 1,
        authorized_account_ids: ['88888888-8888-4888-8888-888888888888'],
      },
    }),
  ) as { spec: JobSpec };

  const baseCmd = {
    schema_version: '1.0',
    execution_id: spec.execution_id,
    attempt_number: 1,
    seq: 1,
    expected_obs_seq: 1,
    action: 'goto',
    target_url: 'http://dummy-shop.lab:3000/products',
    method: 'GET',
    issued_at: new Date().toISOString(),
  };

  // Valid command passes
  assert.equal(validateTurnCommand(baseCmd, spec, 1, { reasoningStep: 0, currentPages: 1, replanCount: 0, repeatStateCount: 0 }).seq, 1);

  // Host expansion rejected
  assert.throws(
    () => validateTurnCommand({ ...baseCmd, target_url: 'http://evil.attacker/login' }, spec, 1),
    (err: unknown) => err instanceof TurnIPCError && err.code === 'ENVELOPE_EXPANSION_REQUIRES_APPROVAL',
  );

  // Excluded path rejected
  assert.throws(
    () => validateTurnCommand({ ...baseCmd, target_url: 'http://dummy-shop.lab:3000/logout' }, spec, 1),
    (err: unknown) => err instanceof TurnIPCError && err.code === 'ENVELOPE_EXPANSION_REQUIRES_APPROVAL',
  );

  // Mutating under read_only rejected
  assert.throws(
    () => validateTurnCommand({ ...baseCmd, action: 'fill', is_mutating: true }, spec, 1),
    (err: unknown) => err instanceof TurnIPCError && err.code === 'ENVELOPE_EXPANSION_REQUIRES_APPROVAL',
  );

  // Unauthorized account rejected
  assert.throws(
    () => validateTurnCommand({ ...baseCmd, account_id: '99999999-9999-4999-8999-999999999999' }, spec, 1),
    (err: unknown) => err instanceof TurnIPCError && err.code === 'ENVELOPE_EXPANSION_REQUIRES_APPROVAL',
  );

  // Reasoning step budget exceeded
  assert.throws(
    () => validateTurnCommand(baseCmd, spec, 1, { reasoningStep: 2, currentPages: 1, replanCount: 0, repeatStateCount: 0 }),
    (err: unknown) => err instanceof TurnIPCError && err.code === 'ENVELOPE_EXPANSION_REQUIRES_APPROVAL',
  );

  // Stale replay seq=1 when expected=2 rejected
  assert.throws(
    () => validateTurnCommand(baseCmd, spec, 2),
    (err: unknown) => err instanceof TurnIPCError && err.code === 'ERR_IPC_SEQUENCE_VIOLATION',
  );

  // Authenticate without value_ref rejected
  assert.throws(
    () => validateTurnCommand({ ...baseCmd, action: 'authenticate' }, spec, 1),
    (err: unknown) => err instanceof TurnIPCError && err.code === 'ERR_IPC_INVALID_PAYLOAD',
  );
});
