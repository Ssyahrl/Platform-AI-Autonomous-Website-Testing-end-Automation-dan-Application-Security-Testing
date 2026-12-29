import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';
import { validateTurnCommand } from '../src/ipc';
import { classifyURLRisk, isSafeNavigationKey } from '../src/mutation-policy';
import type { JobSpec } from '../src/types';

function loadVectors() {
  const candidates = [
    path.resolve(__dirname, '../../../packages/contracts/mutation/mutation-policy-vectors.v1.json'),
    path.resolve(__dirname, '../../../../packages/contracts/mutation/mutation-policy-vectors.v1.json'),
  ];
  for (const c of candidates) {
    if (fs.existsSync(c)) {
      return JSON.parse(fs.readFileSync(c, 'utf8'));
    }
  }
  throw new Error(`mutation-policy-vectors.v1.json not found in ${candidates.join(', ')}`);
}

function makeReadOnlySpec(): JobSpec {
  return {
    schema_version: '1.1',
    execution_id: '66666666-6666-4666-8666-666666666666',
    attempt_number: 1,
    plan_hash: 'a'.repeat(64),
    worker_type: 'playwright',
    module: 'exploration',
    target: {
      url: 'http://dummy-shop.lab:3000/',
      is_private_lab: true,
      private_lab_endpoints: [{ host: 'dummy-shop.lab', ip: '127.0.0.1', port: 3000 }],
    },
    scope: {
      allowed_hosts: ['dummy-shop.lab:3000'],
      include_paths: ['/*'],
      exclude_paths: ['/admin/*'],
      allowed_methods: ['GET', 'HEAD'],
      allow_active_scan: false,
      max_requests_per_sec: 10,
      max_crawl_depth: 3,
    },
    timeout_seconds: 120,
    parameters: {},
    autonomous_envelope: {
      mode: 'autonomous_hybrid',
      allowed_hosts: ['dummy-shop.lab:3000'],
      include_paths: ['/*'],
      exclude_paths: ['/admin/*'],
      allowed_methods: ['GET', 'HEAD'],
      mutation_policy: 'read_only',
      max_pages: 10,
      max_reasoning_steps: 10,
      max_replans: 2,
      repeat_state_limit: 2,
      authorized_account_ids: ['88888888-8888-4888-8888-888888888888'],
    },
  };
}

describe('E7-T03-3 Worker Mutation Security Hardening', () => {
  it('matches all shared Go/TS URL risk and navigation key vectors', () => {
    const vecs = loadVectors();
    for (const v of vecs.url_vectors) {
      const got = classifyURLRisk(v.url, v.exclude_paths ?? []);
      assert.equal(got, v.expected_risk, `vector ${v.name} (${v.url})`);
    }
    for (const k of vecs.safe_navigation_keys) {
      assert.equal(isSafeNavigationKey(k), true, `expected safe key ${k}`);
    }
    for (const k of vecs.unsafe_keys) {
      assert.equal(isSafeNavigationKey(k), false, `expected unsafe key ${k}`);
    }
  });

  it('independently rejects fake is_mutating:false, fill+GET, select, destructive click, SIDE_EFFECTING_GET, and bad authenticate', () => {
    const spec = makeReadOnlySpec();
    const base = {
      schema_version: '1.0',
      execution_id: spec.execution_id,
      attempt_number: 1,
      seq: 1,
      expected_obs_seq: 1,
      issued_at: '2026-12-22T06:00:00Z',
    };

    // fill + GET + fake is_mutating:false
    assert.throws(
      () => validateTurnCommand({ ...base, action: 'fill', method: 'GET', is_mutating: false, target: '#email', value: 'a@b.c' }, spec, 1),
      /read_only/,
    );
    // select + fake is_mutating:false
    assert.throws(
      () => validateTurnCommand({ ...base, action: 'select', is_mutating: false, target: '#role', value: 'admin' }, spec, 1),
      /read_only/,
    );
    // press Enter
    assert.throws(
      () => validateTurnCommand({ ...base, action: 'press', is_mutating: false, value: 'Enter' }, spec, 1),
      /read_only/,
    );
    // unverified click
    assert.throws(
      () => validateTurnCommand({ ...base, action: 'click', is_mutating: false, target: 'button.unknown' }, spec, 1),
      /read_only/,
    );
    // destructive click label even with verified_risk='read_only'
    assert.throws(
      () => validateTurnCommand({ ...base, action: 'click', is_mutating: false, target: 'button.del' }, spec, 1, undefined, { verified_risk: 'read_only', text_content: 'Delete Account' }),
      /read_only/,
    );
    // SIDE_EFFECTING_GET /logout
    assert.throws(
      () => validateTurnCommand({ ...base, action: 'goto', method: 'GET', is_mutating: false, target_url: 'http://dummy-shop.lab:3000/logout' }, spec, 1),
      /read_only/,
    );
    // UNKNOWN_RISK custom action endpoint
    assert.throws(
      () => validateTurnCommand({ ...base, action: 'goto', method: 'GET', is_mutating: false, target_url: 'http://dummy-shop.lab:3000/api/orders/update' }, spec, 1),
      /read_only/,
    );
    // authenticate missing account_id
    assert.throws(
      () => validateTurnCommand({ ...base, action: 'authenticate', value_ref: 'vault://acc/1' }, spec, 1),
      /account_id/,
    );
    // authenticate unauthorized account_id
    assert.throws(
      () => validateTurnCommand({ ...base, action: 'authenticate', account_id: '99999999-9999-4999-8999-999999999999', value_ref: 'vault://acc/1' }, spec, 1),
      /authorized_account_ids/,
    );
    // authenticate with plaintext value
    assert.throws(
      () => validateTurnCommand({ ...base, action: 'authenticate', account_id: '88888888-8888-4888-8888-888888888888', value_ref: 'vault://acc/1', value: 'secret123' }, spec, 1),
      /plaintext/,
    );

    // Valid safe navigation press Tab passes
    const okPress = validateTurnCommand({ ...base, action: 'press', value: 'Tab' }, spec, 1);
    assert.equal(okPress.is_mutating, false);

    // Valid verified safe_ui_expand click passes and overrides fake is_mutating:true -> false
    const okClick = validateTurnCommand(
      { ...base, action: 'click', is_mutating: true, target: 'button.tab' },
      spec,
      1,
      undefined,
      { verified_risk: 'safe_ui_expand', text_content: 'Details Tab' },
    );
    assert.equal(okClick.is_mutating, false);

    // Valid authenticate passes
    const okAuth = validateTurnCommand(
      { ...base, action: 'authenticate', account_id: '88888888-8888-4888-8888-888888888888', value_ref: 'vault://accounts/demo' },
      spec,
      1,
    );
    assert.equal(okAuth.action, 'authenticate');
  });
});
