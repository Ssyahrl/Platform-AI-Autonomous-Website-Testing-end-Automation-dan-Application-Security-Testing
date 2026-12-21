import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import Ajv2020 from 'ajv/dist/2020';
import addFormats from 'ajv-formats';
import { assessConsentCheckboxPolicy, type FormCheckboxMeta } from '../src/registration-executor';
import { SpecValidationError, UnsupportedExecutionModeError, validateJobSpec } from '../src/spec';

function loadSchema(name: string) {
  const schemaPath = path.resolve(__dirname, `../../../../packages/contracts/schemas/${name}`);
  const raw = JSON.parse(fs.readFileSync(schemaPath, 'utf8'));
  const ajv = new Ajv2020({ strict: false, allErrors: true });
  addFormats(ajv);
  return ajv.compile(raw);
}

function baseAutoRegSpec(paramOverrides: Record<string, unknown> = {}) {
  return {
    schema_version: '1.0',
    execution_id: '99999999-9999-4999-8999-999999999999',
    plan_hash: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    worker_type: 'playwright',
    module: 'automation',
    timeout_seconds: 120,
    target: {
      url: 'http://dummy-shop.lab:3000',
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
    parameters: {
      scan_mode: 'auto_registration',
      allow_auto_register: true,
      consent_policy: 'explicit_required_only',
      registration_discovery: {
        exploration_id: '11111111-1111-4111-8111-111111111111',
        observed_url: 'http://dummy-shop.lab:3000/register',
        dom_selector_candidates: ['form[action="/register"]'],
        form_fields: [],
      },
      ...paramOverrides,
    },
    scenarios: [],
  };
}

test('validateJobSpec accepts valid auto_registration spec and fails closed on missing allow_auto_register or bad consent_policy', () => {
  const okRes = validateJobSpec(baseAutoRegSpec());
  assert.equal(okRes.mode.module, 'automation');
  assert.equal(okRes.mode.scanMode, 'auto_registration');

  assert.throws(
    () => validateJobSpec(baseAutoRegSpec({ allow_auto_register: false })),
    UnsupportedExecutionModeError,
  );
  assert.throws(
    () => validateJobSpec(baseAutoRegSpec({ consent_policy: 'accept_everything' })),
    SpecValidationError,
  );

  const missingSecretSpec = baseAutoRegSpec();
  missingSecretSpec.target.auth_secret_file = '';
  assert.throws(() => validateJobSpec(missingSecretSpec), SpecValidationError);
});

test('assessConsentCheckboxPolicy enforces reject_all vs explicit_required_only without touching marketing boxes', () => {
  const checkboxes: FormCheckboxMeta[] = [
    {
      selector: '#accept-terms',
      name: 'accept_terms',
      id: 'accept-terms',
      label: 'I agree to Terms of Service',
      required: true,
      ariaRequired: true,
      checked: false,
    },
    {
      selector: '#newsletter',
      name: 'newsletter',
      id: 'newsletter',
      label: 'Subscribe to marketing newsletter',
      required: false,
      ariaRequired: false,
      checked: false,
    },
  ];

  const rejected = assessConsentCheckboxPolicy(checkboxes, 'reject_all', undefined);
  assert.equal(rejected.allowed, false);
  assert.ok(rejected.blockedReason?.includes('reject_all'));

  const explicitlyDisabled = assessConsentCheckboxPolicy(checkboxes, 'explicit_required_only', false);
  assert.equal(explicitlyDisabled.allowed, false);

  const permitted = assessConsentCheckboxPolicy(checkboxes, 'explicit_required_only', undefined);
  assert.equal(permitted.allowed, true);
  assert.equal(permitted.checkboxesToCheck.length, 1);
  assert.equal(permitted.checkboxesToCheck[0].id, 'accept-terms');
});

test('worker-result.v1.schema.json validates AutoRegistrationResultItem states and rejects password field leakage', () => {
  const validateResult = loadSchema('worker-result.v1.schema.json');
  const validateSpec = loadSchema('job-spec.v1.schema.json');

  assert.equal(validateSpec(baseAutoRegSpec()), true, JSON.stringify(validateSpec.errors));

  const passedPayload = {
    schema_version: '1.0',
    execution_id: '99999999-9999-4999-8999-999999999999',
    outcome: 'Passed',
    duration_ms: 1450,
    metrics: { scan_mode: 'auto_registration', login_verified: true },
    items: [
      {
        status: 'COMPLETED',
        target_account_id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
        registration_status: 'login_verified',
        registered_url: 'http://dummy-shop.lab:3000/register',
        login_url: 'http://dummy-shop.lab:3000/login',
        login_verified: true,
        blocked_reason: null,
        consent_checked: false,
        summary: 'Registered and logged in cleanly',
        screenshot_relative_path: 'screenshots/autoreg-login-verified.png',
        steps: [
          {
            step_index: 1,
            action: 'goto',
            target_locator: 'http://dummy-shop.lab:3000/register',
            status: 'PASS',
            actual_output: 'Opened registration form',
            error_message: null,
            screenshot_relative_path: null,
            duration_ms: 50,
          },
        ],
      },
    ],
    artifacts: [
      {
        evidence_type: 'screenshot',
        relative_path: 'screenshots/autoreg-login-verified.png',
        mime_type: 'image/png',
      },
    ],
    failure_classification: null,
    error_detail: null,
  };
  assert.equal(validateResult(passedPayload), true, JSON.stringify(validateResult.errors));

  const blockedPayload = {
    ...passedPayload,
    outcome: 'Failed',
    items: [
      {
        ...passedPayload.items[0],
        status: 'BLOCKED',
        registration_status: 'blocked',
        login_verified: false,
        blocked_reason: 'CAPTCHA detected on registration page',
      },
    ],
  };
  assert.equal(validateResult(blockedPayload), true, JSON.stringify(validateResult.errors));

  // Must reject any plaintext password field inside result item!
  const leakedPayload = {
    ...passedPayload,
    items: [
      {
        ...passedPayload.items[0],
        password: 'LeakedPlaintextPassword123!',
      },
    ],
  };
  assert.equal(validateResult(leakedPayload), false);
});
