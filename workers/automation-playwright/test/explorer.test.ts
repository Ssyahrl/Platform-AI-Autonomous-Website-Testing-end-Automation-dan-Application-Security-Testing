import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import Ajv2020 from 'ajv/dist/2020';
import addFormats from 'ajv-formats';
import {
  allowsSafeReadMethod,
  isURLInExplorationScope,
  matchScopePathPattern,
  normalizeCrawlURL,
  resolveCrawlControls,
} from '../src/crawl-controls';
import { SecretRedactor } from '../src/redactor';
import { assessInteractiveControlRisk } from '../src/safety';
import type { JobSpec, JobSpecScope, WorkerResultPayload } from '../src/types';

function loadResultValidator() {
  const schemaPath = path.resolve(__dirname, '../../../../packages/contracts/schemas/worker-result.v1.schema.json');
  const raw = JSON.parse(fs.readFileSync(schemaPath, 'utf8'));
  const ajv = new Ajv2020({ strict: false, allErrors: true });
  addFormats(ajv);
  return ajv.compile(raw);
}

const BASE_SCOPE: JobSpecScope = {
  allowed_hosts: ['dummy-shop.lab:3000'],
  include_paths: ['/*'],
  exclude_paths: ['/admin/*', '/logout'],
  allowed_methods: ['GET', 'POST'],
  allow_active_scan: false,
  max_requests_per_sec: 12,
  max_crawl_depth: 3,
};

const BASE_SPEC: JobSpec = {
  schema_version: '1.0',
  execution_id: '11111111-1111-4111-8111-111111111111',
  plan_hash: 'a'.repeat(64),
  worker_type: 'playwright',
  module: 'exploration',
  target: {
    url: 'http://dummy-shop.lab:3000/',
    is_private_lab: true,
    private_lab_endpoints: [{ host: 'dummy-shop.lab', ip: '172.29.0.62', port: 3000 }],
  },
  scope: BASE_SCOPE,
  timeout_seconds: 120,
  parameters: {
    scan_mode: 'exploration',
  },
};

test('resolveCrawlControls applies safe defaults and bounded parameter overrides', () => {
  const defaults = resolveCrawlControls(BASE_SPEC);
  assert.equal(defaults.maxPages, 25);
  assert.equal(defaults.maxCrawlDepth, 3);
  assert.equal(defaults.maxObservations, 250);
  assert.equal(defaults.requestsPerSec, 12);
  assert.equal(defaults.captureScreenshots, true);
  assert.ok(defaults.overallTimeoutMs < BASE_SPEC.timeout_seconds * 1000);

  const custom = resolveCrawlControls({
    ...BASE_SPEC,
    timeout_seconds: 30,
    parameters: {
      scan_mode: 'exploration',
      max_pages: 5,
      max_crawl_depth: 0,
      max_observations: 9999,
      capture_screenshots: false,
      dedup_ignore_query: true,
    },
  });
  assert.equal(custom.maxPages, 5);
  assert.equal(custom.maxCrawlDepth, 0);
  assert.equal(custom.maxObservations, 500); // Hard-clamped to exploration.MaxObservationsPerResult
  assert.equal(custom.captureScreenshots, false);
  assert.equal(custom.stripAllQueryParams, true);
  assert.ok(custom.overallTimeoutMs >= 5000 && custom.overallTimeoutMs < 30000);
});

test('normalizeCrawlURL removes fragments, normalizes ports/slashes, and strips sensitive/tracking params', () => {
  const redactor = new SecretRedactor(['my_secret_value_1234']);
  const base = 'http://dummy-shop.lab:3000/';

  const a = normalizeCrawlURL('/login#top', base, redactor);
  const b = normalizeCrawlURL('HTTP://DUMMY-SHOP.LAB:3000/login/?utm_source=nav&token=abc', base, redactor);
  const c = normalizeCrawlURL('/login?secret=my_secret_value_1234&fbclid=xyz', base, redactor);
  assert.ok(a && b && c);
  assert.equal(a.canonicalUrl, 'http://dummy-shop.lab:3000/login');
  assert.equal(b.dedupKey, a.dedupKey);
  assert.equal(c.dedupKey, a.dedupKey);

  // Functional query params are sorted deterministically while default port 80 is normalized out.
  const q1 = normalizeCrawlURL('http://example.test:80/search?b=2&a=1#sec', 'http://example.test/', redactor);
  const q2 = normalizeCrawlURL('/search?a=1&b=2', 'http://example.test/', redactor);
  assert.ok(q1 && q2);
  assert.equal(q1.canonicalUrl, 'http://example.test/search?a=1&b=2');
  assert.equal(q1.dedupKey, q2.dedupKey);

  // Embedded secrets in functional param value are stripped.
  const qSecret = normalizeCrawlURL('/reflect?q=my_secret_value_1234', base, redactor);
  assert.ok(qSecret);
  assert.equal(qSecret.canonicalUrl, 'http://dummy-shop.lab:3000/reflect');

  // Unsafe schemes or embedded userinfo are rejected.
  assert.equal(normalizeCrawlURL('javascript:alert(1)', base, redactor), null);
  assert.equal(normalizeCrawlURL('mailto:qa@dummy.lab', base, redactor), null);
  assert.equal(normalizeCrawlURL('http://admin:pass@dummy-shop.lab:3000/', base, redactor), null);
});

test('isURLInExplorationScope rejects cross-origin, excluded paths, and non-read HTTP methods', () => {
  const authorizedOrigin = 'http://dummy-shop.lab:3000';

  assert.equal(isURLInExplorationScope('http://dummy-shop.lab:3000/register', authorizedOrigin, BASE_SCOPE).allowed, true);
  assert.deepEqual(isURLInExplorationScope('https://dummy-shop.lab:3000/register', authorizedOrigin, BASE_SCOPE), {
    allowed: false,
    reason: 'cross_origin',
  });
  assert.deepEqual(isURLInExplorationScope('http://evil.example.com/login', authorizedOrigin, BASE_SCOPE), {
    allowed: false,
    reason: 'cross_origin',
  });
  assert.deepEqual(isURLInExplorationScope('http://169.254.169.254/latest/meta-data', authorizedOrigin, BASE_SCOPE), {
    allowed: false,
    reason: 'cross_origin',
  });
  assert.deepEqual(isURLInExplorationScope('http://dummy-shop.lab:3000/admin/users', authorizedOrigin, BASE_SCOPE), {
    allowed: false,
    reason: 'excluded_path',
  });
  assert.deepEqual(isURLInExplorationScope('http://dummy-shop.lab:3000/logout', authorizedOrigin, BASE_SCOPE), {
    allowed: false,
    reason: 'excluded_path',
  });
  assert.deepEqual(isURLInExplorationScope('http://dummy-shop.lab:3000/__test/reset', authorizedOrigin, BASE_SCOPE), {
    allowed: false,
    reason: 'excluded_path',
  });

  assert.equal(matchScopePathPattern('/feedback', '/*'), true);
  assert.equal(matchScopePathPattern('/app/settings', '/app/*'), true);
  assert.equal(matchScopePathPattern('/other', '/app/*'), false);

  assert.equal(allowsSafeReadMethod(BASE_SCOPE, 'GET'), true);
  assert.equal(allowsSafeReadMethod(BASE_SCOPE, 'HEAD'), false);
  assert.equal(allowsSafeReadMethod({ ...BASE_SCOPE, allowed_methods: ['GET', 'HEAD', 'POST'] }, 'HEAD'), true);
  assert.equal(allowsSafeReadMethod(BASE_SCOPE, 'POST'), false);
  assert.equal(allowsSafeReadMethod(BASE_SCOPE, 'DELETE'), false);
});

test('assessInteractiveControlRisk marks submit, form actions, and destructive labels non-activatable', () => {
  assert.equal(
    assessInteractiveControlRisk({ tagName: 'button', typeAttr: 'submit', accessibleName: 'Create Account', insideForm: true }).potentiallyStateChanging,
    true,
  );
  assert.equal(
    assessInteractiveControlRisk({ tagName: 'button', accessibleName: 'Delete Account', insideForm: false }).potentiallyStateChanging,
    true,
  );
  assert.equal(
    assessInteractiveControlRisk({ tagName: 'button', typeAttr: 'button', accessibleName: 'Place Order', insideForm: false }).potentiallyStateChanging,
    true,
  );
  assert.equal(
    assessInteractiveControlRisk({ tagName: 'button', typeAttr: 'button', accessibleName: 'Toggle Menu', insideForm: false }).potentiallyStateChanging,
    false,
  );
});

test('Exploration payload containing all 8 observation_types validates against worker-result.v1.schema.json', () => {
  const validate = loadResultValidator();
  const now = '2026-12-17T13:15:00Z';

  const payload: WorkerResultPayload = {
    schema_version: '1.0',
    execution_id: BASE_SPEC.execution_id,
    outcome: 'Passed',
    duration_ms: 2150,
    metrics: { pages_visited: 4, forms_detected: 2, observations_count: 8 },
    items: [
      {
        status: 'COMPLETED',
        pages_visited: 4,
        forms_detected: 2,
        summary: 'Explored 4 page(s), detected 2 form(s), captured 8 observation(s).',
        blocked_reason: null,
        observations: [
          {
            observation_type: 'route',
            observed_url: 'http://dummy-shop.lab:3000/',
            page_title: 'Home - SENTRIQ Dummy Shop',
            dom_selector_candidates: ['role=heading[name="SENTRIQ Deterministic QA"]', 'main'],
            form_fields: [],
            observation_notes: 'element_type=page; http_status=200',
            observed_at: now,
            screenshot_relative_path: 'screenshots/page-001.png',
          },
          {
            observation_type: 'nav',
            observed_url: 'http://dummy-shop.lab:3000/',
            page_title: 'Home - SENTRIQ Dummy Shop',
            dom_selector_candidates: ['role=link[name="Register"]', '[data-testid="nav-register"]'],
            form_fields: [],
            observation_notes: 'element_type=link; target_url=http://dummy-shop.lab:3000/register',
            observed_at: now,
            screenshot_relative_path: 'screenshots/page-001.png',
          },
          {
            observation_type: 'register_flow',
            observed_url: 'http://dummy-shop.lab:3000/register',
            page_title: 'Register - SENTRIQ Dummy Shop',
            dom_selector_candidates: ['[data-testid="register-form"]', 'form[action="/register"]'],
            form_fields: [{ element_type: 'input', name: 'username', type: 'text', required: true }],
            observation_notes: 'element_type=form; flow=register_flow',
            observed_at: now,
            screenshot_relative_path: 'screenshots/page-002.png',
          },
          {
            observation_type: 'auth_flow',
            observed_url: 'http://dummy-shop.lab:3000/login',
            page_title: 'Login - SENTRIQ Dummy Shop',
            dom_selector_candidates: ['[data-testid="login-form"]'],
            form_fields: [{ element_type: 'input', name: 'password', type: 'password', required: true }],
            observation_notes: 'element_type=form; flow=auth_flow',
            observed_at: now,
            screenshot_relative_path: 'screenshots/page-003.png',
          },
          {
            observation_type: 'form',
            observed_url: 'http://dummy-shop.lab:3000/feedback',
            page_title: 'Feedback - SENTRIQ Dummy Shop',
            dom_selector_candidates: ['[data-testid="feedback-form"]'],
            form_fields: [{ element_type: 'textarea', name: 'message', type: 'textarea', required: false }],
            observation_notes: 'element_type=form; inspected_without_submit=true',
            observed_at: now,
          },
          {
            observation_type: 'validation',
            observed_url: 'http://dummy-shop.lab:3000/register',
            page_title: 'Register - SENTRIQ Dummy Shop',
            dom_selector_candidates: ['[data-testid="register-form"]'],
            form_fields: [{ element_type: 'input', name: 'email', type: 'email', required: true }],
            observation_notes: 'element_type=validation; novalidate=true',
            observed_at: now,
          },
          {
            observation_type: 'interactive_element',
            observed_url: 'http://dummy-shop.lab:3000/login',
            page_title: 'Login - SENTRIQ Dummy Shop',
            dom_selector_candidates: ['role=button[name="Sign In"]', '[data-testid="login-submit"]'],
            form_fields: [],
            observation_notes: 'element_type=button; activated=false',
            observed_at: now,
          },
          {
            observation_type: 'barrier',
            observed_url: 'http://dummy-shop.lab:3000/captcha-gate',
            page_title: 'CAPTCHA Gate - SENTRIQ Dummy Shop',
            dom_selector_candidates: ['[data-testid="captcha-challenge"]', '.g-recaptcha'],
            form_fields: [],
            observation_notes: 'element_type=barrier; kind=captcha',
            observed_at: now,
          },
        ],
      },
    ],
    artifacts: [
      { evidence_type: 'screenshot', relative_path: 'screenshots/page-001.png', mime_type: 'image/png' },
      { evidence_type: 'screenshot', relative_path: 'screenshots/page-002.png', mime_type: 'image/png' },
      { evidence_type: 'screenshot', relative_path: 'screenshots/page-003.png', mime_type: 'image/png' },
    ],
    failure_classification: null,
    error_detail: null,
  };

  assert.equal(validate(payload), true, JSON.stringify(validate.errors));
});
