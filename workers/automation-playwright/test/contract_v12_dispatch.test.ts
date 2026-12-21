import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import Ajv2020 from 'ajv/dist/2020';
import addFormats from 'ajv-formats';
import { chromium, type Browser, type BrowserContext, type Page } from 'playwright-core';
import type { BrowserSession } from '../src/browser';
import { runComprehensiveDiscoveryEngine } from '../src/explorer';
import type { HeartbeatWriter, LiveFrameWriter } from '../src/ipc';
import { SecretRedactor } from '../src/redactor';
import { resolveContractDispatchTarget } from '../src/runtime';
import { SpecValidationError, UnsupportedExecutionModeError, validateJobSpec } from '../src/spec';
import type { JobSpec } from '../src/types';

function loadAjvValidator(schemaFileName: string) {
  const schemaPath = path.resolve(__dirname, '../../../../packages/contracts/schemas', schemaFileName);
  const raw = JSON.parse(fs.readFileSync(schemaPath, 'utf8'));
  const ajv = new Ajv2020({ strict: false, allErrors: true });
  addFormats(ajv);
  return { validate: ajv.compile(raw), schema: raw };
}

function makeBaseV12Spec(targetUrl: string, overrides: Record<string, unknown> = {}): Record<string, unknown> {
  const u = new URL(targetUrl);
  return {
    schema_version: '1.2',
    execution_id: '12121212-1212-4121-8121-121212121212',
    plan_hash: 'a'.repeat(64),
    worker_type: 'playwright',
    attempt_number: 1,
    worker_id: 'pw-discovery-01',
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
      url: targetUrl,
      is_private_lab: true,
      private_lab_endpoints: [{ host: u.hostname, ip: '127.0.0.1', port: Number(u.port || 80) }],
    },
    scope: {
      allowed_hosts: [u.hostname],
      include_paths: ['/*'],
      exclude_paths: ['/admin/*'],
      allowed_methods: ['GET', 'HEAD'],
      allow_active_scan: false,
      max_crawl_depth: 2,
    },
    discovery_mode: 'comprehensive_dom_ax',
    discovery_context: {
      project_id: '22222222-2222-4222-8222-222222222222',
      target_id: '33333333-3333-4333-8333-333333333333',
      exploration_id: '44444444-4444-4444-8444-444444444444',
      inventory_generation: 1,
      auth_context: 'public',
    },
    discovery_budget: {
      max_pages: 10,
      max_elements_per_page: 100,
      max_total_elements: 500,
      max_ui_expansions_per_page: 5,
    },
    timeout_seconds: 120,
    parameters: {
      scan_mode: 'exploration',
    },
    ...overrides,
  };
}

function findLocalChromiumExecutable(): string | undefined {
  if (process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH && fs.existsSync(process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH)) {
    return process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH;
  }
  const defaultPath = chromium.executablePath();
  if (fs.existsSync(defaultPath)) {
    return undefined;
  }
  const cacheDir = path.join(os.homedir(), '.cache', 'ms-playwright');
  if (fs.existsSync(cacheDir)) {
    for (const d of fs.readdirSync(cacheDir).filter((x) => x.startsWith('chromium_headless_shell-')).sort().reverse()) {
      const candidate = path.join(cacheDir, d, 'chrome-headless-shell-linux64', 'chrome-headless-shell');
      if (fs.existsSync(candidate)) return candidate;
    }
    for (const d of fs.readdirSync(cacheDir).filter((x) => x.startsWith('chromium-')).sort().reverse()) {
      const candidate = path.join(cacheDir, d, 'chrome-linux64', 'chrome');
      if (fs.existsSync(candidate)) return candidate;
    }
  }
  if (fs.existsSync('/usr/bin/google-chrome')) return '/usr/bin/google-chrome';
  return undefined;
}

test('contract 1.2 JSON schemas validate examples and stay strictly isolated from 1.0 and 1.1', () => {
  const jobV10 = loadAjvValidator('job-spec.v1.schema.json');
  const jobV11 = loadAjvValidator('job-spec.v1_1.schema.json');
  const jobV12 = loadAjvValidator('job-spec.v1_2.schema.json');
  const resV10 = loadAjvValidator('worker-result.v1.schema.json');
  const resV11 = loadAjvValidator('worker-result.v1_1.schema.json');
  const resV12 = loadAjvValidator('worker-result.v1_2.schema.json');

  for (const ex of jobV12.schema.examples) {
    assert.equal(jobV12.validate(ex), true, JSON.stringify(jobV12.validate.errors));
    assert.equal(jobV10.validate(ex), false, 'v1.0 must reject v1.2 job-spec');
    assert.equal(jobV11.validate(ex), false, 'v1.1 must reject v1.2 job-spec');
  }
  for (const ex of resV12.schema.examples) {
    assert.equal(resV12.validate(ex), true, JSON.stringify(resV12.validate.errors));
    assert.equal(resV10.validate(ex), false, 'v1.0 must reject v1.2 worker-result');
    assert.equal(resV11.validate(ex), false, 'v1.1 must reject v1.2 worker-result');
  }

  // Reject partial=true without reason code & detail.
  const badPartial = {
    ...resV12.schema.examples[0],
    is_partial: true,
    partial_reason_code: null,
    partial_reason_detail: null,
  };
  assert.equal(resV12.validate(badPartial), false);

  // Reject partial=false with stray reason code.
  const badNonPartial = {
    ...resV12.schema.examples[0],
    is_partial: false,
    partial_reason_code: 'TOTAL_PAGES_LIMIT',
    partial_reason_detail: 'should fail',
  };
  assert.equal(resV12.validate(badNonPartial), false);

  // Reject active scan or POST method in v1.2 job-spec.
  const badScope = makeBaseV12Spec('http://127.0.0.1:9000/', {
    scope: {
      allowed_hosts: ['127.0.0.1'],
      include_paths: ['/*'],
      exclude_paths: [],
      allowed_methods: ['GET', 'POST'],
      allow_active_scan: false,
    },
  });
  assert.equal(jobV12.validate(badScope), false);
});

test('CLI version dispatch routes 1.0/1.1/1.2 explicitly and rejects unsupported versions with zero fallback', () => {
  assert.equal(resolveContractDispatchTarget('1.0', 'exploration', 'exploration'), 'legacy_exploration');
  assert.equal(resolveContractDispatchTarget('1.0', 'automation', 'functional'), 'legacy_functional');
  assert.equal(resolveContractDispatchTarget('1.0', 'automation', 'auto_registration'), 'legacy_auto_registration');
  assert.equal(resolveContractDispatchTarget('1.1', 'exploration', 'exploration'), 'legacy_exploration');
  assert.equal(resolveContractDispatchTarget('1.1', 'automation', 'functional'), 'legacy_functional');
  assert.equal(resolveContractDispatchTarget('1.2', 'exploration', 'exploration'), 'comprehensive_discovery_v12');

  // Contract 1.2 rejects non-exploration modules.
  assert.throws(() => resolveContractDispatchTarget('1.2', 'automation', 'functional'), UnsupportedExecutionModeError);
  // Unsupported versions fail explicitly.
  for (const badVer of ['0.9', '1.3', '2.0', '', 'latest']) {
    assert.throws(() => resolveContractDispatchTarget(badVer, 'exploration', 'exploration'), SpecValidationError);
  }

  // validateJobSpec rejects unsupported versions & cross-version leaks.
  assert.throws(() => validateJobSpec(makeBaseV12Spec('http://127.0.0.1:9000/', { schema_version: '1.3' })), SpecValidationError);
  assert.throws(() => validateJobSpec(makeBaseV12Spec('http://127.0.0.1:9000/', { schema_version: '1.1' })), SpecValidationError);
  assert.throws(() => validateJobSpec(makeBaseV12Spec('http://127.0.0.1:9000/', { schema_version: '1.0' })), SpecValidationError);
  assert.throws(() => validateJobSpec(makeBaseV12Spec('http://127.0.0.1:9000/', { discovery_mode: 'passive_bfs' })), SpecValidationError);
  assert.throws(() => validateJobSpec(makeBaseV12Spec('http://127.0.0.1:9000/', { discovery_context: undefined })), SpecValidationError);

  const valid = validateJobSpec(makeBaseV12Spec('http://127.0.0.1:9000/'));
  assert.equal(valid.spec.schema_version, '1.2');
  assert.equal(valid.mode.module, 'exploration');
});

test('runComprehensiveDiscoveryEngine emits schema-valid worker-result.v1.2 and SHA-256-verified JSONL artifact', async () => {
  const srv = http.createServer((_req, res) => {
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
    res.end('<!doctype html><html><head><title>V12 Demo</title></head><body><main><button data-testid="btn-go">Go</button><a href="/about">About</a></main></body></html>');
  });
  await new Promise<void>((resolve) => srv.listen(0, '127.0.0.1', resolve));
  const addr = srv.address();
  assert.ok(addr && typeof addr !== 'string');
  const baseUrl = `http://127.0.0.1:${addr.port}`;
  const outDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sentriq-v12-e2e-'));

  let browser: Browser | undefined;
  let context: BrowserContext | undefined;
  try {
    const rawSpec = makeBaseV12Spec(`${baseUrl}/`);
    const { spec } = validateJobSpec(rawSpec);
    const exe = findLocalChromiumExecutable();
    browser = await chromium.launch({ headless: true, ...(exe ? { executablePath: exe } : {}) });
    context = await browser.newContext({ serviceWorkers: 'block' });
    const page: Page = await context.newPage();

    const out = await runComprehensiveDiscoveryEngine({
      session: { browser, context, page } as unknown as BrowserSession,
      spec: spec as JobSpec,
      outDir,
      heartbeat: { emit: () => {}, start: () => {}, stop: () => {} } as unknown as HeartbeatWriter,
      frameWriter: { writeFrame: () => {}, writeStep: () => {} } as unknown as LiveFrameWriter,
      redactor: new SecretRedactor(),
      isAborted: () => false,
    });

    const { validate } = loadAjvValidator('worker-result.v1_2.schema.json');
    assert.equal(validate(out.payload), true, JSON.stringify(validate.errors));
    assert.equal(out.payload.schema_version, '1.2');
    assert.ok(out.payload.inventory_artifact);
    assert.equal(out.payload.artifacts.length, 1);
    assert.equal(out.payload.artifacts[0].evidence_type, 'exploration_log');
    assert.equal(out.payload.artifacts[0].mime_type, 'application/x-ndjson');

    const jsonlPath = path.join(outDir, out.payload.inventory_artifact.relative_path);
    const bytes = fs.readFileSync(jsonlPath);
    const sha = crypto.createHash('sha256').update(bytes).digest('hex');
    assert.equal(out.payload.inventory_artifact.sha256_digest, sha);
    assert.equal(out.payload.inventory_artifact.size_bytes, bytes.length);

    const header = JSON.parse(bytes.toString('utf8').split('\n')[0]);
    assert.equal(header.record_type, 'manifest_header');
    assert.equal(header.schema_version, '1.2');
    assert.equal(header.project_id, '22222222-2222-4222-8222-222222222222');
    assert.equal(header.inventory_generation, 1);
  } finally {
    await context?.close().catch(() => {});
    await browser?.close().catch(() => {});
    await new Promise<void>((resolve) => srv.close(() => resolve()));
    fs.rmSync(outDir, { recursive: true, force: true });
  }
});
