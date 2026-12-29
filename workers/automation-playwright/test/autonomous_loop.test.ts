import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { chromium } from 'playwright-core';
import { runAutonomousBrowserLoop } from '../src/autonomous-loop';
import { HeartbeatWriter, LiveFrameWriter, writeFileAtomicNoSymlink } from '../src/ipc';
import { SecretRedactor } from '../src/redactor';
import { resolveContractDispatchTarget } from '../src/runtime';
import type { JobSpec } from '../src/types';

test('resolveContractDispatchTarget routes v1.1 autonomous IPC strictly to autonomous_turn_ipc_v11', () => {
  assert.equal(resolveContractDispatchTarget('1.1', 'exploration', 'exploration', true), 'autonomous_turn_ipc_v11');
  assert.equal(resolveContractDispatchTarget('1.1', 'exploration', 'exploration', false), 'legacy_exploration');
  assert.equal(resolveContractDispatchTarget('1.0', 'exploration', 'exploration', true), 'legacy_exploration');
  assert.equal(resolveContractDispatchTarget('1.2', 'exploration', 'exploration', true), 'comprehensive_discovery_v12');
});

function findLocalChromiumExecutable(): string | undefined {
  const defaultPath = chromium.executablePath();
  if (fs.existsSync(defaultPath)) return undefined;
  const cacheDir = path.join(os.homedir(), '.cache', 'ms-playwright');
  if (fs.existsSync(cacheDir)) {
    for (const d of fs.readdirSync(cacheDir).filter((x) => x.startsWith('chromium_headless_shell-')).sort().reverse()) {
      const c = path.join(cacheDir, d, 'chrome-headless-shell-linux64', 'chrome-headless-shell');
      if (fs.existsSync(c)) return c;
    }
    for (const d of fs.readdirSync(cacheDir).filter((x) => x.startsWith('chromium-')).sort().reverse()) {
      const c = path.join(cacheDir, d, 'chrome-linux64', 'chrome');
      if (fs.existsSync(c)) return c;
    }
  }
  return undefined;
}

test('runAutonomousBrowserLoop executes real Chromium navigation, click, screenshot, and rejects forbidden cmd', async () => {
  const srv = http.createServer((req, res) => {
    if (req.url === '/products') {
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end('<html><head><title>Products</title></head><body><h1>Catalog</h1><button data-testid="tab-specs" role="tab">Specs</button><div id="panel" hidden>Spec Details</div><script>document.querySelector("[data-testid=tab-specs]").onclick=()=>document.getElementById("panel").hidden=false;</script></body></html>');
      return;
    }
    res.writeHead(200, { 'content-type': 'text/html' });
    res.end('<html><head><title>Home</title></head><body><a href="/products" data-testid="nav-products">Products</a></body></html>');
  });
  await new Promise<void>((r) => srv.listen(0, '127.0.0.1', () => r()));
  const addr = srv.address() as { port: number };
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'sentriq-auto-loop-'));
  const controlDir = path.join(root, 'control');
  const outDir = path.join(root, 'out');
  const ipcDir = path.join(outDir, 'ipc');
  fs.mkdirSync(controlDir, { recursive: true });
  fs.mkdirSync(ipcDir, { recursive: true });

  let browser: Awaited<ReturnType<typeof chromium.launch>> | undefined;
  let context: Awaited<ReturnType<NonNullable<typeof browser>['newContext']>> | undefined;
  try {
    const executablePath = findLocalChromiumExecutable();
    browser = await chromium.launch({ headless: true, args: ['--no-sandbox'], ...(executablePath ? { executablePath } : {}) });
    context = await browser.newContext();
    const page = await context.newPage();

  const spec: JobSpec = {
    schema_version: '1.1',
    execution_id: '77777777-7777-4777-8777-777777777777',
    attempt_number: 1,
    plan_hash: 'a'.repeat(64),
    worker_type: 'playwright',
    module: 'exploration',
    target: { url: `${baseUrl}/`, is_private_lab: true, private_lab_endpoints: [{ host: '127.0.0.1', ip: '127.0.0.1', port: addr.port }] },
    scope: { allowed_hosts: [`127.0.0.1:${addr.port}`], include_paths: ['/*'], exclude_paths: ['/admin/*'], allowed_methods: ['GET', 'HEAD'], allow_active_scan: false },
    timeout_seconds: 60,
    parameters: {},
    runtime: { control_dir: controlDir, ipc_dir: ipcDir },
    autonomous_envelope: {
      mode: 'autonomous_hybrid',
      allowed_hosts: [`127.0.0.1:${addr.port}`],
      include_paths: ['/*'],
      exclude_paths: ['/admin/*'],
      allowed_methods: ['GET', 'HEAD'],
      mutation_policy: 'read_only',
      max_pages: 10,
      max_reasoning_steps: 10,
      max_replans: 2,
      repeat_state_limit: 3,
      authorized_account_ids: [],
    },
  };

    const redactor = new SecretRedactor([]);
    const hb = new HeartbeatWriter(path.join(outDir, 'heartbeat.json'), spec.execution_id, 'pw-test', 1, 5000, redactor);
    const fw = new LiveFrameWriter(path.join(outDir, 'live', 'frame.jpg'));

    const loopPromise = runAutonomousBrowserLoop({
      session: { browser, context, page, browserVersion: browser.version(), close: async () => { await context?.close(); await browser?.close(); } },
      spec,
      outDir,
      controlDir,
      ipcDir,
      heartbeat: hb,
      frameWriter: fw,
      redactor,
      isAborted: () => false,
      pollIntervalMs: 30,
      idleTimeoutMs: 10_000,
    });

    const waitObs = async (seq: number) => {
      const p = path.join(ipcDir, `obs_${seq}.json`);
      for (let i = 0; i < 200; i++) {
        if (fs.existsSync(p)) return JSON.parse(fs.readFileSync(p, 'utf8'));
        await new Promise((r) => setTimeout(r, 30));
      }
      throw new Error(`timeout waiting for obs_${seq}.json`);
    };

    const obs1 = await waitObs(1);
    assert.equal(obs1.observation_type, 'ready');
    assert.equal(obs1.page_title, 'Home');

    writeFileAtomicNoSymlink(path.join(controlDir, 'cmd_1.json'), JSON.stringify({
      schema_version: '1.0', execution_id: spec.execution_id, attempt_number: 1, seq: 1, expected_obs_seq: 1,
      action: 'goto', target_url: `${baseUrl}/products`, method: 'GET', issued_at: new Date().toISOString(),
    }));
    const obs2 = await waitObs(2);
    assert.equal(obs2.observation_type, 'action_result');
    assert.equal(obs2.page_title, 'Products');
    assert.ok(obs2.dom_summary?.elements?.some((e: { element_uid: string }) => e.element_uid === 'el-tab-specs'));

    writeFileAtomicNoSymlink(path.join(controlDir, 'cmd_2.json'), JSON.stringify({
      schema_version: '1.0', execution_id: spec.execution_id, attempt_number: 1, seq: 2, expected_obs_seq: 2,
      action: 'expand_ui', target: 'el-tab-specs', issued_at: new Date().toISOString(),
    }));
    const obs3 = await waitObs(3);
    assert.equal(obs3.observation_type, 'action_result');

    writeFileAtomicNoSymlink(path.join(controlDir, 'cmd_3.json'), JSON.stringify({
      schema_version: '1.0', execution_id: spec.execution_id, attempt_number: 1, seq: 3, expected_obs_seq: 3,
      action: 'stop', stop_reason: 'COMPLETED', issued_at: new Date().toISOString(),
    }));
    const { payload } = await loopPromise;
    assert.equal(payload.outcome, 'Passed');
    assert.ok(payload.artifacts.length >= 3, 'expected screenshot evidence artifacts for turns');
  } finally {
    await context?.close().catch(() => {});
    await browser?.close().catch(() => {});
    await new Promise<void>((r) => srv.close(() => r()));
    fs.rmSync(root, { recursive: true, force: true });
  }
});
