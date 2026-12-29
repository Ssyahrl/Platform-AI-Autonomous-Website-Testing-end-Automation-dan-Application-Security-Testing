import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { chromium, type Browser, type BrowserContext, type Page } from 'playwright-core';
import type { BrowserSession } from '../src/browser';
import { runComprehensiveDiscoveryEngine } from '../src/explorer';
import type { HeartbeatWriter, LiveFrameWriter } from '../src/ipc';
import { SecretRedactor } from '../src/redactor';
import type { AuthSecretBundle, JobSpec } from '../src/types';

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

function makeSpec(targetUrl: string, params: Record<string, unknown> = {}, overrides: Partial<JobSpec> = {}): JobSpec {
  const u = new URL(targetUrl);
  return {
    schema_version: '1.2',
    execution_id: crypto.randomUUID(),
    plan_hash: 'b'.repeat(64),
    worker_type: 'playwright',
    attempt_number: 1,
    worker_id: 'pw-auth-test',
    module: 'exploration',
    heartbeat_interval_seconds: 10,
    runtime: {
      proxy_url: '',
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
      allowed_hosts: [u.host],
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
      max_ui_expansions_per_page: 2,
    },
    timeout_seconds: 60,
    parameters: {
      scan_mode: 'exploration',
      ...params,
    },
    ...overrides,
  };
}

function makeRunArgs(spec: JobSpec, session: BrowserSession, outDir: string, authBundle?: AuthSecretBundle) {
  const hb = { emit: () => {}, start: () => {}, stop: () => {} } as unknown as HeartbeatWriter;
  const fw = { writeFrame: () => {}, writeStep: () => {} } as unknown as LiveFrameWriter;
  return {
    session,
    spec,
    outDir,
    heartbeat: hb,
    frameWriter: fw,
    redactor: new SecretRedactor([]),
    authBundle,
    isAborted: () => false,
  };
}

function parseForm(body: string): URLSearchParams {
  return new URLSearchParams(body);
}

function readCookies(req: http.IncomingMessage): Record<string, string> {
  const out: Record<string, string> = {};
  const raw = req.headers.cookie || '';
  for (const part of raw.split(';')) {
    const idx = part.indexOf('=');
    if (idx > 0) {
      out[part.slice(0, idx).trim()] = part.slice(idx + 1).trim();
    }
  }
  return out;
}

async function withMockAuthSite(
  handler: (req: http.IncomingMessage, res: http.ServerResponse, body: string) => void,
  fn: (baseUrl: string, browser: Browser) => Promise<void>,
) {
  const server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => handler(req, res, Buffer.concat(chunks).toString('utf8')));
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address() as { port: number };
  const baseUrl = `http://127.0.0.1:${addr.port}`;
  const execPath = findLocalChromiumExecutable();
  const browser = await chromium.launch({ headless: true, executablePath: execPath });
  try {
    await fn(baseUrl, browser);
  } finally {
    await browser.close();
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
}

async function withSession(browser: Browser, fn: (session: BrowserSession) => Promise<void>) {
  const context: BrowserContext = await browser.newContext();
  const page: Page = await context.newPage();
  const session = {
    browser,
    context,
    page,
    close: async () => {
      await context.close();
    },
  } as unknown as BrowserSession;
  try {
    await fn(session);
  } finally {
    await context.close();
  }
}

test('E6-T02c: login success, protected route discovery, credential redaction, logout & cleanup', async () => {
  const secretPassword = 'SuperSecret#Auth2026!';
  const secretToken = 'sess_secret_9876543210_do_not_leak';
  const sessions = new Set<string>();
  let logoutHits = 0;

  await withMockAuthSite(
    (req, res, body) => {
      const cookies = readCookies(req);
      const isAuthed = Boolean(cookies.sid && sessions.has(cookies.sid));
      if (req.url === '/login' && req.method === 'GET') {
        res.writeHead(200, { 'content-type': 'text/html' });
        res.end(`<form method="POST" action="/login"><input name="username"/><input type="password" name="password"/><button type="submit">Log in</button></form>`);
        return;
      }
      if (req.url === '/login' && req.method === 'POST') {
        const form = parseForm(body);
        if (form.get('username') === 'qa_user' && form.get('password') === secretPassword) {
          sessions.add(secretToken);
          res.writeHead(302, { 'set-cookie': `sid=${secretToken}; HttpOnly; Path=/`, location: '/dashboard' });
          res.end();
          return;
        }
        res.writeHead(401, { 'content-type': 'text/html' });
        res.end(`<p>Invalid credentials</p><form method="POST" action="/login"><input name="username"/><input type="password" name="password"/><button type="submit">Log in</button></form>`);
        return;
      }
      if (req.url === '/logout' && req.method === 'POST') {
        logoutHits++;
        sessions.delete(cookies.sid || '');
        res.writeHead(302, { 'set-cookie': 'sid=; Max-Age=0; Path=/', location: '/login' });
        res.end();
        return;
      }
      if (req.url === '/dashboard') {
        if (!isAuthed) {
          res.writeHead(302, { location: '/login' });
          res.end();
          return;
        }
        res.writeHead(200, { 'content-type': 'text/html' });
        res.end(`<h1>Dashboard</h1><p>pw=${secretPassword} token=${secretToken}</p><a href="/profile">Profile</a><form method="POST" action="/logout"><button type="submit">Log out</button></form>`);
        return;
      }
      if (req.url === '/profile') {
        if (!isAuthed) {
          res.writeHead(302, { location: '/login' });
          res.end();
          return;
        }
        res.writeHead(200, { 'content-type': 'text/html' });
        res.end(`<h1>Profile</h1><button>Edit Preferences</button>`);
        return;
      }
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end(`<a href="/login">Login</a>`);
    },
    async (baseUrl, browser) => {
      const outDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sentriq-auth-ok-'));
      try {
        await withSession(browser, async (session) => {
          const authBundle: AuthSecretBundle = {
            target_accounts: {
              qa_primary: { username: 'qa_user', password: secretPassword },
            },
          };
          const spec = makeSpec(baseUrl, {
            auth_discovery: {
              enabled: true,
              login_path: '/login',
              logout_path: '/logout',
              protected_paths: ['/dashboard', '/profile'],
            },
          });
          const out = await runComprehensiveDiscoveryEngine(makeRunArgs(spec, session, outDir, authBundle));
          const payload = out.payload;
          assert.equal(payload.outcome, 'Passed');
          const m = payload.metrics as Record<string, unknown>;
          assert.equal(m.auth_discovery_enabled, true);
          assert.equal(m.auth_status, 'AUTHENTICATED_SUCCESS');
          assert.equal(m.auth_context, 'auth:qa_primary');
          assert.equal(m.logout_performed, true);
          assert.equal(m.cookies_cleared, true);
          assert.equal(m.credentials_redacted, true);
          assert.ok((m.authenticated_pages_visited as number) >= 2);
          assert.equal(logoutHits, 1);
          assert.equal((await session.context.cookies()).length, 0);

          const jsonl = fs.readFileSync(path.join(outDir, 'inventory', 'elements.v1_2.jsonl'), 'utf8');
          assert.ok(jsonl.includes('/dashboard'), 'dashboard page should be recorded');
          assert.ok(jsonl.includes('/profile'), 'profile page should be recorded');
          assert.ok(jsonl.includes('auth:qa_primary'), 'authenticated records must link auth_context');
          assert.ok(!jsonl.includes(secretPassword), 'password must never appear in inventory');
          assert.ok(!jsonl.includes(secretToken), 'session token must never appear in inventory');
          assert.ok(!JSON.stringify(payload).includes(secretPassword), 'password must never appear in result.json');
          assert.ok(!JSON.stringify(payload).includes(secretToken), 'session token must never appear in result.json');
        });
      } finally {
        fs.rmSync(outDir, { recursive: true, force: true });
      }
    },
  );
});

test('E6-T02c: missing credentials fail closed with AUTHENTICATED_BLOCKED & AUTH_REQUIRED', async () => {
  await withMockAuthSite(
    (_req, res) => {
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end('<h1>Public</h1>');
    },
    async (baseUrl, browser) => {
      const outDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sentriq-auth-missing-'));
      try {
        await withSession(browser, async (session) => {
          const spec = makeSpec(baseUrl, { auth_discovery: { enabled: true } });
          const out = await runComprehensiveDiscoveryEngine(makeRunArgs(spec, session, outDir, undefined));
          const payload = out.payload;
          assert.equal(payload.outcome, 'Blocked');
          const m = payload.metrics as Record<string, unknown>;
          assert.equal(m.auth_status, 'AUTHENTICATED_BLOCKED');
          assert.equal(m.auth_barrier_code, 'AUTH_REQUIRED');
          assert.equal(m.qa_assistance_required, true);
        });
      } finally {
        fs.rmSync(outDir, { recursive: true, force: true });
      }
    },
  );
});

test('E6-T02c: authorized dummy registration creates account and explores protected pages', async () => {
  let registered = false;
  await withMockAuthSite(
    (req, res, body) => {
      const cookies = readCookies(req);
      if (req.url === '/register' && req.method === 'GET') {
        res.writeHead(200, { 'content-type': 'text/html' });
        res.end(`<form method="POST" action="/register"><input name="username"/><input type="email" name="email"/><input type="password" name="password"/><input type="password" name="confirm_password"/><button type="submit">Register</button></form>`);
        return;
      }
      if (req.url === '/register' && req.method === 'POST') {
        const form = parseForm(body);
        assert.equal(form.get('email'), 'dummy_qa@example.test');
        registered = true;
        res.writeHead(302, { 'set-cookie': 'sid=reg_sess; HttpOnly; Path=/', location: '/dashboard' });
        res.end();
        return;
      }
      if (req.url === '/dashboard' && cookies.sid === 'reg_sess') {
        res.writeHead(200, { 'content-type': 'text/html' });
        res.end(`<h1>Member Dashboard</h1><button>View Orders</button>`);
        return;
      }
      if (req.url === '/logout' && req.method === 'POST') {
        res.writeHead(200, { 'set-cookie': 'sid=; Max-Age=0; Path=/' });
        res.end('ok');
        return;
      }
      res.writeHead(302, { location: '/register' });
      res.end();
    },
    async (baseUrl, browser) => {
      const outDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sentriq-auth-reg-'));
      try {
        await withSession(browser, async (session) => {
          const regPw = 'DummyReg#2026!';
          const authBundle: AuthSecretBundle = {
            registration_account: {
              account_id: '00000000-0000-4000-8000-000000000001',
              account_label: 'dummy_reg',
              username: 'dummy_qa',
              email: 'dummy_qa@example.test',
              password: regPw,
            },
          };
          const spec = makeSpec(baseUrl, {
            auth_discovery: {
              enabled: true,
              allow_dummy_registration: true,
              register_path: '/register',
              protected_paths: ['/dashboard'],
            },
          });
          const out = await runComprehensiveDiscoveryEngine(makeRunArgs(spec, session, outDir, authBundle));
          const payload = out.payload;
          assert.equal(registered, true);
          assert.equal(payload.outcome, 'Passed');
          const m = payload.metrics as Record<string, unknown>;
          assert.equal(m.auth_status, 'AUTHENTICATED_SUCCESS');
          assert.equal(m.auth_context, 'auth:dummy_reg');
          assert.ok(!JSON.stringify(payload).includes(regPw));
        });
      } finally {
        fs.rmSync(outDir, { recursive: true, force: true });
      }
    },
  );
});

test('E6-T02c: invalid credentials, locked account, CAPTCHA, MFA, OTP, access denied fail without bypass', async () => {
  const cases: Array<{ name: string; postHtml: string; preHtml?: string; expectedStatus: string; expectedBarrier: string }> = [
    {
      name: 'invalid_credentials',
      postHtml: `<p>Invalid credentials</p><form method="POST" action="/login"><input name="username"/><input type="password" name="password"/><button type="submit">Log in</button></form>`,
      expectedStatus: 'AUTHENTICATED_FAILED',
      expectedBarrier: 'INVALID_CREDENTIALS',
    },
    {
      name: 'account_locked',
      postHtml: `<p>Account is locked due to too many failed attempts.</p>`,
      expectedStatus: 'AUTHENTICATED_BLOCKED',
      expectedBarrier: 'ACCOUNT_LOCKED',
    },
    {
      name: 'captcha_barrier',
      preHtml: `<div data-testid="mock-captcha">Verify you are human</div><form method="POST" action="/login"><input name="username"/><input type="password" name="password"/><button type="submit">Log in</button></form>`,
      postHtml: ``,
      expectedStatus: 'AUTHENTICATED_BLOCKED',
      expectedBarrier: 'CAPTCHA_BARRIER',
    },
    {
      name: 'mfa_barrier',
      postHtml: `<p>Two-factor authentication required via authenticator app.</p>`,
      expectedStatus: 'AUTHENTICATED_BLOCKED',
      expectedBarrier: 'MFA_BARRIER',
    },
    {
      name: 'otp_barrier',
      postHtml: `<p>Enter the verification code sent to your device.</p><input autocomplete="one-time-code" name="otp"/>`,
      expectedStatus: 'AUTHENTICATED_BLOCKED',
      expectedBarrier: 'OTP_BARRIER',
    },
    {
      name: 'access_denied',
      postHtml: `<p>Access denied for this role.</p>`,
      expectedStatus: 'AUTHENTICATED_BLOCKED',
      expectedBarrier: 'ACCESS_DENIED',
    },
  ];

  for (const tc of cases) {
    await withMockAuthSite(
      (req, res) => {
        if (req.url === '/login' && req.method === 'GET') {
          res.writeHead(200, { 'content-type': 'text/html' });
          res.end(tc.preHtml || `<form method="POST" action="/login"><input name="username"/><input type="password" name="password"/><button type="submit">Log in</button></form>`);
          return;
        }
        if (req.url === '/login' && req.method === 'POST') {
          res.writeHead(tc.name === 'access_denied' ? 403 : 200, { 'content-type': 'text/html' });
          res.end(tc.postHtml);
          return;
        }
        res.writeHead(200, { 'content-type': 'text/html' });
        res.end('<p>home</p>');
      },
      async (baseUrl, browser) => {
        const outDir = fs.mkdtempSync(path.join(os.tmpdir(), `sentriq-auth-${tc.name}-`));
        try {
          await withSession(browser, async (session) => {
            const authBundle: AuthSecretBundle = {
              target_accounts: { qa: { username: 'qa_user', password: 'WrongPassword#123' } },
            };
            const spec = makeSpec(baseUrl, { auth_discovery: { enabled: true, login_path: '/login' } });
            const out = await runComprehensiveDiscoveryEngine(makeRunArgs(spec, session, outDir, authBundle));
          const payload = out.payload;
            const m = payload.metrics as Record<string, unknown>;
            assert.equal(m.auth_status, tc.expectedStatus, `${tc.name}: auth_status`);
            assert.equal(m.auth_barrier_code, tc.expectedBarrier, `${tc.name}: auth_barrier_code`);
            assert.equal(m.qa_assistance_required, true, `${tc.name}: qa_assistance_required`);
            assert.ok(!JSON.stringify(payload).includes('WrongPassword#123'), `${tc.name}: password leaked`);
          });
        } finally {
          fs.rmSync(outDir, { recursive: true, force: true });
        }
      },
    );
  }
});

test('E6-T02c: mid-crawl session expiry reports AUTHENTICATED_PARTIAL and isolates sessions across executions', async () => {
  let profileHits = 0;
  await withMockAuthSite(
    (req, res) => {
      const cookies = readCookies(req);
      if (req.url === '/login' && req.method === 'GET') {
        res.writeHead(200, { 'content-type': 'text/html' });
        res.end(`<form method="POST" action="/login"><input name="username"/><input type="password" name="password"/><button type="submit">Log in</button></form>`);
        return;
      }
      if (req.url === '/login' && req.method === 'POST') {
        res.writeHead(302, { 'set-cookie': 'sid=exec1_only; HttpOnly; Path=/', location: '/dashboard' });
        res.end();
        return;
      }
      if (req.url === '/dashboard') {
        if (!cookies.sid) {
          res.writeHead(302, { location: '/login' });
          res.end();
          return;
        }
        res.writeHead(200, { 'content-type': 'text/html' });
        res.end(`<h1>Dashboard</h1><a href="/profile">Profile</a>`);
        return;
      }
      if (req.url === '/profile') {
        profileHits++;
        res.writeHead(302, { location: '/login?expired=1' });
        res.end();
        return;
      }
      if (req.url === '/logout' && req.method === 'POST') {
        res.writeHead(200, { 'set-cookie': 'sid=; Max-Age=0; Path=/' });
        res.end('ok');
        return;
      }
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end(`<p>public</p>`);
    },
    async (baseUrl, browser) => {
      const outDir1 = fs.mkdtempSync(path.join(os.tmpdir(), 'sentriq-auth-exp1-'));
      const outDir2 = fs.mkdtempSync(path.join(os.tmpdir(), 'sentriq-auth-iso2-'));
      try {
        // Execution 1: authenticated, then expires on /profile.
        await withSession(browser, async (session1) => {
          const authBundle: AuthSecretBundle = { target_accounts: { qa: { username: 'qa', password: 'Pass#2026' } } };
          const spec1 = makeSpec(baseUrl, {
            auth_discovery: { enabled: true, login_path: '/login', protected_paths: ['/dashboard', '/profile'] },
          });
          const out1 = await runComprehensiveDiscoveryEngine(makeRunArgs(spec1, session1, outDir1, authBundle));
          const p1 = out1.payload;
          const m1 = p1.metrics as Record<string, unknown>;
          assert.ok(profileHits >= 1);
          assert.equal(m1.auth_status, 'AUTHENTICATED_PARTIAL');
          assert.equal(m1.auth_barrier_code, 'SESSION_EXPIRED');
          assert.equal(m1.session_expired_during_crawl, true);
          assert.equal(m1.cookies_cleared, true);
        });

        // Execution 2: brand new isolated context must have zero leaked session cookie.
        await withSession(browser, async (session2) => {
          assert.equal((await session2.context.cookies()).length, 0);
          const spec2 = makeSpec(baseUrl); // anonymous discovery regression
          const out2 = await runComprehensiveDiscoveryEngine(makeRunArgs(spec2, session2, outDir2, undefined));
          const p2 = out2.payload;
          assert.equal(p2.outcome, 'Passed');
          assert.equal((p2.metrics as Record<string, unknown>).auth_discovery_enabled, undefined);
        });
      } finally {
        fs.rmSync(outDir1, { recursive: true, force: true });
        fs.rmSync(outDir2, { recursive: true, force: true });
      }
    },
  );
});
