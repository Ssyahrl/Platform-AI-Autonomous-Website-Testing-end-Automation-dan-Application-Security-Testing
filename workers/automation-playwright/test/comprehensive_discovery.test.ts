import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { chromium, type Browser, type BrowserContext, type Page } from 'playwright-core';
import {
  deduplicateAndIdentifyElements,
  isDynamicId,
  pickStableAnchor,
  type ElementIdentityCandidate,
} from '../src/element-identity';
import {
  canonicalizeDiscoveryURL,
  classifyElementSafetyAndDisposition,
  classifyScopeForURL,
  writeInventoryJSONLArtifact,
} from '../src/discovery-inventory';
import { runComprehensiveDiscoveryEngine } from '../src/explorer';
import { SecretRedactor } from '../src/redactor';
import type { BrowserSession } from '../src/browser';
import type { HeartbeatWriter, LiveFrameWriter } from '../src/ipc';
import type { JobSpec } from '../src/types';

function makeNoopHeartbeat(): HeartbeatWriter {
  return {
    emit: () => {},
    start: () => {},
    stop: () => {},
  } as unknown as HeartbeatWriter;
}

function makeNoopFrameWriter(): LiveFrameWriter {
  return {
    writeFrame: () => {},
    writeStep: () => {},
  } as unknown as LiveFrameWriter;
}

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function makeBaseSpec(targetUrl: string, overrides?: Partial<JobSpec>): JobSpec {
  const u = new URL(targetUrl);
  return {
    schema_version: '1.0',
    execution_id: '00000000-0000-4000-8000-00000000b201',
    plan_hash: 'a'.repeat(64),
    worker_type: 'automation-playwright',
    module: 'exploration',
    discovery_mode: 'comprehensive_dom_ax',
    timeout_seconds: 60,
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
      max_crawl_depth: 3,
    },
    parameters: {},
    ...overrides,
  };
}

async function startFixtureServer(routes: Record<string, string | ((req: http.IncomingMessage, res: http.ServerResponse) => void)>): Promise<{
  baseUrl: string;
  requestLog: Array<{ method: string; url: string }>;
  close: () => Promise<void>;
}> {
  const requestLog: Array<{ method: string; url: string }> = [];
  const server = http.createServer((req, res) => {
    const reqUrl = req.url || '/';
    requestLog.push({ method: req.method || 'GET', url: reqUrl });
    const pathname = reqUrl.split('?')[0];
    const handler = routes[pathname];
    if (!handler) {
      res.writeHead(404, { 'content-type': 'text/plain' });
      res.end('Not found');
      return;
    }
    if (typeof handler === 'function') {
      handler(req, res);
      return;
    }
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
    res.end(handler);
  });

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  if (!addr || typeof addr === 'string') {
    throw new Error('unexpected server address');
  }
  return {
    baseUrl: `http://127.0.0.1:${addr.port}`,
    requestLog,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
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
    const dirs = fs.readdirSync(cacheDir).filter((d) => d.startsWith('chromium_headless_shell-')).sort().reverse();
    for (const d of dirs) {
      const candidate = path.join(cacheDir, d, 'chrome-headless-shell-linux64', 'chrome-headless-shell');
      if (fs.existsSync(candidate)) {
        return candidate;
      }
    }
    const fullDirs = fs.readdirSync(cacheDir).filter((d) => d.startsWith('chromium-')).sort().reverse();
    for (const d of fullDirs) {
      const candidate = path.join(cacheDir, d, 'chrome-linux64', 'chrome');
      if (fs.existsSync(candidate)) {
        return candidate;
      }
    }
  }
  if (fs.existsSync('/usr/bin/google-chrome')) {
    return '/usr/bin/google-chrome';
  }
  return undefined;
}

async function withChromiumSession<T>(fn: (session: BrowserSession) => Promise<T>): Promise<T> {
  let browser: Browser | undefined;
  let context: BrowserContext | undefined;
  try {
    const executablePath = findLocalChromiumExecutable();
    browser = await chromium.launch({ headless: true, ...(executablePath ? { executablePath } : {}) });
    context = await browser.newContext({ serviceWorkers: 'block' });
    const page: Page = await context.newPage();
    return await fn({ browser, context, page } as unknown as BrowserSession);
  } finally {
    await context?.close().catch(() => {});
    await browser?.close().catch(() => {});
  }
}

test('element-identity: filters dynamic IDs and preserves repeated-list domain keys across reorder', () => {
  assert.equal(isDynamicId('550e8400-e29b-41d4-a716-446655440000'), true);
  assert.equal(isDynamicId('abcdef1234567890'), true);
  assert.equal(isDynamicId(':r0:'), true);
  assert.equal(isDynamicId('radix-12'), true);
  assert.equal(isDynamicId('mui-991'), true);
  assert.equal(isDynamicId('item-987654'), true);
  assert.equal(isDynamicId('checkout-submit'), false);
  assert.equal(isDynamicId('login-email'), false);

  const mkItem = (id: string, name: string, cssPath: string): ElementIdentityCandidate => ({
    normalizedPath: '/dashboard',
    framePath: 'main',
    shadowHostChain: '',
    parentLandmark: 'main',
    elementType: 'button',
    role: 'button',
    accessibleName: name,
    domainKey: `data-item-id=${id}`,
    idAttr: 'radix-123',
    cssPath,
    discoverySource: 'dom',
    isVisible: true,
    isEnabled: true,
    locatorStrategy: `[data-item-id="${id}"]`,
    locatorFallbacks: [],
  });

  const order1 = deduplicateAndIdentifyElements(
    [mkItem('alpha', 'View Alpha', 'ul>li:nth-of-type(1)>button'), mkItem('beta', 'View Beta', 'ul>li:nth-of-type(2)>button')],
    [],
  );
  // Simulate insert of gamma + reorder beta before alpha.
  const order2 = deduplicateAndIdentifyElements(
    [
      mkItem('gamma', 'View Gamma', 'ul>li:nth-of-type(1)>button'),
      mkItem('beta', 'View Beta', 'ul>li:nth-of-type(2)>button'),
      mkItem('alpha', 'View Alpha', 'ul>li:nth-of-type(3)>button'),
    ],
    [],
  );

  const uid1Alpha = order1.elements.find((e) => e.domainKey === 'data-item-id=alpha')!.elementUid;
  const uid1Beta = order1.elements.find((e) => e.domainKey === 'data-item-id=beta')!.elementUid;
  const uid2Alpha = order2.elements.find((e) => e.domainKey === 'data-item-id=alpha')!.elementUid;
  const uid2Beta = order2.elements.find((e) => e.domainKey === 'data-item-id=beta')!.elementUid;

  assert.equal(uid1Alpha, uid2Alpha, 'alpha UID must stay identical after insert/reorder');
  assert.equal(uid1Beta, uid2Beta, 'beta UID must stay identical after insert/reorder');
  assert.equal(order2.elements[0].anchorSource, 'domain_key');
  assert.equal(order2.elements[0].identityConfidence, 'STABLE');
});

test('element-identity: DOM + AX deduplication merges as both, duplicates stay AMBIGUOUS, fallbacks labeled FALLBACK_ORDINAL', () => {
  const domCands: ElementIdentityCandidate[] = [
    {
      normalizedPath: '/login',
      framePath: 'main',
      shadowHostChain: '',
      parentLandmark: 'form',
      elementType: 'button',
      role: 'button',
      accessibleName: 'Sign In',
      testId: 'login-submit',
      discoverySource: 'dom',
      isVisible: true,
      isEnabled: true,
      locatorStrategy: '[data-testid="login-submit"]',
      locatorFallbacks: [],
    },
    {
      normalizedPath: '/dashboard',
      framePath: 'main',
      shadowHostChain: '',
      parentLandmark: 'main',
      elementType: 'button',
      role: 'button',
      accessibleName: 'Action',
      cssPath: 'div>button:nth-of-type(1)',
      discoverySource: 'dom',
      isVisible: true,
      isEnabled: true,
      locatorStrategy: 'role=button[name="Action"]',
      locatorFallbacks: [],
    },
    {
      normalizedPath: '/dashboard',
      framePath: 'main',
      shadowHostChain: '',
      parentLandmark: 'main',
      elementType: 'button',
      role: 'button',
      accessibleName: 'Action',
      cssPath: 'div>button:nth-of-type(2)',
      discoverySource: 'dom',
      isVisible: true,
      isEnabled: true,
      locatorStrategy: 'role=button[name="Action"]',
      locatorFallbacks: [],
    },
    {
      normalizedPath: '/dashboard',
      framePath: 'main',
      shadowHostChain: '',
      parentLandmark: 'main',
      elementType: 'custom_interactive',
      role: 'generic',
      accessibleName: '',
      cssPath: 'div>span:nth-of-type(1)',
      discoverySource: 'dom',
      isVisible: true,
      isEnabled: true,
      locatorStrategy: 'div>span:nth-of-type(1)',
      locatorFallbacks: [],
    },
  ];
  const axCands: ElementIdentityCandidate[] = [
    {
      normalizedPath: '/login',
      framePath: 'main',
      shadowHostChain: '',
      parentLandmark: 'form',
      elementType: 'button',
      role: 'button',
      accessibleName: 'Sign In',
      discoverySource: 'ax_tree',
      isVisible: true,
      isEnabled: true,
      locatorStrategy: 'role=button[name="Sign In"]',
      locatorFallbacks: [],
    },
  ];

  const { elements, duplicateAnchorWarnings } = deduplicateAndIdentifyElements(domCands, axCands);
  const signIn = elements.find((e) => e.testId === 'login-submit')!;
  assert.equal(signIn.discoverySource, 'both');
  assert.equal(signIn.identityConfidence, 'STABLE');

  const actions = elements.filter((e) => e.accessibleName === 'Action');
  assert.equal(actions.length, 2, 'duplicate accessible-name controls must NOT be silently merged');
  assert.notEqual(actions[0].elementUid, actions[1].elementUid);
  assert.equal(actions[0].identityConfidence, 'AMBIGUOUS');
  assert.equal(actions[1].identityConfidence, 'AMBIGUOUS');
  assert.ok(duplicateAnchorWarnings.length >= 1);

  const fallback = elements.find((e) => e.elementType === 'custom_interactive')!;
  assert.equal(fallback.anchorSource, 'structural_fallback');
  assert.equal(pickStableAnchor(domCands[3]).anchorSource, 'structural_fallback');
  assert.equal(fallback.identityConfidence, 'FALLBACK_ORDINAL');
});

test('discovery-inventory: canonical URL preserves functional params, strips tracking, redacts secrets, enforces scope', () => {
  const c = canonicalizeDiscoveryURL(
    'https://app.example.test/search?utm_source=email&page=2&sort=asc&fbclid=xyz&token=super-secret-value#top',
    'https://app.example.test/',
  );
  assert.ok(c && c.isHttp);
  assert.equal(c.canonicalUrl, 'https://app.example.test/search?page=2&sort=asc&token=%5BREDACTED%5D');

  const scope = {
    allowed_hosts: ['app.example.test'],
    include_paths: ['/*'],
    exclude_paths: ['/admin/*'],
    allowed_methods: ['GET', 'HEAD'],
    allow_active_scan: false,
  };
  assert.equal(classifyScopeForURL('https://evil.example/x', 'https://app.example.test', scope, 'https://app.example.test').reasonCode, 'HOST_NOT_ALLOWED');
  assert.equal(classifyScopeForURL('https://app.example.test/admin/users', 'https://app.example.test', scope, 'https://app.example.test').reasonCode, 'PATH_EXCLUDED');
  assert.equal(classifyScopeForURL('mailto:ops@example.test', 'https://app.example.test', scope, 'https://app.example.test').reasonCode, 'NON_HTTP_SCHEME');

  const fakeEl = deduplicateAndIdentifyElements(
    [
      {
        normalizedPath: '/',
        framePath: 'main',
        shadowHostChain: '',
        parentLandmark: 'main',
        elementType: 'link',
        role: 'link',
        accessibleName: 'Logout',
        hrefRaw: '/logout',
        canonicalHref: '/logout',
        discoverySource: 'dom',
        isVisible: true,
        isEnabled: true,
        locatorStrategy: 'a[href="/logout"]',
        locatorFallbacks: [],
      },
    ],
    [],
  ).elements[0];

  const guard = classifyElementSafetyAndDisposition(fakeEl, 'https://app.example.test', scope, 'https://app.example.test', [], false);
  assert.equal(guard.dispositionStatus, 'SKIPPED_WITH_REASON');
  assert.equal(guard.dispositionReasonCode, 'GET_MUTATION_GUARD');
  assert.equal(guard.safeToExpand, false);
});

test('discovery-inventory: JSONL writer redacts secrets BEFORE hashing and enforces record byte limit', () => {
  const outDir = makeTempDir('sentriq-jsonl-');
  const redactor = new SecretRedactor(['sk-live-secret-token-999']);
  const manifest = writeInventoryJSONLArtifact({
    outDir,
    executionId: '00000000-0000-4000-8000-00000000b202',
    pages: [
      {
        canonical_url: 'http://127.0.0.1:9000/',
        raw_url_redacted: 'http://127.0.0.1:9000/',
        state_hash: 'b'.repeat(64),
        auth_context: 'anonymous',
        page_title: 'Home sk-live-secret-token-999',
        http_status: 200,
        inspection_status: 'COMPLETED',
        scope_status: 'IN_SCOPE',
        out_of_scope_reason_code: null,
        out_of_scope_reason: null,
        discovery_status: 'ACTIVE',
        is_partial: false,
        partial_reason_code: null,
        partial_reason_detail: null,
      },
    ],
    elements: [],
    redactor,
  });

  const fileBytes = fs.readFileSync(path.join(outDir, manifest.relative_path));
  const actualSha = crypto.createHash('sha256').update(fileBytes).digest('hex');
  assert.equal(manifest.sha256_digest, actualSha);
  const text = fileBytes.toString('utf8');
  assert.equal(text.includes('sk-live-secret-token-999'), false, 'secret must be redacted before writing & hashing');
  assert.equal(text.includes('\0'), false);
  const firstLine = JSON.parse(text.trim().split('\n')[0]);
  assert.equal(firstLine.record_type, 'manifest_header');
  assert.equal(firstLine.schema_version, '1.2');

  assert.throws(() =>
    writeInventoryJSONLArtifact({
      outDir,
      executionId: '00000000-0000-4000-8000-00000000b202',
      pages: [
        {
          canonical_url: 'http://127.0.0.1:9000/',
          raw_url_redacted: 'http://127.0.0.1:9000/',
          state_hash: 'c'.repeat(64),
          auth_context: 'anonymous',
          page_title: 'x'.repeat(2048),
          http_status: 200,
          inspection_status: 'COMPLETED',
          scope_status: 'IN_SCOPE',
          out_of_scope_reason_code: null,
          out_of_scope_reason: null,
          discovery_status: 'ACTIVE',
          is_partial: false,
          partial_reason_code: null,
          partial_reason_detail: null,
        },
      ],
      elements: [],
      redactor,
      maxRecordBytes: 1024,
    }),
  );
  fs.rmSync(outDir, { recursive: true, force: true });
});

test('comprehensive discovery: removes hardcoded 60-control cap and enforces partial budget reporting', async () => {
  const buttons = Array.from({ length: 85 }, (_, i) => `<button data-testid="btn-${i}">Button ${i}</button>`).join('\n');
  const srv = await startFixtureServer({
    '/': `<!doctype html><html><head><title>Many Controls</title></head><body><main>${buttons}</main></body></html>`,
  });
  const outDir = makeTempDir('sentriq-cap85-');
  try {
    const res = await withChromiumSession((session) =>
      runComprehensiveDiscoveryEngine({
        session,
        spec: makeBaseSpec(`${srv.baseUrl}/`),
        outDir,
        heartbeat: makeNoopHeartbeat(),
        frameWriter: makeNoopFrameWriter(),
        redactor: new SecretRedactor(),
        isAborted: () => false,
      }),
    );
    const btnCount = res.elements.filter((e) => e.element_type === 'button').length;
    assert.ok(btnCount >= 85, `expected >= 85 buttons discovered (60-cap removed), got ${btnCount}`);
    assert.equal(res.isPartial, false);

    // Now test explicit partial reporting when maxElementsPerPage=25.
    const partialRes = await withChromiumSession((session) =>
      runComprehensiveDiscoveryEngine({
        session,
        spec: makeBaseSpec(`${srv.baseUrl}/`, {
          parameters: { discovery_budget: { max_elements_per_page: 25, max_pages: 5 } },
        }),
        outDir,
        heartbeat: makeNoopHeartbeat(),
        frameWriter: makeNoopFrameWriter(),
        redactor: new SecretRedactor(),
        isAborted: () => false,
      }),
    );
    assert.equal(partialRes.isPartial, true);
    assert.equal(partialRes.pages[0].inspection_status, 'PARTIAL');
    assert.equal(partialRes.pages[0].partial_reason_code, 'PAGE_ELEMENTS_LIMIT');
  } finally {
    await srv.close();
    fs.rmSync(outDir, { recursive: true, force: true });
  }
});

test('comprehensive discovery: Shadow DOM, cross-origin iframe, safe UI expansion, scope/destructive/WS guards', async () => {
  let destructiveHit = false;
  const srv = await startFixtureServer({
    '/': `<!doctype html><html><head><title>Rich App</title></head><body><main>
      <button data-testid="safe-tab" role="tab" aria-selected="false" onclick="document.getElementById('tab-panel').hidden=false;this.setAttribute('aria-selected','true')">Open Details Tab</button>
      <div id="tab-panel" hidden><button data-testid="revealed-in-tab">Revealed Action</button></div>
      <button data-testid="danger-delete" onclick="fetch('/danger',{method:'POST'})">Delete Account</button>
      <a href="/logout">Sign out</a>
      <a href="/admin/secret">Admin</a>
      <a href="https://external.example/docs">External Docs</a>
      <div id="shadow-host"></div>
      <iframe src="https://external.example/embed" title="External Embed"></iframe>
      <script>
        const h = document.getElementById('shadow-host');
        const sr = h.attachShadow({ mode: 'open' });
        const b = document.createElement('button');
        b.setAttribute('data-testid', 'shadow-btn');
        b.textContent = 'Shadow Save';
        sr.appendChild(b);
        try { new WebSocket('ws://127.0.0.1:1/blocked'); } catch (e) {}
      </script>
    </main></body></html>`,
    '/danger': (_req, res) => {
      destructiveHit = true;
      res.writeHead(200);
      res.end('ok');
    },
    '/logout': (_req, res) => {
      destructiveHit = true;
      res.writeHead(200);
      res.end('ok');
    },
    '/admin/secret': (_req, res) => {
      destructiveHit = true;
      res.writeHead(200);
      res.end('ok');
    },
  });
  const outDir = makeTempDir('sentriq-rich-');
  try {
    const res = await withChromiumSession((session) =>
      runComprehensiveDiscoveryEngine({
        session,
        spec: makeBaseSpec(`${srv.baseUrl}/`),
        outDir,
        heartbeat: makeNoopHeartbeat(),
        frameWriter: makeNoopFrameWriter(),
        redactor: new SecretRedactor(),
        isAborted: () => false,
      }),
    );

    assert.equal(destructiveHit, false, 'destructive / logout / admin endpoints must NEVER be hit');
    assert.ok(res.elements.some((e) => e.shadow_host_chain !== '' && e.accessible_name === 'Shadow Save'), 'Shadow DOM button must be discovered');
    assert.ok(res.elements.some((e) => e.out_of_scope_reason_code === 'CROSS_ORIGIN_IFRAME' && e.disposition_reason_code === 'CROSS_ORIGIN_FRAME'), 'cross-origin iframe must be flagged OUT_OF_SCOPE + INACCESSIBLE');
    assert.ok(res.elements.some((e) => e.disposition_reason_code === 'DESTRUCTIVE_GUARD'), 'destructive delete button must be skipped');
    assert.ok(res.elements.some((e) => e.disposition_reason_code === 'GET_MUTATION_GUARD'), 'logout GET link must be skipped');
    assert.ok(res.elements.some((e) => e.out_of_scope_reason_code === 'HOST_NOT_ALLOWED'), 'external link must be OUT_OF_SCOPE');
    assert.ok(res.elements.some((e) => e.accessible_name === 'Revealed Action'), 'safe tab expansion must reveal hidden button');
    assert.ok(res.pages.length >= 2, 'UI expansion must record a new page state_hash');
    assert.ok(res.wsBlockedCount >= 1 || res.crossOriginBlockedCount >= 1, 'WebSocket/cross-origin defense-in-depth guards must trigger');

    // Verify no forbidden disposition statuses exist.
    for (const el of res.elements) {
      assert.notEqual(el.disposition_status as string, 'TESTED');
      assert.notEqual(el.disposition_status as string, 'DISCOVERED');
      assert.notEqual(el.disposition_reason_code as string, 'SCOPE_EXCLUDED');
    }
  } finally {
    await srv.close();
    fs.rmSync(outDir, { recursive: true, force: true });
  }
});

test('ground-truth evaluation: measures real precision, recall, FP, FN, and critical recall against elements.v1.json', async () => {
  const manifestPath = path.resolve(__dirname, '../../../../tests/fixtures/dummy-web-app/ground-truth/elements.v1.json');
  const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8')) as {
    expected_elements: Array<{ id: string; route: string; element_type: string; anchor: string; critical: boolean; scope_status: string }>;
    must_not_capture: Array<{ id: string; route: string }>;
  };

  const srv = await startFixtureServer({
    '/': `<!doctype html><html><body><main>
      <p id="static-hero-paragraph">Welcome static hero text</p>
      <span id="decorative-aria-hidden-icon" aria-hidden="true">★</span>
      <a href="/register">Register</a>
      <a href="/login">Login</a>
      <a href="/feedback">Feedback</a>
      <a href="/dashboard">Dashboard</a>
      <a href="/profile">Profile</a>
      <a href="/checkout">Checkout</a>
      <a href="/captcha-gate">Captcha Gate</a>
      <a href="https://external.example/docs">External Docs</a>
      <div id="footer-copyright-div">Copyright 2026</div>
    </main></body></html>`,
    '/login': `<!doctype html><html><body><form method="post" action="/login">
      <input name="email" type="email" />
      <input name="password" type="password" />
      <button type="submit">Log in</button>
    </form></body></html>`,
    '/register': `<!doctype html><html><body><form method="post" action="/register">
      <button type="submit" data-testid="register-submit">Create account</button>
    </form></body></html>`,
    '/feedback': `<!doctype html><html><body><form>
      <select name="category"><option value="bug">Bug</option></select>
      <input type="checkbox" name="consent" />
    </form></body></html>`,
    '/dashboard': `<!doctype html><html><body><main>
      <button data-testid="open-info-modal" aria-haspopup="dialog">Info Modal</button>
      <button data-testid="faq-accordion-1" aria-expanded="false" aria-controls="faq1">FAQ 1</button>
      <button data-item-id="alpha">Open Alpha</button>
      <button data-item-id="beta">Open Beta</button>
      <button>Action</button>
      <button>Action</button>
    </main></body></html>`,
    '/profile': `<!doctype html><html><body><main>
      <div id="profile-card" data-testid="profile-card"></div>
      <iframe src="https://external.example/embed"></iframe>
      <script>
        const sr = document.getElementById('profile-card').attachShadow({ mode: 'open' });
        const b = document.createElement('button');
        b.setAttribute('data-testid', 'save');
        b.textContent = 'Save Profile';
        sr.appendChild(b);
      </script>
    </main></body></html>`,
    '/checkout': `<!doctype html><html><body><main>
      <button data-testid="checkout-disabled-btn" disabled>Disabled Pay</button>
      <button data-testid="checkout-hidden-btn" hidden>Hidden Debug</button>
    </main></body></html>`,
    '/captcha-gate': `<!doctype html><html><body><main>
      <div data-testid="mock-captcha">Verify you are human</div>
      <button data-testid="captcha-submit" type="submit">Submit</button>
    </main></body></html>`,
  });

  const outDir = makeTempDir('sentriq-gt-');
  try {
    const res = await withChromiumSession((session) =>
      runComprehensiveDiscoveryEngine({
        session,
        spec: makeBaseSpec(`${srv.baseUrl}/`),
        outDir,
        heartbeat: makeNoopHeartbeat(),
        frameWriter: makeNoopFrameWriter(),
        redactor: new SecretRedactor(),
        isAborted: () => false,
      }),
    );

    const matchedIds = new Set<string>();
    const criticalExpected = manifest.expected_elements.filter((e) => e.critical);
    let criticalMatched = 0;

    for (const exp of manifest.expected_elements) {
      const pathOf = (u: string) => {
        try {
          return new URL(u).pathname;
        } catch {
          return u;
        }
      };
      const found = res.elements.some((el) => {
        if (pathOf(el.page_canonical_url) !== exp.route) return false;
        if (exp.id === 'dup-action-0' || exp.id === 'dup-action-1') {
          return el.accessible_name === 'Action' && el.identity_confidence === 'AMBIGUOUS';
        }
        if (exp.id === 'shadow-dom-button') {
          return el.shadow_host_chain !== '' && el.locator_strategy.includes('save');
        }
        if (exp.id === 'cross-origin-iframe') {
          return el.out_of_scope_reason_code === 'CROSS_ORIGIN_IFRAME';
        }
        if (exp.anchor.startsWith('data-item-id=')) {
          return el.anchor_source === 'domain_key';
        }
        if (exp.anchor.includes('href=')) {
          const hrefPart = exp.anchor.match(/href='([^']+)'/)?.[1] || '';
          return el.locator_strategy.includes(hrefPart) || el.locator_fallbacks.some((f) => f.includes(hrefPart));
        }
        if (exp.anchor.includes('name=')) {
          const namePart = exp.anchor.match(/name='([^']+)'/)?.[1] || '';
          return el.locator_strategy.includes(namePart) || el.locator_fallbacks.some((f) => f.includes(namePart));
        }
        if (exp.anchor === "button[type='submit']") {
          return el.element_type === 'button' && el.accessible_name.toLowerCase().includes('log in');
        }
        return el.locator_strategy.includes(exp.anchor) || el.locator_fallbacks.some((f) => f.includes(exp.anchor));
      });
      if (found) {
        matchedIds.add(exp.id);
        if (exp.critical) criticalMatched++;
      }
    }

    const dupCount = res.elements.filter((e) => e.accessible_name === 'Action' && e.identity_confidence === 'AMBIGUOUS').length;
    assert.equal(dupCount, 2, 'must capture both duplicate Action buttons as AMBIGUOUS');

    const fpCount = res.elements.filter((el) =>
      manifest.must_not_capture.some((bad) => el.locator_strategy.includes(bad.id) || el.accessible_name.includes('Copyright 2026')),
    ).length;

    const tp = matchedIds.size;
    const fn = manifest.expected_elements.length - tp;
    const recall = tp / manifest.expected_elements.length;
    const precision = tp / (tp + fpCount);
    const criticalRecall = criticalMatched / criticalExpected.length;

    console.log(
      `GROUND_TRUTH_METRICS tp=${tp} fp=${fpCount} fn=${fn} expected=${manifest.expected_elements.length} precision=${precision.toFixed(4)} recall=${recall.toFixed(4)} critical_recall=${criticalRecall.toFixed(4)}`,
    );

    assert.equal(fpCount, 0, 'no decorative must_not_capture elements should be reported');
    assert.equal(criticalRecall, 1, 'critical-control recall must be 100%');
    assert.ok(recall >= 0.95, `expected ground-truth recall >= 0.95, got ${recall}`);
  } finally {
    await srv.close();
    fs.rmSync(outDir, { recursive: true, force: true });
  }
});
