import fs from 'node:fs';
import path from 'node:path';
import type { BrowserContext, Page } from 'playwright-core';
import type { BrowserSession } from './browser';
import { captureMaskedLiveFrame, captureMaskedScreenshot } from './browser';
import type { HeartbeatWriter, LiveFrameWriter } from './ipc';
import type { SecretRedactor } from './redactor';
import { isMethodPermittedInScope, resolveAndValidateFunctionalURL } from './step-resolver';
import type {
  AuthSecretBundle,
  AutoRegistrationDiscoverySpec,
  AutoRegistrationResultItem,
  AutomationStepResult,
  FailureClassification,
  JobSpec,
  WorkerArtifactSpec,
  WorkerResultPayload,
} from './types';

export interface AutoRegExecutorDeps {
  session: BrowserSession;
  spec: JobSpec;
  authBundle: AuthSecretBundle;
  outDir: string;
  heartbeat: HeartbeatWriter;
  frameWriter: LiveFrameWriter;
  redactor: SecretRedactor;
  isAborted: () => boolean;
  onStateReady?: (state: AutoRegExecutorState) => void;
}

export interface AutoRegExecutorState {
  partialFlush(): WorkerResultPayload | null;
}

export interface FormCheckboxMeta {
  selector: string;
  name: string;
  id: string;
  label: string;
  required: boolean;
  ariaRequired: boolean;
  checked: boolean;
}

export interface ConsentPolicyAssessment {
  allowed: boolean;
  blockedReason: string | null;
  checkboxesToCheck: FormCheckboxMeta[];
}

interface MappedRegistrationForm {
  formSelector: string;
  usernameSelector: string | null;
  emailSelector: string | null;
  displayNameSelector: string | null;
  passwordSelector: string | null;
  confirmPasswordSelector: string | null;
  submitSelector: string | null;
  checkboxes: FormCheckboxMeta[];
}

const CONSENT_KEYWORDS = /(consent|terms|tos|privacy|policy|agree|accept|eula|gdpr|conditions|agreement)/i;
const OPTIONAL_MARKETING_KEYWORDS = /(newsletter|marketing|promo|promotion|updates|offers|subscribe)/i;
const EMAIL_OTP_WALL_PATTERN = /(verify\s+your\s+email|verification\s+(?:code|link|email)\s+sent|enter\s+(?:otp|verification\s+code)|check\s+your\s+inbox|confirm\s+your\s+email\s+address)/i;
const DUPLICATE_ERROR_PATTERN = /(already\s*(?:registered|exists|taken|in\s+use)|email\s+already|username\s+already|account\s+already)/i;

function resolveAutoRegBudgets(spec: JobSpec): { stepTimeoutMs: number; overallTimeoutMs: number } {
  const params = spec.parameters ?? {};
  const rawStep = typeof params.step_timeout_ms === 'number' && Number.isFinite(params.step_timeout_ms)
    ? Math.trunc(params.step_timeout_ms)
    : 8000;
  const stepTimeoutMs = Math.max(1500, Math.min(rawStep, 25000));

  const marginMs = Math.min(8000, Math.max(4000, Math.floor(spec.timeout_seconds * 100)));
  const safeBudgetMs = Math.max(5000, spec.timeout_seconds * 1000 - marginMs);
  let overallTimeoutMs = safeBudgetMs;
  if (typeof params.auto_registration_timeout_ms === 'number' && Number.isFinite(params.auto_registration_timeout_ms)) {
    overallTimeoutMs = Math.max(1000, Math.min(Math.trunc(params.auto_registration_timeout_ms), safeBudgetMs));
  }
  return { stepTimeoutMs, overallTimeoutMs };
}

export interface StagedOTPValidationResult {
  accepted: boolean;
  kind?: 'code' | 'link';
  code?: string;
  verificationLink?: string;
  reason: string;
}

/**
 * Validates and reads a staged `otp.json` file from the read-only control mount.
 * Enforces regular non-symlink file, <=4 KiB, owner-only permissions (0o077 == 0),
 * expiry timestamp, 4-8 digit OTP format, and strict same-origin verification links.
 */
export function readAndValidateStagedOTP(
  otpPath: string,
  authorizedOrigin: string,
): StagedOTPValidationResult {
  if (!fs.existsSync(otpPath)) {
    return { accepted: false, reason: 'missing_file' };
  }
  const st = fs.lstatSync(otpPath);
  if (st.isSymbolicLink() || !st.isFile()) {
    return { accepted: false, reason: 'not_regular_file' };
  }
  if (st.size <= 0 || st.size > 4096) {
    return { accepted: false, reason: 'invalid_size' };
  }
  const modeBits = st.mode & 0o777;
  if ((modeBits & 0o077) !== 0) {
    return { accepted: false, reason: 'insecure_permissions' };
  }
  let otpData: {
    code?: string;
    verification_link?: string;
    expires_at_utc?: string;
  };
  try {
    otpData = JSON.parse(fs.readFileSync(otpPath, 'utf8'));
  } catch {
    return { accepted: false, reason: 'invalid_json' };
  }
  if (
    typeof otpData.expires_at_utc === 'string' &&
    Number.isFinite(Date.parse(otpData.expires_at_utc)) &&
    Date.parse(otpData.expires_at_utc) < Date.now()
  ) {
    return { accepted: false, reason: 'expired' };
  }
  if (typeof otpData.verification_link === 'string' && otpData.verification_link.startsWith('http')) {
    let linkOrigin = '';
    try {
      linkOrigin = new URL(otpData.verification_link).origin;
    } catch {
      return { accepted: false, reason: 'invalid_link_url' };
    }
    if (linkOrigin !== authorizedOrigin) {
      return { accepted: false, reason: 'cross_origin_link_rejected' };
    }
    return {
      accepted: true,
      kind: 'link',
      verificationLink: otpData.verification_link,
      reason: 'ok',
    };
  }
  if (typeof otpData.code === 'string' && /^[0-9]{4,8}$/.test(otpData.code.trim())) {
    return {
      accepted: true,
      kind: 'code',
      code: otpData.code.trim(),
      reason: 'ok',
    };
  }
  return { accepted: false, reason: 'invalid_code_format' };
}

/**
 * Evaluates registration consent/checkbox compliance strictly against `target_scopes.consent_policy`
 * (`reject_all` vs `explicit_required_only`) without ever automatically mutating policy or checking
 * optional marketing/newsletter boxes.
 */
export function assessConsentCheckboxPolicy(
  checkboxes: readonly FormCheckboxMeta[],
  consentPolicy: unknown,
  consentApprovedParam: unknown,
): ConsentPolicyAssessment {
  const requiredConsentBoxes: FormCheckboxMeta[] = [];

  for (const cb of checkboxes) {
    const combinedText = `${cb.label} ${cb.name} ${cb.id}`.trim();
    const isConsent = CONSENT_KEYWORDS.test(combinedText);
    const isOptionalMarketing = OPTIONAL_MARKETING_KEYWORDS.test(combinedText) && !cb.required && !cb.ariaRequired;
    if (isOptionalMarketing) {
      continue;
    }
    if (isConsent && (cb.required || cb.ariaRequired)) {
      requiredConsentBoxes.push(cb);
    } else if (cb.required || cb.ariaRequired) {
      requiredConsentBoxes.push(cb);
    }
  }

  if (requiredConsentBoxes.length === 0) {
    return {
      allowed: true,
      blockedReason: null,
      checkboxesToCheck: [],
    };
  }

  if (consentApprovedParam === false) {
    return {
      allowed: false,
      blockedReason: 'Registration form requires consent checkbox acceptance, but explicit consent approval is disabled',
      checkboxesToCheck: [],
    };
  }

  if (consentPolicy !== 'explicit_required_only') {
    return {
      allowed: false,
      blockedReason: `Mandatory consent/terms checkbox required by registration form, forbidden by target_scopes.consent_policy="${String(consentPolicy || 'reject_all')}"`,
      checkboxesToCheck: [],
    };
  }

  return {
    allowed: true,
    blockedReason: null,
    checkboxesToCheck: requiredConsentBoxes,
  };
}

async function detectRegistrationBarriers(page: Page): Promise<{ blocked: boolean; reason: string | null }> {
  const detected = await page.evaluate(() => {
    const captchaSelectors = [
      '[data-captcha-provider]',
      '.g-recaptcha',
      '.h-captcha',
      '.cf-turnstile',
      'iframe[src*="recaptcha"]',
      'iframe[src*="hcaptcha"]',
      'iframe[src*="turnstile"]',
      '[data-testid="mock-captcha"]',
      '[data-testid="captcha-challenge"]',
      '[data-testid="captcha-form"]',
      '[data-testid="captcha-status"]',
      'form[action*="captcha"]',
    ];
    for (const sel of captchaSelectors) {
      const el = document.querySelector(sel);
      if (el) {
        return {
          blocked: true,
          reason: `CAPTCHA challenge detected (${sel}); human interaction required and automated bypass is prohibited`,
        };
      }
    }
    const contentRoot = document.querySelector('main') ?? document.body;
    const text = (contentRoot?.innerText || '').trim();
    if (/verify\s+you\s+are\s+human|captcha\s+challenge|challenge_required|human\s+verification\s+required/i.test(text)) {
      return {
        blocked: true,
        reason: 'Human verification / CAPTCHA barrier detected on page; automated bypass is prohibited',
      };
    }
    return { blocked: false, reason: null as string | null };
  });
  return detected;
}

async function mapRegistrationFormFields(page: Page): Promise<MappedRegistrationForm | null> {
  return page.evaluate(() => {
    const esc = (v: string): string => v.replace(/\\/g, '\\\\').replace(/"/g, '\\"');
    const buildSel = (el: Element): string => {
      const testId = el.getAttribute('data-testid');
      if (testId) return `[data-testid="${esc(testId)}"]`;
      const id = el.getAttribute('id');
      if (id && /^[a-zA-Z][a-zA-Z0-9_-]*$/.test(id)) return `#${id}`;
      const name = el.getAttribute('name');
      const tag = el.tagName.toLowerCase();
      if (name) return `${tag}[name="${esc(name)}"]`;
      const type = el.getAttribute('type');
      if (type) return `${tag}[type="${esc(type)}"]`;
      return tag;
    };

    const getLabelText = (el: HTMLElement): string => {
      const id = el.getAttribute('id');
      if (id) {
        const lbl = document.querySelector(`label[for="${esc(id)}"]`);
        if (lbl?.textContent) return lbl.textContent.trim();
      }
      const parentLbl = el.closest('label');
      if (parentLbl?.textContent) return parentLbl.textContent.trim();
      return (el.getAttribute('aria-label') || el.getAttribute('placeholder') || '').trim();
    };

    const forms = Array.from(document.querySelectorAll('form'));
    if (forms.length === 0) return null;

    let targetForm: HTMLFormElement | null = null;
    for (const f of forms) {
      const action = (f.getAttribute('action') || '').toLowerCase();
      const testId = (f.getAttribute('data-testid') || '').toLowerCase();
      const hasPw = Boolean(f.querySelector('input[type="password"]'));
      if (hasPw && (action.includes('register') || action.includes('signup') || testId.includes('register'))) {
        targetForm = f;
        break;
      }
    }
    if (!targetForm) {
      for (const f of forms) {
        if (f.querySelector('input[type="password"]') && f.querySelector('input[type="email"], input[name*="email" i]')) {
          targetForm = f;
          break;
        }
      }
    }
    if (!targetForm) return null;

    const inputs = Array.from(targetForm.querySelectorAll('input, select, textarea')) as HTMLInputElement[];
    let usernameSelector: string | null = null;
    let emailSelector: string | null = null;
    let displayNameSelector: string | null = null;
    let passwordSelector: string | null = null;
    let confirmPasswordSelector: string | null = null;
    const passwordFields: Array<{ sel: string; hint: string }> = [];
    const checkboxes: FormCheckboxMeta[] = [];

    for (const inp of inputs) {
      if (inp.disabled) continue;
      const tag = inp.tagName.toLowerCase();
      const type = (inp.getAttribute('type') || (tag === 'input' ? 'text' : tag)).toLowerCase();
      if (type === 'hidden' || type === 'submit' || type === 'button' || type === 'reset') continue;

      const name = inp.getAttribute('name') || '';
      const id = inp.getAttribute('id') || '';
      const label = getLabelText(inp);
      const hint = `${name} ${id} ${label} ${inp.getAttribute('autocomplete') || ''}`.toLowerCase();
      const sel = buildSel(inp);

      if (type === 'checkbox') {
        checkboxes.push({
          selector: sel,
          name,
          id,
          label,
          required: inp.hasAttribute('required') || inp.required,
          ariaRequired: inp.getAttribute('aria-required') === 'true',
          checked: inp.checked,
        });
        continue;
      }

      if (type === 'password') {
        passwordFields.push({ sel, hint });
        continue;
      }

      if ((type === 'email' || /e-?mail/.test(hint)) && !emailSelector) {
        emailSelector = sel;
        continue;
      }
      if (/user[-_ ]?name|login|handle/.test(hint) && !usernameSelector) {
        usernameSelector = sel;
        continue;
      }
      if (/(display[-_ ]?name|full[-_ ]?name|\bname\b)/.test(hint) && !displayNameSelector && !/user/.test(hint)) {
        displayNameSelector = sel;
      }
    }

    for (const pf of passwordFields) {
      if (/(confirm|retype|repeat|again|verify)/.test(pf.hint) && !confirmPasswordSelector) {
        confirmPasswordSelector = pf.sel;
      } else if (!passwordSelector) {
        passwordSelector = pf.sel;
      } else if (!confirmPasswordSelector) {
        confirmPasswordSelector = pf.sel;
      }
    }

    let submitSelector: string | null = null;
    const submitEl = targetForm.querySelector('button[type="submit"], input[type="submit"], button:not([type])');
    if (submitEl) {
      submitSelector = buildSel(submitEl);
    }

    return {
      formSelector: buildSel(targetForm),
      usernameSelector,
      emailSelector,
      displayNameSelector,
      passwordSelector,
      confirmPasswordSelector,
      submitSelector,
      checkboxes,
    };
  });
}

async function attachScopeRouteGuard(context: BrowserContext, page: Page, spec: JobSpec, authorizedOrigin: string): Promise<void> {
  await context.route('**/*', async (route, request) => {
    const reqUrl = request.url();
    const method = request.method().toUpperCase();
    const isMainNav = request.isNavigationRequest() && request.frame() === page.mainFrame();

    if (!isMethodPermittedInScope(spec.scope, method)) {
      await route.abort('accessdenied');
      return;
    }
    const check = resolveAndValidateFunctionalURL(
      reqUrl,
      spec.target.url,
      authorizedOrigin,
      isMainNav ? spec.scope : { ...spec.scope, include_paths: ['/*'], exclude_paths: [] },
    );
    if (!check.allowed) {
      await route.abort('accessdenied');
      return;
    }
    await route.continue();
  });
}

/**
 * Executes an approved Playwright automated account registration (`module=automation`, `scan_mode=auto_registration`),
 * strictly honoring scope boundaries, CAPTCHA/anti-bot barriers, consent_policy, synthetic Vault credentials,
 * and post-registration login verification inside a fresh BrowserContext.
 */
export async function runAutoRegistrationExecutor(
  deps: AutoRegExecutorDeps,
): Promise<{ payload: WorkerResultPayload; state: AutoRegExecutorState }> {
  const { session, spec, authBundle, outDir, heartbeat, frameWriter, redactor, isAborted } = deps;
  const startedAtMs = Date.now();
  const budgets = resolveAutoRegBudgets(spec);
  const authorizedOrigin = new URL(spec.target.url).origin;

  const regAcct = authBundle.registration_account;
  if (!regAcct || !regAcct.account_id || !regAcct.email || !regAcct.password) {
    throw new Error('Staged registration_account missing from /work/secrets/auth.json');
  }
  if (!isMethodPermittedInScope(spec.scope, 'GET') || !isMethodPermittedInScope(spec.scope, 'POST')) {
    throw new Error('auto_registration requires both GET and POST in scope.allowed_methods');
  }

  const discovery = spec.parameters.registration_discovery as AutoRegistrationDiscoverySpec | undefined;
  const rawRegisterURL = discovery?.observed_url?.trim() || '';
  if (!rawRegisterURL) {
    throw new Error('auto_registration requires registration_discovery.observed_url from exploration observations');
  }

  const registerScopeCheck = resolveAndValidateFunctionalURL(rawRegisterURL, spec.target.url, authorizedOrigin, spec.scope);
  if (!registerScopeCheck.allowed) {
    throw new Error(`Discovered registration URL rejected by scope: ${registerScopeCheck.reason}`);
  }
  const registerURL = registerScopeCheck.url;

  const steps: AutomationStepResult[] = [];
  const artifactsMap = new Map<string, WorkerArtifactSpec>();
  let nextStepIndex = 1;
  let consentChecked = false;
  let loginVerified = false;
  let terminalScreenshotRel: string | null = null;
  let resolvedLoginURL: string | null = null;

  const registerArtifact = (relPath: string): void => {
    if (!artifactsMap.has(relPath)) {
      artifactsMap.set(relPath, {
        evidence_type: 'screenshot',
        relative_path: relPath,
        mime_type: 'image/png',
      });
    }
  };

  const remainingTimeoutMs = (): number => {
    return Math.max(400, Math.min(budgets.stepTimeoutMs, budgets.overallTimeoutMs - (Date.now() - startedAtMs)));
  };

  const checkDeadlineOrAbort = (): 'timeout' | 'cancelled' | null => {
    if (isAborted()) return 'cancelled';
    if (Date.now() - startedAtMs >= budgets.overallTimeoutMs) return 'timeout';
    return null;
  };

  const recordStep = (
    action: string,
    targetLocator: string,
    status: AutomationStepResult['status'],
    actualOutput: string,
    durationMs: number,
    errorMsg: string | null = null,
    shotRel: string | null = null,
  ): void => {
    steps.push({
      step_index: nextStepIndex++,
      action: action.slice(0, 40),
      target_locator: redactor.redact(targetLocator, 512),
      status,
      actual_output: redactor.redact(actualOutput, 1024),
      error_message: errorMsg ? redactor.redact(errorMsg, 512) : null,
      screenshot_relative_path: shotRel,
      duration_ms: Math.max(0, Math.trunc(durationMs)),
    });
  };

  const buildPayload = (
    itemStatus: AutoRegistrationResultItem['status'],
    regStatus: AutoRegistrationResultItem['registration_status'],
    outcome: WorkerResultPayload['outcome'],
    summary: string,
    blockedReason: string | null = null,
    failClass: FailureClassification | null = null,
    errorDetail: string | null = null,
  ): WorkerResultPayload => {
    const durationMs = Math.max(0, Date.now() - startedAtMs);
    const item: AutoRegistrationResultItem = {
      status: itemStatus,
      target_account_id: regAcct.account_id,
      registration_status: regStatus,
      registered_url: redactor.redact(registerURL, 512),
      login_url: resolvedLoginURL ? redactor.redact(resolvedLoginURL, 512) : null,
      login_verified: loginVerified && itemStatus === 'COMPLETED',
      blocked_reason: blockedReason ? redactor.redact(blockedReason, 500) : null,
      consent_checked: consentChecked,
      summary: redactor.redact(summary, 1000),
      screenshot_relative_path: terminalScreenshotRel,
      steps: [...steps],
    };

    return {
      schema_version: '1.0',
      execution_id: spec.execution_id,
      outcome,
      duration_ms: durationMs,
      metrics: {
        module: spec.module,
        scan_mode: 'auto_registration',
        registration_status: regStatus,
        login_verified: item.login_verified,
        consent_checked: consentChecked,
        steps_count: steps.length,
        screenshots_captured: artifactsMap.size,
      },
      items: [item],
      artifacts: Array.from(artifactsMap.values()),
      failure_classification: failClass,
      error_detail: errorDetail ? redactor.redact(errorDetail, 1000) : null,
    };
  };

  let finalized = false;
  const state: AutoRegExecutorState = {
    partialFlush: () => {
      if (finalized) return null;
      return buildPayload(
        'FAILED',
        'blocked',
        'Error',
        'Auto-registration interrupted before completion',
        'Registration aborted by shutdown signal',
        null,
        'Auto-registration interrupted by shutdown signal',
      );
    },
  };
  deps.onStateReady?.(state);

  const captureShot = async (page: Page, relPath: string): Promise<string | null> => {
    try {
      await captureMaskedScreenshot(page, redactor, path.join(outDir, relPath));
      registerArtifact(relPath);
      terminalScreenshotRel = relPath;
      return relPath;
    } catch {
      return null;
    }
  };

  const captureLive = async (page: Page): Promise<void> => {
    try {
      await captureMaskedLiveFrame(page, redactor, frameWriter);
    } catch {
      // Best-effort live frame capture.
    }
  };

  let regContext: BrowserContext | undefined;
  let verifyContext: BrowserContext | undefined;

  try {
    regContext = await session.browser.newContext({
      viewport: { width: 1280, height: 720 },
      serviceWorkers: 'block',
      acceptDownloads: false,
    });
    const page = await regContext.newPage();
    page.on('dialog', (d) => void d.dismiss().catch(() => {}));
    await attachScopeRouteGuard(regContext, page, spec, authorizedOrigin);

    let lastHttpStatus: number | null = null;
    let activeNavPromise: Promise<void> | null = null;
    let navTriggered = false;
    page.on('request', (req) => {
      if (req.frame() === page.mainFrame() && req.isNavigationRequest()) {
        navTriggered = true;
        activeNavPromise = page.waitForLoadState('domcontentloaded', { timeout: remainingTimeoutMs() }).catch(() => {});
      }
    });
    page.on('response', (resp) => {
      if (resp.frame() === page.mainFrame() && resp.request().isNavigationRequest()) {
        lastHttpStatus = resp.status();
      }
    });

    if (checkDeadlineOrAbort()) {
      const term = checkDeadlineOrAbort();
      finalized = true;
      return {
        payload: buildPayload('FAILED', 'blocked', 'Error', 'Auto-registration aborted before navigation', null, term === 'timeout' ? 'timeout' : null, 'Auto-registration timed out before navigation'),
        state,
      };
    }

    heartbeat.emit('auto_registration_navigating', 'Opening discovered registration page via egress proxy');
    const navStart = Date.now();
    const regResp = await page.goto(registerURL, { waitUntil: 'domcontentloaded', timeout: remainingTimeoutMs() });
    await captureLive(page);
    if (!regResp) {
      finalized = true;
      return {
        payload: buildPayload('FAILED', 'blocked', 'Error', 'Null HTTP response on registration page', null, 'target_unreachable', 'Null HTTP response opening registration page'),
        state,
      };
    }
    const navStatus = regResp.status();
    if (navStatus === 407 || (navStatus === 403 && (regResp.headers()['x-sentriq-proxy-decision'] || regResp.headers()['x-sentriq-proxy-error']))) {
      const shot = await captureShot(page, 'screenshots/autoreg-proxy-denied.png');
      recordStep('goto', registerURL, 'ERROR', `Egress proxy rejected navigation HTTP ${navStatus}`, Date.now() - navStart, `HTTP ${navStatus}`, shot);
      finalized = true;
      return {
        payload: buildPayload('FAILED', 'blocked', 'Failed', `Egress proxy rejected access to registration page (HTTP ${navStatus})`, null, null, null),
        state,
      };
    }
    if (navStatus >= 400) {
      const shot = await captureShot(page, 'screenshots/autoreg-http-error.png');
      recordStep('goto', registerURL, 'FAIL', `Registration route returned HTTP ${navStatus}`, Date.now() - navStart, `HTTP ${navStatus}`, shot);
      finalized = true;
      return {
        payload: buildPayload('FAILED', 'blocked', 'Failed', `Registration route returned HTTP ${navStatus}`),
        state,
      };
    }
    recordStep('goto', registerURL, 'PASS', `Opened registration page (HTTP ${navStatus})`, Date.now() - navStart);

    // Inspect barriers FIRST (CAPTCHA / anti-bot). Never bypass.
    const barrier = await detectRegistrationBarriers(page);
    if (barrier.blocked) {
      const reason = barrier.reason || 'CAPTCHA or human verification barrier detected';
      const shot = await captureShot(page, 'screenshots/autoreg-captcha-blocked.png');
      recordStep('barrier_check', 'body', 'BLOCKED', reason, 0, reason, shot);
      finalized = true;
      return {
        payload: buildPayload('BLOCKED', 'blocked', 'Failed', reason, reason),
        state,
      };
    }

    const mapped = await mapRegistrationFormFields(page);
    if (!mapped || !mapped.emailSelector || !mapped.passwordSelector || !mapped.submitSelector) {
      const shot = await captureShot(page, 'screenshots/autoreg-missing-form.png');
      const reason = 'Registration form or required email/password/submit fields not found on target page';
      recordStep('inspect_form', 'form', 'FAIL', reason, 0, reason, shot);
      finalized = true;
      return {
        payload: buildPayload('FAILED', 'blocked', 'Failed', reason),
        state,
      };
    }

    // Check consent_policy strictly BEFORE filling/checking anything.
    const consentCheck = assessConsentCheckboxPolicy(
      mapped.checkboxes,
      spec.parameters.consent_policy,
      spec.parameters.consent_approved,
    );
    if (!consentCheck.allowed) {
      const reason = consentCheck.blockedReason || 'Registration consent policy rejected required terms checkbox';
      const shot = await captureShot(page, 'screenshots/autoreg-consent-blocked.png');
      recordStep('consent_guard', mapped.formSelector, 'BLOCKED', reason, 0, reason, shot);
      finalized = true;
      return {
        payload: buildPayload('BLOCKED', 'blocked', 'Failed', reason, reason),
        state,
      };
    }

    heartbeat.emit('auto_registration_filling', 'Filling synthetic registration fields securely');

    if (mapped.usernameSelector) {
      const st = Date.now();
      const unameVal = regAcct.username || regAcct.email.split('@')[0] || 'sqa_user';
      await page.locator(mapped.usernameSelector).first().fill(unameVal, { timeout: remainingTimeoutMs() });
      recordStep('fill', mapped.usernameSelector, 'PASS', 'Filled synthetic username [REDACTED:registration_account.username]', Date.now() - st);
    }

    {
      const st = Date.now();
      await page.locator(mapped.emailSelector).first().fill(regAcct.email, { timeout: remainingTimeoutMs() });
      recordStep('fill', mapped.emailSelector, 'PASS', 'Filled synthetic email [REDACTED:registration_account.email]', Date.now() - st);
    }

    if (mapped.displayNameSelector) {
      const st = Date.now();
      const dName = typeof regAcct.profile_data?.display_name === 'string' && regAcct.profile_data.display_name.trim()
        ? regAcct.profile_data.display_name.trim()
        : 'SENTRIQ Synthetic QA';
      await page.locator(mapped.displayNameSelector).first().fill(dName, { timeout: remainingTimeoutMs() });
      recordStep('fill', mapped.displayNameSelector, 'PASS', 'Filled synthetic display name', Date.now() - st);
    }

    {
      const st = Date.now();
      await page.locator(mapped.passwordSelector).first().fill(regAcct.password, { timeout: remainingTimeoutMs() });
      recordStep('fill', mapped.passwordSelector, 'PASS', 'Filled synthetic password [REDACTED:secret]', Date.now() - st);
    }

    if (mapped.confirmPasswordSelector) {
      const st = Date.now();
      await page.locator(mapped.confirmPasswordSelector).first().fill(regAcct.password, { timeout: remainingTimeoutMs() });
      recordStep('fill', mapped.confirmPasswordSelector, 'PASS', 'Filled password confirmation [REDACTED:secret]', Date.now() - st);
    }

    for (const cb of consentCheck.checkboxesToCheck) {
      const st = Date.now();
      await page.locator(cb.selector).first().check({ timeout: remainingTimeoutMs() });
      consentChecked = true;
      recordStep('check', cb.selector, 'PASS', 'Checked required consent box under consent_policy=explicit_required_only', Date.now() - st);
    }

    // Verify client-side HTML5 validity constraints before submitting.
    const validityError = await page.evaluate((formSel: string) => {
      const form = document.querySelector(formSel) as HTMLFormElement | null;
      if (!form) return null;
      const controls = Array.from(form.querySelectorAll('input, select, textarea')) as HTMLInputElement[];
      for (const el of controls) {
        if (!el.willValidate || el.disabled) continue;
        if (!el.checkValidity()) {
          return `${el.name || el.id || el.type}: ${el.validationMessage || 'invalid value'}`;
        }
      }
      return null;
    }, mapped.formSelector);

    if (validityError) {
      const shot = await captureShot(page, 'screenshots/autoreg-client-validation-failed.png');
      recordStep('validate_form', mapped.formSelector, 'FAIL', validityError, 0, validityError, shot);
      finalized = true;
      return {
        payload: buildPayload('FAILED', 'blocked', 'Failed', `Client-side registration validation failed: ${validityError}`),
        state,
      };
    }

    await captureLive(page);

    if (checkDeadlineOrAbort()) {
      const term = checkDeadlineOrAbort();
      finalized = true;
      return {
        payload: buildPayload('FAILED', 'blocked', 'Error', 'Auto-registration deadline reached before form submit', null, term === 'timeout' ? 'timeout' : null, 'Auto-registration timed out before form submit'),
        state,
      };
    }

    // Submit approved registration form.
    heartbeat.emit('auto_registration_submitting', 'Submitting approved synthetic registration form');
    const subStart = Date.now();
    navTriggered = false;
    activeNavPromise = null;
    lastHttpStatus = null;
    await page.locator(mapped.submitSelector).first().click({ timeout: remainingTimeoutMs() });
    await new Promise((r) => setTimeout(r, 60));
    if (navTriggered && activeNavPromise) {
      await activeNavPromise;
    }
    await captureLive(page);

    const postSubmitStatus = lastHttpStatus;
    const postSubmitURL = page.url();

    const postBarrier = await detectRegistrationBarriers(page);
    if (postBarrier.blocked) {
      const reason = postBarrier.reason || 'CAPTCHA barrier encountered after registration submission';
      const shot = await captureShot(page, 'screenshots/autoreg-post-captcha.png');
      recordStep('submit', mapped.submitSelector, 'BLOCKED', reason, Date.now() - subStart, reason, shot);
      finalized = true;
      return {
        payload: buildPayload('BLOCKED', 'blocked', 'Failed', reason, reason),
        state,
      };
    }

    const postDomState = await page.evaluate(() => {
      const errorEls = Array.from(document.querySelectorAll('[data-testid*="error"], .alert-error, [role="alert"]'));
      const errorTexts = errorEls.map((el) => (el.textContent || '').trim()).filter(Boolean);
      const bodyText = (document.body?.innerText || '').trim();
      return { errorTexts, bodyText };
    });

    if (EMAIL_OTP_WALL_PATTERN.test(postDomState.bodyText)) {
      const otpPath = typeof spec.parameters?.otp_file_path === 'string' && spec.parameters.otp_file_path.trim()
        ? spec.parameters.otp_file_path.trim()
        : '/work/control/otp.json';
      let otpConsumed = false;
      try {
        const otpCheck = readAndValidateStagedOTP(otpPath, authorizedOrigin);
        if (otpCheck.accepted && otpCheck.kind === 'link' && otpCheck.verificationLink) {
          await page.goto(otpCheck.verificationLink, { waitUntil: 'domcontentloaded', timeout: budgets.stepTimeoutMs });
          otpConsumed = true;
        } else if (otpCheck.accepted && otpCheck.kind === 'code' && otpCheck.code) {
          const otpInput = page.locator('input[autocomplete="one-time-code"], input[name*="otp" i], input[name*="code" i], input[id*="otp" i], input[type="text"]').first();
          if ((await otpInput.count()) > 0) {
            await otpInput.fill(otpCheck.code, { timeout: budgets.stepTimeoutMs });
            const submitBtn = page.locator('button[type="submit"], input[type="submit"]').first();
            if ((await submitBtn.count()) > 0) {
              await Promise.all([
                page.waitForLoadState('domcontentloaded', { timeout: budgets.stepTimeoutMs }).catch(() => {}),
                submitBtn.click({ timeout: budgets.stepTimeoutMs }),
              ]);
            }
            otpConsumed = true;
          }
        }
      } catch {
        otpConsumed = false;
      }

      if (!otpConsumed) {
        const reason = 'Target requires email/inbox verification step; no authorized sandbox OTP available (bypass prohibited)';
        const shot = await captureShot(page, 'screenshots/autoreg-email-verification-blocked.png');
        recordStep('submit', mapped.submitSelector, 'BLOCKED', reason, Date.now() - subStart, reason, shot);
        finalized = true;
        return {
          payload: buildPayload('BLOCKED', 'blocked', 'Failed', reason, reason),
          state,
        };
      }
      // Verify OTP wall is genuinely cleared before continuing.
      const afterOtpText = await page.evaluate(() => (document.body?.innerText || '').trim());
      if (EMAIL_OTP_WALL_PATTERN.test(afterOtpText)) {
        const reason = 'Sandbox OTP submission did not clear email verification wall';
        const shot = await captureShot(page, 'screenshots/autoreg-email-verification-blocked.png');
        recordStep('submit', mapped.submitSelector, 'BLOCKED', reason, Date.now() - subStart, reason, shot);
        finalized = true;
        return {
          payload: buildPayload('BLOCKED', 'blocked', 'Failed', reason, reason),
          state,
        };
      }
      recordStep('otp_verify', 'sandbox_otp', 'PASS', 'Cleared email verification wall using authorized sandbox OTP ([REDACTED])', Date.now() - subStart, null, null);
    }

    const joinedErr = postDomState.errorTexts.join('; ');
    if (postSubmitStatus === 409 || DUPLICATE_ERROR_PATTERN.test(joinedErr)) {
      const msg = `Duplicate account rejected by target registration endpoint (HTTP ${String(postSubmitStatus ?? 'conflict')}): ${joinedErr || 'account already exists'}`;
      const shot = await captureShot(page, 'screenshots/autoreg-duplicate-rejected.png');
      recordStep('submit', mapped.submitSelector, 'FAIL', msg, Date.now() - subStart, msg, shot);
      finalized = true;
      return {
        payload: buildPayload('FAILED', 'blocked', 'Failed', msg),
        state,
      };
    }

    if ((postSubmitStatus !== null && postSubmitStatus >= 400) || joinedErr) {
      const msg = `Registration form rejected (HTTP ${String(postSubmitStatus ?? 'unknown')}): ${joinedErr || 'validation error'}`;
      const shot = await captureShot(page, 'screenshots/autoreg-submit-failed.png');
      recordStep('submit', mapped.submitSelector, 'FAIL', msg, Date.now() - subStart, msg, shot);
      finalized = true;
      return {
        payload: buildPayload('FAILED', 'blocked', 'Failed', msg),
        state,
      };
    }

    const regProofShot = await captureShot(page, 'screenshots/autoreg-submitted.png');
    recordStep('submit', mapped.submitSelector, 'PASS', `Registration submitted -> landed on ${postSubmitURL} (HTTP ${String(postSubmitStatus ?? 200)})`, Date.now() - subStart, null, regProofShot);

    if (checkDeadlineOrAbort()) {
      const term = checkDeadlineOrAbort();
      finalized = true;
      return {
        payload: buildPayload('FAILED', 'blocked', 'Error', 'Auto-registration aborted before login verification', null, term === 'timeout' ? 'timeout' : null, 'Auto-registration timed out before login verification'),
        state,
      };
    }

    // Step 9: Fresh isolated BrowserContext authentication proof!
    heartbeat.emit('auto_registration_verifying_login', 'Verifying registered account via real Playwright login');
    verifyContext = await session.browser.newContext({
      viewport: { width: 1280, height: 720 },
      serviceWorkers: 'block',
      acceptDownloads: false,
    });
    const loginPage = await verifyContext.newPage();
    loginPage.on('dialog', (d) => void d.dismiss().catch(() => {}));
    await attachScopeRouteGuard(verifyContext, loginPage, spec, authorizedOrigin);

    let loginLastStatus: number | null = null;
    let loginNavTriggered = false;
    let loginNavPromise: Promise<void> | null = null;
    loginPage.on('request', (req) => {
      if (req.frame() === loginPage.mainFrame() && req.isNavigationRequest()) {
        loginNavTriggered = true;
        loginNavPromise = loginPage.waitForLoadState('domcontentloaded', { timeout: remainingTimeoutMs() }).catch(() => {});
      }
    });
    loginPage.on('response', (resp) => {
      if (resp.frame() === loginPage.mainFrame() && resp.request().isNavigationRequest()) {
        loginLastStatus = resp.status();
      }
    });

    const candidateLoginRaw = (() => {
      try {
        const curU = new URL(postSubmitURL);
        if (curU.pathname.toLowerCase().includes('login')) {
          return `${curU.origin}${curU.pathname}`;
        }
      } catch {
        // fallback below
      }
      if (discovery?.login_url) return discovery.login_url;
      return new URL('/login', spec.target.url).toString();
    })();

    const loginScopeCheck = resolveAndValidateFunctionalURL(candidateLoginRaw, spec.target.url, authorizedOrigin, spec.scope);
    if (!loginScopeCheck.allowed) {
      const msg = `Post-registration login verification URL rejected by scope: ${loginScopeCheck.reason}`;
      recordStep('verify_login_goto', candidateLoginRaw, 'FAIL', msg, 0, msg);
      finalized = true;
      return {
        payload: buildPayload('FAILED', 'blocked', 'Failed', msg),
        state,
      };
    }
    resolvedLoginURL = loginScopeCheck.url;

    const lStart = Date.now();
    const lResp = await loginPage.goto(resolvedLoginURL, { waitUntil: 'domcontentloaded', timeout: remainingTimeoutMs() });
    if (!lResp || lResp.status() >= 400) {
      const shot = await captureShot(loginPage, 'screenshots/autoreg-login-page-error.png');
      const msg = `Failed to load login verification page (${String(lResp?.status() ?? 'null')})`;
      recordStep('verify_login_goto', resolvedLoginURL, 'FAIL', msg, Date.now() - lStart, msg, shot);
      finalized = true;
      return {
        payload: buildPayload('FAILED', 'blocked', 'Failed', msg),
        state,
      };
    }

    const loginFields = await loginPage.evaluate(() => {
      const esc = (v: string): string => v.replace(/\\/g, '\\\\').replace(/"/g, '\\"');
      const buildSel = (el: Element): string => {
        const tid = el.getAttribute('data-testid');
        if (tid) return `[data-testid="${esc(tid)}"]`;
        const id = el.getAttribute('id');
        if (id && /^[a-zA-Z][a-zA-Z0-9_-]*$/.test(id)) return `#${id}`;
        const nm = el.getAttribute('name');
        if (nm) return `${el.tagName.toLowerCase()}[name="${esc(nm)}"]`;
        return el.tagName.toLowerCase();
      };
      const form = document.querySelector('form');
      if (!form) return null;
      const identEl = form.querySelector('input[type="email"], input[name="identifier"], input[name*="user" i], input[type="text"]');
      const pwEl = form.querySelector('input[type="password"]');
      const subEl = form.querySelector('button[type="submit"], input[type="submit"], button:not([type])');
      if (!identEl || !pwEl || !subEl) return null;
      const identType = (identEl.getAttribute('type') || '').toLowerCase();
      const identName = (identEl.getAttribute('name') || '').toLowerCase();
      return {
        identSelector: buildSel(identEl),
        preferEmail: identType === 'email' || identName === 'email',
        pwSelector: buildSel(pwEl),
        submitSelector: buildSel(subEl),
      };
    });

    if (!loginFields) {
      const shot = await captureShot(loginPage, 'screenshots/autoreg-login-missing-form.png');
      const msg = 'Login verification form fields not found';
      recordStep('verify_login_inspect', 'form', 'FAIL', msg, 0, msg, shot);
      finalized = true;
      return {
        payload: buildPayload('FAILED', 'blocked', 'Failed', msg),
        state,
      };
    }

    const identValue = loginFields.preferEmail ? regAcct.email : (regAcct.username || regAcct.email);
    await loginPage.locator(loginFields.identSelector).first().fill(identValue, { timeout: remainingTimeoutMs() });
    await loginPage.locator(loginFields.pwSelector).first().fill(regAcct.password, { timeout: remainingTimeoutMs() });
    await captureLive(loginPage);

    loginNavTriggered = false;
    loginNavPromise = null;
    loginLastStatus = null;
    await loginPage.locator(loginFields.submitSelector).first().click({ timeout: remainingTimeoutMs() });
    await new Promise((r) => setTimeout(r, 60));
    if (loginNavTriggered && loginNavPromise) {
      await loginNavPromise;
    }
    await captureLive(loginPage);

    const authCheck = await loginPage.evaluate(({ expectedUser, expectedEmail }) => {
      const errEls = Array.from(document.querySelectorAll('[data-testid*="error"], .alert-error, [role="alert"]'));
      const errText = errEls.map((e) => (e.textContent || '').trim()).filter(Boolean).join('; ');
      const bodyText = (document.body?.innerText || '').trim();
      const hasLogout = Boolean(document.querySelector('form[action*="logout"], button[data-testid*="logout"], a[href*="logout"]'));
      const hasDash = Boolean(document.querySelector('[data-testid*="dashboard"]'));
      const containsIdentity =
        (expectedUser.length >= 3 && bodyText.includes(expectedUser)) ||
        (expectedEmail.length >= 3 && bodyText.toLowerCase().includes(expectedEmail.toLowerCase()));
      return { errText, hasLogout, hasDash, containsIdentity, currentUrl: window.location.href };
    }, { expectedUser: regAcct.username || '', expectedEmail: regAcct.email });

    const leftLoginRoute = !new URL(authCheck.currentUrl).pathname.toLowerCase().includes('/login');
    const loginSucceeded =
      (loginLastStatus === null || (loginLastStatus >= 200 && loginLastStatus < 400)) &&
      !authCheck.errText &&
      leftLoginRoute &&
      (authCheck.hasDash || authCheck.hasLogout || authCheck.containsIdentity);

    if (!loginSucceeded) {
      const shot = await captureShot(loginPage, 'screenshots/autoreg-login-verify-failed.png');
      const msg = `Post-registration login verification failed (HTTP ${String(loginLastStatus ?? 'unknown')}, url=${authCheck.currentUrl}): ${authCheck.errText || 'authenticated session markers absent'}`;
      recordStep('verify_login_submit', loginFields.submitSelector, 'FAIL', msg, Date.now() - lStart, msg, shot);
      finalized = true;
      return {
        payload: buildPayload('FAILED', 'blocked', 'Failed', msg),
        state,
      };
    }

    loginVerified = true;
    const verifiedShot = await captureShot(loginPage, 'screenshots/autoreg-login-verified.png');
    recordStep('verify_login_submit', loginFields.submitSelector, 'PASS', `Authenticated session proven at ${authCheck.currentUrl} (HTTP ${String(loginLastStatus ?? 200)})`, Date.now() - lStart, null, verifiedShot);
    finalized = true;

    return {
      payload: buildPayload(
        'COMPLETED',
        'login_verified',
        'Passed',
        `Synthetic test account registered at ${registerURL} and verified via fresh Playwright login at ${authCheck.currentUrl}`,
        null,
        null,
        null,
      ),
      state,
    };
  } finally {
    if (verifyContext) {
      try {
        await verifyContext.close();
      } catch {
        // Ignore closed context.
      }
    }
    if (regContext) {
      try {
        await regContext.close();
      } catch {
        // Ignore closed context.
      }
    }
  }
}
