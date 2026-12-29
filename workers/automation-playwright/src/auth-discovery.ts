import { URL } from 'node:url';
import type { BrowserContext, Page } from 'playwright-core';
import type { SecretRedactor } from './redactor';
import type { AuthSecretBundle } from './types';

export type AuthDiscoveryOutcomeStatus =
  | 'AUTHENTICATED_SUCCESS'
  | 'AUTHENTICATED_PARTIAL'
  | 'AUTHENTICATED_BLOCKED'
  | 'AUTHENTICATED_FAILED';

export type AuthBarrierCode =
  | 'CAPTCHA_BARRIER'
  | 'OTP_BARRIER'
  | 'MFA_BARRIER'
  | 'AUTH_REQUIRED'
  | 'ACCOUNT_LOCKED'
  | 'INVALID_CREDENTIALS'
  | 'ACCESS_DENIED'
  | 'SESSION_EXPIRED';

export type SessionMechanism = 'cookie' | 'bearer_storage_hint' | 'form_session' | 'none';

export interface AuthDiscoveryConfig {
  enabled: boolean;
  loginPath?: string;
  registerPath?: string;
  logoutPath?: string;
  allowDummyRegistration: boolean;
  targetAccountId?: string;
  sessionTtlMs: number;
  logoutOnFinish: boolean;
  protectedCheckPaths: string[];
}

export interface AuthSurfaceDetection {
  isLoginPage: boolean;
  isRegistrationPage: boolean;
  hasLogoutControl: boolean;
  isProtectedRedirect: boolean;
  barrierCode: AuthBarrierCode | null;
  barrierDetail: string | null;
  sessionMechanism: SessionMechanism;
  hasPasswordInput: boolean;
  hasConfirmPasswordInput: boolean;
  hasOtpInput: boolean;
  hasCaptchaWidget: boolean;
  formAction: string | null;
}

export interface ResolvedDiscoveryCredential {
  mode: 'target_account' | 'dummy_registration';
  label: string;
  identifier: string;
  email: string;
  username: string;
  password: string;
}

export interface AuthSessionState {
  active: boolean;
  authContext: string;
  mode: 'target_account' | 'dummy_registration' | 'none';
  loginUrlRedacted: string | null;
  startedAtMs: number;
  expiresAtMs: number;
  cookiesCount: number;
  expiredDuringCrawl: boolean;
  logoutPerformed: boolean;
  cookiesCleared: boolean;
}

export interface AuthAttemptResult {
  success: boolean;
  status: AuthDiscoveryOutcomeStatus;
  barrierCode: AuthBarrierCode | null;
  detail: string;
  qaAssistanceRequired: boolean;
  qaAssistanceReason: string | null;
  session: AuthSessionState;
}

const DEFAULT_SESSION_TTL_MS = 30 * 60 * 1000;
const AUTH_PATH_RE = /\/(login|signin|sign-in|auth|sso)(\/|$|\?)/i;
const REGISTER_PATH_RE = /\/(register|signup|sign-up|create-account|join)(\/|$|\?)/i;
const LOGOUT_HINT_RE = /\/(logout|signout|sign-out)(\/|$|\?)|\b(log\s*out|sign\s*out)\b/i;

export function resolveAuthDiscoveryConfig(parameters: Record<string, unknown>): AuthDiscoveryConfig {
  const raw = (parameters.auth_discovery ?? {}) as Record<string, unknown>;
  const enabled = raw.enabled === true;
  const ttlSec =
    typeof raw.session_ttl_seconds === 'number' && Number.isFinite(raw.session_ttl_seconds) && raw.session_ttl_seconds >= 1
      ? Math.min(3600, Math.trunc(raw.session_ttl_seconds))
      : DEFAULT_SESSION_TTL_MS / 1000;

  const targetAccountId =
    typeof raw.target_account_id === 'string' && raw.target_account_id.trim()
      ? raw.target_account_id.trim().toLowerCase()
      : typeof parameters.target_account_id === 'string' && parameters.target_account_id.trim()
        ? parameters.target_account_id.trim().toLowerCase()
        : undefined;

  const protectedCheckPaths = Array.isArray(raw.protected_paths)
    ? raw.protected_paths.filter((p): p is string => typeof p === 'string' && p.startsWith('/'))
    : ['/dashboard', '/profile'];

  return {
    enabled,
    loginPath: typeof raw.login_path === 'string' && raw.login_path.startsWith('/') ? raw.login_path.trim() : undefined,
    registerPath:
      typeof raw.register_path === 'string' && raw.register_path.startsWith('/') ? raw.register_path.trim() : undefined,
    logoutPath:
      typeof raw.logout_path === 'string' && raw.logout_path.startsWith('/') ? raw.logout_path.trim() : undefined,
    allowDummyRegistration: raw.allow_dummy_registration === true,
    targetAccountId,
    sessionTtlMs: ttlSec * 1000,
    logoutOnFinish: raw.logout_on_finish !== false,
    protectedCheckPaths,
  };
}

/**
 * Inspects the rendered page (read-only) to detect login/register/logout surfaces,
 * session mechanisms (cookie/storage hints without reading raw values), and barriers.
 */
export async function detectAuthSurface(
  page: Page,
  context: BrowserContext,
  requestedUrl: string,
  landedUrl: string,
  httpStatus: number | null,
): Promise<AuthSurfaceDetection> {
  const dom = await page.evaluate(() => {
    const bodyText = (document.body?.innerText || '').replace(/\s+/g, ' ').toLowerCase().slice(0, 5000);
    const pwInputs = document.querySelectorAll('input[type="password"]');
    const hasPasswordInput = pwInputs.length >= 1;
    const hasConfirmPasswordInput =
      pwInputs.length >= 2 ||
      Boolean(
        document.querySelector(
          'input[name*="confirm" i][type="password"], input[id*="confirm" i][type="password"]',
        ),
      );
    const hasOtpInput = Boolean(
      document.querySelector(
        'input[autocomplete="one-time-code"], input[name*="otp" i], input[name*="totp" i], input[name*="mfa" i], input[id*="otp" i], input[data-testid*="otp" i]',
      ),
    );
    const hasCaptchaWidget = Boolean(
      document.querySelector(
        '[data-captcha-provider], .g-recaptcha, .h-captcha, .cf-turnstile, [data-sitekey], [data-testid="captcha-challenge"], [data-testid="mock-captcha"], [data-testid="captcha-blocked"]',
      ),
    );
    const hasLogoutControl = Boolean(
      document.querySelector('form[action*="logout" i], form[action*="signout" i], a[href*="logout" i], a[href*="signout" i], button[data-testid*="logout" i]') ||
        Array.from(document.querySelectorAll('button, a')).some((el) =>
          /\b(log\s*out|sign\s*out)\b/i.test((el.textContent || '').trim()),
        ),
    );

    const loginForm =
      Array.from(document.querySelectorAll('form')).find((f) => f.querySelector('input[type="password"]')) ?? null;
    const formAction = loginForm ? loginForm.getAttribute('action') || '' : null;

    let hasBearerStorageHint = false;
    try {
      for (let i = 0; i < window.localStorage.length; i++) {
        const k = (window.localStorage.key(i) || '').toLowerCase();
        if (k.includes('token') || k.includes('auth') || k.includes('jwt') || k.includes('session')) {
          hasBearerStorageHint = true;
          break;
        }
      }
      if (!hasBearerStorageHint) {
        for (let i = 0; i < window.sessionStorage.length; i++) {
          const k = (window.sessionStorage.key(i) || '').toLowerCase();
          if (k.includes('token') || k.includes('auth') || k.includes('jwt') || k.includes('session')) {
            hasBearerStorageHint = true;
            break;
          }
        }
      }
    } catch {
      // ignore storage errors on opaque origins
    }

    return {
      bodyText,
      hasPasswordInput,
      hasConfirmPasswordInput,
      hasOtpInput,
      hasCaptchaWidget,
      hasLogoutControl,
      formAction,
      hasBearerStorageHint,
    };
  });

  // Count cookies without ever reading or storing cookie values!
  let cookiesCount = 0;
  try {
    cookiesCount = (await context.cookies()).length;
  } catch {
    cookiesCount = 0;
  }

  let reqPath = '/';
  let landedPath = '/';
  try {
    reqPath = new URL(requestedUrl).pathname;
  } catch {
    reqPath = requestedUrl;
  }
  try {
    landedPath = new URL(landedUrl).pathname;
  } catch {
    landedPath = landedUrl;
  }

  const isProtectedRedirect =
    reqPath !== landedPath && (AUTH_PATH_RE.test(landedPath) || landedUrl.includes('expired=1'));
  const isRegistrationPage =
    REGISTER_PATH_RE.test(landedPath) || (dom.hasPasswordInput && dom.hasConfirmPasswordInput);
  const isLoginPage =
    !isRegistrationPage && (AUTH_PATH_RE.test(landedPath) || dom.hasPasswordInput);

  let barrierCode: AuthBarrierCode | null = null;
  let barrierDetail: string | null = null;

  if (
    dom.hasCaptchaWidget ||
    dom.bodyText.includes('verify you are human') ||
    dom.bodyText.includes('i am not a robot') ||
    dom.bodyText.includes('complete the captcha') ||
    dom.bodyText.includes('challenge_required')
  ) {
    barrierCode = 'CAPTCHA_BARRIER';
    barrierDetail = 'CAPTCHA or anti-bot challenge detected; automated bypass is prohibited — QA intervention required';
  } else if (
    dom.hasOtpInput ||
    dom.bodyText.includes('one-time password') ||
    dom.bodyText.includes('verification code') ||
    dom.bodyText.includes('enter otp') ||
    dom.bodyText.includes('enter the code sent')
  ) {
    barrierCode = 'OTP_BARRIER';
    barrierDetail = 'OTP verification challenge detected; QA Engineer assistance required (no external OTP auto-bypass)';
  } else if (
    dom.bodyText.includes('two-factor authentication') ||
    dom.bodyText.includes('multi-factor') ||
    dom.bodyText.includes('authenticator app') ||
    dom.bodyText.includes('mfa required')
  ) {
    barrierCode = 'MFA_BARRIER';
    barrierDetail = 'MFA challenge detected; QA Engineer assistance required (bypass prohibited)';
  } else if (
    dom.bodyText.includes('account locked') ||
    dom.bodyText.includes('account is locked') ||
    dom.bodyText.includes('account suspended') ||
    dom.bodyText.includes('too many failed attempts') ||
    dom.bodyText.includes('temporarily locked')
  ) {
    barrierCode = 'ACCOUNT_LOCKED';
    barrierDetail = 'Account appears locked or suspended; QA Engineer review required';
  } else if (
    dom.bodyText.includes('invalid credentials') ||
    dom.bodyText.includes('invalid username') ||
    dom.bodyText.includes('invalid email or password') ||
    dom.bodyText.includes('incorrect password') ||
    dom.bodyText.includes('wrong password') ||
    dom.bodyText.includes('authentication failed')
  ) {
    barrierCode = 'INVALID_CREDENTIALS';
    barrierDetail = 'Website rejected submitted test credentials';
  } else if (landedUrl.includes('expired=1') || dom.bodyText.includes('session expired')) {
    barrierCode = 'SESSION_EXPIRED';
    barrierDetail = 'Authenticated session expired and redirected to login';
  } else if (httpStatus === 403 || dom.bodyText.includes('access denied')) {
    barrierCode = 'ACCESS_DENIED';
    barrierDetail = `Access denied (HTTP ${httpStatus ?? 403}) for current session`;
  } else if (httpStatus === 401) {
    barrierCode = 'AUTH_REQUIRED';
    barrierDetail = 'Endpoint requires authentication (HTTP 401)';
  }

  let sessionMechanism: SessionMechanism = 'none';
  if (cookiesCount > 0) {
    sessionMechanism = 'cookie';
  } else if (dom.hasBearerStorageHint) {
    sessionMechanism = 'bearer_storage_hint';
  } else if (dom.hasPasswordInput) {
    sessionMechanism = 'form_session';
  }

  return {
    isLoginPage,
    isRegistrationPage,
    hasLogoutControl: dom.hasLogoutControl || LOGOUT_HINT_RE.test(landedPath),
    isProtectedRedirect,
    barrierCode,
    barrierDetail,
    sessionMechanism,
    hasPasswordInput: dom.hasPasswordInput,
    hasConfirmPasswordInput: dom.hasConfirmPasswordInput,
    hasOtpInput: dom.hasOtpInput,
    hasCaptchaWidget: dom.hasCaptchaWidget,
    formAction: dom.formAction,
  };
}

/**
 * Resolves test credentials strictly from the staged 0400 auth.json bundle.
 * Never invents, guesses, steals, or bypasses credentials.
 */
export function resolveDiscoveryCredentials(
  authBundle: AuthSecretBundle | undefined,
  cfg: AuthDiscoveryConfig,
): { ok: true; cred: ResolvedDiscoveryCredential } | { ok: false; barrierCode: AuthBarrierCode; reason: string } {
  const accounts = authBundle?.target_accounts;
  if (accounts && typeof accounts === 'object') {
    const entries = Object.entries(accounts);
    const preferred = cfg.targetAccountId
      ? entries.find(([k]) => k.toLowerCase() === cfg.targetAccountId)
      : entries[0];
    if (preferred && preferred[1] && typeof preferred[1] === 'object') {
      const rec = preferred[1] as Record<string, unknown>;
      const password = typeof rec.password === 'string' ? rec.password : '';
      const email = typeof rec.email === 'string' ? rec.email.trim() : '';
      const username = typeof rec.username === 'string' ? rec.username.trim() : '';
      const identifier = username || email;
      if (identifier && password) {
        return {
          ok: true,
          cred: {
            mode: 'target_account',
            label: sanitizeAuthLabel(preferred[0]),
            identifier,
            email: email || identifier,
            username: username || identifier,
            password,
          },
        };
      }
    }
  }

  if (cfg.allowDummyRegistration && authBundle?.registration_account) {
    const ra = authBundle.registration_account;
    const password = typeof ra.password === 'string' ? ra.password : '';
    const email = typeof ra.email === 'string' ? ra.email.trim() : '';
    const username = typeof ra.username === 'string' && ra.username.trim() ? ra.username.trim() : email.split('@')[0] || 'qa_dummy';
    if (email && password) {
      return {
        ok: true,
        cred: {
          mode: 'dummy_registration',
          label: sanitizeAuthLabel(ra.account_label || ra.account_id || 'dummy'),
          identifier: username,
          email,
          username,
          password,
        },
      };
    }
  }

  return {
    ok: false,
    barrierCode: 'AUTH_REQUIRED',
    reason: cfg.allowDummyRegistration
      ? 'No staged test account or dummy registration bundle provided; QA Engineer must supply credentials via Vault'
      : 'Protected exploration requires QA-provided test credentials in Vault (public dummy registration not authorized)',
  };
}

function sanitizeAuthLabel(raw: string): string {
  const cleaned = raw.replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 24);
  return cleaned || 'account';
}

export function isSessionExpiredByClock(session: AuthSessionState, nowMs: number = Date.now()): boolean {
  return session.active && session.expiresAtMs > 0 && nowMs >= session.expiresAtMs;
}

/**
 * Performs normal login or authorized dummy registration through the page's real form.
 * The caller supplies a toggle callback so ONLY this single same-origin auth POST is allowed
 * during submission, immediately reverting to strict read-only GET/HEAD afterward.
 */
export async function performNormalAuthentication(input: {
  page: Page;
  context: BrowserContext;
  authorizedOrigin: string;
  cfg: AuthDiscoveryConfig;
  cred: ResolvedDiscoveryCredential;
  redactor: SecretRedactor;
  setSingleAuthPostAllowed: (allowed: boolean, allowedPathPrefix?: string) => void;
  timeoutMs: number;
}): Promise<AuthAttemptResult> {
  const { page, context, authorizedOrigin, cfg, cred, redactor, setSingleAuthPostAllowed, timeoutMs } = input;
  const now = Date.now();
  const baseSession: AuthSessionState = {
    active: false,
    authContext: 'public',
    mode: cred.mode,
    loginUrlRedacted: null,
    startedAtMs: 0,
    expiresAtMs: 0,
    cookiesCount: 0,
    expiredDuringCrawl: false,
    logoutPerformed: false,
    cookiesCleared: false,
  };

  const targetPath =
    cred.mode === 'dummy_registration'
      ? cfg.registerPath || '/register'
      : cfg.loginPath || '/login';
  const authUrl = `${authorizedOrigin}${targetPath}`;
  baseSession.loginUrlRedacted = redactor.redact(authUrl, 512);

  let resp;
  try {
    resp = await page.goto(authUrl, { waitUntil: 'domcontentloaded', timeout: Math.min(timeoutMs, 15_000) });
  } catch (err) {
    return {
      success: false,
      status: 'AUTHENTICATED_FAILED',
      barrierCode: 'AUTH_REQUIRED',
      detail: redactor.redact(`Failed to open auth endpoint ${targetPath}: ${err instanceof Error ? err.message : String(err)}`, 500),
      qaAssistanceRequired: false,
      qaAssistanceReason: null,
      session: baseSession,
    };
  }

  const preSurface = await detectAuthSurface(page, context, authUrl, page.url(), resp ? resp.status() : null);
  if (preSurface.barrierCode === 'CAPTCHA_BARRIER' || preSurface.barrierCode === 'OTP_BARRIER' || preSurface.barrierCode === 'MFA_BARRIER') {
    return {
      success: false,
      status: 'AUTHENTICATED_BLOCKED',
      barrierCode: preSurface.barrierCode,
      detail: preSurface.barrierDetail || preSurface.barrierCode,
      qaAssistanceRequired: true,
      qaAssistanceReason: preSurface.barrierDetail,
      session: baseSession,
    };
  }
  if (!preSurface.hasPasswordInput) {
    return {
      success: false,
      status: 'AUTHENTICATED_BLOCKED',
      barrierCode: 'AUTH_REQUIRED',
      detail: `No password authentication form detected at ${targetPath}; QA Engineer guidance required`,
      qaAssistanceRequired: true,
      qaAssistanceReason: `No standard login/register form found at ${targetPath}`,
      session: baseSession,
    };
  }

  // Fill fields without ever logging or persisting credential values.
  try {
    if (cred.mode === 'dummy_registration') {
      const userField = page.locator('input[name="username"], input[name*="user" i]').first();
      if ((await userField.count()) > 0) await userField.fill(cred.username);
      const emailField = page.locator('input[type="email"], input[name*="email" i]').first();
      if ((await emailField.count()) > 0) await emailField.fill(cred.email);
      const pwFields = page.locator('input[type="password"]');
      const pwCount = await pwFields.count();
      for (let i = 0; i < Math.min(pwCount, 2); i++) {
        await pwFields.nth(i).fill(cred.password);
      }
    } else {
      const idField = page
        .locator('input[name="identifier"], input[name="username"], input[name="email"], input[type="email"], input[type="text"]')
        .first();
      if ((await idField.count()) === 0) {
        return {
          success: false,
          status: 'AUTHENTICATED_BLOCKED',
          barrierCode: 'AUTH_REQUIRED',
          detail: 'Could not identify username/email input on login form',
          qaAssistanceRequired: true,
          qaAssistanceReason: 'Unrecognized login form layout',
          session: baseSession,
        };
      }
      await idField.fill(cred.identifier);
      await page.locator('input[type="password"]').first().fill(cred.password);
    }

    const submitBtn = page
      .locator('button[type="submit"], input[type="submit"], button:has-text("Log in"), button:has-text("Sign in"), button:has-text("Register"), button:has-text("Create")')
      .first();

    setSingleAuthPostAllowed(true, targetPath);
    try {
      await Promise.all([
        page.waitForLoadState('domcontentloaded', { timeout: Math.min(timeoutMs, 15_000) }).catch(() => {}),
        submitBtn.click({ timeout: 5000 }),
      ]);
      await new Promise((r) => setTimeout(r, 150));
    } finally {
      // Immediately revert to strict read-only GET/HEAD routing!
      setSingleAuthPostAllowed(false);
    }
  } catch (err) {
    setSingleAuthPostAllowed(false);
    return {
      success: false,
      status: 'AUTHENTICATED_FAILED',
      barrierCode: 'INVALID_CREDENTIALS',
      detail: redactor.redact(`Authentication form submission failed: ${err instanceof Error ? err.message : String(err)}`, 500),
      qaAssistanceRequired: false,
      qaAssistanceReason: null,
      session: baseSession,
    };
  }

  const postUrl = page.url();
  const postSurface = await detectAuthSurface(page, context, authUrl, postUrl, null);
  let cookiesCount = 0;
  try {
    cookiesCount = (await context.cookies()).length;
  } catch {
    cookiesCount = 0;
  }

  if (
    postSurface.barrierCode === 'CAPTCHA_BARRIER' ||
    postSurface.barrierCode === 'OTP_BARRIER' ||
    postSurface.barrierCode === 'MFA_BARRIER'
  ) {
    return {
      success: false,
      status: 'AUTHENTICATED_BLOCKED',
      barrierCode: postSurface.barrierCode,
      detail: postSurface.barrierDetail || postSurface.barrierCode,
      qaAssistanceRequired: true,
      qaAssistanceReason: postSurface.barrierDetail,
      session: { ...baseSession, cookiesCount },
    };
  }
  if (postSurface.barrierCode === 'ACCOUNT_LOCKED' || postSurface.barrierCode === 'ACCESS_DENIED') {
    return {
      success: false,
      status: 'AUTHENTICATED_BLOCKED',
      barrierCode: postSurface.barrierCode,
      detail: postSurface.barrierDetail || postSurface.barrierCode,
      qaAssistanceRequired: true,
      qaAssistanceReason: postSurface.barrierDetail,
      session: { ...baseSession, cookiesCount },
    };
  }
  if (postSurface.barrierCode === 'INVALID_CREDENTIALS' || postSurface.isLoginPage) {
    return {
      success: false,
      status: 'AUTHENTICATED_FAILED',
      barrierCode: 'INVALID_CREDENTIALS',
      detail: postSurface.barrierDetail || 'Authentication did not establish a session (still on login page)',
      qaAssistanceRequired: true,
      qaAssistanceReason: 'Verify test account credentials in Vault',
      session: { ...baseSession, cookiesCount },
    };
  }

  return {
    success: true,
    status: 'AUTHENTICATED_SUCCESS',
    barrierCode: null,
    detail: `Authenticated session established via ${cred.mode}`,
    qaAssistanceRequired: false,
    qaAssistanceReason: null,
    session: {
      active: true,
      authContext: `auth:${cred.label}`,
      mode: cred.mode,
      loginUrlRedacted: baseSession.loginUrlRedacted,
      startedAtMs: now,
      expiresAtMs: now + cfg.sessionTtlMs,
      cookiesCount,
      expiredDuringCrawl: false,
      logoutPerformed: false,
      cookiesCleared: false,
    },
  };
}

/**
 * Deterministically logs out (optional single POST) and clears cookies + web storage.
 * Never throws and never logs cookie or session token values.
 */
export async function cleanupAuthSession(input: {
  page: Page;
  context: BrowserContext;
  authorizedOrigin: string;
  cfg: AuthDiscoveryConfig;
  session: AuthSessionState;
  setSingleAuthPostAllowed: (allowed: boolean, allowedPathPrefix?: string) => void;
}): Promise<void> {
  const { page, context, authorizedOrigin, cfg, session, setSingleAuthPostAllowed } = input;

  if (session.active && cfg.logoutOnFinish) {
    const logoutPath = cfg.logoutPath || '/logout';
    try {
      setSingleAuthPostAllowed(true, logoutPath);
      await page.request
        .post(`${authorizedOrigin}${logoutPath}`, { timeout: 3000 })
        .catch(() => {});
      session.logoutPerformed = true;
    } catch {
      // Best-effort logout; cookie/storage wipe still guarantees isolation.
    } finally {
      setSingleAuthPostAllowed(false);
    }
  }

  try {
    await context.clearCookies();
    session.cookiesCleared = true;
  } catch {
    session.cookiesCleared = false;
  }

  try {
    await page.evaluate(() => {
      try {
        window.localStorage.clear();
        window.sessionStorage.clear();
      } catch {
        // ignore storage errors on opaque origins
      }
    });
  } catch {
    // ignore closed page
  }

  session.active = false;
  session.cookiesCount = 0;
}
