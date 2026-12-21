import { URL } from 'node:url';
import type { Locator, Page } from 'playwright-core';
import { matchScopePathPattern } from './crawl-controls';
import type { AuthSecretBundle, JobSpecScenario, JobSpecScope, JobSpecStep } from './types';

export class SelectorValidationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'SelectorValidationError';
  }
}

export class StepResolutionError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'StepResolutionError';
  }
}

export interface ResolvedStepValue {
  value: string;
  isSecret: boolean;
  sourceLabel: string;
}

function lookupDotPath(obj: unknown, dotPath: string): unknown {
  if (!obj || typeof obj !== 'object') {
    return undefined;
  }
  const parts = dotPath.split('.').filter(Boolean);
  let cur: unknown = obj;
  for (const part of parts) {
    if (!cur || typeof cur !== 'object' || Array.isArray(cur)) {
      return undefined;
    }
    const rec = cur as Record<string, unknown>;
    if (!Object.prototype.hasOwnProperty.call(rec, part)) {
      return undefined;
    }
    cur = rec[part];
  }
  return cur;
}

function toScalarString(val: unknown): string | null {
  if (typeof val === 'string') {
    return val;
  }
  if (typeof val === 'number' || typeof val === 'boolean') {
    return String(val);
  }
  return null;
}

/**
 * Resolves a step input value strictly from either:
 * - symbolic Vault references staged at /work/secrets/auth.json
 * - non-secret scenario.test_data (for "test_data.<key>")
 * - non-secret scalar step.value
 */
export function resolveStepInputValue(
  step: JobSpecStep,
  scenario: JobSpecScenario,
  authBundle: AuthSecretBundle,
  parameters: Record<string, unknown>,
): ResolvedStepValue | null {
  const ref = (step.value_ref || '').trim();
  if (ref) {
    if (ref.startsWith('test_data.')) {
      const subPath = ref.slice('test_data.'.length);
      const found = lookupDotPath(scenario.test_data, subPath);
      const scalar = toScalarString(found);
      if (scalar === null) {
        throw new StepResolutionError(`Symbolic value_ref "${ref}" not found in frozen scenario.test_data`);
      }
      return { value: scalar, isSecret: false, sourceLabel: ref };
    }

    if (authBundle.value_refs && Object.prototype.hasOwnProperty.call(authBundle.value_refs, ref)) {
      const scalar = toScalarString(authBundle.value_refs[ref]);
      if (scalar === null) {
        throw new StepResolutionError(`Secret value_ref "${ref}" in auth bundle is not a scalar`);
      }
      return { value: scalar, isSecret: true, sourceLabel: `secret:${ref}` };
    }

    if (ref.startsWith('account:') || ref.startsWith('account.')) {
      let acctID = '';
      let field = '';
      if (ref.startsWith('account:')) {
        const rest = ref.slice('account:'.length);
        const dotIdx = rest.indexOf('.');
        acctID = (dotIdx >= 0 ? rest.slice(0, dotIdx) : rest).toLowerCase();
        field = dotIdx >= 0 ? rest.slice(dotIdx + 1) : '';
      } else {
        acctID = typeof parameters.target_account_id === 'string' ? parameters.target_account_id.trim().toLowerCase() : '';
        field = ref.slice('account.'.length);
      }
      const acctObj = acctID && authBundle.target_accounts ? authBundle.target_accounts[acctID] : undefined;
      if (acctObj && typeof acctObj === 'object') {
        const rec = acctObj as Record<string, unknown>;
        if (field === 'username') {
          const v = toScalarString(rec.username ?? rec.email);
          if (v !== null) {
            return { value: v, isSecret: true, sourceLabel: `secret:${ref}` };
          }
        } else if (field === 'email' || field === 'password') {
          const v = toScalarString(rec[field]);
          if (v !== null) {
            return { value: v, isSecret: true, sourceLabel: `secret:${ref}` };
          }
        } else if (field.startsWith('profile.')) {
          const v = toScalarString(lookupDotPath(rec.profile_data, field.slice('profile.'.length)));
          if (v !== null) {
            return { value: v, isSecret: true, sourceLabel: `secret:${ref}` };
          }
        }
      }
      throw new StepResolutionError(`Secret value_ref "${ref}" could not be resolved from /work/secrets/auth.json`);
    }

    if (ref === 'target.auth' || ref.startsWith('target.auth.')) {
      const sub = ref === 'target.auth' ? '' : ref.slice('target.auth.'.length);
      const found = sub ? lookupDotPath(authBundle.target_auth, sub) : authBundle.target_auth;
      const scalar = toScalarString(found);
      if (scalar === null) {
        throw new StepResolutionError(`Secret value_ref "${ref}" could not be resolved from target_auth`);
      }
      return { value: scalar, isSecret: true, sourceLabel: `secret:${ref}` };
    }

    throw new StepResolutionError(`Unsupported or unapproved symbolic value_ref "${ref}"`);
  }

  if (step.value !== undefined && step.value !== null) {
    const scalar = toScalarString(step.value);
    if (scalar !== null) {
      return { value: scalar, isSecret: false, sourceLabel: 'literal' };
    }
  }

  return null;
}

function hostMatchesScope(urlObj: URL, allowedHosts: readonly string[]): boolean {
  const hostWithPort = urlObj.host.toLowerCase();
  const hostname = urlObj.hostname.toLowerCase();
  const hasExplicitPort = urlObj.port !== '';

  for (const rawEntry of allowedHosts) {
    const entry = rawEntry.trim().toLowerCase();
    if (!entry) continue;
    if (entry === hostWithPort) return true;
    if (!hasExplicitPort && entry === hostname) return true;
    if (entry.startsWith('*.')) {
      const suffix = entry.slice(1);
      if (hostname.endsWith(suffix) && hostname.length > suffix.length) return true;
    }
  }
  return false;
}

/**
 * Resolves a navigation target (relative or absolute) and enforces origin + JobSpec.scope boundaries.
 */
export function resolveAndValidateFunctionalURL(
  rawTarget: string,
  baseUrl: string,
  authorizedOrigin: string,
  scope: JobSpecScope,
): { allowed: true; url: string } | { allowed: false; reason: string } {
  const trimmed = rawTarget.trim();
  if (!trimmed) {
    return { allowed: false, reason: 'navigation target is empty' };
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed, baseUrl);
  } catch {
    return { allowed: false, reason: `invalid navigation URL "${trimmed}"` };
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return { allowed: false, reason: `unsupported protocol ${parsed.protocol}` };
  }
  if (parsed.username || parsed.password) {
    return { allowed: false, reason: 'navigation URL must not embed credentials' };
  }
  if (parsed.origin !== authorizedOrigin) {
    return { allowed: false, reason: `cross-origin navigation to ${parsed.origin} rejected` };
  }
  if (!hostMatchesScope(parsed, scope.allowed_hosts)) {
    return { allowed: false, reason: `host ${parsed.host} not in approved allowed_hosts` };
  }
  const pathname = parsed.pathname || '/';
  if (pathname.startsWith('/__test/')) {
    return { allowed: false, reason: `test harness endpoint ${pathname} is forbidden` };
  }
  for (const exc of scope.exclude_paths ?? []) {
    if (matchScopePathPattern(pathname, exc)) {
      return { allowed: false, reason: `path ${pathname} blocked by scope.exclude_paths (${exc})` };
    }
  }
  const includes = scope.include_paths ?? [];
  if (includes.length > 0 && !includes.some((inc) => matchScopePathPattern(pathname, inc))) {
    return { allowed: false, reason: `path ${pathname} outside scope.include_paths` };
  }
  return { allowed: true, url: parsed.toString() };
}

export function isMethodPermittedInScope(scope: JobSpecScope, method: string): boolean {
  const upper = method.trim().toUpperCase();
  return (scope.allowed_methods ?? []).some((m) => m.trim().toUpperCase() === upper);
}

/**
 * Validates and resolves a selector into a Playwright Locator before executing an action or assertion.
 */
export async function resolveValidatedLocator(
  page: Page,
  rawSelector: string,
  opts: {
    timeoutMs: number;
    requireUnique?: boolean;
    requireVisible?: boolean;
    requireEnabled?: boolean;
  },
): Promise<Locator> {
  const selector = rawSelector.trim();
  if (!selector) {
    throw new SelectorValidationError('Target selector must not be empty');
  }
  if (/[\u0000-\u001f]/.test(selector)) {
    throw new SelectorValidationError('Target selector contains control characters');
  }

  let locator: Locator;
  if (selector.startsWith('label=')) {
    locator = page.getByLabel(selector.slice('label='.length), { exact: false });
  } else if (selector.startsWith('placeholder=')) {
    locator = page.getByPlaceholder(selector.slice('placeholder='.length), { exact: false });
  } else {
    locator = page.locator(selector);
  }

  try {
    await locator.first().waitFor({ state: 'attached', timeout: opts.timeoutMs });
  } catch {
    throw new SelectorValidationError(`Selector "${selector}" not found within ${opts.timeoutMs}ms`);
  }

  const count = await locator.count();
  if (count === 0) {
    throw new SelectorValidationError(`Selector "${selector}" matched 0 elements`);
  }
  if (opts.requireUnique && count > 1) {
    throw new SelectorValidationError(`Selector "${selector}" is ambiguous (matched ${count} elements; expected 1)`);
  }

  const target = locator.first();
  if (opts.requireVisible) {
    try {
      await target.waitFor({ state: 'visible', timeout: Math.min(opts.timeoutMs, 4000) });
    } catch {
      throw new SelectorValidationError(`Element "${selector}" is present in DOM but not visible`);
    }
  }
  if (opts.requireEnabled) {
    const enabled = await target.isEnabled();
    if (!enabled) {
      throw new SelectorValidationError(`Element "${selector}" is disabled`);
    }
  }

  return target;
}
