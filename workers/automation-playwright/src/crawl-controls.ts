import { URL } from 'node:url';
import type { JobSpec, JobSpecScope } from './types';
import type { SecretRedactor } from './redactor';

export interface CrawlControls {
  maxPages: number;
  maxCrawlDepth: number;
  maxObservations: number;
  maxScreenshots: number;
  navigationTimeoutMs: number;
  perPageTimeoutMs: number;
  overallTimeoutMs: number;
  requestsPerSec: number;
  captureScreenshots: boolean;
  stripAllQueryParams: boolean;
}

const DEFAULT_MAX_PAGES = 25;
const HARD_MAX_PAGES = 100;
const DEFAULT_MAX_CRAWL_DEPTH = 3;
const HARD_MAX_CRAWL_DEPTH = 10;
const DEFAULT_MAX_OBSERVATIONS = 250;
// Aligned with Go exploration.MaxObservationsPerResult = 500
export const HARD_MAX_OBSERVATIONS = 500;
// Well below evidence.DefaultMaxArtifactsPerExecution = 200 (leaving room for host logs)
const HARD_MAX_SCREENSHOTS = 60;

const DEFAULT_NAV_TIMEOUT_MS = 15000;
const DEFAULT_PAGE_TIMEOUT_MS = 10000;
const DEFAULT_REQUESTS_PER_SEC = 10;

const VOLATILE_OR_SENSITIVE_QUERY_KEYS = new Set([
  'utm_source',
  'utm_medium',
  'utm_campaign',
  'utm_term',
  'utm_content',
  'fbclid',
  'gclid',
  'mc_cid',
  'mc_eid',
  'token',
  'access_token',
  'id_token',
  'refresh_token',
  'auth',
  'session',
  'sid',
  'phpsessid',
  'jsessionid',
  'password',
  'passwd',
  'pwd',
  'secret',
  'api_key',
  'apikey',
  'key',
]);

const SENSITIVE_VALUE_HINT = /(bearer\s+|eyJ[A-Za-z0-9_-]{8,}\.)/i;

function clampInt(raw: unknown, fallback: number, min: number, max: number): number {
  if (typeof raw !== 'number' || !Number.isFinite(raw)) {
    return fallback;
  }
  const intVal = Math.trunc(raw);
  if (intVal < min) {
    return min;
  }
  if (intVal > max) {
    return max;
  }
  return intVal;
}

/**
 * Resolves bounded, safe crawl limits from JobSpec.scope, JobSpec.parameters, and timeout_seconds.
 */
export function resolveCrawlControls(spec: JobSpec): CrawlControls {
  const params = spec.parameters ?? {};

  const maxPages = clampInt(params.max_pages, DEFAULT_MAX_PAGES, 1, HARD_MAX_PAGES);

  let maxCrawlDepth = DEFAULT_MAX_CRAWL_DEPTH;
  if (typeof params.max_crawl_depth === 'number' && Number.isFinite(params.max_crawl_depth)) {
    maxCrawlDepth = clampInt(params.max_crawl_depth, DEFAULT_MAX_CRAWL_DEPTH, 0, HARD_MAX_CRAWL_DEPTH);
  } else if (typeof spec.scope.max_crawl_depth === 'number' && Number.isFinite(spec.scope.max_crawl_depth)) {
    maxCrawlDepth = clampInt(spec.scope.max_crawl_depth, DEFAULT_MAX_CRAWL_DEPTH, 1, HARD_MAX_CRAWL_DEPTH);
  }

  const maxObservations = clampInt(params.max_observations, DEFAULT_MAX_OBSERVATIONS, 10, HARD_MAX_OBSERVATIONS);
  const maxScreenshots = Math.min(maxPages, HARD_MAX_SCREENSHOTS);

  const navigationTimeoutMs = clampInt(params.navigation_timeout_ms, DEFAULT_NAV_TIMEOUT_MS, 2000, 45000);
  const perPageTimeoutMs = clampInt(params.per_page_timeout_ms, DEFAULT_PAGE_TIMEOUT_MS, 1500, 30000);

  // Reserve a flush window inside spec.timeout_seconds so the worker can write partial results cleanly before hard timeout.
  const marginMs = Math.min(8000, Math.max(4000, Math.floor(spec.timeout_seconds * 100)));
  const safeBudgetMs = Math.max(5000, spec.timeout_seconds * 1000 - marginMs);
  let overallTimeoutMs = safeBudgetMs;
  if (typeof params.exploration_timeout_ms === 'number' && Number.isFinite(params.exploration_timeout_ms)) {
    overallTimeoutMs = clampInt(params.exploration_timeout_ms, safeBudgetMs, 1000, safeBudgetMs);
  } else if (typeof params.overall_timeout_ms === 'number' && Number.isFinite(params.overall_timeout_ms)) {
    overallTimeoutMs = clampInt(params.overall_timeout_ms, safeBudgetMs, 1000, safeBudgetMs);
  }

  const requestsPerSec = clampInt(spec.scope.max_requests_per_sec, DEFAULT_REQUESTS_PER_SEC, 1, 100);
  const captureScreenshots = params.capture_screenshots !== false;
  const stripAllQueryParams = params.dedup_ignore_query === true;

  return {
    maxPages,
    maxCrawlDepth,
    maxObservations,
    maxScreenshots,
    navigationTimeoutMs,
    perPageTimeoutMs,
    overallTimeoutMs,
    requestsPerSec,
    captureScreenshots,
    stripAllQueryParams,
  };
}

export interface NormalizedURL {
  /** Exact canonical URL with fragment stripped and sensitive query values scrubbed, safe for navigation/observation. */
  canonicalUrl: string;
  /** Canonical deduplication key (normalizes root slash, strips volatile/sensitive query parameters, sorts query). */
  dedupKey: string;
  origin: string;
  hostname: string;
  port: string;
  pathname: string;
}

/**
 * Resolves, sanitizes, and normalizes a raw href/URL against baseUrl, rejecting unsafe protocols or embedded credentials.
 */
export function normalizeCrawlURL(
  rawHref: string,
  baseUrl: string,
  redactor?: SecretRedactor,
  stripAllQueryParams = false,
): NormalizedURL | null {
  const trimmed = rawHref.trim();
  if (!trimmed || trimmed.startsWith('#')) {
    return null;
  }
  const lowerPrefix = trimmed.toLowerCase();
  if (
    lowerPrefix.startsWith('javascript:') ||
    lowerPrefix.startsWith('mailto:') ||
    lowerPrefix.startsWith('tel:') ||
    lowerPrefix.startsWith('data:') ||
    lowerPrefix.startsWith('blob:') ||
    lowerPrefix.startsWith('file:') ||
    lowerPrefix.startsWith('about:')
  ) {
    return null;
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed, baseUrl);
  } catch {
    return null;
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return null;
  }
  if (parsed.username || parsed.password) {
    return null;
  }

  parsed.hash = '';
  parsed.protocol = parsed.protocol.toLowerCase();
  parsed.hostname = parsed.hostname.toLowerCase();
  if ((parsed.protocol === 'http:' && parsed.port === '80') || (parsed.protocol === 'https:' && parsed.port === '443')) {
    parsed.port = '';
  }

  // Collapse repeated slashes in path and preserve root '/'.
  let pathname = parsed.pathname.replace(/\/{2,}/g, '/') || '/';
  if (pathname.length > 1 && pathname.endsWith('/')) {
    pathname = pathname.slice(0, -1);
  }
  parsed.pathname = pathname;

  const keptPairs: Array<[string, string]> = [];
  if (!stripAllQueryParams) {
    for (const [rawKey, rawVal] of parsed.searchParams.entries()) {
      const lowerKey = rawKey.toLowerCase().trim();
      if (VOLATILE_OR_SENSITIVE_QUERY_KEYS.has(lowerKey) || lowerKey.startsWith('utm_')) {
        continue;
      }
      if (SENSITIVE_VALUE_HINT.test(rawVal)) {
        continue;
      }
      const safeVal = redactor ? redactor.redact(rawVal, 256) : rawVal;
      if (safeVal === '[REDACTED]' || safeVal.includes('[REDACTED]')) {
        continue;
      }
      keptPairs.push([rawKey, safeVal]);
    }
  }
  keptPairs.sort((a, b) => (a[0] === b[0] ? a[1].localeCompare(b[1]) : a[0].localeCompare(b[0])));

  const cleanParams = new URLSearchParams();
  for (const [k, v] of keptPairs) {
    cleanParams.append(k, v);
  }
  const qs = cleanParams.toString();
  const canonicalUrl = `${parsed.origin}${pathname}${qs ? `?${qs}` : ''}`;

  return {
    canonicalUrl,
    dedupKey: canonicalUrl,
    origin: parsed.origin,
    hostname: parsed.hostname,
    port: parsed.port || (parsed.protocol === 'https:' ? '443' : '80'),
    pathname,
  };
}

function hostMatchesScope(urlObj: URL, allowedHosts: readonly string[]): boolean {
  const hostWithPort = urlObj.host.toLowerCase();
  const hostname = urlObj.hostname.toLowerCase();
  const hasExplicitPort = urlObj.port !== '';

  for (const rawEntry of allowedHosts) {
    const entry = rawEntry.trim().toLowerCase();
    if (!entry) {
      continue;
    }
    if (entry === hostWithPort) {
      return true;
    }
    if (!hasExplicitPort && entry === hostname) {
      return true;
    }
    if (entry.startsWith('*.')) {
      const suffix = entry.slice(1); // ".example.test"
      if (hostname.endsWith(suffix) && hostname.length > suffix.length) {
        return true;
      }
    }
  }
  return false;
}

/**
 * Matches SENTRIQ scope include_paths / exclude_paths wildcard globs (e.g. "/*", "/app*", "/logout").
 */
export function matchScopePathPattern(pathname: string, rawPattern: string): boolean {
  let pat = rawPattern.trim();
  if (!pat) {
    return false;
  }
  if (!pat.startsWith('/')) {
    pat = '/' + pat;
  }
  if (pat === '/*') {
    return true;
  }
  const escaped = pat.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*');
  return new RegExp(`^${escaped}$`).test(pathname);
}

export interface ScopeCheckResult {
  allowed: boolean;
  reason?: 'cross_origin' | 'host_not_allowed' | 'excluded_path' | 'not_in_include_paths' | 'invalid_url';
}

/**
 * Strictly enforces internal-origin restriction plus JobSpec.scope host and path policies.
 */
export function isURLInExplorationScope(
  candidateUrl: string,
  authorizedOrigin: string,
  scope: JobSpecScope,
): ScopeCheckResult {
  let parsed: URL;
  try {
    parsed = new URL(candidateUrl);
  } catch {
    return { allowed: false, reason: 'invalid_url' };
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return { allowed: false, reason: 'invalid_url' };
  }
  if (parsed.username || parsed.password) {
    return { allowed: false, reason: 'invalid_url' };
  }
  if (parsed.origin !== authorizedOrigin) {
    return { allowed: false, reason: 'cross_origin' };
  }
  if (!hostMatchesScope(parsed, scope.allowed_hosts)) {
    return { allowed: false, reason: 'host_not_allowed' };
  }

  const pathname = parsed.pathname || '/';
  // Safety: never navigate destructive/session-mutation test endpoints even if omitted from exclude_paths.
  if (pathname === '/logout' || pathname.startsWith('/__test/')) {
    return { allowed: false, reason: 'excluded_path' };
  }
  for (const exc of scope.exclude_paths ?? []) {
    if (matchScopePathPattern(pathname, exc)) {
      return { allowed: false, reason: 'excluded_path' };
    }
  }
  const includes = scope.include_paths ?? [];
  if (includes.length > 0 && !includes.some((inc) => matchScopePathPattern(pathname, inc))) {
    return { allowed: false, reason: 'not_in_include_paths' };
  }
  return { allowed: true };
}

export function allowsSafeReadMethod(scope: JobSpecScope, method: string): boolean {
  const upper = method.toUpperCase();
  if (upper !== 'GET' && upper !== 'HEAD') {
    return false;
  }
  return (scope.allowed_methods ?? []).some((m) => m.trim().toUpperCase() === upper);
}
