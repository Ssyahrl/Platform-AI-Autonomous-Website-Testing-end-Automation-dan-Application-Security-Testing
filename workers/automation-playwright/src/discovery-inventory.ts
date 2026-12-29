import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { URL } from 'node:url';
import type { AnchorSource, DiscoverySource, IdentityConfidence, IdentifiedElement } from './element-identity';
import type { PagePartialReasonCode } from './discovery-budget';
import type { SecretRedactor } from './redactor';
import type { JobSpecScope } from './types';

export type ScopeStatus = 'IN_SCOPE' | 'OUT_OF_SCOPE';
export type DiscoveryStatus = 'ACTIVE' | 'STALE' | 'ARCHIVED';
export type DispositionStatus = 'PENDING' | 'HAS_TEST_CASE' | 'BLOCKED' | 'INACCESSIBLE' | 'SKIPPED_WITH_REASON';
export type PageInspectionStatus = 'COMPLETED' | 'PARTIAL' | 'INACCESSIBLE' | 'SKIPPED_OUT_OF_SCOPE';

export type OutOfScopeReasonCode =
  | 'HOST_NOT_ALLOWED'
  | 'PATH_NOT_INCLUDED'
  | 'PATH_EXCLUDED'
  | 'NON_HTTP_SCHEME'
  | 'CROSS_ORIGIN_REDIRECT'
  | 'CROSS_ORIGIN_IFRAME';

export type DispositionReasonCode =
  | 'CAPTCHA_BARRIER'
  | 'OTP_BARRIER'
  | 'AUTH_REQUIRED'
  | 'CROSS_ORIGIN_FRAME'
  | 'NAV_TIMEOUT'
  | 'ELEMENT_DETACHED'
  | 'ELEMENT_DISABLED'
  | 'ELEMENT_HIDDEN'
  | 'DESTRUCTIVE_GUARD'
  | 'GET_MUTATION_GUARD'
  | 'TARGET_POLICY_DENY'
  | 'QA_MANUAL_SKIP';

export type InteractionRisk =
  | 'read_only'
  | 'safe_ui_expand'
  | 'form_mutation'
  | 'destructive'
  | 'external_nav'
  | 'auth_barrier'
  | 'get_mutation_suspected';

export interface DiscoveredPageRecord {
  canonical_url: string;
  raw_url_redacted: string;
  state_hash: string;
  auth_context: string;
  page_title: string;
  http_status: number | null;
  inspection_status: PageInspectionStatus;
  scope_status: ScopeStatus;
  out_of_scope_reason_code: OutOfScopeReasonCode | null;
  out_of_scope_reason: string | null;
  discovery_status: DiscoveryStatus;
  is_partial: boolean;
  partial_reason_code: PagePartialReasonCode | null;
  partial_reason_detail: string | null;
}

export interface InteractiveElementRecord {
  element_uid: string;
  page_canonical_url: string;
  page_state_hash: string;
  element_type: string;
  accessible_name: string;
  locator_strategy: string;
  locator_fallbacks: string[];
  anchor_source: AnchorSource;
  identity_confidence: IdentityConfidence;
  discovery_source: DiscoverySource;
  parent_component: string;
  frame_path: string;
  shadow_host_chain: string;
  auth_context: string;
  associated_journey: string;
  is_visible: boolean;
  is_enabled: boolean;
  interaction_risk: InteractionRisk;
  scope_status: ScopeStatus;
  out_of_scope_reason_code: OutOfScopeReasonCode | null;
  out_of_scope_reason: string | null;
  discovery_status: DiscoveryStatus;
  disposition_status: DispositionStatus;
  disposition_reason_code: DispositionReasonCode | null;
  disposition_reason_detail: string | null;
}

export interface InventoryManifest {
  schema_version: '1.2';
  relative_path: string;
  sha256_digest: string;
  size_bytes: number;
  mime_type: 'application/x-ndjson';
  pages_count: number;
  elements_count: number;
}

// Explicit tracking-only allowlist stripped during canonicalization; functional query params are preserved!
const TRACKING_QUERY_PARAMS = new Set([
  'utm_source',
  'utm_medium',
  'utm_campaign',
  'utm_term',
  'utm_content',
  'utm_id',
  'fbclid',
  'gclid',
  'msclkid',
  '_ga',
  '_gl',
  'mc_cid',
  'mc_eid',
  'ref_src',
]);

const SENSITIVE_QUERY_PARAMS = new Set([
  'token',
  'access_token',
  'id_token',
  'refresh_token',
  'auth',
  'api_key',
  'apikey',
  'key',
  'secret',
  'password',
  'passwd',
  'pwd',
  'session',
  'session_id',
  'sid',
  'code',
  'sig',
  'signature',
  'oauth_token',
  'oauth_verifier',
  'x_amz_signature',
  'x_amz_security_token',
  'x_amz_credential',
]);

const DESTRUCTIVE_HINT_RE = /\b(delete|remove|drop|destroy|purge|wipe|terminate|revoke|pay|purchase|checkout|charge|transfer|refund)\b/i;
const GET_MUTATION_HINT_RE = /(?:^|\/)(?:logout|signout|sign-out|delete|remove|destroy|reset|cancel|unsubscribe|approve|reject)(?:\/|$|\?)|[?&](?:action|op|cmd)=(?:delete|remove|logout|reset|cancel)|[?&]_?method=(?:delete|put|patch|post)(?:&|$)|[?&]confirm=(?:true|1)(?:&|$)/i;

export function isUnsafeGetLink(rawHref: string, baseUrl: string, readOnlyDenyPaths: string[]): boolean {
  const parsed = canonicalizeDiscoveryURL(rawHref, baseUrl);
  if (!parsed || !parsed.isHttp) {
    return true;
  }
  if (readOnlyDenyPaths.length > 0 && matchesPolicyPattern(parsed.pathname, readOnlyDenyPaths)) {
    return true;
  }
  return GET_MUTATION_HINT_RE.test(rawHref) || GET_MUTATION_HINT_RE.test(parsed.pathname);
}

/**
 * Canonicalizes a URL while:
 * 1) Removing ONLY allowlisted tracking query parameters (preserving functional query params sorted).
 * 2) Redacting sensitive query parameter values to [REDACTED] (never storing raw credentials).
 */
export function canonicalizeDiscoveryURL(
  rawUrl: string,
  baseUrl: string,
): { canonicalUrl: string; origin: string; pathname: string; isHttp: boolean } | null {
  try {
    const u = new URL(rawUrl, baseUrl);
    if (u.protocol !== 'http:' && u.protocol !== 'https:') {
      return { canonicalUrl: `${u.protocol}//[NON_HTTP]`, origin: '', pathname: '', isHttp: false };
    }
    u.hash = '';
    u.username = '';
    u.password = '';
    u.hostname = u.hostname.toLowerCase().replace(/\.$/, '');
    if ((u.protocol === 'http:' && u.port === '80') || (u.protocol === 'https:' && u.port === '443')) {
      u.port = '';
    }
    u.pathname = u.pathname.replace(/\/{2,}/g, '/') || '/';

    const pairs: Array<[string, string]> = [];
    for (const [k, v] of u.searchParams.entries()) {
      const normK = k.toLowerCase().replace(/[-.]/g, '_');
      if (TRACKING_QUERY_PARAMS.has(normK)) {
        continue;
      }
      const safeV = SENSITIVE_QUERY_PARAMS.has(normK) ? '[REDACTED]' : v;
      pairs.push([k, safeV]);
    }
    pairs.sort((a, b) => (a[0] === b[0] ? a[1].localeCompare(b[1]) : a[0].localeCompare(b[0])));
    u.search = '';
    for (const [k, v] of pairs) {
      u.searchParams.append(k, v);
    }
    return { canonicalUrl: u.toString(), origin: u.origin, pathname: u.pathname, isHttp: true };
  } catch {
    return null;
  }
}

export function computePageStateHash(input: {
  canonicalUrl: string;
  authContext: string;
  activeTabIds?: string[];
  openDialogNames?: string[];
  expandedAccordionIds?: string[];
}): string {
  const raw = [
    input.canonicalUrl,
    input.authContext,
    (input.activeTabIds ?? []).slice().sort().join(','),
    (input.openDialogNames ?? []).slice().sort().join(','),
    (input.expandedAccordionIds ?? []).slice().sort().join(','),
  ].join('|');
  return crypto.createHash('sha256').update(raw, 'utf8').digest('hex');
}

export function matchesPolicyPattern(pathname: string, patterns: string[]): boolean {
  for (const raw of patterns) {
    const p = raw.trim();
    if (!p) continue;
    if (p.endsWith('/*')) {
      const prefix = p.slice(0, -1);
      if (pathname.startsWith(prefix) || pathname === prefix.slice(0, -1)) {
        return true;
      }
    } else if (p.endsWith('*')) {
      if (pathname.startsWith(p.slice(0, -1))) {
        return true;
      }
    } else if (pathname === p || pathname.startsWith(`${p}/`)) {
      return true;
    }
  }
  return false;
}

export function classifyScopeForURL(
  rawUrl: string,
  authorizedOrigin: string,
  scope: JobSpecScope,
  baseUrl: string,
): { scopeStatus: ScopeStatus; reasonCode: OutOfScopeReasonCode | null; reason: string | null } {
  const parsed = canonicalizeDiscoveryURL(rawUrl, baseUrl);
  if (!parsed || !parsed.isHttp) {
    return {
      scopeStatus: 'OUT_OF_SCOPE',
      reasonCode: 'NON_HTTP_SCHEME',
      reason: 'non-HTTP scheme excluded from discovery scope',
    };
  }
  if (parsed.origin !== authorizedOrigin) {
    return {
      scopeStatus: 'OUT_OF_SCOPE',
      reasonCode: 'HOST_NOT_ALLOWED',
      reason: `origin ${parsed.origin} differs from authorized origin ${authorizedOrigin}`,
    };
  }
  const parsedUrl = new URL(parsed.canonicalUrl);
  const hostname = parsedUrl.hostname.toLowerCase();
  const hostWithPort = parsedUrl.host.toLowerCase();
  const allowedHosts = scope.allowed_hosts.map((h) => h.toLowerCase().trim()).filter(Boolean);
  if (
    allowedHosts.length > 0 &&
    !allowedHosts.some((entry) => (entry.includes(':') ? entry === hostWithPort : entry === hostname))
  ) {
    return {
      scopeStatus: 'OUT_OF_SCOPE',
      reasonCode: 'HOST_NOT_ALLOWED',
      reason: `host ${hostWithPort} is not in allowed_hosts`,
    };
  }
  if (scope.exclude_paths.length > 0 && matchesPolicyPattern(parsed.pathname, scope.exclude_paths)) {
    return {
      scopeStatus: 'OUT_OF_SCOPE',
      reasonCode: 'PATH_EXCLUDED',
      reason: `path ${parsed.pathname} matches exclude_paths`,
    };
  }
  if (scope.include_paths.length > 0 && !matchesPolicyPattern(parsed.pathname, scope.include_paths)) {
    return {
      scopeStatus: 'OUT_OF_SCOPE',
      reasonCode: 'PATH_NOT_INCLUDED',
      reason: `path ${parsed.pathname} is outside include_paths`,
    };
  }
  return { scopeStatus: 'IN_SCOPE', reasonCode: null, reason: null };
}

export function classifyElementSafetyAndDisposition(
  el: IdentifiedElement,
  authorizedOrigin: string,
  scope: JobSpecScope,
  baseUrl: string,
  readOnlyDenyPaths: string[],
  pageHasCaptcha: boolean,
): {
  interactionRisk: InteractionRisk;
  scopeStatus: ScopeStatus;
  outOfScopeReasonCode: OutOfScopeReasonCode | null;
  outOfScopeReason: string | null;
  dispositionStatus: DispositionStatus;
  dispositionReasonCode: DispositionReasonCode | null;
  dispositionReasonDetail: string | null;
  safeToExpand: boolean;
} {
  // Cross-origin iframe boundary check.
  if (el.framePath.startsWith('cross-origin:')) {
    return {
      interactionRisk: 'external_nav',
      scopeStatus: 'OUT_OF_SCOPE',
      outOfScopeReasonCode: 'CROSS_ORIGIN_IFRAME',
      outOfScopeReason: 'iframe points outside authorized origin',
      dispositionStatus: 'INACCESSIBLE',
      dispositionReasonCode: 'CROSS_ORIGIN_FRAME',
      dispositionReasonDetail: 'cross-origin iframe DOM is not inspectable under same-origin scope',
      safeToExpand: false,
    };
  }

  // Link href scope check.
  if (el.elementType === 'link' && el.hrefRaw) {
    const sc = classifyScopeForURL(el.hrefRaw, authorizedOrigin, scope, baseUrl);
    if (sc.scopeStatus === 'OUT_OF_SCOPE') {
      return {
        interactionRisk: 'external_nav',
        scopeStatus: 'OUT_OF_SCOPE',
        outOfScopeReasonCode: sc.reasonCode,
        outOfScopeReason: sc.reason,
        dispositionStatus: 'PENDING',
        dispositionReasonCode: null,
        dispositionReasonDetail: null,
        safeToExpand: false,
      };
    }
    const parsed = canonicalizeDiscoveryURL(el.hrefRaw, baseUrl);
    if (parsed?.isHttp) {
      if (readOnlyDenyPaths.length > 0 && matchesPolicyPattern(parsed.pathname, readOnlyDenyPaths)) {
        return {
          interactionRisk: 'get_mutation_suspected',
          scopeStatus: 'IN_SCOPE',
          outOfScopeReasonCode: null,
          outOfScopeReason: null,
          dispositionStatus: 'SKIPPED_WITH_REASON',
          dispositionReasonCode: 'TARGET_POLICY_DENY',
          dispositionReasonDetail: `path ${parsed.pathname} denied by explicit read_only_deny_paths policy`,
          safeToExpand: false,
        };
      }
      if (GET_MUTATION_HINT_RE.test(el.hrefRaw)) {
        return {
          interactionRisk: 'get_mutation_suspected',
          scopeStatus: 'IN_SCOPE',
          outOfScopeReasonCode: null,
          outOfScopeReason: null,
          dispositionStatus: 'SKIPPED_WITH_REASON',
          dispositionReasonCode: 'GET_MUTATION_GUARD',
          dispositionReasonDetail: 'GET link matches heuristic mutation pattern and was not clicked',
          safeToExpand: false,
        };
      }
    }
  }

  if (pageHasCaptcha && (el.isFormSubmit || el.elementType === 'button')) {
    return {
      interactionRisk: 'auth_barrier',
      scopeStatus: 'IN_SCOPE',
      outOfScopeReasonCode: null,
      outOfScopeReason: null,
      dispositionStatus: 'BLOCKED',
      dispositionReasonCode: 'CAPTCHA_BARRIER',
      dispositionReasonDetail: 'CAPTCHA challenge prevents automated interaction',
      safeToExpand: false,
    };
  }

  if (!el.isEnabled) {
    return {
      interactionRisk: 'read_only',
      scopeStatus: 'IN_SCOPE',
      outOfScopeReasonCode: null,
      outOfScopeReason: null,
      dispositionStatus: 'SKIPPED_WITH_REASON',
      dispositionReasonCode: 'ELEMENT_DISABLED',
      dispositionReasonDetail: 'control is disabled or aria-disabled=true',
      safeToExpand: false,
    };
  }

  if (!el.isVisible) {
    return {
      interactionRisk: 'read_only',
      scopeStatus: 'IN_SCOPE',
      outOfScopeReasonCode: null,
      outOfScopeReason: null,
      dispositionStatus: 'SKIPPED_WITH_REASON',
      dispositionReasonCode: 'ELEMENT_HIDDEN',
      dispositionReasonDetail: 'control is not visible in the current rendered state',
      safeToExpand: false,
    };
  }

  const label = `${el.accessibleName} ${el.testId ?? ''} ${el.nameAttr ?? ''}`;
  if (DESTRUCTIVE_HINT_RE.test(label) && !el.insideForm) {
    return {
      interactionRisk: 'destructive',
      scopeStatus: 'IN_SCOPE',
      outOfScopeReasonCode: null,
      outOfScopeReason: null,
      dispositionStatus: 'SKIPPED_WITH_REASON',
      dispositionReasonCode: 'DESTRUCTIVE_GUARD',
      dispositionReasonDetail: 'control label indicates destructive action; skipped during read-only discovery',
      safeToExpand: false,
    };
  }

  const isExpandableType =
    el.elementType === 'tab' ||
    el.elementType === 'accordion' ||
    el.elementType === 'modal_trigger' ||
    el.role === 'tab' ||
    el.ariaExpanded === 'false' ||
    el.hasPopup === 'dialog';

  if (isExpandableType && !el.isFormSubmit && !DESTRUCTIVE_HINT_RE.test(label)) {
    return {
      interactionRisk: 'safe_ui_expand',
      scopeStatus: 'IN_SCOPE',
      outOfScopeReasonCode: null,
      outOfScopeReason: null,
      dispositionStatus: 'PENDING',
      dispositionReasonCode: null,
      dispositionReasonDetail: null,
      safeToExpand: true,
    };
  }

  return {
    interactionRisk: el.insideForm ? 'form_mutation' : 'read_only',
    scopeStatus: 'IN_SCOPE',
    outOfScopeReasonCode: null,
    outOfScopeReason: null,
    dispositionStatus: 'PENDING',
    dispositionReasonCode: null,
    dispositionReasonDetail: null,
    safeToExpand: false,
  };
}

/**
 * Writes a redacted, UTF-8-validated, bounded JSONL inventory artifact atomically to
 * <outDir>/inventory/elements.v1_2.jsonl and returns its manifest with worker raw SHA-256.
 */
export function writeInventoryJSONLArtifact(input: {
  outDir: string;
  executionId: string;
  projectId?: string;
  targetId?: string;
  explorationId?: string;
  inventoryGeneration?: number;
  pages: DiscoveredPageRecord[];
  elements: InteractiveElementRecord[];
  redactor: SecretRedactor;
  maxRecordBytes?: number;
  maxTotalBytes?: number;
}): InventoryManifest {
  const maxRecord = input.maxRecordBytes ?? 256 * 1024;
  const maxTotal = input.maxTotalBytes ?? 25 * 1024 * 1024;
  const relPath = 'inventory/elements.v1_2.jsonl';
  const absDir = path.join(input.outDir, 'inventory');
  fs.mkdirSync(absDir, { recursive: true, mode: 0o700 });
  const finalPath = path.join(input.outDir, relPath);
  const tmpPath = path.join(absDir, `.elements-${process.pid}-${Date.now()}.tmp`);

  const hasher = crypto.createHash('sha256');
  let totalBytes = 0;
  const fd = fs.openSync(tmpPath, 'w', 0o600);

  const redactString = (s: string | null | undefined): string => {
    if (!s) return '';
    return input.redactor.redact(s, 4096);
  };

  const writeLine = (obj: Record<string, unknown>): void => {
    const line = `${JSON.stringify(obj)}\n`;
    if (line.includes('\0')) {
      throw new Error('inventory JSONL record contains NUL byte');
    }
    const buf = Buffer.from(line, 'utf8');
    if (buf.length > maxRecord) {
      throw new Error(`inventory JSONL record (${buf.length} bytes) exceeds ${maxRecord} byte limit`);
    }
    if (totalBytes + buf.length > maxTotal) {
      throw new Error(`inventory JSONL artifact exceeds ${maxTotal} byte limit`);
    }
    fs.writeSync(fd, buf);
    hasher.update(buf);
    totalBytes += buf.length;
  };

  try {
    writeLine({
      record_type: 'manifest_header',
      schema_version: '1.2',
      execution_id: input.executionId,
      project_id: input.projectId ?? '',
      target_id: input.targetId ?? '',
      exploration_id: input.explorationId ?? '',
      inventory_generation: input.inventoryGeneration ?? 0,
      pages_count: input.pages.length,
      elements_count: input.elements.length,
    });

    for (const p of input.pages) {
      writeLine({
        record_type: 'discovered_page',
        ...p,
        page_title: redactString(p.page_title),
        out_of_scope_reason: p.out_of_scope_reason ? redactString(p.out_of_scope_reason) : null,
        partial_reason_detail: p.partial_reason_detail ? redactString(p.partial_reason_detail) : null,
      });
    }

    for (const e of input.elements) {
      writeLine({
        record_type: 'interactive_element',
        ...e,
        accessible_name: redactString(e.accessible_name),
        out_of_scope_reason: e.out_of_scope_reason ? redactString(e.out_of_scope_reason) : null,
        disposition_reason_detail: e.disposition_reason_detail ? redactString(e.disposition_reason_detail) : null,
      });
    }

    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fs.renameSync(tmpPath, finalPath);
  } catch (err) {
    try {
      fs.closeSync(fd);
    } catch {
      // ignore double close
    }
    try {
      fs.unlinkSync(tmpPath);
    } catch {
      // ignore missing tmp
    }
    throw err;
  }

  return {
    schema_version: '1.2',
    relative_path: relPath,
    sha256_digest: hasher.digest('hex'),
    size_bytes: totalBytes,
    mime_type: 'application/x-ndjson',
    pages_count: input.pages.length,
    elements_count: input.elements.length,
  };
}
