import path from 'node:path';
import type { BrowserSession } from './browser';
import { captureMaskedLiveFrame, captureMaskedScreenshot } from './browser';
import {
  HARD_MAX_OBSERVATIONS,
  allowsSafeReadMethod,
  isURLInExplorationScope,
  normalizeCrawlURL,
  resolveCrawlControls,
  type CrawlControls,
} from './crawl-controls';
import { inspectComprehensivePage, inspectRenderedPage } from './inspector';
import { deduplicateAndIdentifyElements } from './element-identity';
import {
  DiscoveryBudgetTracker,
  resolveDiscoveryBudget,
  type BudgetStats,
  type ExplorationPartialReasonCode,
} from './discovery-budget';
import {
  canonicalizeDiscoveryURL,
  classifyElementSafetyAndDisposition,
  classifyScopeForURL,
  computePageStateHash,
  isUnsafeGetLink,
  writeInventoryJSONLArtifact,
  type DiscoveredPageRecord,
  type InteractiveElementRecord,
  type InventoryManifest,
} from './discovery-inventory';
import type { HeartbeatWriter, LiveFrameWriter } from './ipc';
import {
  cleanupAuthSession,
  detectAuthSurface,
  isSessionExpiredByClock,
  performNormalAuthentication,
  resolveAuthDiscoveryConfig,
  resolveDiscoveryCredentials,
  type AuthAttemptResult,
  type AuthDiscoveryOutcomeStatus,
  type AuthSessionState,
} from './auth-discovery';
import { SecretRedactor } from './redactor';
import type {
  AuthSecretBundle,
  ExplorationObservation,
  ExplorationResultItem,
  FailureClassification,
  JobSpec,
  WorkerArtifactSpec,
  WorkerResultPayload,
} from './types';

interface QueueItem {
  url: string;
  dedupKey: string;
  depth: number;
}

export interface ExploreEngineDeps {
  session: BrowserSession;
  spec: JobSpec;
  outDir: string;
  heartbeat: HeartbeatWriter;
  frameWriter: LiveFrameWriter;
  redactor: SecretRedactor;
  authBundle?: AuthSecretBundle;
  isAborted: () => boolean;
  onStateReady?: (state: ExploreEngineState) => void;
}

export interface ExploreEngineState {
  partialFlush(): WorkerResultPayload | null;
}

function sleepBounded(ms: number): Promise<void> {
  if (ms <= 0) {
    return Promise.resolve();
  }
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/**
 * Runs the non-destructive Playwright BFS website exploration engine bounded by CrawlControls.
 */
export async function runExplorationEngine(
  deps: ExploreEngineDeps,
): Promise<{ payload: WorkerResultPayload; state: ExploreEngineState }> {
  const { session, spec, outDir, heartbeat, frameWriter, redactor, isAborted } = deps;
  const startedAtMs = Date.now();
  const controls: CrawlControls = resolveCrawlControls(spec);

  const seedNorm = normalizeCrawlURL(spec.target.url, spec.target.url, redactor, controls.stripAllQueryParams);
  if (!seedNorm) {
    throw new Error(`Invalid target URL for exploration: ${spec.target.url}`);
  }
  const authorizedOrigin = seedNorm.origin;

  const observations: ExplorationObservation[] = [];
  const artifacts: WorkerArtifactSpec[] = [];
  const navTargetKeys = new Set<string>();
  const inspectedLandingPathKeys = new Set<string>();
  const visitedKeys = new Set<string>();
  const queuedKeys = new Set<string>();
  const queue: QueueItem[] = [{ url: seedNorm.canonicalUrl, dedupKey: seedNorm.dedupKey, depth: 0 }];
  queuedKeys.add(seedNorm.dedupKey);

  let pagesVisited = 0;
  let formsDetected = 0;
  let crossOriginBlockedCount = 0;
  let unsafeMethodBlockedCount = 0;
  let duplicatesSkippedCount = 0;
  let rootBlockedReason: string | null = null;
  let stopReason: 'completed' | 'blocked_root' | 'max_pages' | 'max_observations' | 'timeout' | 'cancelled' | 'root_error' = 'completed';
  let rootFailureClass: FailureClassification | null = null;
  let rootErrorDetail: string | null = null;

  // Enforce strict same-origin, in-scope, read-only (GET/HEAD) routing at Chromium network boundary.
  await session.context.route('**/*', async (route, request) => {
    const reqUrl = request.url();
    const method = request.method().toUpperCase();
    const isMainNav = request.isNavigationRequest() && request.frame() === session.page.mainFrame();

    if (isMainNav) {
      if (!allowsSafeReadMethod(spec.scope, method)) {
        unsafeMethodBlockedCount++;
        await route.abort('accessdenied');
        return;
      }
      const check = isURLInExplorationScope(reqUrl, authorizedOrigin, spec.scope);
      if (!check.allowed) {
        if (check.reason === 'cross_origin' || check.reason === 'host_not_allowed') {
          crossOriginBlockedCount++;
        }
        await route.abort('accessdenied');
        return;
      }
      await route.continue();
      return;
    }

    // Subresources (scripts, styles, images, XHR): never contact unauthorized cross-origin or write methods.
    if (method !== 'GET' && method !== 'HEAD') {
      unsafeMethodBlockedCount++;
      await route.abort('blockedbyclient');
      return;
    }
    const subCheck = isURLInExplorationScope(reqUrl, authorizedOrigin, {
      ...spec.scope,
      // Allow static assets on authorized origin even if include_paths narrows routes.
      include_paths: ['/*'],
    });
    if (!subCheck.allowed) {
      if (subCheck.reason === 'cross_origin' || subCheck.reason === 'host_not_allowed') {
        crossOriginBlockedCount++;
      }
      await route.abort('blockedbyclient');
      return;
    }
    await route.continue();
  });

  const buildPayload = (
    overrideReason?: 'timeout' | 'cancelled',
    overrideClass?: FailureClassification,
    overrideDetail?: string,
  ): WorkerResultPayload => {
    const durationMs = Math.max(0, Date.now() - startedAtMs);
    const effectiveReason = overrideReason ?? stopReason;

    let itemStatus: ExplorationResultItem['status'] = 'COMPLETED';
    let outcome: WorkerResultPayload['outcome'] = 'Passed';
    let failureClass: FailureClassification | null = rootFailureClass;
    let errorDetail: string | null = rootErrorDetail;
    let blockedReason: string | null = null;

    if (effectiveReason === 'blocked_root' && rootBlockedReason) {
      itemStatus = 'BLOCKED';
      outcome = 'Failed';
      blockedReason = redactor.redact(rootBlockedReason, 1000);
    } else if (effectiveReason === 'timeout' || effectiveReason === 'cancelled' || effectiveReason === 'root_error') {
      itemStatus = 'FAILED';
      outcome = 'Error';
      failureClass = overrideClass ?? rootFailureClass ?? (effectiveReason === 'timeout' ? 'timeout' : 'cancelled');
      errorDetail = redactor.redact(
        overrideDetail ?? rootErrorDetail ?? `Exploration terminated due to ${effectiveReason} after visiting ${pagesVisited} page(s)`,
        1000,
      );
    }

    const boundedObs = observations.slice(0, Math.min(controls.maxObservations, HARD_MAX_OBSERVATIONS));
    const summaryParts = [
      `Explored ${pagesVisited} page(s), detected ${formsDetected} form(s), captured ${boundedObs.length} observation(s)`,
      `stop_reason=${effectiveReason}`,
    ];
    if (crossOriginBlockedCount > 0) {
      summaryParts.push(`cross_origin_rejected=${crossOriginBlockedCount}`);
    }
    if (duplicatesSkippedCount > 0) {
      summaryParts.push(`duplicates_skipped=${duplicatesSkippedCount}`);
    }
    const summary = redactor.redact(summaryParts.join('; ') + '.', 3500);

    const expItem: ExplorationResultItem = {
      status: itemStatus,
      pages_visited: pagesVisited,
      forms_detected: formsDetected,
      summary,
      blocked_reason: blockedReason,
      observations: boundedObs,
    };

    return {
      schema_version: '1.0',
      execution_id: spec.execution_id,
      outcome,
      duration_ms: durationMs,
      metrics: {
        pages_visited: pagesVisited,
        forms_detected: formsDetected,
        observations_count: boundedObs.length,
        screenshots_captured: artifacts.filter((a) => a.evidence_type === 'screenshot').length,
        cross_origin_rejected: crossOriginBlockedCount,
        unsafe_methods_blocked: unsafeMethodBlockedCount,
        duplicates_skipped: duplicatesSkippedCount,
        max_pages_limit: controls.maxPages,
        max_depth_limit: controls.maxCrawlDepth,
        stop_reason: effectiveReason,
      },
      items: [expItem],
      artifacts: [...artifacts],
      failure_classification: failureClass,
      error_detail: errorDetail,
    };
  };

  const state: ExploreEngineState = {
    partialFlush: () => {
      if (pagesVisited === 0 && observations.length === 0) {
        return null;
      }
      return buildPayload('cancelled', 'cancelled', 'Exploration interrupted while running; partial observations persisted');
    },
  };
  deps.onStateReady?.(state);

  const minIntervalMs = controls.requestsPerSec > 0 ? Math.ceil(1000 / controls.requestsPerSec) : 0;
  let lastNavStartedAt = 0;

  while (queue.length > 0) {
    if (isAborted()) {
      stopReason = 'cancelled';
      break;
    }

    const elapsedMs = Date.now() - startedAtMs;
    if (elapsedMs >= controls.overallTimeoutMs) {
      stopReason = 'timeout';
      break;
    }
    if (pagesVisited >= controls.maxPages) {
      stopReason = 'max_pages';
      break;
    }
    if (observations.length >= controls.maxObservations) {
      stopReason = 'max_observations';
      break;
    }

    const current = queue.shift()!;
    if (visitedKeys.has(current.dedupKey)) {
      duplicatesSkippedCount++;
      continue;
    }

    const scopeCheck = isURLInExplorationScope(current.url, authorizedOrigin, spec.scope);
    if (!scopeCheck.allowed) {
      if (scopeCheck.reason === 'cross_origin' || scopeCheck.reason === 'host_not_allowed') {
        crossOriginBlockedCount++;
      }
      continue;
    }

    // Rate-limit pacing according to scope.max_requests_per_sec without breaking budget.
    if (lastNavStartedAt > 0 && minIntervalMs > 0) {
      const waitMs = Math.min(minIntervalMs - (Date.now() - lastNavStartedAt), Math.max(0, controls.overallTimeoutMs - (Date.now() - startedAtMs)));
      if (waitMs > 0) {
        await sleepBounded(waitMs);
      }
    }

    if (isAborted()) {
      stopReason = 'cancelled';
      break;
    }
    const remainingBudgetMs = controls.overallTimeoutMs - (Date.now() - startedAtMs);
    if (remainingBudgetMs <= 500) {
      stopReason = 'timeout';
      break;
    }

    visitedKeys.add(current.dedupKey);
    lastNavStartedAt = Date.now();
    const currentPathLabel = (() => {
      try {
        return new URL(current.url).pathname || '/';
      } catch {
        return '/';
      }
    })();

    heartbeat.emit('crawling_page', `Exploring ${currentPathLabel} (depth ${current.depth})`);

    const effectiveNavTimeout = Math.max(1000, Math.min(controls.navigationTimeoutMs, remainingBudgetMs));
    let response;
    try {
      response = await session.page.goto(current.url, {
        waitUntil: 'domcontentloaded',
        timeout: effectiveNavTimeout,
      });
    } catch (navErr) {
      if (isAborted()) {
        stopReason = 'cancelled';
        break;
      }
      const msg = navErr instanceof Error ? navErr.message : String(navErr);
      const lower = msg.toLowerCase();
      if (current.depth === 0 && (lower.includes('407') || lower.includes('err_tunnel_connection_failed'))) {
        stopReason = 'root_error';
        rootFailureClass = 'scope_violation';
        rootErrorDetail = msg;
        break;
      }
      if (current.depth === 0 && (lower.includes('err_connection') || lower.includes('err_name_not_resolved') || lower.includes('err_proxy'))) {
        stopReason = 'root_error';
        rootFailureClass = 'target_unreachable';
        rootErrorDetail = msg;
        break;
      }
      if (lower.includes('timeout') && Date.now() - startedAtMs >= controls.overallTimeoutMs - 500) {
        stopReason = 'timeout';
        break;
      }

      // Non-fatal subroute barrier/failure (e.g. blocked cross-origin redirect or unreachable subroute).
      pagesVisited++;
      const isCrossOriginAbort = lower.includes('err_access_denied') || lower.includes('err_blocked_by_client');
      observations.push({
        observation_type: 'barrier',
        observed_url: redactor.redact(current.url, 4096),
        page_title: '',
        dom_selector_candidates: [],
        form_fields: [],
        observation_notes: redactor.redact(
          isCrossOriginAbort
            ? `Blocked unsafe or cross-origin redirect/navigation from ${current.url}`
            : `Navigation barrier on ${current.url}: ${msg}`,
          1000,
        ),
        observed_at: new Date().toISOString(),
      });
      continue;
    }

    if (!response) {
      if (current.depth === 0) {
        stopReason = 'root_error';
        rootFailureClass = 'target_unreachable';
        rootErrorDetail = `Navigation returned null HTTP response for ${current.url}`;
        break;
      }
      pagesVisited++;
      observations.push({
        observation_type: 'barrier',
        observed_url: redactor.redact(current.url, 4096),
        page_title: '',
        dom_selector_candidates: [],
        form_fields: [],
        observation_notes: `Null HTTP response when navigating ${current.url}`,
        observed_at: new Date().toISOString(),
      });
      continue;
    }

    const httpStatus = response.status();
    if (httpStatus === 407) {
      stopReason = 'root_error';
      rootFailureClass = 'scope_violation';
      rootErrorDetail = 'Egress proxy rejected authentication (HTTP 407)';
      break;
    }
    const proxyDecisionHeader =
      response.headers()['x-sentriq-proxy-decision'] || response.headers()['x-sentriq-proxy-error'];
    if (httpStatus === 403 && proxyDecisionHeader) {
      if (current.depth === 0) {
        stopReason = 'root_error';
        rootFailureClass = 'scope_violation';
        rootErrorDetail = `HTTP 403 blocked by egress proxy (decision=${proxyDecisionHeader})`;
        break;
      }
      pagesVisited++;
      observations.push({
        observation_type: 'barrier',
        observed_url: redactor.redact(current.url, 4096),
        page_title: '',
        dom_selector_candidates: [],
        form_fields: [],
        observation_notes: redactor.redact(`Egress proxy blocked route or cross-origin redirect (decision=${proxyDecisionHeader})`, 1000),
        observed_at: new Date().toISOString(),
      });
      continue;
    }

    const landedUrl = session.page.url();
    const landedScope = isURLInExplorationScope(landedUrl, authorizedOrigin, spec.scope);
    if (!landedScope.allowed) {
      crossOriginBlockedCount++;
      pagesVisited++;
      observations.push({
        observation_type: 'barrier',
        observed_url: redactor.redact(current.url, 4096),
        page_title: '',
        dom_selector_candidates: [],
        form_fields: [],
        observation_notes: redactor.redact(`Blocked cross-origin/out-of-scope landing URL (${landedScope.reason})`, 1000),
        observed_at: new Date().toISOString(),
      });
      if (current.depth === 0) {
        stopReason = 'blocked_root';
        rootBlockedReason = `Entry target redirected outside authorized scope (${landedScope.reason})`;
        break;
      }
      continue;
    }

    pagesVisited++;

    const contentType = (response.headers()['content-type'] || '').toLowerCase();
    const contentDisposition = (response.headers()['content-disposition'] || '').toLowerCase();
    if (contentDisposition.includes('attachment')) {
      observations.push({
        observation_type: 'barrier',
        observed_url: redactor.redact(landedUrl, 4096),
        page_title: '',
        dom_selector_candidates: [],
        form_fields: [],
        observation_notes: 'Downloadable attachment endpoint observed; download skipped under safe exploration policy',
        observed_at: new Date().toISOString(),
      });
      continue;
    }
    if (contentType && !contentType.includes('text/html') && !contentType.includes('application/xhtml+xml')) {
      observations.push({
        observation_type: httpStatus >= 400 ? 'barrier' : 'route',
        observed_url: redactor.redact(landedUrl, 4096),
        page_title: '',
        dom_selector_candidates: [],
        form_fields: [],
        observation_notes: redactor.redact(`Non-HTML route HTTP ${httpStatus} (content-type=${contentType})`, 1000),
        observed_at: new Date().toISOString(),
      });
      continue;
    }

    // Prepare masked PNG screenshot artifact path if within artifact quota.
    let screenshotRelPath: string | null = null;
    if (controls.captureScreenshots && artifacts.length < controls.maxScreenshots) {
      const idxPadded = String(pagesVisited).padStart(3, '0');
      const candidateRel = `screenshots/page-${idxPadded}.png`;
      const candidateAbs = path.join(outDir, candidateRel);
      try {
        await captureMaskedScreenshot(session.page, redactor, candidateAbs);
        screenshotRelPath = candidateRel;
        artifacts.push({
          evidence_type: 'screenshot',
          relative_path: candidateRel,
          mime_type: 'image/png',
        });
      } catch {
        // Non-fatal: continue exploration even if screenshot capture fails.
        screenshotRelPath = null;
      }
    }

    // Emit live masked JPEG frame (exploration NEVER writes live/step.json).
    try {
      await captureMaskedLiveFrame(session.page, redactor, frameWriter);
    } catch {
      // Best-effort live stream frame.
    }

    // Avoid re-emitting duplicate forms/controls when a protected route redirects to an already-inspected landing path (e.g. /dashboard -> /login?expired=1).
    const landedNorm = normalizeCrawlURL(landedUrl, landedUrl, redactor, true);
    const landedPathKey = landedNorm?.pathname || landedUrl;
    const reqNorm = normalizeCrawlURL(current.url, current.url, redactor, true);
    const isRedirectToInspectedLanding =
      Boolean(reqNorm && landedNorm && reqNorm.pathname !== landedNorm.pathname && inspectedLandingPathKeys.has(landedPathKey));

    heartbeat.emit('inspecting_page', `Inspecting DOM & locators on ${currentPathLabel}`);

    const inspection = await inspectRenderedPage(session.page, {
      requestedUrl: current.url,
      landedUrl,
      httpStatus,
      depth: current.depth,
      screenshotRelPath,
      redactor,
      stripAllQueryParams: controls.stripAllQueryParams,
      includeNavTargetKeys: navTargetKeys,
      skipDuplicateFormInspection: isRedirectToInspectedLanding,
    });
    inspectedLandingPathKeys.add(landedPathKey);

    formsDetected += inspection.formsCount;
    for (const obs of inspection.observations) {
      if (observations.length >= controls.maxObservations) {
        stopReason = 'max_observations';
        break;
      }
      observations.push(obs);
    }

    if (inspection.hasBlockingRootBarrier && inspection.rootBarrierReason) {
      stopReason = 'blocked_root';
      rootBlockedReason = inspection.rootBarrierReason;
      break;
    }

    // Enqueue same-origin in-scope links if within maxCrawlDepth.
    if (current.depth < controls.maxCrawlDepth) {
      for (const link of inspection.discoveredLinks) {
        const linkScope = isURLInExplorationScope(link.normalizedUrl, authorizedOrigin, spec.scope);
        if (!linkScope.allowed) {
          if (linkScope.reason === 'cross_origin' || linkScope.reason === 'host_not_allowed') {
            crossOriginBlockedCount++;
          }
          continue;
        }
        if (visitedKeys.has(link.dedupKey) || queuedKeys.has(link.dedupKey)) {
          duplicatesSkippedCount++;
          continue;
        }
        queuedKeys.add(link.dedupKey);
        queue.push({
          url: link.normalizedUrl,
          dedupKey: link.dedupKey,
          depth: current.depth + 1,
        });
      }
    }
  }

  return {
    payload: buildPayload(),
    state,
  };
}

export interface ComprehensiveDiscoveryOutput {
  payload: WorkerResultPayload;
  state: ExploreEngineState;
  pages: DiscoveredPageRecord[];
  elements: InteractiveElementRecord[];
  inventoryManifest: InventoryManifest;
  budgetStats: BudgetStats;
  duplicateAnchorWarnings: string[];
  isPartial: boolean;
  partialReasonCode: ExplorationPartialReasonCode | null;
  partialReasonDetail: string | null;
  wsBlockedCount: number;
  crossOriginBlockedCount: number;
  unsafeMethodBlockedCount: number;
}

/**
 * E6-T02b-B2 Comprehensive Discovery Engine:
 * - DOM (incl. open Shadow DOM & iframe boundary detection) + Playwright Accessibility Tree
 * - Stable A4.4 element_uid identity with AMBIGUOUS / FALLBACK_ORDINAL tracking
 * - Safe non-destructive UI expansion (tabs, accordions, read-only modals)
 * - Strict scope + read-only + WebSocket + non-HTTP scheme guards
 * - Explicit page-level & exploration-level partial reporting under resource budgets
 * - Redacted, SHA-256-verified JSONL inventory artifact (elements.v1_2.jsonl)
 * Does NOT touch legacy passive_bfs (1.0) or turn IPC (1.1) execution paths.
 */
export async function runComprehensiveDiscoveryEngine(
  deps: ExploreEngineDeps,
): Promise<ComprehensiveDiscoveryOutput> {
  const { session, spec, outDir, heartbeat, frameWriter, redactor, isAborted } = deps;
  const startedAtMs = Date.now();
  const budget = resolveDiscoveryBudget(spec);
  const tracker = new DiscoveryBudgetTracker(startedAtMs);

  const seedParsed = canonicalizeDiscoveryURL(spec.target.url, spec.target.url);
  if (!seedParsed || !seedParsed.isHttp) {
    throw new Error(`Invalid target URL for comprehensive discovery: ${spec.target.url}`);
  }
  const authorizedOrigin = seedParsed.origin;

  const params = (spec.parameters ?? {}) as Record<string, unknown>;
  const readOnlyDenyPaths: string[] = Array.isArray(params.read_only_deny_paths)
    ? params.read_only_deny_paths.filter((x): x is string => typeof x === 'string')
    : [];
  const discoveryCtx = spec.discovery_context;
  const authContext = discoveryCtx?.auth_context?.trim()
    ? discoveryCtx.auth_context.trim()
    : typeof params.auth_context === 'string' && params.auth_context.trim()
      ? params.auth_context.trim()
      : 'anonymous';

  const pages: DiscoveredPageRecord[] = [];
  const elements: InteractiveElementRecord[] = [];
  const seenPageStateKeys = new Set<string>();
  const seenElementKeys = new Set<string>();
  const visitedUrls = new Set<string>();
  const queuedUrls = new Set<string>([seedParsed.canonicalUrl]);
  const queue: Array<{ url: string; depth: number }> = [{ url: seedParsed.canonicalUrl, depth: 0 }];
  const duplicateAnchorWarnings: string[] = [];

  let crossOriginBlockedCount = 0;
  let unsafeMethodBlockedCount = 0;
  let wsBlockedCount = 0;
  let rootBlockedReason: string | null = null;
  let rootFailureClass: FailureClassification | null = null;
  let rootErrorDetail: string | null = null;

  // E6-T02c opt-in authenticated discovery configuration (anonymous discovery untouched when disabled).
  const authCfg = resolveAuthDiscoveryConfig(params);
  let effectiveRedactor = redactor;
  let authPostAllowed = false;
  let authPostAllowedPath = '';
  const setSingleAuthPostAllowed = (allowed: boolean, allowedPathPrefix?: string): void => {
    authPostAllowed = allowed;
    authPostAllowedPath = allowed && allowedPathPrefix ? allowedPathPrefix : '';
  };
  let authStatus: AuthDiscoveryOutcomeStatus | null = null;
  let authBarrierCode: string | null = null;
  let qaAssistanceRequired = false;
  let qaAssistanceReason: string | null = null;
  let authenticatedPagesVisited = 0;
  let authSession: AuthSessionState = {
    active: false,
    authContext: authContext,
    mode: 'none',
    loginUrlRedacted: null,
    startedAtMs: 0,
    expiresAtMs: 0,
    cookiesCount: 0,
    expiredDuringCrawl: false,
    logoutPerformed: false,
    cookiesCleared: false,
  };
  let currentAuthContext = authContext;

  if (authCfg.enabled) {
    const resolvedForRedact = resolveDiscoveryCredentials(deps.authBundle, authCfg);
    if (resolvedForRedact.ok) {
      effectiveRedactor = new SecretRedactor([
        ...redactor.getSecrets(),
        resolvedForRedact.cred.password,
      ]);
    }
  }

  // Block outbound WebSocket connections during read-only discovery (defense in depth).
  if (typeof (session.context as unknown as { routeWebSocket?: unknown }).routeWebSocket === 'function') {
    await (session.context as unknown as {
      routeWebSocket: (url: string, handler: (ws: { close: (opts?: { code?: number; reason?: string }) => void }) => void) => Promise<void>;
    }).routeWebSocket('**/*', (ws) => {
      wsBlockedCount++;
      ws.close({ code: 1008, reason: 'websocket blocked during read-only discovery' });
    });
  }

  // Enforce strict same-origin, in-scope, read-only HTTP routing in Chromium.
  // During explicit E6-T02c login/register submission ONLY, a single same-origin POST to authPostAllowedPath is allowed.
  await session.context.route('**/*', async (route, request) => {
    const reqUrl = request.url();
    const method = request.method().toUpperCase();
    const isMainNav = request.isNavigationRequest() && request.frame() === session.page.mainFrame();

    if (method !== 'GET' && method !== 'HEAD') {
      let allowThisAuthPost = false;
      if (authCfg.enabled && authPostAllowed && method === 'POST' && authPostAllowedPath) {
        try {
          const parsedReq = new URL(reqUrl);
          if (parsedReq.origin === authorizedOrigin && parsedReq.pathname === authPostAllowedPath) {
            allowThisAuthPost = true;
            authPostAllowed = false; // strictly single-shot
          }
        } catch {
          allowThisAuthPost = false;
        }
      }
      if (allowThisAuthPost) {
        await route.continue();
        return;
      }
      unsafeMethodBlockedCount++;
      await route.abort(isMainNav ? 'accessdenied' : 'blockedbyclient');
      return;
    }

    const sc = classifyScopeForURL(
      reqUrl,
      authorizedOrigin,
      isMainNav ? spec.scope : { ...spec.scope, include_paths: ['/*'] },
      spec.target.url,
    );
    if (sc.scopeStatus !== 'IN_SCOPE') {
      if (sc.reasonCode === 'HOST_NOT_ALLOWED' || sc.reasonCode === 'NON_HTTP_SCHEME') {
        crossOriginBlockedCount++;
      }
      await route.abort(isMainNav ? 'accessdenied' : 'blockedbyclient');
      return;
    }
    await route.continue();
  });

  const recordElementsFromInspection = (
    pageCanonicalUrl: string,
    pageStateHash: string,
    inspected: Awaited<ReturnType<typeof inspectComprehensivePage>>,
  ): Array<{ safeToExpand: boolean; record: InteractiveElementRecord }> => {
    const { elements: identified, duplicateAnchorWarnings: warnings } = deduplicateAndIdentifyElements(
      inspected.domCandidates,
      inspected.axCandidates,
    );
    for (const w of warnings) {
      duplicateAnchorWarnings.push(`${pageCanonicalUrl}: ${w}`);
    }

    const expandables: Array<{ safeToExpand: boolean; record: InteractiveElementRecord }> = [];
    for (const el of identified) {
      const dedupKey = `${pageCanonicalUrl}|${pageStateHash}|${el.elementUid}`;
      if (seenElementKeys.has(dedupKey)) {
        continue;
      }
      if (tracker.elementsDiscovered >= budget.maxTotalElements) {
        tracker.markPartial('TOTAL_ELEMENTS_LIMIT', `exploration reached maxTotalElements=${budget.maxTotalElements}`);
        break;
      }

      const safety = classifyElementSafetyAndDisposition(
        el,
        authorizedOrigin,
        spec.scope,
        pageCanonicalUrl,
        readOnlyDenyPaths,
        inspected.hasCaptcha,
      );

      const rec: InteractiveElementRecord = {
        element_uid: el.elementUid,
        page_canonical_url: pageCanonicalUrl,
        page_state_hash: pageStateHash,
        element_type: el.elementType,
        accessible_name: el.accessibleName,
        locator_strategy: el.locatorStrategy,
        locator_fallbacks: el.locatorFallbacks,
        anchor_source: el.anchorSource,
        identity_confidence: el.identityConfidence,
        discovery_source: el.discoverySource,
        parent_component: el.parentLandmark,
        frame_path: el.framePath,
        shadow_host_chain: el.shadowHostChain,
        auth_context: currentAuthContext,
        associated_journey: '',
        is_visible: el.isVisible,
        is_enabled: el.isEnabled,
        interaction_risk: safety.interactionRisk,
        scope_status: safety.scopeStatus,
        out_of_scope_reason_code: safety.outOfScopeReasonCode,
        out_of_scope_reason: safety.outOfScopeReason,
        discovery_status: 'ACTIVE',
        disposition_status: safety.dispositionStatus,
        disposition_reason_code: safety.dispositionReasonCode,
        disposition_reason_detail: safety.dispositionReasonDetail,
      };
      seenElementKeys.add(dedupKey);
      elements.push(rec);
      tracker.elementsDiscovered++;
      if (rec.scope_status === 'OUT_OF_SCOPE') {
        tracker.elementsOutOfScope++;
      }
      if (safety.safeToExpand) {
        expandables.push({ safeToExpand: true, record: rec });
      }
    }
    return expandables;
  };

  let authFatalStop = false;
  try {
    // E6-T02c: perform explicit authenticated session establishment before crawling protected pages.
    if (authCfg.enabled) {
      const credRes = resolveDiscoveryCredentials(deps.authBundle, authCfg);
      if (!credRes.ok) {
        authStatus = 'AUTHENTICATED_BLOCKED';
        authBarrierCode = credRes.barrierCode;
        qaAssistanceRequired = true;
        qaAssistanceReason = credRes.reason;
        rootBlockedReason = credRes.reason;
        duplicateAnchorWarnings.push(`auth_barrier=${credRes.barrierCode}: ${credRes.reason}`);
        authFatalStop = true;
      } else {
        const authAttempt: AuthAttemptResult = await performNormalAuthentication({
          page: session.page,
          context: session.context,
          authorizedOrigin,
          cfg: authCfg,
          cred: credRes.cred,
          redactor: effectiveRedactor,
          setSingleAuthPostAllowed,
          timeoutMs: budget.pageNavTimeoutMs,
        });
        authSession = authAttempt.session;
        authStatus = authAttempt.status;
        authBarrierCode = authAttempt.barrierCode;
        qaAssistanceRequired = authAttempt.qaAssistanceRequired;
        qaAssistanceReason = authAttempt.qaAssistanceReason;
        if (!authAttempt.success) {
          if (authAttempt.status === 'AUTHENTICATED_BLOCKED') {
            rootBlockedReason = authAttempt.detail;
          } else {
            rootFailureClass = 'assertion_failure';
            rootErrorDetail = authAttempt.detail;
          }
          duplicateAnchorWarnings.push(`auth_${authAttempt.status.toLowerCase()}: ${authAttempt.detail}`);
          authFatalStop = true;
        } else {
          currentAuthContext = authSession.authContext;
          const postLoginParsed = canonicalizeDiscoveryURL(session.page.url(), spec.target.url);
          if (postLoginParsed && postLoginParsed.isHttp) {
            const sc = classifyScopeForURL(postLoginParsed.canonicalUrl, authorizedOrigin, spec.scope, spec.target.url);
            if (sc.scopeStatus === 'IN_SCOPE' && !queuedUrls.has(postLoginParsed.canonicalUrl)) {
              queuedUrls.add(postLoginParsed.canonicalUrl);
              queue.unshift({ url: postLoginParsed.canonicalUrl, depth: 0 });
            }
          }
          for (const pp of authCfg.protectedCheckPaths) {
            const candParsed = canonicalizeDiscoveryURL(`${authorizedOrigin}${pp}`, spec.target.url);
            if (!candParsed || !candParsed.isHttp) continue;
            const sc = classifyScopeForURL(candParsed.canonicalUrl, authorizedOrigin, spec.scope, spec.target.url);
            if (sc.scopeStatus === 'IN_SCOPE' && !queuedUrls.has(candParsed.canonicalUrl)) {
              queuedUrls.add(candParsed.canonicalUrl);
              queue.push({ url: candParsed.canonicalUrl, depth: 1 });
            }
          }
        }
      }
    }

  while (!authFatalStop && queue.length > 0) {
    if (authCfg.enabled && authSession.active && isSessionExpiredByClock(authSession)) {
      authSession.expiredDuringCrawl = true;
      authStatus = 'AUTHENTICATED_PARTIAL';
      authBarrierCode = 'SESSION_EXPIRED';
      qaAssistanceRequired = true;
      qaAssistanceReason = 'Authenticated session TTL elapsed during discovery';
      duplicateAnchorWarnings.push('auth_session_expired: TTL elapsed during authenticated discovery');
      tracker.markPartial('EXPLORATION_TIMEOUT', 'authenticated session TTL expired during discovery');
      break;
    }
    if (isAborted()) {
      tracker.markPartial('WORKER_INTERRUPTED', 'exploration aborted by cancellation signal');
      break;
    }
    if (Date.now() - startedAtMs >= budget.explorationTimeoutMs) {
      tracker.markPartial('EXPLORATION_TIMEOUT', `exploration exceeded explorationTimeoutMs=${budget.explorationTimeoutMs}`);
      break;
    }
    if (tracker.pagesVisited >= budget.maxPages) {
      tracker.markPartial('TOTAL_PAGES_LIMIT', `exploration reached maxPages=${budget.maxPages}`);
      break;
    }
    if (tracker.elementsDiscovered >= budget.maxTotalElements) {
      tracker.markPartial('TOTAL_ELEMENTS_LIMIT', `exploration reached maxTotalElements=${budget.maxTotalElements}`);
      break;
    }

    const current = queue.shift()!;
    if (visitedUrls.has(current.url)) {
      continue;
    }

    const scopeCheck = classifyScopeForURL(current.url, authorizedOrigin, spec.scope, spec.target.url);
    if (scopeCheck.scopeStatus !== 'IN_SCOPE') {
      crossOriginBlockedCount++;
      pages.push({
        canonical_url: current.url,
        raw_url_redacted: effectiveRedactor.redact(current.url, 4096),
        state_hash: computePageStateHash({ canonicalUrl: current.url, authContext: currentAuthContext }),
        auth_context: currentAuthContext,
        page_title: '',
        http_status: null,
        inspection_status: 'SKIPPED_OUT_OF_SCOPE',
        scope_status: 'OUT_OF_SCOPE',
        out_of_scope_reason_code: scopeCheck.reasonCode,
        out_of_scope_reason: scopeCheck.reason,
        discovery_status: 'ACTIVE',
        is_partial: false,
        partial_reason_code: null,
        partial_reason_detail: null,
      });
      continue;
    }

    visitedUrls.add(current.url);
    const remainingMs = Math.max(1000, budget.explorationTimeoutMs - (Date.now() - startedAtMs));
    const navTimeout = Math.min(budget.pageNavTimeoutMs, remainingMs);
    heartbeat.emit('crawling_page', `Discovering ${new URL(current.url).pathname}`);

    let response;
    try {
      response = await session.page.goto(current.url, { waitUntil: 'domcontentloaded', timeout: navTimeout });
    } catch (navErr) {
      const msg = navErr instanceof Error ? navErr.message : String(navErr);
      if (current.depth === 0) {
        rootFailureClass = 'target_unreachable';
        rootErrorDetail = msg;
        tracker.markPartial('WORKER_INTERRUPTED', msg);
      }
      pages.push({
        canonical_url: current.url,
        raw_url_redacted: effectiveRedactor.redact(current.url, 4096),
        state_hash: computePageStateHash({ canonicalUrl: current.url, authContext: currentAuthContext }),
        auth_context: currentAuthContext,
        page_title: '',
        http_status: null,
        inspection_status: 'INACCESSIBLE',
        scope_status: 'IN_SCOPE',
        out_of_scope_reason_code: null,
        out_of_scope_reason: null,
        discovery_status: 'ACTIVE',
        is_partial: false,
        partial_reason_code: null,
        partial_reason_detail: effectiveRedactor.redact(msg, 500),
      });
      tracker.pagesVisited++;
    if (authCfg.enabled && authSession.active) {
      authenticatedPagesVisited++;
    }
      continue;
    }

    const httpStatus = response ? response.status() : null;
    const landedRaw = session.page.url();
    const landedParsed = canonicalizeDiscoveryURL(landedRaw, current.url);
    const canonicalLanded = landedParsed && landedParsed.isHttp ? landedParsed.canonicalUrl : current.url;

    // E6-T02c: detect mid-crawl session expiry or barrier redirect when authenticated.
    if (authCfg.enabled && authSession.active) {
      const surface = await detectAuthSurface(session.page, session.context, current.url, landedRaw, httpStatus);
      if (surface.isProtectedRedirect || surface.barrierCode === 'SESSION_EXPIRED' || httpStatus === 401) {
        authSession.expiredDuringCrawl = true;
        authStatus = 'AUTHENTICATED_PARTIAL';
        authBarrierCode = 'SESSION_EXPIRED';
        qaAssistanceRequired = true;
        qaAssistanceReason = 'Authenticated session expired and redirected to login during discovery';
        duplicateAnchorWarnings.push(`auth_session_expired url=${effectiveRedactor.redact(current.url, 180)}`);
        tracker.markPartial('WORKER_INTERRUPTED', 'authenticated session expired during discovery');
        break;
      }
      if (surface.barrierCode === 'CAPTCHA_BARRIER' || surface.barrierCode === 'OTP_BARRIER' || surface.barrierCode === 'MFA_BARRIER') {
        authBarrierCode = surface.barrierCode;
        authStatus = 'AUTHENTICATED_PARTIAL';
        qaAssistanceRequired = true;
        qaAssistanceReason = surface.barrierDetail;
        duplicateAnchorWarnings.push(`auth_barrier=${surface.barrierCode} url=${effectiveRedactor.redact(landedRaw, 180)}`);
      } else if (httpStatus === 403) {
        duplicateAnchorWarnings.push(`auth_access_denied url=${effectiveRedactor.redact(landedRaw, 180)}`);
      }
    }
    const landedScope = classifyScopeForURL(canonicalLanded, authorizedOrigin, spec.scope, spec.target.url);
    if (landedScope.scopeStatus !== 'IN_SCOPE') {
      crossOriginBlockedCount++;
      pages.push({
        canonical_url: canonicalLanded,
        raw_url_redacted: effectiveRedactor.redact(landedRaw, 4096),
        state_hash: computePageStateHash({ canonicalUrl: canonicalLanded, authContext: currentAuthContext }),
        auth_context: currentAuthContext,
        page_title: '',
        http_status: httpStatus,
        inspection_status: 'SKIPPED_OUT_OF_SCOPE',
        scope_status: 'OUT_OF_SCOPE',
        out_of_scope_reason_code: 'CROSS_ORIGIN_REDIRECT',
        out_of_scope_reason: landedScope.reason || 'redirected outside authorized scope',
        discovery_status: 'ACTIVE',
        is_partial: false,
        partial_reason_code: null,
        partial_reason_detail: null,
      });
      tracker.pagesVisited++;
    if (authCfg.enabled && authSession.active) {
      authenticatedPagesVisited++;
    }
      continue;
    }

    tracker.pagesVisited++;
    if (authCfg.enabled && authSession.active) {
      authenticatedPagesVisited++;
    }
    try {
      await captureMaskedLiveFrame(session.page, effectiveRedactor, frameWriter);
    } catch {
      // best-effort live preview
    }

    const landedPath = landedParsed?.pathname || '/';
    const baseInspection = await inspectComprehensivePage(session.page, {
      canonicalUrl: canonicalLanded,
      normalizedPath: landedPath,
      authorizedOrigin,
      maxElementsPerPage: budget.maxElementsPerPage,
      maxDomSnapshotBytes: budget.maxDomSnapshotBytes,
      maxAxTreeBytes: budget.maxAxTreeBytes,
      redactor: effectiveRedactor,
    });

    if (baseInspection.isPartial && baseInspection.partialReasonCode) {
      tracker.recordPagePartial(
        baseInspection.partialReasonCode,
        baseInspection.partialReasonDetail || baseInspection.partialReasonCode,
      );
    }

    const baseStateHash = computePageStateHash({
      canonicalUrl: canonicalLanded,
      authContext: currentAuthContext,
      activeTabIds: baseInspection.activeTabIds,
      openDialogNames: baseInspection.openDialogNames,
      expandedAccordionIds: baseInspection.expandedAccordionIds,
    });
    const basePageStateKey = `${canonicalLanded}|${baseStateHash}`;
    if (!seenPageStateKeys.has(basePageStateKey)) {
      seenPageStateKeys.add(basePageStateKey);
      pages.push({
        canonical_url: canonicalLanded,
        raw_url_redacted: effectiveRedactor.redact(landedRaw, 4096),
        state_hash: baseStateHash,
        auth_context: currentAuthContext,
        page_title: baseInspection.title,
        http_status: httpStatus,
        inspection_status: baseInspection.isPartial ? 'PARTIAL' : 'COMPLETED',
        scope_status: 'IN_SCOPE',
        out_of_scope_reason_code: null,
        out_of_scope_reason: null,
        discovery_status: 'ACTIVE',
        is_partial: baseInspection.isPartial,
        partial_reason_code: baseInspection.partialReasonCode,
        partial_reason_detail: baseInspection.partialReasonDetail,
      });
    }

    const expandableControls = recordElementsFromInspection(canonicalLanded, baseStateHash, baseInspection);

    // Safe non-destructive UI expansion (tabs, accordions, read-only modal triggers).
    let expansionsOnPage = 0;
    for (const candidate of expandableControls) {
      if (isAborted() || tracker.elementsDiscovered >= budget.maxTotalElements) {
        break;
      }
      if (expansionsOnPage >= budget.maxUiExpansionsPerPage) {
        tracker.recordPagePartial(
          'UI_EXPANSION_LIMIT',
          `page reached maxUiExpansionsPerPage=${budget.maxUiExpansionsPerPage}`,
        );
        break;
      }
      try {
        const loc = session.page.locator(candidate.record.locator_strategy).first();
        if ((await loc.count()) === 0) {
          continue;
        }
        await loc.click({ timeout: 2500 });
        expansionsOnPage++;
        tracker.uiExpansionsPerformed++;
        await sleepBounded(80);

        const afterInsp = await inspectComprehensivePage(session.page, {
          canonicalUrl: canonicalLanded,
          normalizedPath: landedPath,
          authorizedOrigin,
          maxElementsPerPage: budget.maxElementsPerPage,
          maxDomSnapshotBytes: budget.maxDomSnapshotBytes,
          maxAxTreeBytes: budget.maxAxTreeBytes,
          redactor: effectiveRedactor,
        });
        const newStateHash = computePageStateHash({
          canonicalUrl: canonicalLanded,
          authContext: currentAuthContext,
          activeTabIds: afterInsp.activeTabIds,
          openDialogNames: afterInsp.openDialogNames,
          expandedAccordionIds: afterInsp.expandedAccordionIds,
        });
        if (newStateHash !== baseStateHash) {
          const newPageKey = `${canonicalLanded}|${newStateHash}`;
          if (!seenPageStateKeys.has(newPageKey)) {
            seenPageStateKeys.add(newPageKey);
            pages.push({
              canonical_url: canonicalLanded,
              raw_url_redacted: effectiveRedactor.redact(landedRaw, 4096),
              state_hash: newStateHash,
              auth_context: currentAuthContext,
              page_title: afterInsp.title,
              http_status: httpStatus,
              inspection_status: afterInsp.isPartial ? 'PARTIAL' : 'COMPLETED',
              scope_status: 'IN_SCOPE',
              out_of_scope_reason_code: null,
              out_of_scope_reason: null,
              discovery_status: 'ACTIVE',
              is_partial: afterInsp.isPartial,
              partial_reason_code: afterInsp.partialReasonCode,
              partial_reason_detail: afterInsp.partialReasonDetail,
            });
          }
          recordElementsFromInspection(canonicalLanded, newStateHash, afterInsp);
        }
      } catch {
        // Non-fatal: expansion failure never breaks discovery of other controls.
      }
    }

    if (current.depth === 0 && baseInspection.hasCaptcha) {
      rootBlockedReason = 'CAPTCHA challenge prevents automated interaction';
    }

    // Enqueue discovered IN_SCOPE links (never navigate to OUT_OF_SCOPE links).
    for (const rawHref of baseInspection.discoveredLinkUrls) {
      const parsed = canonicalizeDiscoveryURL(rawHref, canonicalLanded);
      if (!parsed || !parsed.isHttp) {
        continue;
      }
      const linkScope = classifyScopeForURL(parsed.canonicalUrl, authorizedOrigin, spec.scope, canonicalLanded);
      if (linkScope.scopeStatus !== 'IN_SCOPE') {
        continue;
      }
      if (isUnsafeGetLink(rawHref, canonicalLanded, readOnlyDenyPaths)) {
        continue;
      }
      if (!visitedUrls.has(parsed.canonicalUrl) && !queuedUrls.has(parsed.canonicalUrl)) {
        queuedUrls.add(parsed.canonicalUrl);
        queue.push({ url: parsed.canonicalUrl, depth: current.depth + 1 });
      }
    }
  }

  } finally {
    if (authCfg.enabled) {
      await cleanupAuthSession({
        page: session.page,
        context: session.context,
        authorizedOrigin,
        cfg: authCfg,
        session: authSession,
        setSingleAuthPostAllowed,
      });
    }
  }

  if (authCfg.enabled && authStatus === 'AUTHENTICATED_SUCCESS' && tracker.isPartial) {
    authStatus = 'AUTHENTICATED_PARTIAL';
  }

  const inventoryManifest = writeInventoryJSONLArtifact({
    outDir,
    executionId: spec.execution_id,
    projectId: discoveryCtx?.project_id,
    targetId: discoveryCtx?.target_id,
    explorationId: discoveryCtx?.exploration_id,
    inventoryGeneration: discoveryCtx?.inventory_generation,
    pages,
    elements,
    redactor: effectiveRedactor,
    maxRecordBytes: budget.maxJsonlRecordBytes,
    maxTotalBytes: budget.maxJsonlTotalBytes,
  });

  const budgetStats = tracker.snapshotStats();
  const itemStatus: ExplorationResultItem['status'] = rootFailureClass
    ? 'FAILED'
    : rootBlockedReason && (tracker.pagesVisited <= 1 || authStatus === 'AUTHENTICATED_BLOCKED')
      ? 'BLOCKED'
      : 'COMPLETED';
  const outcome: WorkerResultPayload['outcome'] = rootFailureClass
    ? 'Error'
    : itemStatus === 'BLOCKED'
      ? (spec.schema_version === '1.2' ? 'Blocked' : 'Failed')
      : 'Passed';

  const summary = effectiveRedactor.redact(
    `Comprehensive discovery visited ${budgetStats.pages_visited} page(s), discovered ${budgetStats.elements_discovered} element(s) (${budgetStats.elements_out_of_scope} out-of-scope), performed ${budgetStats.ui_expansions_performed} safe UI expansion(s), partial=${tracker.isPartial}${tracker.partialReasonCode ? ` (${tracker.partialReasonCode})` : ''}${authStatus ? `, auth_status=${authStatus}` : ''}.`,
    3500,
  );

  const isV12 = spec.schema_version === '1.2';
  const redactedWarnings = duplicateAnchorWarnings.slice(0, 500).map((w) => effectiveRedactor.redact(w, 500));

  const payload: WorkerResultPayload = {
    schema_version: isV12 ? '1.2' : '1.0',
    execution_id: spec.execution_id,
    outcome,
    ...(isV12 ? { blocked_reason: rootBlockedReason ? effectiveRedactor.redact(rootBlockedReason, 1000) : null } : {}),
    duration_ms: budgetStats.duration_ms,
    metrics: {
      pages_visited: budgetStats.pages_visited,
      pages_partial: budgetStats.pages_partial,
      elements_discovered: budgetStats.elements_discovered,
      elements_out_of_scope: budgetStats.elements_out_of_scope,
      ui_expansions_performed: budgetStats.ui_expansions_performed,
      cross_origin_rejected: crossOriginBlockedCount,
      unsafe_methods_blocked: unsafeMethodBlockedCount,
      ws_blocked: wsBlockedCount,
      is_partial: tracker.isPartial,
      partial_reason_code: tracker.partialReasonCode,
      inventory_sha256: inventoryManifest.sha256_digest,
      inventory_size_bytes: inventoryManifest.size_bytes,
      inventory_offload_threshold: budget.inventoryOffloadThresholdElements,
      ...(authCfg.enabled
        ? {
            auth_discovery_enabled: true,
            auth_status: authStatus,
            auth_barrier_code: authBarrierCode,
            auth_context: currentAuthContext,
            authenticated_pages_visited: authenticatedPagesVisited,
            qa_assistance_required: qaAssistanceRequired,
            qa_assistance_reason: qaAssistanceReason ? effectiveRedactor.redact(qaAssistanceReason, 500) : null,
            session_expired_during_crawl: authSession.expiredDuringCrawl,
            logout_performed: authSession.logoutPerformed,
            cookies_cleared: authSession.cookiesCleared,
            credentials_redacted: true,
          }
        : {}),
    },
    items: [
      {
        status: itemStatus,
        pages_visited: budgetStats.pages_visited,
        forms_detected: elements.filter((e) => e.element_type === 'input' || e.element_type === 'password').length > 0 ? 1 : 0,
        summary,
        blocked_reason: rootBlockedReason ? redactor.redact(rootBlockedReason, 1000) : null,
        observations: [],
      },
    ],
    artifacts: isV12
      ? [
          {
            evidence_type: 'exploration_log',
            relative_path: inventoryManifest.relative_path,
            mime_type: inventoryManifest.mime_type,
          },
        ]
      : [],
    failure_classification: rootFailureClass,
    error_detail: rootErrorDetail ? redactor.redact(rootErrorDetail, 1000) : null,
    ...(isV12 && discoveryCtx
      ? {
          discovery_metadata: {
            project_id: discoveryCtx.project_id.toLowerCase(),
            target_id: discoveryCtx.target_id.toLowerCase(),
            exploration_id: discoveryCtx.exploration_id.toLowerCase(),
            inventory_generation: discoveryCtx.inventory_generation,
            discovery_mode: 'comprehensive_dom_ax' as const,
            auth_context: authContext,
            budget_stats: budgetStats,
          },
          inventory_artifact: {
            schema_version: '1.2' as const,
            evidence_type: 'exploration_log' as const,
            relative_path: inventoryManifest.relative_path,
            sha256_digest: inventoryManifest.sha256_digest,
            size_bytes: inventoryManifest.size_bytes,
            mime_type: inventoryManifest.mime_type,
            pages_count: inventoryManifest.pages_count,
            elements_count: inventoryManifest.elements_count,
          },
          is_partial: tracker.isPartial,
          partial_reason_code: tracker.isPartial ? tracker.partialReasonCode : null,
          partial_reason_detail: tracker.isPartial ? (tracker.partialReasonDetail ?? tracker.partialReasonCode) : null,
          warnings: redactedWarnings,
        }
      : {}),
  };

  const state: ExploreEngineState = {
    partialFlush: () => payload,
  };
  deps.onStateReady?.(state);

  return {
    payload,
    state,
    pages,
    elements,
    inventoryManifest,
    budgetStats,
    duplicateAnchorWarnings,
    isPartial: tracker.isPartial,
    partialReasonCode: tracker.partialReasonCode,
    partialReasonDetail: tracker.partialReasonDetail,
    wsBlockedCount,
    crossOriginBlockedCount,
    unsafeMethodBlockedCount,
  };
}
