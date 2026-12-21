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
import { inspectRenderedPage } from './inspector';
import type { HeartbeatWriter, LiveFrameWriter } from './ipc';
import type { SecretRedactor } from './redactor';
import type {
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
