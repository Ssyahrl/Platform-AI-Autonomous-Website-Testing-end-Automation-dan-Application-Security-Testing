import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { BrowserContext, Page } from 'playwright-core';
import type { BrowserSession } from './browser';
import { captureMaskedLiveFrame, captureMaskedScreenshot } from './browser';
import { emitWorkerProgressLog, ensureDirNoSymlink, type HeartbeatWriter, type LiveFrameWriter, type LiveStepWriter } from './ipc';
import type { SecretRedactor } from './redactor';
import {
  StepResolutionError,
  isMethodPermittedInScope,
  resolveAndValidateFunctionalURL,
  resolveStepInputValue,
  resolveValidatedLocator,
} from './step-resolver';
import type {
  AuthSecretBundle,
  AutomationStepResult,
  AutomationTestCaseResult,
  FailureClassification,
  JobSpec,
  JobSpecScenario,
  JobSpecStep,
  WorkerArtifactSpec,
  WorkerResultPayload,
} from './types';

export interface FunctionalExecutorDeps {
  session: BrowserSession;
  spec: JobSpec;
  authBundle: AuthSecretBundle;
  outDir: string;
  heartbeat: HeartbeatWriter;
  frameWriter: LiveFrameWriter;
  stepWriter: LiveStepWriter;
  redactor: SecretRedactor;
  isAborted: () => boolean;
  onStateReady?: (state: FunctionalExecutorState) => void;
}

export interface FunctionalExecutorState {
  partialFlush(): WorkerResultPayload | null;
}

interface AssertionCheckDetail {
  type: string;
  passed: boolean;
  detail: string;
}

const MAX_STEPS_PER_TEST_CASE = 100;
const HARD_MAX_FUNCTIONAL_SCREENSHOTS = 140;

function sanitizeSlug(raw: string): string {
  const cleaned = raw.replace(/[^a-zA-Z0-9_-]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 40);
  return cleaned || 'tc';
}

function resolveFunctionalBudgets(spec: JobSpec): { stepTimeoutMs: number; overallTimeoutMs: number; captureAllSteps: boolean } {
  const params = spec.parameters ?? {};
  const rawStep = typeof params.step_timeout_ms === 'number' && Number.isFinite(params.step_timeout_ms)
    ? Math.trunc(params.step_timeout_ms)
    : 8000;
  const stepTimeoutMs = Math.max(1500, Math.min(rawStep, 30000));

  const marginMs = Math.min(8000, Math.max(4000, Math.floor(spec.timeout_seconds * 100)));
  const safeBudgetMs = Math.max(5000, spec.timeout_seconds * 1000 - marginMs);
  let overallTimeoutMs = safeBudgetMs;
  if (typeof params.functional_timeout_ms === 'number' && Number.isFinite(params.functional_timeout_ms)) {
    overallTimeoutMs = Math.max(1000, Math.min(Math.trunc(params.functional_timeout_ms), safeBudgetMs));
  }
  const captureAllSteps = params.capture_all_step_screenshots === true;
  return { stepTimeoutMs, overallTimeoutMs, captureAllSteps };
}

function normalizeActionName(raw: string): string {
  return raw.trim().toLowerCase().replace(/[\s-]+/g, '_');
}

function isCheckpointAction(action: string): boolean {
  return action === 'goto' || action === 'navigate' || action === 'click' || action === 'submit';
}

async function evaluateScenarioAssertion(
  rawAssert: unknown,
  page: Page,
  lastHttpStatus: number | null,
  stepTimeoutMs: number,
  redactor: SecretRedactor,
): Promise<AssertionCheckDetail> {
  if (!rawAssert || typeof rawAssert !== 'object' || Array.isArray(rawAssert)) {
    return {
      type: 'invalid',
      passed: false,
      detail: 'Assertion must be an object with "type"',
    };
  }

  const obj = rawAssert as Record<string, unknown>;
  const type = typeof obj.type === 'string' ? obj.type.trim().toLowerCase() : '';
  const target = typeof obj.target === 'string' ? obj.target.trim() : '';
  const expectedVal =
    obj.value !== undefined && obj.value !== null
      ? String(obj.value)
      : obj.expected !== undefined && obj.expected !== null
        ? String(obj.expected)
        : '';

  if (!type) {
    return { type: 'missing', passed: false, detail: 'Assertion missing "type"' };
  }

  try {
    switch (type) {
      case 'url_contains': {
        const curUrl = page.url();
        const ok = Boolean(expectedVal) && curUrl.includes(expectedVal);
        return {
          type,
          passed: ok,
          detail: ok
            ? `URL "${redactor.redact(curUrl, 512)}" contains "${expectedVal}"`
            : `Expected URL to contain "${expectedVal}", actual URL="${redactor.redact(curUrl, 512)}"`,
        };
      }
      case 'url_not_contains': {
        const curUrl = page.url();
        const ok = Boolean(expectedVal) && !curUrl.includes(expectedVal);
        return {
          type,
          passed: ok,
          detail: ok
            ? `URL "${redactor.redact(curUrl, 512)}" excludes "${expectedVal}"`
            : `Expected URL NOT to contain "${expectedVal}", actual URL="${redactor.redact(curUrl, 512)}"`,
        };
      }
      case 'url_equals': {
        const curUrl = page.url();
        const ok = curUrl === expectedVal || new URL(curUrl).pathname === expectedVal;
        return {
          type,
          passed: ok,
          detail: ok
            ? `URL matched "${expectedVal}"`
            : `Expected URL "${expectedVal}", got "${redactor.redact(curUrl, 512)}"`,
        };
      }
      case 'status_code':
      case 'http_status': {
        const wantCode = Number(expectedVal);
        const ok = Number.isInteger(wantCode) && lastHttpStatus === wantCode;
        return {
          type,
          passed: ok,
          detail: ok
            ? `HTTP status matched ${wantCode}`
            : `Expected HTTP status ${wantCode}, got ${String(lastHttpStatus)}`,
        };
      }
      case 'element_visible':
      case 'assert_visible': {
        const sel = target || expectedVal;
        await resolveValidatedLocator(page, sel, { timeoutMs: stepTimeoutMs, requireVisible: true });
        return { type, passed: true, detail: `Element "${sel}" is visible` };
      }
      case 'element_not_visible':
      case 'element_hidden': {
        const sel = target || expectedVal;
        const loc = page.locator(sel);
        const count = await loc.count();
        const vis = count > 0 ? await loc.first().isVisible() : false;
        const ok = count === 0 || !vis;
        return {
          type,
          passed: ok,
          detail: ok ? `Element "${sel}" is not visible` : `Expected element "${sel}" not visible, but it was visible`,
        };
      }
      case 'text_visible':
      case 'assert_text':
      case 'element_text_contains': {
        const sel = target || 'body';
        const loc = await resolveValidatedLocator(page, sel, { timeoutMs: stepTimeoutMs, requireVisible: true });
        const rawActual = (await loc.innerText()) || (await loc.textContent()) || '';
        const ok = Boolean(expectedVal) && rawActual.includes(expectedVal);
        const safeWant = redactor.redact(expectedVal, 200);
        const safeActual = redactor.redact(rawActual, 1000);
        return {
          type,
          passed: ok,
          detail: ok
            ? `Element "${sel}" contains expected text "${safeWant}"`
            : `Expected "${sel}" to contain "${safeWant}", actual="${safeActual.slice(0, 200)}"`,
        };
      }
      case 'text_not_visible': {
        const sel = target || 'body';
        const loc = page.locator(sel);
        const count = await loc.count();
        const rawActual = count > 0 ? ((await loc.first().innerText()) || '') : '';
        const ok = Boolean(expectedVal) && !rawActual.includes(expectedVal);
        const safeWant = redactor.redact(expectedVal, 200);
        return {
          type,
          passed: ok,
          detail: ok
            ? `Text "${safeWant}" absent in "${sel}"`
            : `Expected "${safeWant}" not visible in "${sel}", but found it`,
        };
      }
      case 'element_count': {
        const loc = page.locator(target);
        const actual = await loc.count();
        const wantCount = Number(expectedVal);
        const ok = Number.isInteger(wantCount) && actual === wantCount;
        return {
          type,
          passed: ok,
          detail: ok
            ? `Selector "${target}" matched ${actual} element(s)`
            : `Expected ${wantCount} element(s) for "${target}", got ${actual}`,
        };
      }
      case 'input_value': {
        const loc = await resolveValidatedLocator(page, target, { timeoutMs: stepTimeoutMs, requireVisible: true });
        const actualVal = await loc.inputValue();
        const ok = actualVal === expectedVal;
        return {
          type,
          passed: ok,
          detail: ok
            ? `Input "${target}" value matched "${redactor.redact(expectedVal, 120)}"`
            : `Expected input "${target}" value "${redactor.redact(expectedVal, 120)}", got "${redactor.redact(actualVal, 120)}"`,
        };
      }
      default:
        return {
          type,
          passed: false,
          detail: `Unsupported assertion type "${type}" (fail-closed)`,
        };
    }
  } catch (err) {
    const msg = redactor.redact(err instanceof Error ? err.message : String(err), 300);
    return { type, passed: false, detail: msg };
  }
}

/**
 * Executes frozen approved functional scenarios using real Playwright actions and DOM/URL/HTTP assertions.
 */
export async function runFunctionalExecutor(
  deps: FunctionalExecutorDeps,
): Promise<{ payload: WorkerResultPayload; state: FunctionalExecutorState }> {
  const { session, spec, authBundle, outDir, heartbeat, frameWriter, stepWriter, redactor, isAborted } = deps;
  const startedAtMs = Date.now();
  const budgets = resolveFunctionalBudgets(spec);
  const authorizedOrigin = new URL(spec.target.url).origin;
  const osEnv = `${os.platform()}-${os.arch()}`;
  const scenarios = spec.scenarios ?? [];

  if (scenarios.length === 0) {
    throw new Error('functional execution requires at least 1 frozen approved scenario');
  }

  const completedItems: AutomationTestCaseResult[] = [];
  const artifactsMap = new Map<string, WorkerArtifactSpec>();
  let screenshotCount = 0;
  let terminalReason: 'done' | 'timeout' | 'cancelled' = 'done';

  const registerScreenshotArtifact = (relPath: string): void => {
    if (!artifactsMap.has(relPath)) {
      artifactsMap.set(relPath, {
        evidence_type: 'screenshot',
        relative_path: relPath,
        mime_type: 'image/png',
      });
      screenshotCount += 1;
    }
  };

  const registerTraceArtifact = (relPath: string): void => {
    if (!artifactsMap.has(relPath)) {
      artifactsMap.set(relPath, {
        evidence_type: 'playwright_trace',
        relative_path: relPath,
        mime_type: 'application/zip',
      });
    }
  };

  const registerHarArtifact = (relPath: string): void => {
    if (!artifactsMap.has(relPath)) {
      artifactsMap.set(relPath, {
        evidence_type: 'network_har',
        relative_path: relPath,
        mime_type: 'application/json',
      });
    }
  };

  const registerVideoArtifact = (relPath: string): void => {
    if (!artifactsMap.has(relPath)) {
      artifactsMap.set(relPath, {
        evidence_type: 'video',
        relative_path: relPath,
        mime_type: 'video/webm',
      });
    }
  };

  const captureHarEnabled = spec.parameters?.capture_har === true;
  const captureVideoEnabled = spec.parameters?.capture_video === true;

  const buildPayload = (
    overrideReason?: 'timeout' | 'cancelled',
    overrideDetail?: string,
  ): WorkerResultPayload => {
    const durationMs = Math.max(0, Date.now() - startedAtMs);
    const reason = overrideReason ?? terminalReason;

    let passedCount = 0;
    let failedCount = 0;
    let skippedCount = 0;
    let errorCount = 0;
    for (const item of completedItems) {
      if (item.status === 'PASS') passedCount++;
      else if (item.status === 'FAIL' || item.status === 'BLOCKED') failedCount++;
      else if (item.status === 'SKIPPED') skippedCount++;
      else errorCount++;
    }

    let outcome: WorkerResultPayload['outcome'] = 'Passed';
    let failClass: FailureClassification | null = null;
    let errorDetail: string | null = null;

    if (reason === 'timeout') {
      outcome = 'Error';
      failClass = 'timeout';
      errorDetail = redactor.redact(
        overrideDetail ?? `Functional execution timed out after running ${completedItems.length}/${scenarios.length} scenario(s)`,
        1000,
      );
    } else if (reason === 'cancelled') {
      outcome = 'Error';
      failClass = 'cancelled';
      errorDetail = redactor.redact(
        overrideDetail ?? `Functional execution cancelled after running ${completedItems.length}/${scenarios.length} scenario(s)`,
        1000,
      );
    } else if (errorCount > 0) {
      outcome = 'Error';
      failClass = 'worker_crash';
      errorDetail = `${errorCount} test case(s) encountered execution errors`;
    } else if (failedCount > 0) {
      outcome = 'Failed';
      failClass = 'assertion_failure';
    }

    return {
      schema_version: '1.0',
      execution_id: spec.execution_id,
      outcome,
      duration_ms: durationMs,
      metrics: {
        scenarios_total: scenarios.length,
        scenarios_executed: completedItems.length,
        passed: passedCount,
        failed: failedCount,
        skipped: skippedCount,
        error: errorCount,
        screenshots_captured: screenshotCount,
      },
      items: [...completedItems],
      artifacts: Array.from(artifactsMap.values()),
      failure_classification: failClass,
      error_detail: errorDetail,
    };
  };

  const state: FunctionalExecutorState = {
    partialFlush: () => {
      if (completedItems.length === 0) {
        return null;
      }
      return buildPayload('cancelled', 'Functional execution interrupted by shutdown signal; partial results preserved');
    },
  };
  deps.onStateReady?.(state);

  for (const scenario of scenarios) {
    if (isAborted()) {
      terminalReason = 'cancelled';
      break;
    }
    if (Date.now() - startedAtMs >= budgets.overallTimeoutMs) {
      terminalReason = 'timeout';
      break;
    }

    const tcID = (scenario.test_case_id || '').trim();
    const tcSlug = sanitizeSlug(scenario.code);
    const frozenSteps = scenario.steps ?? [];
    if (frozenSteps.length === 0 || frozenSteps.length > MAX_STEPS_PER_TEST_CASE) {
      throw new Error(`Scenario ${scenario.code} has invalid frozen step count (${frozenSteps.length})`);
    }

    heartbeat.emit('executing_case', `Running ${scenario.code}: ${scenario.title}`);

    // Isolate each frozen test case into a fresh BrowserContext so sessions/cookies do not bleed across cases.
    let scenarioContext: BrowserContext | undefined;
    let tracingActive = false;
    const scenarioStartMs = Date.now();
    const stepResults: AutomationStepResult[] = [];
    let lastHttpStatus: number | null = null;
    let scenarioFailedStepIdx = -1;
    let scenarioErrorDetail: string | null = null;
    let scenarioStatus: AutomationTestCaseResult['status'] = 'PASS';
    let lastObservedUrl = spec.target.url;
    const traceRelPath = scenarios.length === 1 ? 'traces/trace.zip' : `traces/${tcSlug}-trace.zip`;
    const traceAbsPath = path.join(outDir, traceRelPath);
    const harRelPath = scenarios.length === 1 ? 'har/network.har' : `har/${tcSlug}-network.har`;
    const harAbsPath = path.join(outDir, harRelPath);
    const videoRelPath = scenarios.length === 1 ? 'videos/session.webm' : `videos/${tcSlug}-session.webm`;
    const videoAbsDir = path.join(outDir, 'videos', tcSlug);
    let recordedPage: Page | null = null;

    try {
      const ctxOptions: Parameters<BrowserSession['browser']['newContext']>[0] = {
        viewport: { width: 1280, height: 720 },
        serviceWorkers: 'block',
        acceptDownloads: false,
      };
      if (captureHarEnabled) {
        ensureDirNoSymlink(path.dirname(harAbsPath));
        ctxOptions.recordHar = { path: harAbsPath, mode: 'minimal', content: 'omit' };
      }
      if (captureVideoEnabled) {
        ensureDirNoSymlink(videoAbsDir);
        ctxOptions.recordVideo = { dir: videoAbsDir, size: { width: 1280, height: 720 } };
      }
      scenarioContext = await session.browser.newContext(ctxOptions);
      try {
        await scenarioContext.tracing.start({
          screenshots: true,
          snapshots: true,
          sources: false,
        });
        tracingActive = true;
      } catch {
        tracingActive = false;
      }
      const page = await scenarioContext.newPage();
      recordedPage = page;
      page.on('dialog', (d) => {
        void d.dismiss().catch(() => {});
      });

      // Strictly enforce scope & same-origin across all functional requests (navigations & form posts).
      await scenarioContext.route('**/*', async (route, request) => {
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

      let activeNavPromise: Promise<void> | null = null;
      let navTriggeredInClick = false;
      page.on('request', (req) => {
        if (req.frame() === page.mainFrame() && req.isNavigationRequest()) {
          navTriggeredInClick = true;
          activeNavPromise = page
            .waitForLoadState('domcontentloaded', { timeout: budgets.stepTimeoutMs })
            .catch(() => {});
        }
      });

      page.on('response', (resp) => {
        if (resp.frame() === page.mainFrame() && resp.request().isNavigationRequest()) {
          lastHttpStatus = resp.status();
        }
      });

      for (let i = 0; i < frozenSteps.length; i++) {
        const rawStep = frozenSteps[i];
        const stepIdx = typeof rawStep.step_index === 'number' && rawStep.step_index >= 1 ? rawStep.step_index : i + 1;
        const action = normalizeActionName(rawStep.action);
        const stepStartedAt = Date.now();

        if (isAborted() || Date.now() - startedAtMs >= budgets.overallTimeoutMs) {
          const reasonMsg = isAborted() ? 'Aborted before executing step' : 'Execution soft deadline exceeded';
          terminalReason = isAborted() ? 'cancelled' : 'timeout';
          scenarioStatus = 'ERROR';
          scenarioErrorDetail = reasonMsg;
          for (let rem = i; rem < frozenSteps.length; rem++) {
            const remStep = frozenSteps[rem];
            const remIdx = typeof remStep.step_index === 'number' && remStep.step_index >= 1 ? remStep.step_index : rem + 1;
            stepResults.push({
              step_index: remIdx,
              action: normalizeActionName(remStep.action) || 'step',
              target_locator: redactor.redact(remStep.target, 512),
              status: 'SKIPPED',
              actual_output: reasonMsg,
              error_message: reasonMsg,
              screenshot_relative_path: null,
              duration_ms: 0,
            });
          }
          break;
        }

        const safeTargetLocator = redactor.redact(rawStep.target, 512);
        let stepStatus: AutomationStepResult['status'] = 'PASS';
        let actualOutput = '';
        let stepError: string | null = null;
        let stepScreenshotRel: string | null = null;

        try {
          const remainingBudgetMs = budgets.overallTimeoutMs - (Date.now() - startedAtMs);
          if (remainingBudgetMs <= 0) {
            throw new Error('Execution soft deadline exceeded');
          }
          const effectiveStepTimeoutMs = Math.max(250, Math.min(budgets.stepTimeoutMs, remainingBudgetMs));
          const outcome = await executeSingleStep({
            page,
            step: rawStep,
            action,
            scenario,
            spec,
            authBundle,
            authorizedOrigin,
            stepTimeoutMs: effectiveStepTimeoutMs,
            lastHttpStatus,
            redactor,
            getClickNavState: () => {
              navTriggeredInClick = false;
              activeNavPromise = null;
              return {
                waitIfNavigated: async (): Promise<number | null> => {
                  await new Promise((r) => setTimeout(r, 40));
                  if (navTriggeredInClick && activeNavPromise) {
                    await activeNavPromise;
                    return lastHttpStatus;
                  }
                  return null;
                },
              };
            },
          });
          actualOutput = outcome.actualOutput;
          if (outcome.updatedHttpStatus !== null) {
            lastHttpStatus = outcome.updatedHttpStatus;
          }
          lastObservedUrl = page.url() || lastObservedUrl;
        } catch (err) {
          stepStatus = 'FAIL';
          const rawMsg = err instanceof Error ? err.message : String(err);
          const lower = rawMsg.toLowerCase();
          if (isAborted()) {
            stepStatus = 'ERROR';
            terminalReason = 'cancelled';
          } else if (Date.now() - startedAtMs >= budgets.overallTimeoutMs) {
            stepStatus = 'ERROR';
            terminalReason = 'timeout';
          } else if (
            lower.includes('407') ||
            lower.includes('err_tunnel_connection_failed') ||
            lower.includes('err_proxy') ||
            lower.includes('err_connection') ||
            lower.includes('net::err_name_not_resolved')
          ) {
            stepStatus = 'ERROR';
          }
          stepError = redactor.redact(rawMsg, 1024);
          actualOutput = stepError;
          scenarioFailedStepIdx = stepIdx;
          scenarioStatus = stepStatus;
          scenarioErrorDetail = stepError;
        }

        const shouldCaptureShot =
          screenshotCount < HARD_MAX_FUNCTIONAL_SCREENSHOTS &&
          (stepStatus === 'FAIL' ||
            stepStatus === 'ERROR' ||
            budgets.captureAllSteps ||
            isCheckpointAction(action) ||
            i === frozenSteps.length - 1);

        if (shouldCaptureShot) {
          const relPath = `screenshots/${tcSlug}-step-${String(stepIdx).padStart(2, '0')}.png`;
          const absPath = path.join(outDir, relPath);
          try {
            await captureMaskedScreenshot(page, redactor, absPath);
            registerScreenshotArtifact(relPath);
            stepScreenshotRel = relPath;
          } catch {
            stepScreenshotRel = null;
          }
        }

        try {
          await captureMaskedLiveFrame(page, redactor, frameWriter);
        } catch {
          // Best-effort live stream frame.
        }

        const stepDurationMs = Math.max(0, Date.now() - stepStartedAt);
        const stepResult: AutomationStepResult = {
          step_index: stepIdx,
          action: action.slice(0, 40) || 'step',
          target_locator: safeTargetLocator,
          status: stepStatus,
          actual_output: redactor.redact(actualOutput, 1024),
          error_message: stepError,
          screenshot_relative_path: stepScreenshotRel,
          duration_ms: stepDurationMs,
        };
        stepResults.push(stepResult);
        emitWorkerProgressLog(
          redactor,
          'step',
          `${scenario.code} step #${stepIdx} (${stepResult.action} ${stepResult.target_locator}) -> ${stepResult.status} (${stepDurationMs}ms)`,
        );

        if (tcID) {
          stepWriter.emitStep({
            testCaseID: tcID,
            stepIndex: stepIdx,
            action: stepResult.action,
            targetLocator: stepResult.target_locator,
            status: stepResult.status,
            actualOutput: stepResult.actual_output,
            errorMessage: stepResult.error_message,
            durationMs: stepResult.duration_ms,
          });
        }

        if (stepStatus !== 'PASS') {
          // Short-circuit remaining steps of failed/errored scenario deterministically.
          for (let rem = i + 1; rem < frozenSteps.length; rem++) {
            const remStep = frozenSteps[rem];
            const remIdx = typeof remStep.step_index === 'number' && remStep.step_index >= 1 ? remStep.step_index : rem + 1;
            const skipMsg = `Skipped because step ${stepIdx} failed (${stepResult.action})`;
            stepResults.push({
              step_index: remIdx,
              action: normalizeActionName(remStep.action).slice(0, 40) || 'step',
              target_locator: redactor.redact(remStep.target, 512),
              status: 'SKIPPED',
              actual_output: skipMsg,
              error_message: null,
              screenshot_relative_path: null,
              duration_ms: 0,
            });
          }
          break;
        }
      }

      // Evaluate scenario-level assertions[] when all frozen steps passed.
      const assertionDetails: AssertionCheckDetail[] = [];
      let assertionsPassed = 0;
      let assertionsFailed = 0;

      if (scenarioStatus === 'PASS' && Array.isArray(scenario.assertions) && scenario.assertions.length > 0) {
        for (const rawAssert of scenario.assertions) {
          const checkRes = await evaluateScenarioAssertion(rawAssert, page, lastHttpStatus, budgets.stepTimeoutMs, redactor);
          assertionDetails.push(checkRes);
          if (checkRes.passed) {
            assertionsPassed++;
          } else {
            assertionsFailed++;
          }
        }

        if (assertionsFailed > 0) {
          scenarioStatus = 'FAIL';
          const failSummary = assertionDetails
            .filter((d) => !d.passed)
            .map((d) => d.detail)
            .join('; ');
          scenarioErrorDetail = redactor.redact(`Assertion verification failed: ${failSummary}`, 1024);

          if (stepResults.length > 0) {
            const lastIdx = stepResults.length - 1;
            const lastStep = stepResults[lastIdx];
            if (!lastStep.screenshot_relative_path && screenshotCount < HARD_MAX_FUNCTIONAL_SCREENSHOTS) {
              const failShotRel = `screenshots/${tcSlug}-assert-fail.png`;
              try {
                await captureMaskedScreenshot(page, redactor, path.join(outDir, failShotRel));
                registerScreenshotArtifact(failShotRel);
                lastStep.screenshot_relative_path = failShotRel;
              } catch {
                // Keep non-fatal if screenshot capture fails.
              }
            }
            lastStep.error_message = scenarioErrorDetail;
          }
        }
      } else if (scenarioStatus === 'PASS') {
        assertionsPassed = stepResults.filter((s) => s.status === 'PASS').length;
      }

      lastObservedUrl = redactor.redact(page.url() || lastObservedUrl, 512);
      const tcDurationMs = Math.max(0, Date.now() - scenarioStartMs);
      const totalAssertions =
        assertionDetails.length > 0 ? assertionDetails.length : Math.max(1, stepResults.length);
      const finalActualResult =
        scenarioStatus === 'PASS'
          ? redactor.redact(
              `Executed ${stepResults.length} step(s) on ${lastObservedUrl} (HTTP ${String(lastHttpStatus ?? 'n/a')}); verified ${assertionsPassed}/${totalAssertions} assertion(s).`,
              1024,
            )
          : redactor.redact(
              scenarioErrorDetail ||
                `Failed at step ${scenarioFailedStepIdx} on ${lastObservedUrl}`,
              1024,
            );

      completedItems.push({
        test_case_id: tcID,
        scenario_code: scenario.code,
        status: scenarioStatus,
        actual_result: finalActualResult,
        expected_result: scenario.expected_result || frozenSteps[frozenSteps.length - 1]?.expected || 'Expected scenario outcome verified',
        assertion_summary: {
          classification: scenario.classification || 'Positive',
          total: totalAssertions,
          passed: assertionsPassed,
          failed: assertionsFailed,
          http_status: lastHttpStatus,
          final_url: lastObservedUrl,
          details: assertionDetails,
        },
        browser_version: session.browserVersion,
        os_environment: osEnv,
        duration_ms: tcDurationMs,
        steps: stepResults,
      });
      emitWorkerProgressLog(
        redactor,
        'case',
        `${scenario.code} completed: ${scenarioStatus} (${tcDurationMs}ms)`,
      );
    } finally {
      if (scenarioContext && tracingActive) {
        try {
          ensureDirNoSymlink(path.dirname(traceAbsPath));
          await scenarioContext.tracing.stop({ path: traceAbsPath });
          if (fs.existsSync(traceAbsPath)) {
            const st = fs.lstatSync(traceAbsPath);
            if (!st.isSymbolicLink() && st.isFile() && st.size > 0) {
              registerTraceArtifact(traceRelPath);
              emitWorkerProgressLog(redactor, 'trace', `Saved Playwright trace archive ${traceRelPath}`);
            }
          }
        } catch {
          // Best-effort trace archival; never mask scenario outcome on trace flush failure.
        }
      }
      if (scenarioContext) {
        try {
          await scenarioContext.close();
        } catch {
          // Ignore already closed scenario context.
        }
      }
      if (captureHarEnabled && fs.existsSync(harAbsPath)) {
        try {
          const st = fs.lstatSync(harAbsPath);
          if (!st.isSymbolicLink() && st.isFile() && st.size > 0 && st.size <= 10 * 1024 * 1024) {
            const rawHar = fs.readFileSync(harAbsPath, 'utf8');
            const parsed = JSON.parse(rawHar) as Record<string, unknown>;
            const scrubbed = scrubHarObject(parsed, redactor);
            fs.writeFileSync(harAbsPath, JSON.stringify(scrubbed), 'utf8');
            registerHarArtifact(harRelPath);
            emitWorkerProgressLog(redactor, 'har', `Saved scrubbed Network HAR ${harRelPath}`);
          }
        } catch {
          // Best-effort HAR archival; delete unredacted file on scrub failure.
          try {
            fs.unlinkSync(harAbsPath);
          } catch {
            // ignore
          }
        }
      }
      if (captureVideoEnabled && recordedPage) {
        try {
          const vid = recordedPage.video();
          if (vid) {
            const finalVideoAbs = path.join(outDir, videoRelPath);
            ensureDirNoSymlink(path.dirname(finalVideoAbs));
            await vid.saveAs(finalVideoAbs);
            const st = fs.lstatSync(finalVideoAbs);
            if (!st.isSymbolicLink() && st.isFile() && st.size > 0) {
              registerVideoArtifact(videoRelPath);
              emitWorkerProgressLog(redactor, 'video', `Saved Playwright video ${videoRelPath}`);
            }
          }
        } catch {
          // Best-effort video archival.
        }
      }
    }

    if (terminalReason !== 'done') {
      break;
    }
  }

  return {
    payload: buildPayload(),
    state,
  };
}

const SENSITIVE_HAR_HEADER_RE = /^(authorization|proxy-authorization|cookie|set-cookie|set-cookie2|x-api-key|x-auth-token|x-csrf-token|x-xsrf-token)$/i;

/** Scrubs sensitive headers, cookies, query strings, and URLs in a Playwright HAR JSON document. */
export function scrubHarObject(har: Record<string, unknown>, redactor: SecretRedactor): Record<string, unknown> {
  const log = (har.log && typeof har.log === 'object' ? har.log : {}) as Record<string, unknown>;
  const entries = Array.isArray(log.entries) ? log.entries : [];
  const cleanEntries = entries.map((rawEntry) => {
    const entry = (rawEntry && typeof rawEntry === 'object' ? { ...(rawEntry as Record<string, unknown>) } : {}) as Record<string, unknown>;
    for (const side of ['request', 'response']) {
      const part = entry[side];
      if (!part || typeof part !== 'object') continue;
      const cleanPart = { ...(part as Record<string, unknown>) };
      if (typeof cleanPart.url === 'string') {
        cleanPart.url = redactor.redact(cleanPart.url, 1024);
      }
      if (typeof cleanPart.redirectURL === 'string') {
        cleanPart.redirectURL = redactor.redact(cleanPart.redirectURL, 1024);
      }
      if (typeof cleanPart.headersText === 'string') {
        cleanPart.headersText = redactor.redact(cleanPart.headersText, 2048);
      }
      if (Array.isArray(cleanPart.headers)) {
        cleanPart.headers = cleanPart.headers.map((h) => {
          if (!h || typeof h !== 'object') return h;
          const hdr = h as { name?: string; value?: string };
          if (typeof hdr.name === 'string' && SENSITIVE_HAR_HEADER_RE.test(hdr.name)) {
            return { ...hdr, value: '[REDACTED]' };
          }
          return { ...hdr, value: typeof hdr.value === 'string' ? redactor.redact(hdr.value, 512) : '' };
        });
      }
      if (Array.isArray(cleanPart.cookies)) {
        cleanPart.cookies = cleanPart.cookies.map((c) => {
          if (!c || typeof c !== 'object') return c;
          return { ...(c as Record<string, unknown>), value: '[REDACTED]' };
        });
      }
      if (Array.isArray(cleanPart.queryString)) {
        cleanPart.queryString = cleanPart.queryString.map((q) => {
          if (!q || typeof q !== 'object') return q;
          const qp = q as { name?: string; value?: string };
          const sensitive = typeof qp.name === 'string' && /(pass|secret|token|key|auth|session|otp|csrf|sig)/i.test(qp.name);
          return { ...qp, value: sensitive ? '[REDACTED]' : (typeof qp.value === 'string' ? redactor.redact(qp.value, 256) : '') };
        });
      }
      if (cleanPart.postData && typeof cleanPart.postData === 'object') {
        delete cleanPart.postData;
      }
      if (cleanPart.content && typeof cleanPart.content === 'object') {
        const c = { ...(cleanPart.content as Record<string, unknown>) };
        delete c.text;
        cleanPart.content = c;
      }
      entry[side] = cleanPart;
    }
    return entry;
  });
  const out = { ...har, log: { ...log, entries: cleanEntries } };
  // Also scrub any page URLs / titles that may carry redirected query secrets.
  if (Array.isArray((out.log as Record<string, unknown>).pages)) {
    (out.log as Record<string, unknown>).pages = ((out.log as Record<string, unknown>).pages as Array<Record<string, unknown>>).map((p) => {
      if (!p || typeof p !== 'object') return p;
      const cp = { ...p };
      if (typeof cp.title === 'string') cp.title = redactor.redact(cp.title, 256);
      if (typeof cp.id === 'string') cp.id = redactor.redact(cp.id, 256);
      return cp;
    });
  }
  return out;
}

async function executeSingleStep(ctx: {
  page: Page;
  step: JobSpecStep;
  action: string;
  scenario: JobSpecScenario;
  spec: JobSpec;
  authBundle: AuthSecretBundle;
  authorizedOrigin: string;
  stepTimeoutMs: number;
  lastHttpStatus: number | null;
  redactor: SecretRedactor;
  getClickNavState: () => { waitIfNavigated: () => Promise<number | null> };
}): Promise<{ actualOutput: string; updatedHttpStatus: number | null }> {
  const { page, step, action, scenario, spec, authBundle, authorizedOrigin, stepTimeoutMs, lastHttpStatus, redactor, getClickNavState } = ctx;

  switch (action) {
    case 'goto':
    case 'navigate':
    case 'navigation': {
      const scopeCheck = resolveAndValidateFunctionalURL(step.target, spec.target.url, authorizedOrigin, spec.scope);
      if (!scopeCheck.allowed) {
        throw new Error(`Navigation rejected by scope guard: ${scopeCheck.reason}`);
      }
      if (!isMethodPermittedInScope(spec.scope, 'GET')) {
        throw new Error('HTTP GET is not permitted by scope.allowed_methods');
      }
      const response = await page.goto(scopeCheck.url, {
        waitUntil: 'domcontentloaded',
        timeout: stepTimeoutMs,
      });
      if (!response) {
        throw new Error(`Navigation returned null response for ${scopeCheck.url}`);
      }
      const status = response.status();
      if (status === 407) {
        throw new Error('Egress proxy rejected authentication (HTTP 407)');
      }
      const proxyHeader = response.headers()['x-sentriq-proxy-decision'] || response.headers()['x-sentriq-proxy-error'];
      if (status === 403 && proxyHeader) {
        throw new Error(`HTTP 403 blocked by egress proxy (${proxyHeader})`);
      }
      if (status >= 500) {
        throw new Error(`Server error HTTP ${status} while navigating ${scopeCheck.url}`);
      }
      const landed = page.url();
      const landedCheck = resolveAndValidateFunctionalURL(landed, spec.target.url, authorizedOrigin, spec.scope);
      if (!landedCheck.allowed) {
        throw new Error(`Post-navigation landing URL violated scope: ${landedCheck.reason}`);
      }
      const title = redactor.redact(await page.title(), 160);
      return {
        actualOutput: `Navigated to ${redactor.redact(landed, 512)} (HTTP ${status}, title="${title}")`,
        updatedHttpStatus: status,
      };
    }

    case 'click':
    case 'submit': {
      const loc = await resolveValidatedLocator(page, step.target, {
        timeoutMs: stepTimeoutMs,
        requireUnique: true,
        requireVisible: true,
        requireEnabled: true,
      });
      const navTracker = getClickNavState();
      await loc.click({ timeout: stepTimeoutMs });
      const updatedStatus = await navTracker.waitIfNavigated();
      if (updatedStatus === 407) {
        throw new Error('Egress proxy rejected authentication (HTTP 407) after click');
      }
      if (updatedStatus !== null && updatedStatus >= 500) {
        throw new Error(`Server error HTTP ${updatedStatus} after click on "${step.target}"`);
      }
      const landed = page.url();
      const landedCheck = resolveAndValidateFunctionalURL(landed, spec.target.url, authorizedOrigin, spec.scope);
      if (!landedCheck.allowed) {
        throw new Error(`Post-click navigation violated scope: ${landedCheck.reason}`);
      }
      return {
        actualOutput:
          updatedStatus !== null
            ? `Clicked "${redactor.redact(step.target, 200)}" -> navigated to ${redactor.redact(landed, 300)} (HTTP ${updatedStatus})`
            : `Clicked "${redactor.redact(step.target, 200)}" (URL=${redactor.redact(landed, 300)})`,
        updatedHttpStatus: updatedStatus,
      };
    }

    case 'fill':
    case 'type': {
      const resolved = resolveStepInputValue(step, scenario, authBundle, spec.parameters);
      if (!resolved) {
        throw new StepResolutionError(`Step "${action}" requires either value or valid value_ref`);
      }
      const loc = await resolveValidatedLocator(page, step.target, {
        timeoutMs: stepTimeoutMs,
        requireUnique: true,
        requireVisible: true,
        requireEnabled: true,
      });
      await loc.fill(resolved.value, { timeout: stepTimeoutMs });
      const displayVal = resolved.isSecret ? `[REDACTED:${resolved.sourceLabel}]` : JSON.stringify(redactor.redact(resolved.value, 120));
      return {
        actualOutput: `Filled "${redactor.redact(step.target, 200)}" with ${displayVal}`,
        updatedHttpStatus: null,
      };
    }

    case 'select': {
      const resolved = resolveStepInputValue(step, scenario, authBundle, spec.parameters);
      if (!resolved) {
        throw new StepResolutionError('Step "select" requires either value or valid value_ref');
      }
      const loc = await resolveValidatedLocator(page, step.target, {
        timeoutMs: stepTimeoutMs,
        requireUnique: true,
        requireVisible: true,
        requireEnabled: true,
      });
      let selected = await loc.selectOption(resolved.value, { timeout: stepTimeoutMs }).catch(() => [] as string[]);
      if (selected.length === 0) {
        selected = await loc.selectOption({ label: resolved.value }, { timeout: stepTimeoutMs });
      }
      if (selected.length === 0) {
        throw new Error(`Select option "${redactor.redact(resolved.value, 100)}" could not be selected`);
      }
      const displayVal = resolved.isSecret ? `[REDACTED:${resolved.sourceLabel}]` : JSON.stringify(selected[0]);
      return {
        actualOutput: `Selected ${displayVal} on "${redactor.redact(step.target, 200)}"`,
        updatedHttpStatus: null,
      };
    }

    case 'check': {
      const loc = await resolveValidatedLocator(page, step.target, {
        timeoutMs: stepTimeoutMs,
        requireUnique: true,
        requireVisible: true,
        requireEnabled: true,
      });
      await loc.check({ timeout: stepTimeoutMs });
      if (!(await loc.isChecked())) {
        throw new Error(`Checkbox/radio "${step.target}" remained unchecked after check()`);
      }
      return {
        actualOutput: `Checked "${redactor.redact(step.target, 200)}" (checked=true)`,
        updatedHttpStatus: null,
      };
    }

    case 'uncheck': {
      const loc = await resolveValidatedLocator(page, step.target, {
        timeoutMs: stepTimeoutMs,
        requireUnique: true,
        requireVisible: true,
        requireEnabled: true,
      });
      await loc.uncheck({ timeout: stepTimeoutMs });
      if (await loc.isChecked()) {
        throw new Error(`Checkbox "${step.target}" remained checked after uncheck()`);
      }
      return {
        actualOutput: `Unchecked "${redactor.redact(step.target, 200)}" (checked=false)`,
        updatedHttpStatus: null,
      };
    }

    case 'assert_visible': {
      await resolveValidatedLocator(page, step.target, {
        timeoutMs: stepTimeoutMs,
        requireVisible: true,
      });
      return {
        actualOutput: `Element "${redactor.redact(step.target, 200)}" is visible`,
        updatedHttpStatus: null,
      };
    }

    case 'assert_not_visible':
    case 'assert_hidden': {
      const loc = page.locator(step.target.trim());
      const count = await loc.count();
      const vis = count > 0 ? await loc.first().isVisible() : false;
      if (count > 0 && vis) {
        throw new Error(`Expected element "${step.target}" to be hidden/absent, but it is visible`);
      }
      return {
        actualOutput: `Element "${redactor.redact(step.target, 200)}" is not visible`,
        updatedHttpStatus: null,
      };
    }

    case 'assert_text':
    case 'assert_text_contains': {
      const resolved = resolveStepInputValue(step, scenario, authBundle, spec.parameters);
      const wantText = resolved ? resolved.value : step.expected;
      if (!wantText.trim()) {
        throw new StepResolutionError('assert_text requires expected text in step.value or step.expected');
      }
      const selector = step.target.trim() || 'body';
      const loc = await resolveValidatedLocator(page, selector, {
        timeoutMs: stepTimeoutMs,
        requireVisible: true,
      });
      const rawActual = (await loc.innerText()) || (await loc.textContent()) || '';
      const safeWant = redactor.redact(wantText, 200);
      const safeActual = redactor.redact(rawActual, 2000);
      if (!rawActual.includes(wantText)) {
        throw new Error(
          `Expected text "${safeWant}" not found in "${selector}"; observed "${safeActual.slice(0, 200)}"`,
        );
      }
      return {
        actualOutput: `Verified "${safeWant}" inside "${redactor.redact(selector, 200)}"`,
        updatedHttpStatus: null,
      };
    }

    case 'assert_url':
    case 'assert_url_contains': {
      const resolved = resolveStepInputValue(step, scenario, authBundle, spec.parameters);
      const want = (resolved ? resolved.value : step.target || step.expected).trim();
      const curUrl = page.url();
      if (!curUrl.includes(want)) {
        throw new Error(`Expected URL containing "${want}", got "${redactor.redact(curUrl, 300)}"`);
      }
      return {
        actualOutput: `Verified URL "${redactor.redact(curUrl, 300)}" contains "${want}"`,
        updatedHttpStatus: null,
      };
    }

    case 'assert_value': {
      const resolved = resolveStepInputValue(step, scenario, authBundle, spec.parameters);
      const want = resolved ? resolved.value : step.expected;
      const loc = await resolveValidatedLocator(page, step.target, {
        timeoutMs: stepTimeoutMs,
        requireVisible: true,
      });
      const actual = await loc.inputValue();
      if (actual !== want) {
        throw new Error(
          `Expected input value "${redactor.redact(want, 120)}", got "${redactor.redact(actual, 120)}"`,
        );
      }
      return {
        actualOutput: `Verified input "${redactor.redact(step.target, 200)}" value`,
        updatedHttpStatus: null,
      };
    }

    case 'assert_status':
    case 'assert_http_status': {
      const resolved = resolveStepInputValue(step, scenario, authBundle, spec.parameters);
      const wantCode = Number((resolved ? resolved.value : step.target || step.expected).trim());
      if (!Number.isInteger(wantCode) || lastHttpStatus !== wantCode) {
        throw new Error(`Expected HTTP status ${String(wantCode)}, actual=${String(lastHttpStatus)}`);
      }
      return {
        actualOutput: `Verified HTTP status ${wantCode}`,
        updatedHttpStatus: null,
      };
    }

    case 'wait': {
      const loc = await resolveValidatedLocator(page, step.target, {
        timeoutMs: stepTimeoutMs,
        requireVisible: true,
      });
      void loc;
      return {
        actualOutput: `Waited for visible element "${redactor.redact(step.target, 200)}"`,
        updatedHttpStatus: null,
      };
    }

    default:
      throw new StepResolutionError(`Unsupported frozen DSL action "${action}" (fail-closed)`);
  }
}
