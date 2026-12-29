import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type { Page } from 'playwright-core';
import { captureMaskedLiveFrame, type BrowserSession } from './browser';
import {
  HeartbeatWriter,
  LiveFrameWriter,
  TurnIPCClient,
  TurnIPCError,
  writeFileAtomicNoSymlink,
} from './ipc';
import type { SecretRedactor } from './redactor';
import { resolveAndValidateFunctionalURL } from './step-resolver';
import type {
  JobSpec,
  TurnCommandPayload,
  WorkerArtifactSpec,
  WorkerResultPayload,
} from './types';

export interface AutonomousLoopOptions {
  session: BrowserSession;
  spec: JobSpec;
  outDir: string;
  controlDir?: string;
  ipcDir?: string;
  heartbeat: HeartbeatWriter;
  frameWriter: LiveFrameWriter;
  redactor: SecretRedactor;
  isAborted: () => boolean;
  pollIntervalMs?: number;
  idleTimeoutMs?: number;
  onStateReady?: (state: AutonomousLoopState) => void;
}

export interface AutonomousLoopState {
  partialFlush(): WorkerResultPayload | null;
}

const DEFAULT_POLL_INTERVAL_MS = 100;
const DEFAULT_IDLE_TIMEOUT_MS = 30_000;
const DEFAULT_ACTION_TIMEOUT_MS = 15_000;
const BARRIER_RE = /\b(verify you are human|complete the captcha|solve the captcha|enter (?:your |the )?(?:one-time password|otp|verification code|2fa code)|two-factor authentication required)\b/i;

function computeTurnStateHash(url: string, title: string, textSample: string): string {
  return crypto
    .createHash('sha256')
    .update(`${url}|${title}|${textSample.slice(0, 2000)}`, 'utf8')
    .digest('hex');
}

async function detectBarrier(page: Page): Promise<string | null> {
  try {
    const info = await page.evaluate(() => {
      const hasCaptchaEl = Boolean(
        document.querySelector('[data-testid="mock-captcha"], .g-recaptcha, .h-captcha, .cf-turnstile, iframe[src*="recaptcha" i], iframe[src*="hcaptcha" i]'),
      );
      const bodyText = (document.body?.innerText || '').slice(0, 2000);
      return { hasCaptchaEl, bodyText };
    });
    if (info.hasCaptchaEl) return 'CAPTCHA_BARRIER';
    if (BARRIER_RE.test(info.bodyText)) return 'AUTH_OR_CHALLENGE_BARRIER';
  } catch {
    // Best-effort barrier check on navigating/closing page.
  }
  return null;
}

async function collectDOMSummary(page: Page, redactor: SecretRedactor): Promise<{
  title: string;
  textSample: string;
  elements: Array<{
    element_uid: string;
    element_type: string;
    accessible_name: string;
    locator_strategy: string;
    href?: string;
    risk: string;
  }>;
}> {
  const raw = await page.evaluate(() => {
    const title = document.title || '';
    const textSample = (document.body?.innerText || '').slice(0, 1000);
    const items: Array<{
      element_uid: string;
      element_type: string;
      accessible_name: string;
      locator_strategy: string;
      href?: string;
      risk: string;
    }> = [];
    const nodes = document.querySelectorAll('a[href], button, input, select, textarea, [role="tab"], [role="button"]');
    let idx = 0;
    for (const el of Array.from(nodes).slice(0, 60)) {
      idx++;
      const tag = el.tagName.toLowerCase();
      const testId = el.getAttribute('data-testid');
      const id = el.getAttribute('id');
      const href = tag === 'a' ? (el as HTMLAnchorElement).href || el.getAttribute('href') || '' : '';
      const name = (el.getAttribute('aria-label') || el.textContent || el.getAttribute('name') || el.getAttribute('placeholder') || '').trim().slice(0, 120);
      const uid = testId ? `el-${testId}` : id ? `el-${id}` : `el-${tag}-${idx}`;
      const locator = testId ? `[data-testid="${testId}"]` : id ? `#${id}` : tag === 'a' && el.getAttribute('href') ? `a[href="${el.getAttribute('href')}"]` : `${tag}:nth-of-type(${idx})`;
      const role = el.getAttribute('role') || '';
      const inputType = (el.getAttribute('type') || '').toLowerCase();
      const risk =
        role === 'tab' || el.hasAttribute('aria-expanded')
          ? 'safe_ui_expand'
          : tag === 'a' && !/logout|signout|delete|remove|reset|cancel|approve/i.test(href)
            ? 'read_only'
            : inputType === 'submit' || tag === 'input' || tag === 'select' || tag === 'textarea'
              ? 'mutating'
              : 'unknown';
      items.push({
        element_uid: uid,
        element_type: role || (tag === 'a' ? 'link' : tag),
        accessible_name: name,
        locator_strategy: locator,
        ...(href ? { href } : {}),
        risk,
      });
    }
    return { title, textSample, elements: items };
  });
  return {
    title: redactor.redact(raw.title, 250),
    textSample: redactor.redact(raw.textSample, 1000),
    elements: raw.elements.map((e) => ({
      ...e,
      accessible_name: redactor.redact(e.accessible_name, 120),
    })),
  };
}

function resolveCommandLocator(page: Page, cmd: TurnCommandPayload, lastElements: Array<{ element_uid: string; locator_strategy: string }>) {
  const raw = (cmd.target || '').trim();
  const matched = lastElements.find((e) => e.element_uid === raw);
  const selector = matched?.locator_strategy || raw;
  return page.locator(selector).first();
}

export async function runAutonomousBrowserLoop(opts: AutonomousLoopOptions): Promise<{ payload: WorkerResultPayload }> {
  const { session, spec, outDir, heartbeat, frameWriter, redactor, isAborted } = opts;
  const page = session.page;
  const startedAtMs = Date.now();
  const controlDir = opts.controlDir || spec.runtime?.control_dir || '/work/control';
  const ipcDir = opts.ipcDir || spec.runtime?.ipc_dir || path.join(outDir, 'ipc');
  const pollMs = Math.max(20, opts.pollIntervalMs ?? DEFAULT_POLL_INTERVAL_MS);
  const idleTimeoutMs = Math.max(1000, opts.idleTimeoutMs ?? DEFAULT_IDLE_TIMEOUT_MS);
  const baseOrigin = new URL(spec.target.url).origin;
  const maxPages = spec.autonomous_envelope?.max_pages ?? 20;
  const maxSteps = spec.autonomous_envelope?.max_reasoning_steps ?? 20;

  const artifacts: WorkerArtifactSpec[] = [];
  const screenshotDir = path.join(outDir, 'screenshots');
  fs.mkdirSync(screenshotDir, { recursive: true });

  const visitedUrls = new Set<string>();
  let stepsExecuted = 0;
  let replanCount = 0;
  let repeatStateCount = 0;
  let lastStateHash = '';
  let lastSeq = 0;
  let lastElements: Array<{ element_uid: string; element_type: string; accessible_name: string; locator_strategy: string; href?: string; risk: string }> = [];
  let terminalReason: string | null = null;
  let blockedReason: string | null = null;
  let outcome: WorkerResultPayload['outcome'] = 'Passed';

  const buildPayload = (curOutcome: WorkerResultPayload['outcome'], errDetail: string | null = null): WorkerResultPayload => ({
    schema_version: '1.1',
    execution_id: spec.execution_id,
    outcome: curOutcome,
    blocked_reason: blockedReason,
    duration_ms: Math.max(0, Date.now() - startedAtMs),
    metrics: {
      pages_visited: visitedUrls.size,
      steps_executed: stepsExecuted,
      artifacts_captured: artifacts.length,
      autonomous_mode: spec.autonomous_envelope?.mode || 'autonomous_hybrid',
      termination_reason: terminalReason || 'COMPLETED',
    },
    items: [
      {
        status: blockedReason ? 'BLOCKED' : curOutcome === 'Passed' ? 'COMPLETED' : 'FAILED',
        pages_visited: visitedUrls.size,
        forms_detected: 0,
        summary: redactor.redact(`Autonomous browser loop finished (${stepsExecuted} actions, ${visitedUrls.size} pages, reason=${terminalReason || 'COMPLETED'})`, 500),
        blocked_reason: blockedReason,
        observations: [],
      },
    ],
    artifacts,
    error_detail: errDetail ? redactor.redact(errDetail, 1024) : null,
  });

  opts.onStateReady?.({
    partialFlush: () => buildPayload('Failed', 'aborted by signal'),
  });

  const ipc = new TurnIPCClient(controlDir, ipcDir, spec, redactor);

  const captureScreenshot = async (seq: number): Promise<string | null> => {
    try {
      const rel = `screenshots/turn_${seq}.png`;
      const abs = path.join(outDir, rel);
      const buf = await page.screenshot({ type: 'png', fullPage: false });
      writeFileAtomicNoSymlink(abs, buf);
      artifacts.push({
        evidence_type: 'screenshot',
        relative_path: rel,
        mime_type: 'image/png',
      });
      await captureMaskedLiveFrame(page, redactor, frameWriter).catch(() => false);
      return rel;
    } catch {
      return null;
    }
  };

  const emitObservation = async (
    obsType: 'ready' | 'action_result' | 'barrier' | 'completed' | 'error',
    summary: string,
    lastActionStatus?: string,
  ): Promise<void> => {
    lastSeq++;
    const curUrl = page.url() || spec.target.url;
    const dom = await collectDOMSummary(page, redactor).catch(() => ({
      title: '',
      textSample: '',
      elements: [],
    }));
    lastElements = dom.elements;
    const stateHash = computeTurnStateHash(curUrl, dom.title, dom.textSample);
    if (stateHash === lastStateHash) {
      repeatStateCount++;
    } else {
      lastStateHash = stateHash;
      repeatStateCount = 0;
    }
    const shotRel = await captureScreenshot(lastSeq);
    ipc.writeObservationAtomic({
      seq: lastSeq,
      observed_url: redactor.redact(curUrl, 1024),
      page_title: dom.title,
      turn_state_hash: stateHash,
      observation_type: obsType,
      summary: redactor.redact(summary, 1024),
      dom_summary: {
        elements: dom.elements,
        ...(shotRel ? { screenshot_relative_path: shotRel } : {}),
      },
      last_action_status: lastActionStatus,
      pages_visited: visitedUrls.size,
      replan_count: replanCount,
      repeat_state_count: repeatStateCount,
      observed_at: new Date().toISOString(),
    });
  };

  // 1. Navigate to approved target URL and emit initial obs_1.json.
  heartbeat.emit('navigating_target', `Autonomous loop opening approved target`);
  const initialScope = resolveAndValidateFunctionalURL(spec.target.url, spec.target.url, baseOrigin, spec.scope);
  if (!initialScope.allowed) {
    blockedReason = 'SCOPE_VIOLATION';
    terminalReason = 'SCOPE_VIOLATION';
    outcome = 'Blocked';
    return { payload: buildPayload('Blocked', initialScope.reason) };
  }
  await page.goto(initialScope.url, { waitUntil: 'domcontentloaded', timeout: DEFAULT_ACTION_TIMEOUT_MS });
  visitedUrls.add(page.url());

  const initBarrier = await detectBarrier(page);
  if (initBarrier) {
    blockedReason = initBarrier;
    terminalReason = 'BARRIER_BLOCKED';
    outcome = 'Blocked';
    await emitObservation('barrier', `Initial page blocked by ${initBarrier}`, 'barrier');
    return { payload: buildPayload('Blocked', null) };
  }
  await emitObservation('ready', 'Autonomous browser session initialized on approved target');

  // 2. Continuous bounded IPC command loop.
  let idleSince = Date.now();
  while (!isAborted()) {
    let cmd: TurnCommandPayload | null = null;
    try {
      cmd = ipc.pollNextCommand({
        reasoningStep: stepsExecuted,
        currentPages: Math.max(1, visitedUrls.size),
        replanCount,
        repeatStateCount,
      });
    } catch (err) {
      if (err instanceof TurnIPCError) {
        const msg = redactor.redact(err.message, 512);
        terminalReason = err.code;
        outcome = err.code === 'ENVELOPE_EXPANSION_REQUIRES_APPROVAL' ? 'Blocked' : 'Failed';
        if (outcome === 'Blocked') blockedReason = err.code;
        await emitObservation(outcome === 'Blocked' ? 'barrier' : 'error', msg, err.code);
        return { payload: buildPayload(outcome, msg) };
      }
      throw err;
    }

    if (!cmd) {
      if (Date.now() - idleSince >= idleTimeoutMs) {
        terminalReason = 'IPC_IDLE_TIMEOUT';
        outcome = 'Passed';
        await emitObservation('completed', 'Autonomous command wait idle timeout reached');
        return { payload: buildPayload('Passed', null) };
      }
      await new Promise((r) => setTimeout(r, pollMs));
      continue;
    }

    idleSince = Date.now();
    if (cmd.action === 'stop') {
      terminalReason = cmd.stop_reason || 'STOP_COMMAND';
      outcome = terminalReason === 'BARRIER_BLOCKED' ? 'Blocked' : 'Passed';
      if (outcome === 'Blocked') blockedReason = 'BARRIER_BLOCKED';
      await emitObservation('completed', `Stopped cleanly: ${terminalReason}`, 'ok');
      return { payload: buildPayload(outcome, null) };
    }

    if (stepsExecuted >= maxSteps || visitedUrls.size > maxPages) {
      terminalReason = 'BUDGET_EXHAUSTED';
      outcome = 'Passed';
      await emitObservation('completed', 'Envelope step/page budget reached', 'ok');
      return { payload: buildPayload('Passed', null) };
    }

    const actionTimeoutMs = Math.max(1000, Math.min((cmd.max_action_time_seconds || 15) * 1000, 30_000));
    heartbeat.emit('executing_turn', `Executing authorized ${cmd.action} seq=${cmd.seq}`);

    try {
      switch (cmd.action) {
        case 'goto': {
          const targetURL = (cmd.target_url || cmd.target || '').trim();
          const checked = resolveAndValidateFunctionalURL(targetURL, page.url(), baseOrigin, spec.scope);
          if (!checked.allowed) {
            throw new TurnIPCError('ENVELOPE_EXPANSION_REQUIRES_APPROVAL', `goto rejected by scope: ${checked.reason}`);
          }
          await page.goto(checked.url, { waitUntil: 'domcontentloaded', timeout: actionTimeoutMs });
          visitedUrls.add(page.url());
          break;
        }
        case 'expand_ui':
        case 'click': {
          const loc = resolveCommandLocator(page, cmd, lastElements);
          await loc.click({ timeout: actionTimeoutMs });
          await page.waitForLoadState('domcontentloaded', { timeout: Math.min(5000, actionTimeoutMs) }).catch(() => {});
          visitedUrls.add(page.url());
          break;
        }
        case 'fill': {
          const loc = resolveCommandLocator(page, cmd, lastElements);
          await loc.fill(cmd.value !== undefined ? String(cmd.value) : '', { timeout: actionTimeoutMs });
          break;
        }
        case 'select': {
          const loc = resolveCommandLocator(page, cmd, lastElements);
          await loc.selectOption(cmd.value !== undefined ? String(cmd.value) : '', { timeout: actionTimeoutMs });
          break;
        }
        case 'press': {
          const loc = resolveCommandLocator(page, cmd, lastElements);
          await loc.press(String(cmd.value || 'Tab'), { timeout: actionTimeoutMs });
          break;
        }
        case 'assert': {
          if (cmd.target) {
            const loc = resolveCommandLocator(page, cmd, lastElements);
            await loc.waitFor({ state: 'visible', timeout: actionTimeoutMs });
          }
          break;
        }
        case 'capture_state':
          // Observation + screenshot capture happens immediately below.
          break;
        case 'authenticate':
          throw new TurnIPCError('ENVELOPE_EXPANSION_REQUIRES_APPROVAL', 'authenticate requires pre-staged Vault auth bundle');
      }

      stepsExecuted++;
      const barrier = await detectBarrier(page);
      if (barrier) {
        blockedReason = barrier;
        terminalReason = 'BARRIER_BLOCKED';
        outcome = 'Blocked';
        await emitObservation('barrier', `Blocked by ${barrier}`, 'barrier');
        return { payload: buildPayload('Blocked', null) };
      }
      await emitObservation('action_result', `Executed ${cmd.action} seq=${cmd.seq} cleanly on ${page.url()}`, 'ok');
    } catch (err) {
      if (err instanceof TurnIPCError) {
        const msg = redactor.redact(err.message, 512);
        blockedReason = err.code;
        terminalReason = err.code;
        outcome = 'Blocked';
        await emitObservation('barrier', msg, err.code);
        return { payload: buildPayload('Blocked', msg) };
      }
      replanCount++;
      const msg = redactor.redact(err instanceof Error ? err.message : String(err), 512);
      await emitObservation('error', `Action ${cmd.action} seq=${cmd.seq} failed: ${msg}`, 'retryable_error');
    }
  }

  terminalReason = 'CANCELLED';
  outcome = 'Error';
  return { payload: buildPayload('Error', 'worker aborted') };
}
