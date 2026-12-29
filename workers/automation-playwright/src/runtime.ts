import path from 'node:path';
import type { BrowserSession } from './browser';
import { launchIsolatedChromium } from './browser';
import { runComprehensiveDiscoveryEngine, runExplorationEngine, type ExploreEngineState } from './explorer';
import { runFunctionalExecutor, type FunctionalExecutorState } from './functional-executor';
import { runAutoRegistrationExecutor, type AutoRegExecutorState } from './registration-executor';
import { runAutonomousBrowserLoop, type AutonomousLoopState } from './autonomous-loop';
import {
  HeartbeatWriter,
  LiveFrameWriter,
  LiveStepWriter,
  readAuthSecretBundle,
  readJobSpecRaw,
  readProxyTokenFile,
  writeWorkerResult,
} from './ipc';
import { SecretRedactor } from './redactor';
import {
  SpecValidationError,
  UnsupportedExecutionModeError,
  buildProxyCredentials,
  validateJobSpec,
} from './spec';
import type {
  FailureClassification,
  JobSpec,
  WorkerResultPayload,
} from './types';

export interface RuntimeOptions {
  specPath: string;
  env?: NodeJS.ProcessEnv;
}

export interface RuntimeExecutionOutcome {
  exitCode: number;
  resultWritten: boolean;
  abortedBySignal: boolean;
}

function classifyNavigationError(err: unknown): { classification: FailureClassification; message: string } {
  const msg = err instanceof Error ? err.message : String(err);
  const lower = msg.toLowerCase();
  if (lower.includes('timeout') || lower.includes('timed out')) {
    return { classification: 'timeout', message: msg };
  }
  if (lower.includes('407') || lower.includes('403') || lower.includes('err_tunnel_connection_failed')) {
    return { classification: 'scope_violation', message: msg };
  }
  if (
    lower.includes('err_connection_refused') ||
    lower.includes('err_name_not_resolved') ||
    lower.includes('err_proxy_connection_failed') ||
    lower.includes('err_connection_reset') ||
    lower.includes('net::err_')
  ) {
    return { classification: 'target_unreachable', message: msg };
  }
  return { classification: 'worker_crash', message: msg };
}

function buildErrorResult(
  spec: JobSpec,
  durationMs: number,
  classification: FailureClassification,
  redactedDetail: string,
): WorkerResultPayload {
  return {
    schema_version: spec.schema_version === '1.2' ? '1.2' : spec.schema_version === '1.1' ? '1.1' : '1.0',
    execution_id: spec.execution_id,
    outcome: 'Error',
    duration_ms: Math.max(0, durationMs),
    metrics: {
      module: spec.module,
    },
    items: [],
    artifacts: [],
    failure_classification: classification,
    error_detail: redactedDetail,
  };
}

/**
 * Explicit contract version dispatcher (no silent fallback between 1.0, 1.1, and 1.2).
 */
export function resolveContractDispatchTarget(
  version: string,
  module: string,
  scanMode: string,
  hasAutonomousIPC = false,
): 'comprehensive_discovery_v12' | 'autonomous_turn_ipc_v11' | 'legacy_exploration' | 'legacy_auto_registration' | 'legacy_functional' {
  switch (version) {
    case '1.2':
      if (module !== 'exploration' || scanMode !== 'exploration') {
        throw new UnsupportedExecutionModeError(
          `Contract 1.2 only supports exploration/exploration, got ${module}/${scanMode}`,
        );
      }
      return 'comprehensive_discovery_v12';
    case '1.1':
      if (hasAutonomousIPC) {
        return 'autonomous_turn_ipc_v11';
      }
      if (module === 'exploration') {
        return 'legacy_exploration';
      }
      if (scanMode === 'auto_registration') {
        return 'legacy_auto_registration';
      }
      return 'legacy_functional';
    case '1.0':
      if (module === 'exploration') {
        return 'legacy_exploration';
      }
      if (scanMode === 'auto_registration') {
        return 'legacy_auto_registration';
      }
      return 'legacy_functional';
    default:
      throw new SpecValidationError(`Unsupported worker contract version: "${version}"`);
  }
}

export async function runPlaywrightRuntime(
  opts: RuntimeOptions,
  signalController?: { isAborted: () => boolean; onAbort: (fn: () => Promise<void>) => void },
): Promise<RuntimeExecutionOutcome> {
  const env = opts.env ?? process.env;
  const startedAtMs = Date.now();

  const rawSpec = readJobSpecRaw(opts.specPath);
  const { spec, mode } = validateJobSpec(rawSpec);

  const outDir = (spec.runtime?.output_dir || '/work/out').trim() || '/work/out';
  const heartbeatPath = (spec.runtime?.heartbeat_path || path.join(outDir, 'heartbeat.json')).trim();
  const resultPath = (spec.runtime?.result_path || path.join(outDir, 'result.json')).trim();
  const liveFramePath = path.join(outDir, 'live', 'frame.jpg');
  const liveStepPath = path.join(outDir, 'live', 'step.json');
  const proxyTokenFile = (spec.runtime?.proxy_token_file || '/work/secrets/proxy.token').trim();

  const proxyTokenRaw = readProxyTokenFile(proxyTokenFile);
  const authBundle = readAuthSecretBundle(spec.target.auth_secret_file);
  const proxyCreds = buildProxyCredentials(spec, env, proxyTokenRaw);

  const redactor = new SecretRedactor([proxyTokenRaw, proxyCreds.password, authBundle]);
  const workerID = spec.worker_id || 'pw-worker';
  const attemptNumber = spec.attempt_number || 1;
  const heartbeat = new HeartbeatWriter(
    heartbeatPath,
    spec.execution_id,
    workerID,
    attemptNumber,
    (spec.heartbeat_interval_seconds || 10) * 1000,
    redactor,
  );
  const frameWriter = new LiveFrameWriter(liveFramePath);

  let session: BrowserSession | undefined;
  let aborted = false;
  let exploreState: ExploreEngineState | undefined;
  let functionalState: FunctionalExecutorState | undefined;
  let autoRegState: AutoRegExecutorState | undefined;
  let autoLoopState: AutonomousLoopState | undefined;
  let resultWritten = false;

  const abortCleanup = async (): Promise<void> => {
    aborted = true;
    heartbeat.stop();
    if (!resultWritten) {
      const partial = autoLoopState?.partialFlush() ?? exploreState?.partialFlush() ?? functionalState?.partialFlush() ?? autoRegState?.partialFlush() ?? null;
      if (partial) {
        try {
          writeWorkerResult(resultPath, partial);
          resultWritten = true;
        } catch {
          // Best-effort partial flush on signal.
        }
      }
    }
    if (session) {
      await session.close();
      session = undefined;
    }
  };
  signalController?.onAbort(abortCleanup);

  heartbeat.start();

  try {
    heartbeat.emit('launching_browser', `Launching headless Chromium for ${mode.module}/${mode.scanMode}`);
    session = await launchIsolatedChromium(proxyCreds);

    if (aborted || signalController?.isAborted()) {
      await abortCleanup();
      return { exitCode: 143, resultWritten, abortedBySignal: true };
    }

    const hasAutonomousIPC =
      spec.schema_version === '1.1' &&
      Boolean(spec.autonomous_envelope) &&
      spec.runtime?.control_dir === '/work/control';
    const dispatchTarget = resolveContractDispatchTarget(spec.schema_version, mode.module, mode.scanMode, hasAutonomousIPC);

    if (dispatchTarget === 'autonomous_turn_ipc_v11') {
      const { payload } = await runAutonomousBrowserLoop({
        session,
        spec,
        outDir,
        controlDir: spec.runtime?.control_dir,
        ipcDir: spec.runtime?.ipc_dir,
        heartbeat,
        frameWriter,
        redactor,
        isAborted: () => aborted || Boolean(signalController?.isAborted()),
        onStateReady: (st) => {
          autoLoopState = st;
        },
      });
      if (!resultWritten) {
        heartbeat.emit('finalizing', 'Writing validated autonomous loop worker-result.v1.1 output');
        writeWorkerResult(resultPath, payload);
        resultWritten = true;
      }
      if (aborted || signalController?.isAborted()) {
        return { exitCode: 143, resultWritten, abortedBySignal: true };
      }
      return { exitCode: 0, resultWritten: true, abortedBySignal: false };
    }

    if (dispatchTarget === 'comprehensive_discovery_v12') {
      const { payload } = await runComprehensiveDiscoveryEngine({
        session,
        spec,
        outDir,
        heartbeat,
        frameWriter,
        redactor,
        authBundle,
        isAborted: () => aborted || Boolean(signalController?.isAborted()),
        onStateReady: (st) => {
          exploreState = st;
        },
      });

      if (!resultWritten) {
        heartbeat.emit('finalizing', 'Writing validated comprehensive discovery worker-result.v1.2 output');
        writeWorkerResult(resultPath, payload);
        resultWritten = true;
      }

      if (aborted || signalController?.isAborted()) {
        return { exitCode: 143, resultWritten, abortedBySignal: true };
      }
      return { exitCode: 0, resultWritten: true, abortedBySignal: false };
    }

    if (dispatchTarget === 'legacy_exploration') {
      // Note: exploration jobs NEVER write /work/out/live/step.json.
      const { payload } = await runExplorationEngine({
        session,
        spec,
        outDir,
        heartbeat,
        frameWriter,
        redactor,
        isAborted: () => aborted || Boolean(signalController?.isAborted()),
        onStateReady: (st) => {
          exploreState = st;
        },
      });

      if (!resultWritten) {
        heartbeat.emit('finalizing', 'Writing validated exploration worker-result.v1 output');
        writeWorkerResult(resultPath, payload);
        resultWritten = true;
      }

      if (aborted || signalController?.isAborted()) {
        return { exitCode: 143, resultWritten, abortedBySignal: true };
      }
      return { exitCode: 0, resultWritten: true, abortedBySignal: false };
    }

    if (mode.scanMode === 'auto_registration') {
      // Auto-registration does not have frozen test_case_id items, so live/step.json is omitted.
      const { payload } = await runAutoRegistrationExecutor({
        session,
        spec,
        authBundle,
        outDir,
        heartbeat,
        frameWriter,
        redactor,
        isAborted: () => aborted || Boolean(signalController?.isAborted()),
        onStateReady: (st) => {
          autoRegState = st;
        },
      });

      if (!resultWritten) {
        heartbeat.emit('finalizing', 'Writing validated auto_registration worker-result.v1 output');
        writeWorkerResult(resultPath, payload);
        resultWritten = true;
      }

      if (aborted || signalController?.isAborted()) {
        return { exitCode: 143, resultWritten, abortedBySignal: true };
      }
      return { exitCode: 0, resultWritten: true, abortedBySignal: false };
    }

    // mode.module === 'automation' && mode.scanMode === 'functional'
    const stepWriter = new LiveStepWriter(liveStepPath, spec.execution_id, workerID, attemptNumber, redactor);
    const { payload } = await runFunctionalExecutor({
      session,
      spec,
      authBundle,
      outDir,
      heartbeat,
      frameWriter,
      stepWriter,
      redactor,
      isAborted: () => aborted || Boolean(signalController?.isAborted()),
      onStateReady: (st) => {
        functionalState = st;
      },
    });

    if (!resultWritten) {
      heartbeat.emit('finalizing', 'Writing validated functional worker-result.v1 output');
      writeWorkerResult(resultPath, payload);
      resultWritten = true;
    }

    if (aborted || signalController?.isAborted()) {
      return { exitCode: 143, resultWritten, abortedBySignal: true };
    }
    return { exitCode: 0, resultWritten: true, abortedBySignal: false };
  } catch (err) {
    if (aborted || signalController?.isAborted()) {
      await abortCleanup();
      return { exitCode: 143, resultWritten, abortedBySignal: true };
    }
    const durationMs = Math.max(0, Date.now() - startedAtMs);
    const { classification, message } = classifyNavigationError(err);
    const safeMsg = redactor.redact(message, 1024);

    if (err instanceof SpecValidationError || err instanceof UnsupportedExecutionModeError) {
      const errPayload = buildErrorResult(spec, durationMs, 'scope_violation', safeMsg);
      writeWorkerResult(resultPath, errPayload);
      return { exitCode: 2, resultWritten: true, abortedBySignal: false };
    }

    const errPayload = buildErrorResult(spec, durationMs, classification, safeMsg);
    writeWorkerResult(resultPath, errPayload);
    return { exitCode: 0, resultWritten: true, abortedBySignal: false };
  } finally {
    heartbeat.stop();
    if (session) {
      await session.close();
      session = undefined;
    }
  }
}
