import fs from 'node:fs';
import path from 'node:path';
import { URL } from 'node:url';
import { matchScopePathPattern } from './crawl-controls';
import { classifyTurnActionMutation, type ElementRiskMetadata } from './mutation-policy';
import { resolveAndValidateFunctionalURL } from './step-resolver';
import type {
  AuthSecretBundle,
  JobSpec,
  TurnCommandAction,
  TurnCommandPayload,
  TurnObservationPayload,
  WorkerHeartbeat,
  WorkerResultPayload,
  WorkerStepTelemetryPayload,
} from './types';
import { SecretRedactor } from './redactor';

const MAX_SPEC_BYTES = 10 << 20; // 10 MiB
const MAX_SECRET_BYTES = 1 << 20; // 1 MiB
export const MAX_LIVE_FRAME_BYTES = 512 << 10; // 512 KiB matching Control Plane live_ipc.go
const MIN_LIVE_FRAME_INTERVAL_MS = 250; // <= 4 FPS

export const MAX_IPC_OBS_BYTES = 256 << 10; // 256 KiB (ADR-017)
export const MAX_IPC_CMD_BYTES = 64 << 10; // 64 KiB (ADR-017)
export const MAX_IPC_TOTAL_BYTES = 64 << 20; // 64 MiB (ADR-017)
export const MAX_IPC_FILES = 512; // Hard cap incl. .tmp* (ADR-017)

const VALID_TURN_ACTIONS: ReadonlySet<TurnCommandAction> = new Set([
  'goto',
  'click',
  'fill',
  'select',
  'press',
  'expand_ui',
  'assert',
  'capture_state',
  'authenticate',
  'stop',
]);

const TURN_COMMAND_KEYS = new Set([
  'schema_version',
  'execution_id',
  'attempt_number',
  'seq',
  'expected_obs_seq',
  'action',
  'target',
  'target_url',
  'method',
  'is_mutating',
  'value_ref',
  'value',
  'account_id',
  'stop_reason',
  'max_action_time_seconds',
  'issued_at',
]);

export class TurnIPCError extends Error {
  constructor(
    public readonly code:
      | 'ERR_IPC_SEQUENCE_VIOLATION'
      | 'ERR_IPC_QUOTA_EXCEEDED'
      | 'ERR_IPC_SECURITY_VIOLATION'
      | 'ERR_IPC_INVALID_PAYLOAD'
      | 'ENVELOPE_EXPANSION_REQUIRES_APPROVAL',
    message: string,
  ) {
    super(message);
    this.name = 'TurnIPCError';
  }
}

function assertNoSymlinkPath(targetPath: string, mustExist = true): void {
  const resolved = path.resolve(targetPath);
  const parts = resolved.split(path.sep).filter(Boolean);
  let cur = path.parse(resolved).root;
  for (let i = 0; i < parts.length; i++) {
    cur = path.join(cur, parts[i]);
    if (!fs.existsSync(cur)) {
      if (mustExist) {
        throw new Error(`Required path does not exist: ${targetPath}`);
      }
      return;
    }
    const st = fs.lstatSync(cur);
    if (st.isSymbolicLink()) {
      throw new TurnIPCError('ERR_IPC_SECURITY_VIOLATION', `Symlink rejected in worker path: ${cur}`);
    }
  }
}

export function readBoundedFileNoSymlink(filePath: string, maxBytes: number): string {
  assertNoSymlinkPath(filePath, true);
  const st = fs.lstatSync(filePath);
  if (!st.isFile() || st.isSymbolicLink()) {
    throw new TurnIPCError('ERR_IPC_SECURITY_VIOLATION', `Expected regular file at ${filePath}`);
  }
  if (st.nlink !== undefined && st.nlink !== 1) {
    throw new TurnIPCError('ERR_IPC_SECURITY_VIOLATION', `Hardlink rejected at ${filePath} (nlink=${st.nlink})`);
  }
  if (st.size > maxBytes) {
    throw new TurnIPCError('ERR_IPC_QUOTA_EXCEEDED', `File ${filePath} exceeds maximum size of ${maxBytes} bytes`);
  }
  const fd = fs.openSync(filePath, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
  try {
    const fdStat = fs.fstatSync(fd);
    if (!fdStat.isFile()) {
      throw new TurnIPCError('ERR_IPC_SECURITY_VIOLATION', `Opened descriptor at ${filePath} is not a regular file`);
    }
    if (fdStat.size > maxBytes) {
      throw new TurnIPCError('ERR_IPC_QUOTA_EXCEEDED', `Opened file ${filePath} exceeds maximum size of ${maxBytes} bytes`);
    }
    return fs.readFileSync(fd, { encoding: 'utf8' });
  } finally {
    fs.closeSync(fd);
  }
}

export function readJobSpecRaw(specPath: string): unknown {
  const text = readBoundedFileNoSymlink(specPath, MAX_SPEC_BYTES);
  return JSON.parse(text) as unknown;
}

export function readProxyTokenFile(tokenPath: string): string {
  return readBoundedFileNoSymlink(tokenPath, 4096);
}

export function readAuthSecretBundle(authSecretPath?: string): AuthSecretBundle {
  if (!authSecretPath || !authSecretPath.trim() || !fs.existsSync(authSecretPath)) {
    return {};
  }
  const text = readBoundedFileNoSymlink(authSecretPath, MAX_SECRET_BYTES);
  const parsed = JSON.parse(text) as AuthSecretBundle;
  return parsed ?? {};
}

export function ensureDirNoSymlink(dirPath: string): void {
  fs.mkdirSync(dirPath, { recursive: true, mode: 0o750 });
  assertNoSymlinkPath(dirPath, true);
}

export function emitWorkerProgressLog(redactor: SecretRedactor, tag: string, message: string): void {
  const safeTag = tag.replace(/[^a-zA-Z0-9._:-]+/g, '').slice(0, 32) || 'worker';
  const safeMsg = redactor.redact(message, 1024).replace(/[\r\n]+/g, ' ').trim();
  if (!safeMsg) {
    return;
  }
  process.stdout.write(`[${new Date().toISOString()}] [${safeTag}] ${safeMsg}\n`);
}

export function writeFileAtomicNoSymlink(filePath: string, data: Buffer | string): void {
  const dir = path.dirname(filePath);
  ensureDirNoSymlink(dir);

  if (fs.existsSync(filePath)) {
    const existing = fs.lstatSync(filePath);
    if (existing.isSymbolicLink() || !existing.isFile()) {
      throw new Error(`Refusing to overwrite symlink or non-regular file at ${filePath}`);
    }
  }

  const tmpName = `.tmp-${path.basename(filePath)}-${process.pid}-${Date.now()}-${Math.random().toString(16).slice(2, 8)}`;
  const tmpPath = path.join(dir, tmpName);
  const fd = fs.openSync(tmpPath, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL, 0o640);
  try {
    const buf = typeof data === 'string' ? Buffer.from(data, 'utf8') : data;
    fs.writeSync(fd, buf, 0, buf.length, 0);
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  fs.renameSync(tmpPath, filePath);
  try {
    const dirFd = fs.openSync(dir, fs.constants.O_RDONLY);
    try {
      fs.fsyncSync(dirFd);
    } finally {
      fs.closeSync(dirFd);
    }
  } catch {
    // Best-effort directory metadata sync on platforms where dir fsync is restricted.
  }
}

export class HeartbeatWriter {
  private timer: NodeJS.Timeout | undefined;
  private lastPhase = 'initializing';
  private lastMessage = 'Playwright worker starting';
  private hasEmittedInitialLog = false;

  constructor(
    private readonly heartbeatPath: string,
    private readonly executionID: string,
    private readonly workerID: string,
    private readonly attemptNumber: number,
    private readonly intervalMs: number,
    private readonly redactor: SecretRedactor,
  ) {}

  start(): void {
    this.emit(this.lastPhase, this.lastMessage);
    const boundedMs = Math.max(1000, Math.min(this.intervalMs, 30000));
    this.timer = setInterval(() => {
      try {
        this.emit(this.lastPhase, this.lastMessage);
      } catch {
        // Best-effort periodic heartbeat; fatal I/O errors surface on main path.
      }
    }, boundedMs);
    this.timer.unref();
  }

  emit(phase: string, message: string): void {
    const nextPhase = phase.slice(0, 64);
    const nextMessage = this.redactor.redact(message, 512);
    const changed = !this.hasEmittedInitialLog || nextPhase !== this.lastPhase || nextMessage !== this.lastMessage;
    this.lastPhase = nextPhase;
    this.lastMessage = nextMessage;
    const payload: WorkerHeartbeat = {
      timestamp: new Date().toISOString(),
      execution_id: this.executionID,
      worker_id: this.workerID,
      attempt_number: this.attemptNumber,
      phase: this.lastPhase,
      message: this.lastMessage,
    };
    writeFileAtomicNoSymlink(this.heartbeatPath, JSON.stringify(payload));
    if (changed) {
      this.hasEmittedInitialLog = true;
      emitWorkerProgressLog(this.redactor, this.lastPhase || 'worker', this.lastMessage);
    }
  }

  stop(): void {
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = undefined;
    }
  }
}

export class LiveFrameWriter {
  private lastEmittedAt = 0;

  constructor(private readonly framePath: string) {}

  writeJpegFrame(jpegData: Buffer): boolean {
    if (jpegData.length < 6 || jpegData.length > MAX_LIVE_FRAME_BYTES) {
      return false;
    }
    if (jpegData[0] !== 0xff || jpegData[1] !== 0xd8 || jpegData[2] !== 0xff) {
      return false;
    }
    if (jpegData[jpegData.length - 2] !== 0xff || jpegData[jpegData.length - 1] !== 0xd9) {
      return false;
    }
    const now = Date.now();
    if (this.lastEmittedAt > 0 && now - this.lastEmittedAt < MIN_LIVE_FRAME_INTERVAL_MS) {
      return false;
    }
    writeFileAtomicNoSymlink(this.framePath, jpegData);
    this.lastEmittedAt = now;
    return true;
  }
}

export class LiveStepWriter {
  private sequence = 0;

  constructor(
    private readonly stepPath: string,
    private readonly executionID: string,
    private readonly workerID: string,
    private readonly attemptNumber: number,
    private readonly redactor: SecretRedactor,
  ) {}

  emitStep(entry: {
    testCaseID: string;
    stepIndex: number;
    action: string;
    targetLocator: string;
    status: 'PASS' | 'FAIL' | 'BLOCKED' | 'SKIPPED' | 'ERROR';
    actualOutput: string;
    errorMessage: string | null;
    durationMs: number;
  }): void {
    this.sequence += 1;
    const payload: WorkerStepTelemetryPayload = {
      execution_id: this.executionID,
      worker_id: this.workerID,
      attempt_number: this.attemptNumber,
      sequence: this.sequence,
      test_case_id: entry.testCaseID,
      step_index: Math.max(1, entry.stepIndex),
      action: this.redactor.redact(entry.action, 40) || 'step',
      target_locator: this.redactor.redact(entry.targetLocator, 512),
      status: entry.status,
      actual_output: this.redactor.redact(entry.actualOutput, 1024),
      ...(entry.errorMessage ? { error_message: this.redactor.redact(entry.errorMessage, 512) } : {}),
      duration_ms: Math.max(0, entry.durationMs),
      timestamp: new Date().toISOString(),
    };
    const serialized = JSON.stringify(payload);
    if (Buffer.byteLength(serialized, 'utf8') > 32768) {
      return;
    }
    writeFileAtomicNoSymlink(this.stepPath, serialized);
  }
}

export function writeWorkerResult(resultPath: string, payload: WorkerResultPayload): void {
  writeFileAtomicNoSymlink(resultPath, JSON.stringify(payload, null, 2));
}

export interface CommandRevalidationCounters {
  reasoningStep: number;
  currentPages: number;
  replanCount: number;
  repeatStateCount: number;
}

/**
 * Worker-side defense-in-depth re-validation (ADR-017 Invariant #11):
 * strictly checks command schema, identity binding, monotonic seq, action enum,
 * and containment inside spec.scope + spec.autonomous_envelope BEFORE any Playwright API call.
 */
export function validateTurnCommand(
  raw: unknown,
  spec: JobSpec,
  expectedCmdSeq: number,
  counters?: CommandRevalidationCounters,
  elementRisk?: ElementRiskMetadata,
): TurnCommandPayload {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    throw new TurnIPCError('ERR_IPC_INVALID_PAYLOAD', 'TurnCommand must be a JSON object');
  }
  const obj = raw as Record<string, unknown>;
  for (const key of Object.keys(obj)) {
    if (!TURN_COMMAND_KEYS.has(key)) {
      throw new TurnIPCError('ERR_IPC_INVALID_PAYLOAD', `Unexpected field "${key}" in TurnCommand`);
    }
  }
  for (const reqKey of ['schema_version', 'execution_id', 'attempt_number', 'seq', 'expected_obs_seq', 'action', 'issued_at']) {
    if (!(reqKey in obj)) {
      throw new TurnIPCError('ERR_IPC_INVALID_PAYLOAD', `TurnCommand missing required field "${reqKey}"`);
    }
  }
  if (obj.schema_version !== '1.0') {
    throw new TurnIPCError('ERR_IPC_INVALID_PAYLOAD', `Unsupported TurnCommand schema_version: ${String(obj.schema_version)}`);
  }
  if (typeof obj.execution_id !== 'string' || obj.execution_id.trim().toLowerCase() !== spec.execution_id) {
    throw new TurnIPCError('ERR_IPC_SEQUENCE_VIOLATION', 'TurnCommand execution_id mismatch');
  }
  const expectedAttempt = spec.attempt_number || 1;
  if (obj.attempt_number !== expectedAttempt) {
    throw new TurnIPCError('ERR_IPC_SEQUENCE_VIOLATION', `TurnCommand attempt_number ${String(obj.attempt_number)} != ${expectedAttempt}`);
  }
  if (!Number.isInteger(obj.seq) || (obj.seq as number) < 1) {
    throw new TurnIPCError('ERR_IPC_SEQUENCE_VIOLATION', `TurnCommand seq must be integer >= 1`);
  }
  if ((obj.seq as number) !== expectedCmdSeq) {
    throw new TurnIPCError(
      'ERR_IPC_SEQUENCE_VIOLATION',
      `TurnCommand seq=${String(obj.seq)} violates expected monotonic cursor=${expectedCmdSeq}`,
    );
  }
  const action = typeof obj.action === 'string' ? (obj.action.trim() as TurnCommandAction) : ('' as TurnCommandAction);
  if (!VALID_TURN_ACTIONS.has(action)) {
    throw new TurnIPCError('ERR_IPC_INVALID_PAYLOAD', `Unsupported TurnCommand action "${String(obj.action)}"`);
  }

  const cmd = obj as unknown as TurnCommandPayload;
  if (action === 'stop') {
    return cmd;
  }

  const env = spec.autonomous_envelope;
  const combinedExcludes = [...(spec.scope.exclude_paths ?? []), ...(env?.exclude_paths ?? [])];
  const assessment = classifyTurnActionMutation(action, {
    target: cmd.target,
    targetUrl: cmd.target_url,
    method: cmd.method,
    value: cmd.value,
    valueRef: cmd.value_ref,
    accountId: cmd.account_id,
    authorizedAccountIds: env?.authorized_account_ids,
    excludePaths: combinedExcludes,
    elementRisk,
  });
  if (assessment.errorCode) {
    throw new TurnIPCError(assessment.errorCode, assessment.errorMessage || 'TurnCommand rejected by mutation policy');
  }
  // Never trust caller/LLM-supplied cmd.is_mutating — always overwrite with independently derived value!
  const derivedMutating = assessment.isMutating;
  const sanitizedCmd: TurnCommandPayload = { ...cmd, is_mutating: derivedMutating };

  if (env) {
    if (cmd.account_id && cmd.account_id.trim() !== '') {
      const allowedAccounts = new Set(env.authorized_account_ids.map((id) => id.trim().toLowerCase()));
      if (!allowedAccounts.has(cmd.account_id.trim().toLowerCase())) {
        throw new TurnIPCError('ENVELOPE_EXPANSION_REQUIRES_APPROVAL', `account_id "${cmd.account_id}" is not in autonomous_envelope.authorized_account_ids`);
      }
    }
    if (counters) {
      if (counters.currentPages > env.max_pages) {
        throw new TurnIPCError('ENVELOPE_EXPANSION_REQUIRES_APPROVAL', `pages ${counters.currentPages} exceeds envelope.max_pages ${env.max_pages}`);
      }
      if (counters.reasoningStep + 1 > env.max_reasoning_steps) {
        throw new TurnIPCError(
          'ENVELOPE_EXPANSION_REQUIRES_APPROVAL',
          `reasoning step ${counters.reasoningStep + 1} exceeds envelope.max_reasoning_steps ${env.max_reasoning_steps}`,
        );
      }
      if (counters.replanCount > env.max_replans) {
        throw new TurnIPCError('ENVELOPE_EXPANSION_REQUIRES_APPROVAL', `replan count ${counters.replanCount} exceeds envelope.max_replans ${env.max_replans}`);
      }
      if (counters.repeatStateCount > env.repeat_state_limit) {
        throw new TurnIPCError(
          'ENVELOPE_EXPANSION_REQUIRES_APPROVAL',
          `repeat state count ${counters.repeatStateCount} exceeds envelope.repeat_state_limit ${env.repeat_state_limit}`,
        );
      }
    }

    const method = (cmd.method || (action === 'goto' ? 'GET' : '')).trim().toUpperCase();
    if (method) {
      if (!env.allowed_methods.some((m) => m.toUpperCase() === method)) {
        throw new TurnIPCError('ENVELOPE_EXPANSION_REQUIRES_APPROVAL', `method "${method}" outside autonomous_envelope.allowed_methods`);
      }
      if (env.mutation_policy === 'read_only' && (derivedMutating || (method !== 'GET' && method !== 'HEAD' && method !== 'OPTIONS'))) {
        throw new TurnIPCError(
          'ENVELOPE_EXPANSION_REQUIRES_APPROVAL',
          `mutating action "${action}" (risk=${assessment.risk}, method="${method}") forbidden under read_only policy`,
        );
      }
    } else if (derivedMutating && env.mutation_policy === 'read_only') {
      throw new TurnIPCError(
        'ENVELOPE_EXPANSION_REQUIRES_APPROVAL',
        `mutating action "${action}" (risk=${assessment.risk}) forbidden under read_only policy`,
      );
    }
  }

  const candidateURL = (cmd.target_url || (action === 'goto' ? cmd.target : '') || '').trim();
  if (candidateURL) {
    const baseOrigin = new URL(spec.target.url).origin;
    const scopeCheck = resolveAndValidateFunctionalURL(candidateURL, spec.target.url, baseOrigin, spec.scope);
    if (!scopeCheck.allowed) {
      throw new TurnIPCError('ENVELOPE_EXPANSION_REQUIRES_APPROVAL', `Target URL rejected by spec.scope: ${scopeCheck.reason}`);
    }
    if (env) {
      const parsed = new URL(scopeCheck.url);
      const envHosts = new Set(env.allowed_hosts.map((h) => h.trim().toLowerCase()));
      const hostPort = parsed.host.toLowerCase();
      const hostName = parsed.hostname.toLowerCase();
      if (!envHosts.has(hostPort) && !(parsed.port === '' && envHosts.has(hostName))) {
        throw new TurnIPCError('ENVELOPE_EXPANSION_REQUIRES_APPROVAL', `Host "${parsed.host}" outside autonomous_envelope.allowed_hosts`);
      }
      const pathname = parsed.pathname || '/';
      if (env.exclude_paths.some((p) => matchScopePathPattern(pathname, p))) {
        throw new TurnIPCError('ENVELOPE_EXPANSION_REQUIRES_APPROVAL', `Path "${pathname}" blocked by autonomous_envelope.exclude_paths`);
      }
      if (!env.include_paths.some((p) => matchScopePathPattern(pathname, p))) {
        throw new TurnIPCError('ENVELOPE_EXPANSION_REQUIRES_APPROVAL', `Path "${pathname}" outside autonomous_envelope.include_paths`);
      }
    }
  }

  return sanitizedCmd;
}

export class TurnIPCClient {
  private lastAckedCmdSeq = 0;
  private lastWrittenObsSeq = 0;

  constructor(
    private readonly controlDir: string,
    private readonly ipcDir: string,
    private readonly spec: JobSpec,
    private readonly redactor: SecretRedactor,
    private readonly maxFiles: number = MAX_IPC_FILES,
    private readonly maxTotalBytes: number = MAX_IPC_TOTAL_BYTES,
  ) {}

  writeObservationAtomic(obs: Omit<TurnObservationPayload, 'schema_version' | 'execution_id' | 'attempt_number' | 'seq'> & { seq?: number }): string {
    ensureDirNoSymlink(this.ipcDir);
    const nextSeq = obs.seq ?? this.lastWrittenObsSeq + 1;
    if (nextSeq !== this.lastWrittenObsSeq + 1) {
      throw new TurnIPCError('ERR_IPC_SEQUENCE_VIOLATION', `Non-monotonic obs seq ${nextSeq}, expected ${this.lastWrittenObsSeq + 1}`);
    }

    const entries = fs.readdirSync(this.ipcDir);
    let totalBytes = 0;
    for (const name of entries) {
      const full = path.join(this.ipcDir, name);
      const st = fs.lstatSync(full);
      if (st.isSymbolicLink() || !st.isFile()) {
        throw new TurnIPCError('ERR_IPC_SECURITY_VIOLATION', `Unsafe entry "${name}" in ipcDir`);
      }
      totalBytes += st.size;
    }

    const rawPrecheckBytes = Buffer.byteLength(JSON.stringify(obs), 'utf8');
    if (rawPrecheckBytes > MAX_IPC_OBS_BYTES) {
      throw new TurnIPCError('ERR_IPC_QUOTA_EXCEEDED', `obs_${nextSeq}.json (${rawPrecheckBytes}B) exceeds 256 KiB cap`);
    }

    const payload: TurnObservationPayload = {
      ...obs,
      schema_version: '1.0',
      execution_id: this.spec.execution_id,
      attempt_number: this.spec.attempt_number || 1,
      seq: nextSeq,
      summary: obs.summary ? this.redactor.redact(obs.summary, 1024) : undefined,
      page_title: this.redactor.redact(obs.page_title, 256),
    };

    const raw = JSON.stringify(payload);
    const sizeBytes = Buffer.byteLength(raw, 'utf8');
    if (sizeBytes > MAX_IPC_OBS_BYTES) {
      throw new TurnIPCError('ERR_IPC_QUOTA_EXCEEDED', `obs_${nextSeq}.json (${sizeBytes}B) exceeds 256 KiB cap`);
    }
    if (entries.length + 1 > this.maxFiles || totalBytes + sizeBytes > this.maxTotalBytes) {
      throw new TurnIPCError('ERR_IPC_QUOTA_EXCEEDED', `IPC directory quota exceeded (${entries.length + 1} files / ${totalBytes + sizeBytes}B)`);
    }

    const dest = path.join(this.ipcDir, `obs_${nextSeq}.json`);
    writeFileAtomicNoSymlink(dest, raw);
    this.lastWrittenObsSeq = nextSeq;
    return dest;
  }

  pollNextCommand(counters?: CommandRevalidationCounters): TurnCommandPayload | null {
    if (!fs.existsSync(this.controlDir)) {
      return null;
    }
    assertNoSymlinkPath(this.controlDir, true);
    const entries = fs.readdirSync(this.controlDir);
    const expectedSeq = this.lastAckedCmdSeq + 1;
    const unacked: number[] = [];

    for (const name of entries) {
      if (name.startsWith('.tmp')) {
        continue;
      }
      const m = /^cmd_([1-9][0-9]*)\.json$/.exec(name);
      if (!m) {
        throw new TurnIPCError('ERR_IPC_INVALID_PAYLOAD', `Unexpected file "${name}" in controlDir`);
      }
      const seq = Number(m[1]);
      if (seq > this.lastAckedCmdSeq) {
        unacked.push(seq);
      }
    }

    if (unacked.length === 0) {
      return null;
    }
    unacked.sort((a, b) => a - b);
    if (unacked[0] !== expectedSeq) {
      throw new TurnIPCError('ERR_IPC_SEQUENCE_VIOLATION', `Out-of-order cmd_${unacked[0]}.json before expected cmd_${expectedSeq}.json`);
    }

    const cmdPath = path.join(this.controlDir, `cmd_${expectedSeq}.json`);
    const text = readBoundedFileNoSymlink(cmdPath, MAX_IPC_CMD_BYTES);
    const parsed = JSON.parse(text) as unknown;
    const validated = validateTurnCommand(parsed, this.spec, expectedSeq, counters);
    this.lastAckedCmdSeq = expectedSeq;
    return validated;
  }
}
