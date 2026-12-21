import { URL } from 'node:url';
import type { JobSpec, ProxyCredentials, ResolvedExecutionMode } from './types';

const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const SHA256_REGEX = /^[0-9a-f]{64}$/i;
const CONTAINER_SECRETS_PREFIX = '/work/secrets/';
const CONTAINER_OUT_PREFIX = '/work/out/';

export const SUPPORTED_CONTRACT_VERSIONS: readonly ('1.0' | '1.1' | '1.2')[] = ['1.0', '1.1', '1.2'];

const V10_ROOT_KEYS = new Set([
  'schema_version',
  'execution_id',
  'plan_hash',
  'worker_type',
  'attempt_number',
  'worker_id',
  'module',
  'heartbeat_interval_seconds',
  'runtime',
  'target',
  'scope',
  'timeout_seconds',
  'parameters',
  'scenarios',
]);

const V11_ROOT_KEYS = new Set([
  ...V10_ROOT_KEYS,
  'autonomous_envelope',
  'discovery_mode',
]);

const V12_ROOT_KEYS = new Set([
  'schema_version',
  'execution_id',
  'plan_hash',
  'worker_type',
  'attempt_number',
  'worker_id',
  'module',
  'heartbeat_interval_seconds',
  'runtime',
  'target',
  'scope',
  'autonomous_envelope',
  'discovery_mode',
  'discovery_context',
  'discovery_budget',
  'timeout_seconds',
  'parameters',
]);

const DISCOVERY_CONTEXT_KEYS = new Set([
  'project_id',
  'target_id',
  'exploration_id',
  'inventory_generation',
  'auth_context',
]);

const DISCOVERY_BUDGET_KEYS = new Set([
  'max_pages',
  'max_elements_per_page',
  'max_total_elements',
  'max_ui_expansions_per_page',
  'max_dom_snapshot_bytes',
  'max_ax_tree_bytes',
  'page_nav_timeout_seconds',
  'exploration_timeout_seconds',
]);

const READ_ONLY_HTTP_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);

const V10_RUNTIME_KEYS = new Set([
  'proxy_url',
  'proxy_token_file',
  'heartbeat_path',
  'result_path',
  'output_dir',
]);

const V11_RUNTIME_KEYS = new Set([
  ...V10_RUNTIME_KEYS,
  'control_dir',
  'ipc_dir',
]);

const ENVELOPE_KEYS = new Set([
  'mode',
  'allowed_hosts',
  'include_paths',
  'exclude_paths',
  'allowed_methods',
  'mutation_policy',
  'max_pages',
  'max_reasoning_steps',
  'max_replans',
  'repeat_state_limit',
  'authorized_account_ids',
]);

const VALID_ENVELOPE_MODES = new Set(['autonomous_discovery', 'autonomous_testing', 'autonomous_hybrid']);
const VALID_MUTATION_POLICIES = new Set(['read_only', 'form_test_bounded']);
const VALID_HTTP_METHODS = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS']);

export class SpecValidationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'SpecValidationError';
  }
}

export class UnsupportedExecutionModeError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'UnsupportedExecutionModeError';
  }
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function rejectUnknownKeys(obj: Record<string, unknown>, allowed: ReadonlySet<string>, label: string): void {
  for (const k of Object.keys(obj)) {
    if (!allowed.has(k)) {
      throw new SpecValidationError(`Unexpected property "${k}" in ${label} (additionalProperties=false)`);
    }
  }
}

function validateAutonomousEnvelope(raw: unknown, scopeObj: Record<string, unknown>): void {
  if (!isPlainObject(raw)) {
    throw new SpecValidationError('JobSpec.autonomous_envelope must be an object');
  }
  rejectUnknownKeys(raw, ENVELOPE_KEYS, 'JobSpec.autonomous_envelope');
  for (const reqKey of ENVELOPE_KEYS) {
    if (!(reqKey in raw)) {
      throw new SpecValidationError(`JobSpec.autonomous_envelope missing required field "${reqKey}"`);
    }
  }
  if (typeof raw.mode !== 'string' || !VALID_ENVELOPE_MODES.has(raw.mode)) {
    throw new SpecValidationError(`Unsupported autonomous_envelope.mode: ${String(raw.mode)}`);
  }
  if (typeof raw.mutation_policy !== 'string' || !VALID_MUTATION_POLICIES.has(raw.mutation_policy)) {
    throw new SpecValidationError(`Unsupported autonomous_envelope.mutation_policy: ${String(raw.mutation_policy)}`);
  }
  if (!Array.isArray(raw.allowed_hosts) || raw.allowed_hosts.length === 0) {
    throw new SpecValidationError('autonomous_envelope.allowed_hosts must be a non-empty array');
  }
  if (!Array.isArray(raw.include_paths) || raw.include_paths.length === 0) {
    throw new SpecValidationError('autonomous_envelope.include_paths must be a non-empty array');
  }
  if (!Array.isArray(raw.exclude_paths)) {
    throw new SpecValidationError('autonomous_envelope.exclude_paths must be an array');
  }
  if (!Array.isArray(raw.allowed_methods) || raw.allowed_methods.length === 0) {
    throw new SpecValidationError('autonomous_envelope.allowed_methods must be a non-empty array');
  }
  for (const m of raw.allowed_methods) {
    const up = typeof m === 'string' ? m.trim().toUpperCase() : '';
    if (!VALID_HTTP_METHODS.has(up)) {
      throw new SpecValidationError(`Invalid HTTP method in autonomous_envelope.allowed_methods: ${String(m)}`);
    }
    if (raw.mutation_policy === 'read_only' && up !== 'GET' && up !== 'HEAD' && up !== 'OPTIONS') {
      throw new SpecValidationError(`autonomous_envelope.mutation_policy="read_only" forbids method "${up}"`);
    }
  }
  if (!Number.isInteger(raw.max_pages) || (raw.max_pages as number) < 1) {
    throw new SpecValidationError('autonomous_envelope.max_pages must be integer >= 1');
  }
  if (!Number.isInteger(raw.max_reasoning_steps) || (raw.max_reasoning_steps as number) < 1) {
    throw new SpecValidationError('autonomous_envelope.max_reasoning_steps must be integer >= 1');
  }
  if (!Number.isInteger(raw.max_replans) || (raw.max_replans as number) < 0) {
    throw new SpecValidationError('autonomous_envelope.max_replans must be integer >= 0');
  }
  if (!Number.isInteger(raw.repeat_state_limit) || (raw.repeat_state_limit as number) < 1) {
    throw new SpecValidationError('autonomous_envelope.repeat_state_limit must be integer >= 1');
  }
  if (!Array.isArray(raw.authorized_account_ids)) {
    throw new SpecValidationError('autonomous_envelope.authorized_account_ids must be an array');
  }
  for (const acct of raw.authorized_account_ids) {
    if (typeof acct !== 'string' || !UUID_REGEX.test(acct)) {
      throw new SpecValidationError(`Invalid UUID in autonomous_envelope.authorized_account_ids: ${String(acct)}`);
    }
  }

  // Defense-in-depth subset validation against JobSpec.scope.
  const scopeHosts = new Set(
    (Array.isArray(scopeObj.allowed_hosts) ? scopeObj.allowed_hosts : []).map((h) => String(h).trim().toLowerCase()),
  );
  for (const h of raw.allowed_hosts) {
    const normH = String(h).trim().toLowerCase();
    if (!scopeHosts.has(normH)) {
      throw new SpecValidationError(`autonomous_envelope host "${normH}" exceeds JobSpec.scope.allowed_hosts`);
    }
  }
  const scopeMethods = new Set(
    (Array.isArray(scopeObj.allowed_methods) ? scopeObj.allowed_methods : []).map((m) => String(m).trim().toUpperCase()),
  );
  for (const m of raw.allowed_methods) {
    const up = String(m).trim().toUpperCase();
    if (scopeMethods.size > 0 && !scopeMethods.has(up)) {
      throw new SpecValidationError(`autonomous_envelope method "${up}" exceeds JobSpec.scope.allowed_methods`);
    }
  }
}

function validateDiscoveryContext(raw: unknown): void {
  if (!isPlainObject(raw)) {
    throw new SpecValidationError('JobSpec(1.2).discovery_context is required and must be an object');
  }
  rejectUnknownKeys(raw, DISCOVERY_CONTEXT_KEYS, 'JobSpec(1.2).discovery_context');
  for (const k of ['project_id', 'target_id', 'exploration_id'] as const) {
    if (typeof raw[k] !== 'string' || !UUID_REGEX.test(raw[k] as string)) {
      throw new SpecValidationError(`JobSpec(1.2).discovery_context.${k} must be a valid UUID`);
    }
  }
  if (!Number.isInteger(raw.inventory_generation) || (raw.inventory_generation as number) < 1) {
    throw new SpecValidationError('JobSpec(1.2).discovery_context.inventory_generation must be integer >= 1');
  }
  if (typeof raw.auth_context !== 'string' || !raw.auth_context.trim() || raw.auth_context.length > 64) {
    throw new SpecValidationError('JobSpec(1.2).discovery_context.auth_context must be non-empty string (<= 64 chars)');
  }
}

function validateDiscoveryBudget(raw: unknown): void {
  if (!isPlainObject(raw)) {
    throw new SpecValidationError('JobSpec(1.2).discovery_budget must be an object');
  }
  rejectUnknownKeys(raw, DISCOVERY_BUDGET_KEYS, 'JobSpec(1.2).discovery_budget');
  const bounds: Record<string, [number, number]> = {
    max_pages: [1, 200],
    max_elements_per_page: [1, 1000],
    max_total_elements: [1, 5000],
    max_ui_expansions_per_page: [0, 50],
    max_dom_snapshot_bytes: [1024, 5242880],
    max_ax_tree_bytes: [1024, 2097152],
    page_nav_timeout_seconds: [1, 30],
    exploration_timeout_seconds: [1, 1800],
  };
  for (const [key, [min, max]] of Object.entries(bounds)) {
    if (raw[key] === undefined) continue;
    const v = raw[key];
    if (!Number.isInteger(v) || (v as number) < min || (v as number) > max) {
      throw new SpecValidationError(`JobSpec(1.2).discovery_budget.${key} must be integer between ${min} and ${max}`);
    }
  }
}

export function validateJobSpec(raw: unknown): { spec: JobSpec; mode: ResolvedExecutionMode } {
  if (!isPlainObject(raw)) {
    throw new SpecValidationError('JobSpec root must be a JSON object');
  }

  let version: '1.0' | '1.1' | '1.2';
  switch (raw.schema_version) {
    case '1.0':
      version = '1.0';
      rejectUnknownKeys(raw, V10_ROOT_KEYS, 'JobSpec(1.0)');
      break;
    case '1.1':
      version = '1.1';
      rejectUnknownKeys(raw, V11_ROOT_KEYS, 'JobSpec(1.1)');
      break;
    case '1.2':
      version = '1.2';
      rejectUnknownKeys(raw, V12_ROOT_KEYS, 'JobSpec(1.2)');
      break;
    default:
      throw new SpecValidationError(
        `Unsupported job-spec schema_version: ${String(raw.schema_version)} (supported: ${SUPPORTED_CONTRACT_VERSIONS.join(', ')})`,
      );
  }

  if (typeof raw.execution_id !== 'string' || !UUID_REGEX.test(raw.execution_id)) {
    throw new SpecValidationError('JobSpec.execution_id must be a valid UUID');
  }
  if (typeof raw.plan_hash !== 'string' || !SHA256_REGEX.test(raw.plan_hash)) {
    throw new SpecValidationError('JobSpec.plan_hash must be a 64-char hex SHA-256');
  }
  if (raw.worker_type !== 'playwright') {
    throw new UnsupportedExecutionModeError(`Unsupported worker_type "${String(raw.worker_type)}" for automation-playwright worker`);
  }

  const timeoutSeconds = Number(raw.timeout_seconds);
  if (!Number.isInteger(timeoutSeconds) || timeoutSeconds < 30 || timeoutSeconds > 3600) {
    throw new SpecValidationError(`JobSpec.timeout_seconds (${String(raw.timeout_seconds)}) must be an integer between 30 and 3600`);
  }

  if (!isPlainObject(raw.target) || typeof raw.target.url !== 'string' || !raw.target.url.trim()) {
    throw new SpecValidationError('JobSpec.target.url is required');
  }
  let targetUrl: URL;
  try {
    targetUrl = new URL(raw.target.url);
  } catch {
    throw new SpecValidationError(`Invalid JobSpec.target.url: ${raw.target.url}`);
  }
  if (targetUrl.protocol !== 'http:' && targetUrl.protocol !== 'https:') {
    throw new SpecValidationError(`Unsupported target URL protocol: ${targetUrl.protocol}`);
  }
  if (targetUrl.username || targetUrl.password) {
    throw new SpecValidationError('JobSpec.target.url must not embed plaintext credentials');
  }

  if (raw.target.auth_secret_file !== undefined && raw.target.auth_secret_file !== '') {
    if (
      typeof raw.target.auth_secret_file !== 'string' ||
      !raw.target.auth_secret_file.startsWith(CONTAINER_SECRETS_PREFIX) ||
      raw.target.auth_secret_file.includes('..')
    ) {
      throw new SpecValidationError('JobSpec.target.auth_secret_file must reside inside /work/secrets/');
    }
  }

  if (!isPlainObject(raw.scope) || !Array.isArray(raw.scope.allowed_hosts) || raw.scope.allowed_hosts.length === 0) {
    throw new SpecValidationError('JobSpec.scope.allowed_hosts must be a non-empty array');
  }

  if (raw.runtime !== undefined) {
    if (!isPlainObject(raw.runtime)) {
      throw new SpecValidationError('JobSpec.runtime must be an object');
    }
    rejectUnknownKeys(raw.runtime, version === '1.0' ? V10_RUNTIME_KEYS : V11_RUNTIME_KEYS, `JobSpec.runtime(${version})`);

    if (raw.runtime.proxy_token_file !== undefined && raw.runtime.proxy_token_file !== '') {
      if (
        typeof raw.runtime.proxy_token_file !== 'string' ||
        !raw.runtime.proxy_token_file.startsWith(CONTAINER_SECRETS_PREFIX) ||
        raw.runtime.proxy_token_file.includes('..')
      ) {
        throw new SpecValidationError('JobSpec.runtime.proxy_token_file must reside inside /work/secrets/');
      }
    }
    for (const outKey of ['heartbeat_path', 'result_path'] as const) {
      const p = raw.runtime[outKey];
      if (p !== undefined && p !== '') {
        if (typeof p !== 'string' || !p.startsWith(CONTAINER_OUT_PREFIX) || p.includes('..')) {
          throw new SpecValidationError(`JobSpec.runtime.${outKey} must reside inside /work/out/`);
        }
      }
    }
    if (version === '1.1' || version === '1.2') {
      if (raw.runtime.control_dir !== undefined && raw.runtime.control_dir !== '/work/control') {
        throw new SpecValidationError('JobSpec.runtime.control_dir must equal /work/control');
      }
      if (raw.runtime.ipc_dir !== undefined && raw.runtime.ipc_dir !== '/work/out/ipc') {
        throw new SpecValidationError('JobSpec.runtime.ipc_dir must equal /work/out/ipc');
      }
    }
  }

  if (!isPlainObject(raw.parameters)) {
    throw new SpecValidationError('JobSpec.parameters must be an object');
  }

  if (version === '1.1') {
    if (raw.discovery_mode !== undefined && raw.discovery_mode !== 'passive_bfs' && raw.discovery_mode !== 'comprehensive_dom_ax') {
      throw new SpecValidationError(`Unsupported JobSpec.discovery_mode: ${String(raw.discovery_mode)}`);
    }
    if (raw.autonomous_envelope !== undefined) {
      validateAutonomousEnvelope(raw.autonomous_envelope, raw.scope);
    }
  }

  if (version === '1.2') {
    if (raw.discovery_mode !== 'comprehensive_dom_ax') {
      throw new SpecValidationError(`JobSpec(1.2).discovery_mode must be "comprehensive_dom_ax", got ${String(raw.discovery_mode)}`);
    }
    if (raw.module !== 'exploration' || raw.parameters.scan_mode !== 'exploration') {
      throw new UnsupportedExecutionModeError('JobSpec(1.2) supports only module="exploration" with scan_mode="exploration"');
    }
    if (raw.scope.allow_active_scan === true) {
      throw new SpecValidationError('JobSpec(1.2) forbids allow_active_scan=true');
    }
    if (!Array.isArray(raw.scope.allowed_methods) || raw.scope.allowed_methods.length === 0) {
      throw new SpecValidationError('JobSpec(1.2).scope.allowed_methods must be non-empty');
    }
    for (const m of raw.scope.allowed_methods) {
      const up = typeof m === 'string' ? m.trim().toUpperCase() : '';
      if (!READ_ONLY_HTTP_METHODS.has(up)) {
        throw new SpecValidationError(`JobSpec(1.2) forbids non-read-only HTTP method "${String(m)}"`);
      }
    }
    validateDiscoveryContext(raw.discovery_context);
    if (raw.discovery_budget !== undefined) {
      validateDiscoveryBudget(raw.discovery_budget);
    }
    if (raw.autonomous_envelope !== undefined) {
      validateAutonomousEnvelope(raw.autonomous_envelope, raw.scope);
      const envObj = raw.autonomous_envelope as Record<string, unknown>;
      if (envObj.mutation_policy !== 'read_only') {
        throw new SpecValidationError('JobSpec(1.2).autonomous_envelope.mutation_policy must be "read_only"');
      }
    }
  }

  if (Array.isArray(raw.scenarios)) {
    for (let i = 0; i < raw.scenarios.length; i++) {
      const sc = raw.scenarios[i];
      if (isPlainObject(sc) && sc.classification !== undefined) {
        const cls = String(sc.classification);
        const allowed = version === '1.0' ? ['Positive', 'Negative', 'Boundary'] : ['Positive', 'Negative', 'Boundary', 'Edge Case'];
        if (!allowed.includes(cls)) {
          throw new SpecValidationError(`JobSpec(${version}).scenarios[${i}].classification "${cls}" is invalid`);
        }
      }
    }
  }

  const mode = resolveExecutionMode(raw.module, raw.parameters.scan_mode);
  const hasAutonomousEnvelope = version === '1.1' && raw.autonomous_envelope !== undefined;
  if (mode.module === 'automation' && mode.scanMode === 'functional' && !hasAutonomousEnvelope) {
    if (!Array.isArray(raw.scenarios) || raw.scenarios.length === 0) {
      throw new SpecValidationError('JobSpec.scenarios must contain at least 1 frozen scenario for static automation/functional');
    }
  }
  if (mode.module === 'automation' && mode.scanMode === 'auto_registration') {
    if (raw.parameters.allow_auto_register !== true) {
      throw new UnsupportedExecutionModeError('JobSpec.parameters.allow_auto_register must equal true for auto_registration');
    }
    const cp = raw.parameters.consent_policy;
    if (cp !== 'reject_all' && cp !== 'explicit_required_only') {
      throw new SpecValidationError('JobSpec.parameters.consent_policy must be reject_all or explicit_required_only');
    }
    if (typeof raw.target.auth_secret_file !== 'string' || !raw.target.auth_secret_file.startsWith(CONTAINER_SECRETS_PREFIX)) {
      throw new SpecValidationError('JobSpec.target.auth_secret_file is required for auto_registration');
    }
  }

  const normalized: JobSpec = {
    ...(raw as unknown as JobSpec),
    schema_version: version,
    execution_id: raw.execution_id.toLowerCase(),
    plan_hash: raw.plan_hash.toLowerCase(),
    attempt_number: typeof raw.attempt_number === 'number' && raw.attempt_number >= 1 ? raw.attempt_number : 1,
    worker_id: typeof raw.worker_id === 'string' && raw.worker_id.trim() ? raw.worker_id.trim() : 'pw-worker',
    heartbeat_interval_seconds:
      typeof raw.heartbeat_interval_seconds === 'number' && raw.heartbeat_interval_seconds >= 1
        ? raw.heartbeat_interval_seconds
        : 10,
  };

  return { spec: normalized, mode };
}

export function resolveExecutionMode(moduleRaw: unknown, scanModeRaw: unknown): ResolvedExecutionMode {
  if (typeof moduleRaw !== 'string' || !moduleRaw.trim()) {
    throw new UnsupportedExecutionModeError('JobSpec.module is required');
  }
  if (typeof scanModeRaw !== 'string' || !scanModeRaw.trim()) {
    throw new UnsupportedExecutionModeError(`JobSpec.parameters.scan_mode is required for module "${moduleRaw}"`);
  }

  const mod = moduleRaw.trim();
  const scanMode = scanModeRaw.trim();

  if (mod === 'exploration') {
    if (scanMode !== 'exploration') {
      throw new UnsupportedExecutionModeError(`Unsupported scan_mode "${scanMode}" for module "exploration"`);
    }
    return { module: 'exploration', scanMode: 'exploration' };
  }

  if (mod === 'automation') {
    if (scanMode === 'functional') {
      return { module: 'automation', scanMode: 'functional' };
    }
    if (scanMode === 'auto_registration') {
      return { module: 'automation', scanMode: 'auto_registration' };
    }
    throw new UnsupportedExecutionModeError(`Unsupported scan_mode "${scanMode}" for module "automation"`);
  }

  throw new UnsupportedExecutionModeError(`Unsupported module "${mod}" for automation-playwright worker`);
}

export function validateRestrictedNoProxy(noProxyRaw: string | undefined): string {
  if (!noProxyRaw || !noProxyRaw.trim()) {
    return 'localhost,127.0.0.1';
  }
  const parts = noProxyRaw
    .split(',')
    .map((p) => p.trim().toLowerCase())
    .filter(Boolean);
  for (const host of parts) {
    if (host !== 'localhost' && host !== '127.0.0.1') {
      throw new SpecValidationError(`Forbidden NO_PROXY entry "${host}": only localhost and 127.0.0.1 are permitted`);
    }
  }
  return parts.join(',') || 'localhost,127.0.0.1';
}

export function buildProxyCredentials(
  spec: JobSpec,
  env: NodeJS.ProcessEnv,
  rawTokenLine: string,
): ProxyCredentials {
  const proxyRaw = (spec.runtime?.proxy_url || env.HTTPS_PROXY || env.HTTP_PROXY || '').trim();
  if (!proxyRaw) {
    throw new SpecValidationError('Egress proxy URL is required (runtime.proxy_url / HTTP_PROXY)');
  }
  let parsedProxy: URL;
  try {
    parsedProxy = new URL(proxyRaw);
  } catch {
    throw new SpecValidationError(`Invalid egress proxy URL: ${proxyRaw}`);
  }
  if (parsedProxy.protocol !== 'http:') {
    throw new SpecValidationError(`Egress proxy protocol must be http:, got ${parsedProxy.protocol}`);
  }
  if (parsedProxy.username || parsedProxy.password) {
    throw new SpecValidationError('Proxy URL must not embed credentials; proxy.token must be used');
  }

  const trimmedToken = rawTokenLine.trim();
  const colonIdx = trimmedToken.indexOf(':');
  if (colonIdx <= 0 || colonIdx >= trimmedToken.length - 1) {
    throw new SpecValidationError('Invalid proxy.token format; expected <execution_id>:<token>');
  }
  const tokenExecID = trimmedToken.slice(0, colonIdx).toLowerCase();
  const rawSecret = trimmedToken.slice(colonIdx + 1);
  if (tokenExecID !== spec.execution_id) {
    throw new SpecValidationError('proxy.token execution_id does not match JobSpec.execution_id');
  }
  if (rawSecret.length < 16) {
    throw new SpecValidationError('proxy.token secret payload is too short');
  }

  const bypass = validateRestrictedNoProxy(env.NO_PROXY ?? env.no_proxy);

  return {
    server: `${parsedProxy.protocol}//${parsedProxy.host}`,
    username: tokenExecID,
    password: rawSecret,
    bypass,
  };
}
