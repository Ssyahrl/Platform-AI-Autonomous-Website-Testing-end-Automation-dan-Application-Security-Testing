export type EndpointRisk =
  | 'SAFE_READ_ONLY'
  | 'SIDE_EFFECTING_GET'
  | 'DESTRUCTIVE'
  | 'UNKNOWN_RISK'
  | 'DENIED_POLICY';

export interface ElementRiskMetadata {
  verified_risk?: string;
  tag_name?: string;
  input_type?: string;
  role?: string;
  accessible_name?: string;
  text_content?: string;
  href?: string;
  form_action?: string;
  inside_form?: boolean;
}

const DESTRUCTIVE_PATH_RE = /(?:^|[/._-])(delete|remove|drop|destroy|purge|wipe|terminate|revoke|pay|purchase|checkout|charge|transfer|refund)(?:$|[/._-])/i;
const SIDE_EFFECT_PATH_RE = /(?:^|[/._-])(logout|signout|sign-out|reset|cancel|unsubscribe|approve|reject)(?:$|[/._-])/i;
const UNKNOWN_ACTION_PATH_RE = /(?:^|\/)(rpc|webhook|webhooks|hooks|trigger|execute|exec|update|create|mutate|submit|apply|archive|ban|grant|impersonate)(?:$|\/)/i;
const DESTRUCTIVE_LABEL_RE = /\b(delete|remove|drop|destroy|purge|wipe|terminate|revoke|pay|purchase|checkout|charge|transfer|refund|cancel\s+account|close\s+account|submit|confirm\s+order|place\s+order)\b/i;
const SYMBOLIC_VALUE_REF_RE = /^(vault|secret):\/\/[A-Za-z0-9._:/-]+$/;

const DESTRUCTIVE_QUERY_VALUES = new Set([
  'delete', 'remove', 'drop', 'destroy', 'purge', 'wipe',
  'terminate', 'revoke', 'pay', 'purchase', 'checkout', 'charge', 'transfer', 'refund',
]);
const SIDE_EFFECT_QUERY_VALUES = new Set([
  'logout', 'signout', 'sign-out', 'reset', 'cancel', 'unsubscribe', 'approve', 'reject',
]);
const MUTATING_QUERY_KEYS = new Set([
  'confirm', 'approve', 'delete', 'remove', 'reset', 'cancel', 'logout', 'signout',
]);
const SAFE_NAVIGATION_KEYS = new Set([
  'Tab', 'Shift+Tab', 'Escape', 'ArrowUp', 'ArrowDown',
  'ArrowLeft', 'ArrowRight', 'Home', 'End', 'PageUp', 'PageDown',
]);

export function isSafeNavigationKey(key: string): boolean {
  return SAFE_NAVIGATION_KEYS.has(key.trim());
}

export function validateSymbolicValueRef(ref: string | undefined): boolean {
  if (!ref) return false;
  const trimmed = ref.trim();
  if (!trimmed || trimmed.length > 256 || trimmed.includes('..')) return false;
  if (/[\s\x00-\x1f\x7f]/.test(trimmed)) return false;
  return SYMBOLIC_VALUE_REF_RE.test(trimmed);
}

function matchesExcludePath(pathname: string, patterns: string[]): boolean {
  const cleanPath = pathname || '/';
  for (const raw of patterns) {
    const pat = raw.trim();
    if (!pat) continue;
    if (pat === '/*') return true;
    if (pat.endsWith('/*')) {
      const prefix = pat.slice(0, -2);
      if (cleanPath === prefix || cleanPath.startsWith(`${prefix}/`)) return true;
      continue;
    }
    if (pat.includes('*')) {
      const esc = pat.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*');
      if (new RegExp(`^${esc}$`).test(cleanPath)) return true;
      continue;
    }
    if (cleanPath === pat) return true;
  }
  return false;
}

export function classifyURLRisk(rawUrl: string, excludePaths: string[] = []): EndpointRisk {
  const trimmed = (rawUrl || '').trim();
  if (!trimmed) return 'UNKNOWN_RISK';

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return 'UNKNOWN_RISK';
  }

  const scheme = parsed.protocol.toLowerCase();
  if (scheme !== 'http:' && scheme !== 'https:') {
    return 'DESTRUCTIVE';
  }
  if (!parsed.host) {
    return 'UNKNOWN_RISK';
  }

  const pathname = parsed.pathname || '/';
  if (excludePaths.length > 0 && matchesExcludePath(pathname, excludePaths)) {
    return 'DENIED_POLICY';
  }

  if (DESTRUCTIVE_PATH_RE.test(pathname)) {
    return 'DESTRUCTIVE';
  }

  let hasSideEffect = false;
  let hasUnknownActionParam = false;
  for (const [rawKey, rawVal] of parsed.searchParams.entries()) {
    const k = rawKey.trim().toLowerCase();
    const lv = rawVal.trim().toLowerCase();
    if (k === '_method' || k === 'method') {
      if (lv === 'delete' || lv === 'put' || lv === 'patch' || lv === 'post') {
        return 'DESTRUCTIVE';
      }
    }
    if (MUTATING_QUERY_KEYS.has(k) && lv !== '' && lv !== '0' && lv !== 'false') {
      if (k === 'delete' || k === 'remove') return 'DESTRUCTIVE';
      hasSideEffect = true;
    }
    if ((k === 'action' || k === 'op' || k === 'cmd') && lv !== '') {
      if (DESTRUCTIVE_QUERY_VALUES.has(lv)) return 'DESTRUCTIVE';
      if (SIDE_EFFECT_QUERY_VALUES.has(lv)) {
        hasSideEffect = true;
        continue;
      }
      hasUnknownActionParam = true;
    }
  }

  if (SIDE_EFFECT_PATH_RE.test(pathname) || hasSideEffect) {
    return 'SIDE_EFFECTING_GET';
  }
  if (UNKNOWN_ACTION_PATH_RE.test(pathname) || hasUnknownActionParam) {
    return 'UNKNOWN_RISK';
  }
  return 'SAFE_READ_ONLY';
}

export interface ActionMutationAssessment {
  isMutating: boolean;
  risk: EndpointRisk;
  errorCode?: 'ERR_IPC_INVALID_PAYLOAD' | 'ENVELOPE_EXPANSION_REQUIRES_APPROVAL';
  errorMessage?: string;
}

export function classifyTurnActionMutation(
  action: string,
  opts: {
    target?: string;
    targetUrl?: string;
    method?: string;
    value?: unknown;
    valueRef?: string;
    accountId?: string;
    authorizedAccountIds?: string[];
    excludePaths?: string[];
    elementRisk?: ElementRiskMetadata;
  },
): ActionMutationAssessment {
  const act = action.trim();
  const method = (opts.method || '').trim().toUpperCase();
  const excludePaths = opts.excludePaths ?? [];

  switch (act) {
    case 'stop':
    case 'capture_state':
    case 'assert':
    case 'expand_ui':
      return { isMutating: false, risk: 'SAFE_READ_ONLY' };

    case 'fill':
    case 'select':
      // ALWAYS mutating — method="GET" or is_mutating=false NEVER downgrades fill/select.
      return { isMutating: true, risk: 'UNKNOWN_RISK' };

    case 'press': {
      const key = typeof opts.value === 'string' ? opts.value : '';
      if (!isSafeNavigationKey(key)) {
        return { isMutating: true, risk: 'UNKNOWN_RISK' };
      }
      if (opts.elementRisk?.inside_form && key.toLowerCase() === 'enter') {
        return { isMutating: true, risk: 'UNKNOWN_RISK' };
      }
      return { isMutating: false, risk: 'SAFE_READ_ONLY' };
    }

    case 'goto': {
      const targetUrl = (opts.targetUrl || opts.target || '').trim();
      if (!targetUrl) {
        return {
          isMutating: true,
          risk: 'UNKNOWN_RISK',
          errorCode: 'ERR_IPC_INVALID_PAYLOAD',
          errorMessage: 'goto command requires target_url',
        };
      }
      const risk = classifyURLRisk(targetUrl, excludePaths);
      if (method && method !== 'GET' && method !== 'HEAD' && method !== 'OPTIONS') {
        return { isMutating: true, risk };
      }
      if (risk !== 'SAFE_READ_ONLY') {
        return { isMutating: true, risk };
      }
      return { isMutating: false, risk: 'SAFE_READ_ONLY' };
    }

    case 'click': {
      const el = opts.elementRisk;
      const targetUrl = (opts.targetUrl || el?.href || el?.form_action || '').trim();
      if (targetUrl) {
        const uRisk = classifyURLRisk(targetUrl, excludePaths);
        if (uRisk !== 'SAFE_READ_ONLY') {
          return { isMutating: true, risk: uRisk };
        }
      }
      const combinedLabel = `${el?.accessible_name ?? ''} ${el?.text_content ?? ''} ${opts.target ?? ''}`.trim();
      if (DESTRUCTIVE_LABEL_RE.test(combinedLabel)) {
        return { isMutating: true, risk: 'DESTRUCTIVE' };
      }
      const inputType = (el?.input_type ?? '').trim().toLowerCase();
      if (inputType === 'submit' || inputType === 'reset' || el?.inside_form) {
        return { isMutating: true, risk: 'UNKNOWN_RISK' };
      }
      const vRisk = (el?.verified_risk ?? '').trim().toLowerCase();
      if (vRisk === 'read_only' || vRisk === 'safe_ui_expand') {
        return { isMutating: false, risk: 'SAFE_READ_ONLY' };
      }
      if (vRisk === 'destructive') {
        return { isMutating: true, risk: 'DESTRUCTIVE' };
      }
      return { isMutating: true, risk: 'UNKNOWN_RISK' };
    }

    case 'authenticate': {
      const acct = (opts.accountId ?? '').trim();
      if (!acct) {
        return {
          isMutating: false,
          risk: 'UNKNOWN_RISK',
          errorCode: 'ERR_IPC_INVALID_PAYLOAD',
          errorMessage: 'authenticate command requires non-empty authorized account_id',
        };
      }
      if (!validateSymbolicValueRef(opts.valueRef)) {
        return {
          isMutating: false,
          risk: 'UNKNOWN_RISK',
          errorCode: 'ERR_IPC_INVALID_PAYLOAD',
          errorMessage: 'authenticate command requires symbolic value_ref (vault:// or secret://)',
        };
      }
      if (opts.value !== undefined && opts.value !== null) {
        return {
          isMutating: false,
          risk: 'UNKNOWN_RISK',
          errorCode: 'ERR_IPC_INVALID_PAYLOAD',
          errorMessage: 'authenticate command forbids plaintext value payload',
        };
      }
      if (opts.authorizedAccountIds) {
        const norm = acct.toLowerCase();
        if (!opts.authorizedAccountIds.some((id) => id.trim().toLowerCase() === norm)) {
          return {
            isMutating: false,
            risk: 'DENIED_POLICY',
            errorCode: 'ENVELOPE_EXPANSION_REQUIRES_APPROVAL',
            errorMessage: `account_id "${norm}" outside authorized_account_ids`,
          };
        }
      }
      return { isMutating: false, risk: 'SAFE_READ_ONLY' };
    }

    default:
      return {
        isMutating: true,
        risk: 'UNKNOWN_RISK',
        errorCode: 'ERR_IPC_INVALID_PAYLOAD',
        errorMessage: `Unsupported TurnCommand action "${action}"`,
      };
  }
}
