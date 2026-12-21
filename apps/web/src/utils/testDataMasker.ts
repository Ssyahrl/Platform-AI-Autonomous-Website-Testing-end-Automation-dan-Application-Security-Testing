const SENSITIVE_KEY_RE =
  /(password|passwd|pwd|passphrase|secret|token|api[_-]?key|auth|cookie|session|jwt|bearer|private[_-]?key|credential)/i;

const KNOWN_SECRET_VALUE_RE =
  /\b(ghp_[A-Za-z0-9]{10,}|gho_[A-Za-z0-9]{10,}|github_pat_[A-Za-z0-9_]{10,}|sk-[A-Za-z0-9_-]{12,}|nvapi-[A-Za-z0-9_-]{10,}|AIza[0-9A-Za-z_-]{16,}|AKIA[0-9A-Z]{16}|eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]+)?)\b/g;

function maskValue(key: string, val: unknown): unknown {
  if (val === null || val === undefined) {
    return val;
  }
  if (SENSITIVE_KEY_RE.test(key)) {
    return '[REDACTED_SECRET]';
  }
  if (typeof val === 'string') {
    return val.replace(KNOWN_SECRET_VALUE_RE, '[REDACTED_SECRET]');
  }
  if (Array.isArray(val)) {
    return val.map((item) => maskValue(key, item));
  }
  if (typeof val === 'object') {
    return maskSensitiveTestData(val as Record<string, unknown>);
  }
  return val;
}

/**
 * Redacts credentials/secrets inside test_data maps before displaying in the QA Spreadsheet
 * or test case detail drawer, matching backend CSV/XLSX masking guarantees.
 */
export function maskSensitiveTestData(data: Record<string, unknown> | null | undefined): Record<string, unknown> {
  if (!data || typeof data !== 'object') {
    return {};
  }
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(data)) {
    out[k] = maskValue(k, v);
  }
  return out;
}

export function formatMaskedTestDataSummary(data: Record<string, unknown> | null | undefined, maxLen = 72): string {
  const masked = maskSensitiveTestData(data);
  const keys = Object.keys(masked);
  if (keys.length === 0) {
    return '-';
  }
  const raw = JSON.stringify(masked);
  if (raw.length <= maxLen) {
    return raw;
  }
  return `${raw.slice(0, maxLen)}…`;
}
