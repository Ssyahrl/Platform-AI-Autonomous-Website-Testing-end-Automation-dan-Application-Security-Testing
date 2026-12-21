const NON_SECRET_METADATA_KEYS = new Set([
  'has_auth_config',
  'has_api_key',
  'allow_auto_register',
  'authorization_status',
  'authorization_note',
]);

const SENSITIVE_KEY_PATTERN =
  /(password|secret|token|api[_-]?key|auth[_-]?config|private[_-]?key|authorization|cookie|credential|encrypted|nonce|bearer|passphrase)/i;

/**
 * Defense-in-depth sanitizer ensuring secret-bearing keys are never rendered in the
 * Approval Center snapshot inspector, while preserving non-secret metadata flags/status fields.
 */
export function sanitizeSnapshotForDisplay(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map((item) => sanitizeSnapshotForDisplay(item));
  }
  if (value !== null && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [key, val] of Object.entries(value as Record<string, unknown>)) {
      if (!NON_SECRET_METADATA_KEYS.has(key) && SENSITIVE_KEY_PATTERN.test(key)) {
        out[key] = '[REDACTED]';
      } else {
        out[key] = sanitizeSnapshotForDisplay(val);
      }
    }
    return out;
  }
  return value;
}

export function formatApprovalTimestamp(iso: string | null | undefined): string {
  if (!iso) return '-';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
}

export function formatRemainingTTL(expiresAt: string | null | undefined, isExpired: boolean): string {
  if (!expiresAt) return '-';
  if (isExpired) return 'Expired';
  const expMs = new Date(expiresAt).getTime();
  if (Number.isNaN(expMs)) return expiresAt;
  const diffMs = expMs - Date.now();
  if (diffMs <= 0) return 'Expired';
  const totalMinutes = Math.floor(diffMs / 60000);
  const hours = Math.floor(totalMinutes / 60);
  const minutes = totalMinutes % 60;
  return `${hours}h ${minutes}m remaining`;
}
