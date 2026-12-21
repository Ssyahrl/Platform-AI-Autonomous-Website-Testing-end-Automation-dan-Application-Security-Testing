const CREDENTIAL_PATTERNS: Array<[RegExp, string]> = [
  // Multi-line PEM private keys (must run before generic line patterns).
  [
    /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
    '[REDACTED_PRIVATE_KEY]',
  ],
  [
    /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[^\r\n]*/g,
    '[REDACTED_PRIVATE_KEY]',
  ],
  // Sensitive HTTP headers (mixed-case safe). Scheme-based Authorization headers redact the token
  // without swallowing benign trailing log text; all other sensitive headers redact to end-of-line.
  [
    /\b(authorization|proxy-authorization|x-forwarded-authorization)(\s*:\s*)(bearer|basic|digest)(\s+)([^\s,;]+)/gi,
    '$1$2$3$4[REDACTED]',
  ],
  [
    /\b(cookie|set-cookie|set-cookie2|x-api-key|x-auth-token|x-auth-user|x-csrf-token|x-xsrf-token|x-session-token|x-amz-security-token|www-authenticate|sec-websocket-key)(\s*:\s*)([^\r\n]+)/gi,
    '$1$2[REDACTED]',
  ],
  [
    /\b(authorization|proxy-authorization|x-forwarded-authorization)(\s*:\s*)(?!(?:bearer|basic|digest)\s+\[REDACTED\])([^\r\n]+)/gi,
    '$1$2[REDACTED]',
  ],
  // Authorization scheme tokens.
  [
    /\b(bearer|basic|digest)(\s+|(?:\+|%20))[A-Za-z0-9._~+/=-]{6,}/gi,
    '$1$2[REDACTED]',
  ],
  // URL & Database connection string userinfo (postgres://, mysql://, mongodb://, redis://, http(s)://, etc.).
  [
    /([a-zA-Z][a-zA-Z0-9+.-]*:\/\/)([^\s/@"'<>:]+:[^\s/@"'<>]+@)/g,
    '$1[REDACTED]@',
  ],
  // Sensitive query parameters inside URLs.
  [
    /([?&](?:token|api_key|apikey|api-key|password|passwd|pwd|passphrase|sslpassword|secret|client_secret|access_token|refresh_token|id_token|auth_token|session_id|sessionid|csrf_token|xsrf_token|oauth_token|oauth_verifier|x-amz-signature|x_amz_signature|x-amz-security-token|x_amz_security_token|x-amz-credential|x_amz_credential|awsaccesskeyid|signature|sig|code|auth|key|secret_key|access_key)=)([^&#\s"'<>]+)/gi,
    '$1[REDACTED]',
  ],
  // Escaped JSON key-value secrets inside inline script strings.
  [
    /(\\"(?:password|passwd|pwd|passphrase|secret|client_secret|private_key|api_key|apikey|apiKey|token|access_token|accessToken|refresh_token|refreshToken|id_token|idToken|auth_token|authToken|session_id|sessionId|csrf_token|csrfToken|xsrf_token|xsrfToken|authorization|cookie|set-cookie)\\"\s*:\s*\\")(?:[^"\\]|\\[^"])*?(\\")/gi,
    '$1[REDACTED]$2',
  ],
  // Key-value / form-urlencoded secrets.
  [
    /\b(api_key|apikey|api-key|x-api-key|x_api_key|x-auth-token|x_auth_token|x-csrf-token|x_csrf_token|x-xsrf-token|x_xsrf_token|csrf_token|csrf-token|xsrf_token|xsrf-token|token|secret|password|passwd|pwd|passphrase|sslpassword|cookie|set-cookie|set-cookie2|private_key|private-key|client_secret|client-secret|access_token|access-token|refresh_token|refresh-token|id_token|id-token|session_id|session-id|sessionid|auth_token|auth-token|oauth_token|oauth-token|oauth_verifier|aws_secret_access_key|aws-secret-access-key|awsaccesskeyid|x_amz_security_token|x-amz-security-token|x_amz_signature|x-amz-signature|x_amz_credential|x-amz-credential|secret_key|access_key|authenticity_token|_csrf|__requestverificationtoken|signature|sig)(\s*[:=]\s*)(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s,;&'"<>\r\n]+)/gi,
    '$1$2[REDACTED]',
  ],
  // Known provider/cloud/JWT tokens.
  [
    /\b(ghp_[A-Za-z0-9]{10,}|gho_[A-Za-z0-9]{10,}|ghu_[A-Za-z0-9]{10,}|ghs_[A-Za-z0-9]{10,}|ghr_[A-Za-z0-9]{10,}|github_pat_[A-Za-z0-9_]{10,}|sk-ant-[A-Za-z0-9_-]{10,}|sk-[A-Za-z0-9_-]{12,}|nvapi-[A-Za-z0-9_-]{10,}|glpat-[A-Za-z0-9_-]{10,}|xox[baprs]-[A-Za-z0-9_-]{10,}|AIza[0-9A-Za-z_-]{16,}|(?:AKIA|ASIA)[0-9A-Z]{16}|eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]+)?)\b/g,
    '[REDACTED]',
  ],
];

function collectStrings(value: unknown, out: Set<string>, depth = 0): void {
  if (depth > 8 || value == null) {
    return;
  }
  if (typeof value === 'string') {
    const trimmed = value.trim();
    // Skip very short tokens (<= 3 chars) to avoid mangling ordinary prose.
    if (trimmed.length >= 4) {
      out.add(trimmed);
    }
    return;
  }
  if (Array.isArray(value)) {
    for (const item of value) {
      collectStrings(item, out, depth + 1);
    }
    return;
  }
  if (typeof value === 'object') {
    for (const v of Object.values(value as Record<string, unknown>)) {
      collectStrings(v, out, depth + 1);
    }
  }
}

function escapeRegExp(literal: string): string {
  return literal.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

export class SecretRedactor {
  private readonly literals: string[];

  constructor(secretInputs: unknown[] = []) {
    const collected = new Set<string>();
    for (const item of secretInputs) {
      collectStrings(item, collected);
    }
    // Longest literals first to prevent partial-prefix leaks.
    this.literals = Array.from(collected).sort((a, b) => b.length - a.length);
  }

  getSecrets(): readonly string[] {
    return this.literals;
  }

  redact(input: string, maxLength = 4096): string {
    if (!input) {
      return '';
    }
    let cleaned = input.replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, ' ').trim();

    for (const literal of this.literals) {
      if (cleaned.includes(literal)) {
        cleaned = cleaned.replace(new RegExp(escapeRegExp(literal), 'g'), '[REDACTED]');
      }
    }

    for (const [pattern, replacement] of CREDENTIAL_PATTERNS) {
      cleaned = cleaned.replace(pattern, replacement);
    }

    if (maxLength > 0 && cleaned.length > maxLength) {
      return cleaned.slice(0, maxLength);
    }
    return cleaned;
  }
}
