import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

import { writeInventoryJSONLArtifact } from '../src/discovery-inventory';
import {
  MAX_REDACT_INPUT_BYTES,
  REDACTED_OVERSIZED_MARKER,
  SecretRedactor,
} from '../src/redactor';

interface RedactionVector {
  id: string;
  input: string;
  forbidden: string[];
}

interface RedactionContract {
  schema_version: string;
  vectors: RedactionVector[];
}

function loadSharedContract(): RedactionContract {
  const candidates = [
    path.resolve(process.cwd(), '..', '..', 'packages', 'contracts', 'redaction', 'sentriq-redaction-vectors.v1.json'),
    path.resolve(__dirname, '..', '..', '..', '..', 'packages', 'contracts', 'redaction', 'sentriq-redaction-vectors.v1.json'),
  ];
  for (const p of candidates) {
    if (fs.existsSync(p)) {
      return JSON.parse(fs.readFileSync(p, 'utf8')) as RedactionContract;
    }
  }
  throw new Error(`shared redaction contract not found in: ${candidates.join(', ')}`);
}

test('SecretRedactor satisfies all shared SENTRIQ cross-language redaction vectors', () => {
  const contract = loadSharedContract();
  assert.ok(contract.vectors.length > 0, 'expected non-empty shared redaction vectors');
  const redactor = new SecretRedactor();

  for (const vec of contract.vectors) {
    const out = redactor.redact(vec.input, 8192);
    for (const forbidden of vec.forbidden) {
      assert.equal(
        out.includes(forbidden),
        false,
        `vector ${vec.id} leaked "${forbidden}" in output: ${out}`,
      );
    }
    assert.ok(
      out.includes('REDACTED'),
      `vector ${vec.id} output missing REDACTED marker: ${out}`,
    );
  }
});

test('SecretRedactor handles 270 KB unbroken token and adversarial URL inputs in linear time', () => {
  const redactor = new SecretRedactor();

  const unbroken270k = 'x'.repeat(270 * 1024);
  const t0 = performance.now();
  const out = redactor.redact(unbroken270k, 4096);
  const elapsedMs = performance.now() - t0;
  assert.equal(out.length, 4096);
  assert.ok(elapsedMs < 200, `270 KB unbroken token redaction took too long: ${elapsedMs.toFixed(2)}ms`);

  const adversarialCases: Array<{ name: string; input: string; mustNotContain?: string[]; mustContain?: string }> = [
    {
      name: '270k-prefix-with-url-userinfo',
      input: 'x'.repeat(270 * 1024) + '://synth_u:synth_p@host',
      mustNotContain: ['synth_u', 'synth_p'],
    },
    {
      name: 'many-colons-no-at',
      input: 'https://' + 'a:b'.repeat(50_000),
    },
    {
      name: 'many-schemes-then-userinfo',
      input: 'a://'.repeat(20_000) + 'http://synth_user2:synth_pass2@evil.example',
      mustNotContain: ['synth_user2', 'synth_pass2'],
      mustContain: '[REDACTED]@evil.example',
    },
    {
      name: 'long-custom-scheme-userinfo',
      input: 'very-long-custom-application-scheme-name://synth_cu:synth_cp@host.example/db',
      mustNotContain: ['synth_cu', 'synth_cp'],
      mustContain: 'very-long-custom-application-scheme-name://[REDACTED]@host.example/db',
    },
    {
      name: 'nested-url-after-slash',
      input: 'https://safe.example/redirect/http://synth_nu:synth_np@internal.example',
      mustNotContain: ['synth_nu', 'synth_np'],
      mustContain: 'http://[REDACTED]@internal.example',
    },
    {
      name: 'password-containing-colon',
      input: 'postgres://synth_col_user:synth_pa:ss@db.example/app',
      mustNotContain: ['synth_col_user', 'synth_pa:ss'],
      mustContain: 'postgres://[REDACTED]@db.example/app',
    },
    {
      name: 'digits-before-scheme',
      input: '123http://synth_du:synth_dp@host.example',
      mustNotContain: ['synth_du', 'synth_dp'],
      mustContain: '123http://[REDACTED]@host.example',
    },
  ];

  for (const tc of adversarialCases) {
    const start = performance.now();
    const res = redactor.redact(tc.input, 0);
    const dt = performance.now() - start;
    assert.ok(dt < 250, `${tc.name} took too long: ${dt.toFixed(2)}ms`);
    for (const bad of tc.mustNotContain ?? []) {
      assert.equal(res.includes(bad), false, `${tc.name} leaked "${bad}"`);
    }
    if (tc.mustContain) {
      assert.ok(res.includes(tc.mustContain), `${tc.name} missing "${tc.mustContain}"`);
    }
  }

  // Benign URLs and incomplete userinfo remain unchanged.
  assert.equal(redactor.redact('https://example.com/path?ok=1', 0), 'https://example.com/path?ok=1');
  assert.equal(redactor.redact('http://:onlypass@host', 0), 'http://:onlypass@host');
  assert.equal(redactor.redact('http://onlyuser:@host', 0), 'http://onlyuser:@host');
  assert.equal(redactor.redact('://u:p@host', 0), '://u:p@host');
});

test('SecretRedactor redacts oversized secret-like inputs and fails closed above MAX_REDACT_INPUT_BYTES', () => {
  const redactor = new SecretRedactor();

  const bearer270k = 'Authorization: Bearer ' + 'A'.repeat(270 * 1024);
  const t0 = performance.now();
  const outBearer = redactor.redact(bearer270k, 4096);
  assert.ok(performance.now() - t0 < 200);
  assert.ok(outBearer.includes('[REDACTED]'));
  assert.equal(outBearer.includes('AAAAAAAA'), false);

  const sk270k = 'sk-' + 'B'.repeat(270 * 1024);
  const t1 = performance.now();
  const outSk = redactor.redact(sk270k, 4096);
  assert.ok(performance.now() - t1 < 200);
  assert.equal(outSk, '[REDACTED]');

  const tokenEq270k = 'token=' + 'C'.repeat(270 * 1024);
  const t2 = performance.now();
  const outTok = redactor.redact(tokenEq270k, 4096);
  assert.ok(performance.now() - t2 < 200);
  assert.equal(outTok, 'token=[REDACTED]');

  // Input exceeding MAX_REDACT_INPUT_BYTES must fail closed with no secret leakage.
  const hugeWithSecret = 'Authorization: Bearer synth_huge_secret_999 ' + 'z'.repeat(MAX_REDACT_INPUT_BYTES + 128);
  const t3 = performance.now();
  const outHuge = redactor.redact(hugeWithSecret, 4096);
  assert.ok(performance.now() - t3 < 100);
  assert.equal(outHuge, REDACTED_OVERSIZED_MARKER);
  assert.equal(outHuge.includes('synth_huge_secret_999'), false);
});

test('SecretRedactor handles boundary-spanning secret and preserves valid UTF-8 truncation', () => {
  const redactor = new SecretRedactor();

  // Secret starts right before maxLength=4096 and crosses past it; must redact BEFORE truncating.
  const prefix = 'ok '.repeat(1360); // 4080 chars
  const input = `${prefix}Authorization: Bearer synth_boundary_secret_77777777 tail`;
  const out = redactor.redact(input, 4096);
  assert.equal(out.includes('synth_boundary_secret'), false, 'partial secret across maxLength boundary leaked');
  assert.equal(out.includes('synth_'), false, 'secret prefix leaked across boundary');

  // Ensure surrogate pair (😀 = 2 UTF-16 code units) is never split at maxLength.
  const emojiInput = 'a'.repeat(10) + '😀' + 'b';
  const truncated = redactor.redact(emojiInput, 11);
  assert.equal(truncated, 'a'.repeat(10));
  assert.equal(Buffer.from(truncated, 'utf8').toString('utf8'), truncated);
});

test('writeInventoryJSONLArtifact handles normal inventory and 270 KB unbroken title quickly', () => {
  const outDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sentriq-redactor-inv-'));
  try {
    const redactor = new SecretRedactor(['synth_inv_literal_secret']);
    const t0 = performance.now();
    const manifest = writeInventoryJSONLArtifact({
      outDir,
      executionId: '00000000-0000-4000-8000-00000000b211',
      pages: [
        {
          canonical_url: 'http://127.0.0.1:9000/',
          raw_url_redacted: 'http://127.0.0.1:9000/',
          state_hash: 'd'.repeat(64),
          auth_context: 'anonymous',
          page_title: 'x'.repeat(270 * 1024),
          http_status: 200,
          inspection_status: 'COMPLETED',
          scope_status: 'IN_SCOPE',
          out_of_scope_reason_code: null,
          out_of_scope_reason: null,
          discovery_status: 'ACTIVE',
          is_partial: false,
          partial_reason_code: null,
          partial_reason_detail: null,
        },
        {
          canonical_url: 'http://127.0.0.1:9000/profile',
          raw_url_redacted: 'http://127.0.0.1:9000/profile',
          state_hash: 'e'.repeat(64),
          auth_context: 'anonymous',
          page_title: 'Profile Authorization: Bearer synth_inv_bearer_123 synth_inv_literal_secret',
          http_status: 200,
          inspection_status: 'COMPLETED',
          scope_status: 'IN_SCOPE',
          out_of_scope_reason_code: null,
          out_of_scope_reason: null,
          discovery_status: 'ACTIVE',
          is_partial: false,
          partial_reason_code: null,
          partial_reason_detail: null,
        },
      ],
      elements: [],
      redactor,
    });
    const elapsedMs = performance.now() - t0;
    assert.ok(elapsedMs < 500, `inventory JSONL write with 270 KB title took too long: ${elapsedMs.toFixed(2)}ms`);

    const raw = fs.readFileSync(path.join(outDir, manifest.relative_path));
    assert.equal(crypto.createHash('sha256').update(raw).digest('hex'), manifest.sha256_digest);
    const text = raw.toString('utf8');
    assert.equal(text.includes('synth_inv_bearer_123'), false);
    assert.equal(text.includes('synth_inv_literal_secret'), false);
    assert.equal(text.includes('\0'), false);
  } finally {
    fs.rmSync(outDir, { recursive: true, force: true });
  }
});
