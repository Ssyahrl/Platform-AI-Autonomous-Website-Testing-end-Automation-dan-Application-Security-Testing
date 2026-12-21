import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';

import { SecretRedactor } from '../src/redactor';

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
