import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { readAndValidateStagedOTP } from '../src/registration-executor';

test('readAndValidateStagedOTP (real exported helper) enforces valid, invalid, expired, missing, permissions, symlink, and origin checks', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sentriq-otp-test-'));
  const origin = 'http://dummy-shop.lab:3000';
  try {
    // 1. Missing file
    assert.deepEqual(readAndValidateStagedOTP(path.join(dir, 'nope.json'), origin), {
      accepted: false,
      reason: 'missing_file',
    });

    // 2. Valid 0400 OTP code
    const validCode = path.join(dir, 'valid.json');
    fs.writeFileSync(
      validCode,
      JSON.stringify({ code: '482913', expires_at_utc: new Date(Date.now() + 60_000).toISOString() }),
      { mode: 0o400 },
    );
    const okRes = readAndValidateStagedOTP(validCode, origin);
    assert.equal(okRes.accepted, true);
    assert.equal(okRes.kind, 'code');
    assert.equal(okRes.code, '482913');

    // 3. Invalid OTP format
    const badCode = path.join(dir, 'bad.json');
    fs.writeFileSync(badCode, JSON.stringify({ code: 'DROP TABLE' }), { mode: 0o400 });
    assert.equal(readAndValidateStagedOTP(badCode, origin).reason, 'invalid_code_format');

    // 4. Expired OTP
    const expCode = path.join(dir, 'exp.json');
    fs.writeFileSync(
      expCode,
      JSON.stringify({ code: '123456', expires_at_utc: new Date(Date.now() - 60_000).toISOString() }),
      { mode: 0o400 },
    );
    assert.equal(readAndValidateStagedOTP(expCode, origin).reason, 'expired');

    // 5. Insecure permissions (0644)
    const widePerms = path.join(dir, 'wide.json');
    fs.writeFileSync(widePerms, JSON.stringify({ code: '123456' }), { mode: 0o644 });
    assert.equal(readAndValidateStagedOTP(widePerms, origin).reason, 'insecure_permissions');

    // 6. Symlink rejected
    const linkPath = path.join(dir, 'sym.json');
    fs.symlinkSync(validCode, linkPath);
    assert.equal(readAndValidateStagedOTP(linkPath, origin).reason, 'not_regular_file');

    // 7. Invalid JSON rejected
    const badJson = path.join(dir, 'bad-json.json');
    fs.writeFileSync(badJson, '{not-json', { mode: 0o400 });
    assert.equal(readAndValidateStagedOTP(badJson, origin).reason, 'invalid_json');

    // 8. Oversized file (>4 KiB) rejected
    const huge = path.join(dir, 'huge.json');
    fs.writeFileSync(huge, JSON.stringify({ code: '123456', pad: 'x'.repeat(5000) }), { mode: 0o400 });
    assert.equal(readAndValidateStagedOTP(huge, origin).reason, 'invalid_size');

    // 9. Same-origin verification link accepted, cross-origin rejected
    const sameLink = path.join(dir, 'same.json');
    fs.writeFileSync(sameLink, JSON.stringify({ verification_link: `${origin}/verify?token=ok` }), { mode: 0o400 });
    const linkRes = readAndValidateStagedOTP(sameLink, origin);
    assert.equal(linkRes.accepted, true);
    assert.equal(linkRes.kind, 'link');
    assert.equal(linkRes.verificationLink, `${origin}/verify?token=ok`);

    const evilLink = path.join(dir, 'evil.json');
    fs.writeFileSync(evilLink, JSON.stringify({ verification_link: 'https://evil.example/steal' }), { mode: 0o400 });
    assert.equal(readAndValidateStagedOTP(evilLink, origin).reason, 'cross_origin_link_rejected');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
