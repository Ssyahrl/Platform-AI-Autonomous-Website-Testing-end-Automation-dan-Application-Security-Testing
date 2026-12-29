import assert from 'node:assert/strict';
import test from 'node:test';
import { scrubHarObject } from '../src/functional-executor';
import { SecretRedactor } from '../src/redactor';

test('scrubHarObject redacts Authorization, Cookie, Set-Cookie, sensitive query params, and strips postData', () => {
  const redactor = new SecretRedactor(['super-secret-pw']);
  const raw = {
    log: {
      entries: [
        {
          request: {
            url: 'http://dummy-shop.lab:3000/api/login?token=leak123&ok=1',
            headers: [
              { name: 'Authorization', value: 'Bearer eyJhbGciOiJIUzI1NiJ9.secret' },
              { name: 'Cookie', value: 'sid=abc999' },
              { name: 'Accept', value: 'application/json' },
            ],
            cookies: [{ name: 'sid', value: 'abc999' }],
            queryString: [
              { name: 'token', value: 'leak123' },
              { name: 'page', value: '1' },
            ],
            postData: { mimeType: 'application/json', text: '{"password":"super-secret-pw"}' },
          },
          response: {
            redirectURL: 'http://dummy-shop.lab:3000/done?token=redirect_leak_777',
            headers: [
              { name: 'Set-Cookie', value: 'sid=newsecret; HttpOnly' },
              { name: 'Location', value: '/done?token=loc_leak_888' },
            ],
            cookies: [{ name: 'sid', value: 'newsecret' }],
            content: { size: 120, mimeType: 'application/json', text: '{"access_token":"body_leak_999"}' },
          },
        },
      ],
    },
  };

  const out = scrubHarObject(raw, redactor) as typeof raw;
  const req = out.log.entries[0].request;
  const resp = out.log.entries[0].response;
  const serialized = JSON.stringify(out);

  assert.equal(serialized.includes('eyJhbGciOiJIUzI1NiJ9'), false);
  assert.equal(serialized.includes('abc999'), false);
  assert.equal(serialized.includes('newsecret'), false);
  assert.equal(serialized.includes('leak123'), false);
  assert.equal(serialized.includes('super-secret-pw'), false);
  assert.equal(serialized.includes('redirect_leak_777'), false);
  assert.equal(serialized.includes('loc_leak_888'), false);
  assert.equal(serialized.includes('body_leak_999'), false);
  assert.equal(req.headers.find((h) => h.name === 'Authorization')?.value, '[REDACTED]');
  assert.equal(req.headers.find((h) => h.name === 'Cookie')?.value, '[REDACTED]');
  assert.equal(req.headers.find((h) => h.name === 'Accept')?.value, 'application/json');
  assert.equal(req.cookies[0].value, '[REDACTED]');
  assert.equal(resp.headers.find((h) => h.name === 'Set-Cookie')?.value, '[REDACTED]');
  assert.equal('postData' in req, false);
  assert.equal('text' in resp.content, false);
  assert.equal(req.queryString.find((q) => q.name === 'token')?.value, '[REDACTED]');
  assert.equal(req.queryString.find((q) => q.name === 'page')?.value, '1');
});
