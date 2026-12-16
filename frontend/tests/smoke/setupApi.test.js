import test from 'node:test';
import assert from 'node:assert/strict';

globalThis.window = { __UVT_API_BASE__: 'http://api.local' };
globalThis.localStorage = { getItem: () => null, setItem: () => {}, removeItem: () => {} };

const { setupStatus, setupFirstAdmin } = await import('../../src/api/auth.js');
const { safeReturnPath } = await import('../../src/router/location.js');

function fakeFetch(captured, body) {
  return async (url, options) => {
    captured.push({ url, options });
    return {
      ok: true,
      status: 200,
      headers: { get: () => 'application/json' },
      json: async () => body,
      text: async () => JSON.stringify(body),
    };
  };
}

test('setupStatus asks GET /api/auth/setup', async () => {
  const calls = [];
  globalThis.fetch = fakeFetch(calls, { needed: true });
  assert.deepEqual(await setupStatus(), { needed: true });
  const last = calls.at(-1);
  assert.ok(last.url.endsWith('/api/auth/setup'));
  assert.equal(last.options.method, 'GET');
});

test('setupFirstAdmin posts the setup code as setup_code', async () => {
  const calls = [];
  globalThis.fetch = fakeFetch(calls, { token: 't', user: { username: 'owner', role: 'Admin' } });
  await setupFirstAdmin({ username: 'owner', email: 'o@example.com', password: 'pw', setupCode: 'ABCD-EFGH' });
  const last = calls.at(-1);
  assert.ok(last.url.endsWith('/api/auth/setup'));
  assert.equal(last.options.method, 'POST');
  assert.deepEqual(JSON.parse(last.options.body), {
    username: 'owner', email: 'o@example.com', password: 'pw', setup_code: 'ABCD-EFGH',
  });
});

test('the setup page is never a post-login destination', () => {
  assert.equal(safeReturnPath('/setup'), '/');
});
