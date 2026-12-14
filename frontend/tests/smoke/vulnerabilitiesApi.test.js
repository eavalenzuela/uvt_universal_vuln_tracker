import test from 'node:test';
import assert from 'node:assert/strict';

const storage = new Map();
globalThis.window = { __UVT_API_BASE__: 'http://api.local' };
globalThis.localStorage = {
  getItem: (k) => (storage.has(k) ? storage.get(k) : null),
  setItem: (k, v) => storage.set(k, String(v)),
  removeItem: (k) => storage.delete(k),
};

const { setSession } = await import('../../src/state/store.js');
const { listVulnerabilities } = await import('../../src/api/vulnerabilities.js');

function captureFetch(calls) {
  globalThis.fetch = async (url, options) => {
    calls.push({ url, options });
    return {
      ok: true,
      status: 200,
      headers: { get: () => 'application/json' },
      json: async () => ({ items: [], total: 4, page: 2, page_size: 2 }),
      text: async () => '',
    };
  };
}

test('catalog list helper sends a single multi-severity request', async () => {
  setSession({ token: 'smoke-token', user: { id: 1, role: 'Admin' } });
  const calls = [];
  captureFetch(calls);

  const payload = await listVulnerabilities({ severity: 'Critical,High', in_environment: 'true', page: 2, page_size: 2 });

  assert.equal(calls.length, 1);
  assert.equal(
    calls[0].url,
    'http://api.local/api/vulnerabilities?severity=Critical%2CHigh&in_environment=true&sort=updated_at&order=desc&page=2&page_size=2'
  );
  assert.equal(payload.total, 4);
});

test('catalog list helper never sends finding filters (the API refuses them)', async () => {
  setSession({ token: 'smoke-token', user: { id: 1, role: 'Admin' } });
  const calls = [];
  captureFetch(calls);

  await listVulnerabilities({ status: 'Open', assigned_to: 'me', sla_state: 'breached', risk_accepted: 'true', search: 'log4j' });

  const params = new URL(calls[0].url).searchParams;
  for (const key of ['status', 'assigned_to', 'sla_state', 'risk_accepted']) assert.equal(params.has(key), false, key);
  assert.equal(params.get('search'), 'log4j');
});
