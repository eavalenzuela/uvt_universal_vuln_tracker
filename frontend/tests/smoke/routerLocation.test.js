import test from 'node:test';
import assert from 'node:assert/strict';

const store = new Map();
globalThis.sessionStorage = {
  getItem: (k) => (store.has(k) ? store.get(k) : null),
  setItem: (k, v) => store.set(k, String(v)),
  removeItem: (k) => store.delete(k),
};

const { pathOnly, queryOf, safeReturnPath, rememberReturnPath, takeReturnPath } =
  await import('../../src/router/location.js');
const { filtersFromQuery } =
  await import('../../src/features/vulnerabilities/selectors/filterNormalization.js');

test('routes match on the path, not the query string', () => {
  assert.equal(pathOnly('/products/component-diff?from=1&to=2'), '/products/component-diff');
  assert.equal(pathOnly('/vulnerabilities?component_name=x'), '/vulnerabilities');
  assert.equal(queryOf('/x?a=1&b=two').get('b'), 'two');
  assert.equal(queryOf('/x').toString(), '');
});

test('post-login return path stays inside the app', () => {
  assert.equal(safeReturnPath('/vulnerabilities/12'), '/vulnerabilities/12');
  assert.equal(safeReturnPath('/vulnerabilities?severity=High'), '/vulnerabilities?severity=High');
  for (const bad of ['//evil.example', 'https://evil.example', '/\\evil', 'javascript:alert(1)', '', null, '/login', '/login?next=/x', '/reset-password/abc']) {
    assert.equal(safeReturnPath(bad), '/', String(bad));
  }
});

test('return path survives a round trip and is consumed once', () => {
  rememberReturnPath('/products/3');
  assert.equal(takeReturnPath(null), '/products/3');
  assert.equal(takeReturnPath(null), '/');
  rememberReturnPath('/products/3');
  assert.equal(takeReturnPath('/vulnerabilities'), '/vulnerabilities'); // explicit next wins
});

test('vulnerability filters can come from a link', () => {
  assert.equal(filtersFromQuery(new URLSearchParams('')), null);
  assert.equal(filtersFromQuery(new URLSearchParams('page=2')), null);
  assert.deepEqual(
    filtersFromQuery(new URLSearchParams('component_name=openssl&component_ecosystem=&severity=High')),
    { component_name: 'openssl', severity: 'High' },
  );
});
