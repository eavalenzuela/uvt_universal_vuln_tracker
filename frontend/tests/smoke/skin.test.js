import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const storage = new Map();
globalThis.localStorage = {
  getItem: (k) => (storage.has(k) ? storage.get(k) : null),
  setItem: (k, v) => storage.set(k, String(v)),
  removeItem: (k) => storage.delete(k),
};

function fakeRoot() {
  const attrs = new Map();
  return {
    attrs,
    setAttribute: (k, v) => attrs.set(k, String(v)),
    removeAttribute: (k) => attrs.delete(k),
    getAttribute: (k) => (attrs.has(k) ? attrs.get(k) : null),
  };
}

const { SKINS, normalizeSkin, loadSkin, applySkin, currentSkin } = await import('../../src/state/skin.js');

test('skins: standard plus the console pack; unknown names fall back to standard', () => {
  assert.deepEqual(SKINS.map((s) => s.value), ['standard', 'console']);
  assert.equal(normalizeSkin('console'), 'console');
  assert.equal(normalizeSkin('neon'), 'standard');
  assert.equal(normalizeSkin(null), 'standard');
});

test('applySkin sets data-skin for a pack and removes it for standard', () => {
  const root = fakeRoot();
  assert.equal(applySkin('console', root), 'console');
  assert.equal(root.getAttribute('data-skin'), 'console');
  assert.equal(currentSkin(root), 'console');
  applySkin('standard', root);
  assert.equal(root.getAttribute('data-skin'), null);
  applySkin('bogus', root);
  assert.equal(root.getAttribute('data-skin'), null);
});

test('loadSkin reads the cached choice and ignores junk', () => {
  storage.set('uvt.skin.v1', 'console');
  assert.equal(loadSkin(), 'console');
  storage.set('uvt.skin.v1', '<script>');
  assert.equal(loadSkin(), 'standard');
});

test('every skin pack is linked from index.html and scopes all its rules', () => {
  const html = readFileSync(new URL('../../index.html', import.meta.url), 'utf8');
  for (const skin of SKINS.filter((s) => s.value !== 'standard')) {
    const href = `./assets/skins/${skin.value}/skin.css`;
    assert.ok(html.includes(href), `${href} is not linked`);
    const css = readFileSync(new URL(`../../assets/skins/${skin.value}/skin.css`, import.meta.url), 'utf8')
      .replace(/\/\*[\s\S]*?\*\//g, '');
    // Top-level rules (outside @font-face/@keyframes) must start with the scope.
    const selectors = [];
    let depth = 0; let buf = '';
    for (const ch of css) {
      if (ch === '{') { if (depth === 0) selectors.push(buf.trim()); depth += 1; buf = ''; }
      else if (ch === '}') { depth -= 1; buf = ''; }
      else if (depth === 0) buf += ch;
    }
    const unscoped = selectors
      .filter((s) => !s.startsWith('@'))
      .flatMap((s) => s.split(',').map((x) => x.trim()))
      .filter((s) => !s.startsWith(`html[data-skin="${skin.value}"]`));
    assert.deepEqual(unscoped, [], `unscoped rules in ${skin.value}/skin.css`);
  }
});
