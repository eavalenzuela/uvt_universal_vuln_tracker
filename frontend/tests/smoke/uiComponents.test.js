import test from 'node:test';
import assert from 'node:assert/strict';

// Minimal DOM shim for node:test
globalThis.document = {
  createElement(tag) {
    const attrs = {};
    const children = [];
    const listeners = {};
    return {
      tagName: tag,
      className: '',
      textContent: '',
      disabled: false,
      style: {},
      setAttribute(k, v) { attrs[k] = v; },
      getAttribute(k) { return attrs[k]; },
      appendChild(c) { children.push(c); },
      addEventListener(type, fn) { (listeners[type] = listeners[type] || []).push(fn); },
      dispatchEvent(type) { (listeners[type] || []).forEach(fn => fn({ currentTarget: this })); },
      _listeners: listeners,
      _children: children,
    };
  },
  createTextNode(text) { return { text }; },
};
globalThis.window = {};

test('withLoading disables button and shows loading text during async handler', async () => {
  const { withLoading } = await import('../../src/ui/components/loading.js');

  const btn = document.createElement('button');
  btn.textContent = 'Save';

  let resolveHandler;
  const handler = withLoading(
    () => new Promise((resolve) => { resolveHandler = resolve; }),
    { loadingText: 'Saving…' },
  );

  const promise = handler({ currentTarget: btn });

  assert.equal(btn.disabled, true);
  assert.equal(btn.textContent, 'Saving…');

  resolveHandler();
  await promise;

  assert.equal(btn.disabled, false);
  assert.equal(btn.textContent, 'Save');
});

test('withLoading restores button state on error', async () => {
  const { withLoading } = await import('../../src/ui/components/loading.js');

  const btn = document.createElement('button');
  btn.textContent = 'Delete';

  const handler = withLoading(
    () => Promise.reject(new Error('fail')),
    { loadingText: 'Deleting…' },
  );

  await handler({ currentTarget: btn }).catch(() => {});

  assert.equal(btn.disabled, false);
  assert.equal(btn.textContent, 'Delete');
});

test('withLoading skips if button is already disabled', async () => {
  const { withLoading } = await import('../../src/ui/components/loading.js');

  const btn = document.createElement('button');
  btn.textContent = 'Go';
  btn.disabled = true;

  let called = false;
  const handler = withLoading(() => { called = true; return Promise.resolve(); });

  await handler({ currentTarget: btn });
  assert.equal(called, false);
});

test('el() puts a textarea value into its text content, not an ignored attribute', async () => {
  const { el } = await import('../../src/ui/dom/el.js');
  const area = el('textarea', { class: 'input', value: 'existing description' });
  assert.equal(area.textContent, 'existing description');
  assert.equal(area.getAttribute('value'), undefined);

  const input = el('input', { value: 'kept as attribute' });
  assert.equal(input.getAttribute('value'), 'kept as attribute');
});

test('toast variant is inferred from legacy titles', async () => {
  const { inferVariant } = await import('../../src/ui/components/toast.js');
  assert.equal(inferVariant('Save failed'), 'error');
  assert.equal(inferVariant('Failed to load'), 'error');
  assert.equal(inferVariant('Unable to update default'), 'error');
  assert.equal(inferVariant('Name required'), 'warning');
  assert.equal(inferVariant('Product updated'), 'info');
  assert.equal(inferVariant('Welcome'), 'info');
});

test('fieldLabel ties a real <label> to its control (v4.11.0)', async () => {
  const { fieldLabel } = await import('../../src/ui/dom/el.js');
  const select = document.createElement('select');
  const label = fieldLabel('Mitigation', select);
  assert.equal(label.tagName, 'label');
  assert.ok(select.id.startsWith('uvt-field-'));
  assert.equal(label.getAttribute('for'), select.id);
  assert.equal(label.textContent, 'Mitigation');
  const other = document.createElement('input');
  other.id = 'kept';
  assert.equal(fieldLabel('Name', other).getAttribute('for'), 'kept');
  assert.notEqual(fieldLabel('Again', document.createElement('input')).getAttribute('for'), select.id);
});
