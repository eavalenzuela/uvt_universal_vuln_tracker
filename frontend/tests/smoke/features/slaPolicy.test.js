import test from "node:test";
import assert from "node:assert/strict";

// The view pulls in the API client, which reads window and localStorage.
const storage = new Map();
globalThis.window = globalThis.window || { __UVT_API_BASE__: "http://api.local" };
globalThis.localStorage = globalThis.localStorage || {
  getItem: (k) => (storage.has(k) ? storage.get(k) : null),
  setItem: (k, v) => storage.set(k, String(v)),
  removeItem: (k) => storage.delete(k),
};

const { FACTOR_KINDS, scaledDays } = await import("../../../src/views/admin/adminSlaPolicyView.js");

test("scaled SLA days match the server: multiplied, rounded up, at least a day (v4.10.0)", () => {
  assert.equal(scaledDays(7, 1), 7);
  assert.equal(scaledDays(7, 2), 14);
  assert.equal(scaledDays(7, 0.5), 4);
  assert.equal(scaledDays(7, 0.1), 1);
  assert.equal(scaledDays(30, 1.1), 33); // no float drift past 33
  assert.equal(scaledDays(7, "bad"), 7);
});

test("system factor kinds cover every environment and criticality", () => {
  assert.deepEqual(FACTOR_KINDS.map((k) => k.key), ["environment", "criticality"]);
  assert.ok(FACTOR_KINDS[0].options.includes("development"));
  assert.ok(FACTOR_KINDS[1].options.includes("critical"));
});
