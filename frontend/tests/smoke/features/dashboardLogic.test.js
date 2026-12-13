import test from "node:test";
import assert from "node:assert/strict";
import { parseRange, parseDueHorizon, parseFilterList, findingLabel } from "../../../src/features/dashboard/selectors/dashboardLogic.js";

test("parseRange handles last days", () => {
  const now = new Date("2026-01-15T00:00:00Z");
  const start = parseRange("Last 7 days", now);
  assert.equal(start.toISOString().slice(0, 10), "2026-01-08");
});

test("parseDueHorizon handles month to date", () => {
  const now = new Date("2026-02-10T00:00:00Z");
  const end = parseDueHorizon("Month to date", now);
  assert.equal(end.toISOString().slice(0, 10), "2026-02-28");
});

test("findingLabel names the vulnerability and the system", () => {
  assert.equal(findingLabel({ id: 4, vulnerability: { cve_id: "CVE-2026-1", title: "x" }, system: { name: "web-01" } }), "CVE-2026-1 on web-01");
  assert.equal(findingLabel({ id: 4, vulnerability: { cve_id: null, title: "Weak TLS" } }), "Weak TLS");
  assert.equal(findingLabel({ id: 4 }), "Finding #4");
});

test("parseFilterList normalizes All", () => {
  assert.deepEqual(parseFilterList("All", ["Open"]), []);
});
