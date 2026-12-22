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

test("risk series rank by latest reading, keep renames together and separate same-name versions", async () => {
  const { riskSeries } = await import("../../../src/features/dashboard/selectors/dashboardLogic.js");
  const row = (id, bucket, score, name = "Portal") => ({ product_id: id, product_version_id: id,
    product_name: name, product_version: "1", bucket, weighted_risk_score: score });
  const result = riskSeries([row(1, "2026-02", 2), row(1, "2026-01", 55, "Old"),
    row(2, "2026-02", 12), row(3, "2026-01", 88)], "2026-02");
  assert.deepEqual(result.map((s) => s.last.product_id), [2, 1, 3]);
  assert.equal(result[1].name, "Portal 1");
  assert.equal(result[1].score, 2);
  assert.deepEqual(result[1].items.map((r) => r.weighted_risk_score), [55, 2]);
});
