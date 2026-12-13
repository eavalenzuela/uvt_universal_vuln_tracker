import test from "node:test";
import assert from "node:assert/strict";
import {
  choiceFitsReport,
  describeFilters,
  matchFilterChoice,
  reportFilterChoices,
} from "../../../src/features/reports/reportFilters.js";

test("report filter choices follow the report type and match by value", () => {
  const findings = reportFilterChoices("findings");
  assert.equal(matchFilterChoice({}, findings).id, "all");
  assert.equal(matchFilterChoice({ status: "Open,In Progress" }, findings).id, "unresolved");
  assert.equal(matchFilterChoice({ severity: "Low" }, findings), null);

  const catalog = reportFilterChoices("vulnerabilities");
  assert.equal(matchFilterChoice({}, catalog).id, "catalog:all");
  assert.equal(matchFilterChoice({ known_exploited: true }, catalog).id, "catalog:kev");

  const both = reportFilterChoices();
  assert.ok(both.some((c) => c.label === "Catalog: Known exploited (KEV)"));
  const kev = both.find((c) => c.id === "catalog:kev");
  assert.equal(choiceFitsReport(kev, "vulnerabilities"), true);
  assert.equal(choiceFitsReport(kev, "findings"), false);
  assert.equal(choiceFitsReport(both.find((c) => c.id === "urgent"), "dashboard_summary"), true);
});

test("describeFilters reads like a sentence", () => {
  assert.equal(describeFilters({}), "All findings");
  assert.equal(describeFilters({}, { kind: "vulnerabilities" }), "All vulnerabilities");
  assert.equal(
    describeFilters({ status: "Open,In Progress", sla_state: "breached,due_soon", product_id: "4" }, { productNames: { 4: "Payments" } }),
    "Status: Open, In Progress · SLA: breached, due soon · Product: Payments",
  );
});

test("the most specific nav item is active", async () => {
  globalThis.window = globalThis.window || {};
  const { activeNavPath, NAV_GROUPS } = await import("../../../src/ui/layout/sidebar.js");
  const paths = NAV_GROUPS.flatMap((g) => g.items.map((i) => i.path));
  assert.equal(activeNavPath("/products/component-diff?from=1", paths), "/products/component-diff");
  assert.equal(activeNavPath("/products/3", paths), "/products");
  assert.equal(activeNavPath("/vulnerabilities/12", paths), "/vulnerabilities");
  assert.equal(activeNavPath("/", paths), "/");
  assert.equal(activeNavPath("/nowhere", paths), null);
  assert.ok(paths.includes("/reports"));
  assert.equal(new Set(paths).size, paths.length, "no duplicate nav entries");
});

test("SBOM format is detected from the document", async () => {
  globalThis.window = globalThis.window || {};
  const { detectSbomFormat } = await import("../../../src/features/imports/importDialogs.js");
  assert.equal(detectSbomFormat({ bomFormat: "CycloneDX", specVersion: "1.5", components: [] }), "cyclonedx");
  assert.equal(detectSbomFormat({ spdxVersion: "SPDX-2.3", packages: [] }), "spdx");
  assert.equal(detectSbomFormat({ hello: 1 }), null);
  assert.equal(detectSbomFormat(null), null);
});

test("describeIngestResult summarises systems and findings", async () => {
  const { describeIngestResult, SCANNERS } = await import("../../../src/features/imports/importDialogs.js");
  assert.ok(SCANNERS.some((s) => s.value === "aws_guardduty"));
  const msg = describeIngestResult({
    vulnerabilities_ingested: 3, findings_created: 2, findings_updated: 1, findings_resolved: 1,
    systems_created: 1, systems_matched: 1, results_without_system: 0,
  });
  assert.match(msg, /Findings: 2 new, 1 seen again, 1 resolved\./);
  assert.match(msg, /Systems: 1 new, 1 known\./);
  assert.match(describeIngestResult({ vulnerabilities_ingested: 2, results_without_system: 2 }), /are you in a team/);
});

test("EventBridge setup steps carry the URL and the rule pattern", async () => {
  const { eventBridgeSteps, AUTH_MODES } = await import("../../../src/views/admin/adminWebhooksView.js");
  assert.deepEqual(AUTH_MODES.map((m) => m.value), ["hmac", "api_key"]);
  const steps = eventBridgeSteps("https://uvt.example/api/webhooks/ingest/7", "aws_guardduty");
  assert.match(steps, /https:\/\/uvt\.example\/api\/webhooks\/ingest\/7/);
  assert.match(steps, /"source":\["aws\.guardduty"\]/);
  assert.match(steps, /X-UVT-Webhook-Key/);
});
