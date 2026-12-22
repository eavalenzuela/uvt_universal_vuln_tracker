import test from "node:test";
import assert from "node:assert/strict";

// The views pull in the API client, which reads window and localStorage.
const storage = new Map();
globalThis.window = globalThis.window || { __UVT_API_BASE__: "http://api.local" };
globalThis.localStorage = globalThis.localStorage || {
  getItem: (k) => (storage.has(k) ? storage.get(k) : null),
  setItem: (k, v) => storage.set(k, String(v)),
  removeItem: (k) => storage.delete(k),
};

const shared = await import("../../../src/features/findings/findingShared.js");

test("full rescans send the preview revision only on confirmation", async (t) => {
  const { importScannerFile } = await import("../../../src/api/imports.js");
  const requests = [];
  t.mock.method(globalThis, "fetch", async (_, options) => {
    requests.push(options.body);
    return Response.json({ preview_revision: "revision-1" });
  });
  const file = new Blob(["{}"]);
  const target = { systemId: 7, resolveMissing: true };
  const preview = await importScannerFile("trivy", file, { ...target, preview: true });
  await importScannerFile("trivy", file, { ...target, previewRevision: preview.preview_revision });
  for (const body of requests) {
    assert.equal(body.get("system_id"), "7");
    assert.equal(body.get("resolve_missing"), "true");
  }
  assert.equal(requests[0].get("preview"), "true");
  assert.equal(requests[0].has("preview_revision"), false);
  assert.equal(requests[1].has("preview"), false);
  assert.equal(requests[1].get("preview_revision"), "revision-1");
});

test("findings filters round-trip through the URL, defaults omitted", () => {
  const { findingFiltersFromQuery, findingFiltersToQuery, FINDING_FILTER_DEFAULTS } = shared;
  assert.equal(findingFiltersToQuery({ ...FINDING_FILTER_DEFAULTS }), "");
  const q = findingFiltersToQuery({ ...FINDING_FILTER_DEFAULTS, severity: "Critical", system_id: "7", page: "2" });
  const back = findingFiltersFromQuery(new URLSearchParams(q));
  assert.equal(back.severity, "Critical");
  assert.equal(back.system_id, "7");
  assert.equal(back.page, "2");
  assert.equal(back.status, "Open,In Progress"); // default kept
  assert.equal(findingFiltersFromQuery(new URLSearchParams("bogus=1")).bogus, undefined);
});

test("status 'all' and empty values are not sent to the API", () => {
  const api = shared.findingFiltersToApi({ status: "all", severity: "", search: "openssl", page: "1" });
  assert.deepEqual(api, { search: "openssl", page: "1" });
});

test("findingsLink builds list links", () => {
  assert.equal(shared.findingsLink(), "/findings");
  assert.equal(shared.findingsLink({ system_id: "3", severity: "High" }), "/findings?severity=High&system_id=3");
});

test("packageLine and relativeTime", () => {
  assert.equal(shared.packageLine({ package_name: "openssl", installed_version: "1.0", fixed_version: "1.1" }), "openssl 1.0 → 1.1");
  assert.equal(shared.packageLine({ location: "tcp/443" }), "tcp/443");
  const now = Date.parse("2026-12-13T12:00:00Z");
  assert.equal(shared.relativeTime("2026-12-13T11:30:00Z", now), "30 min ago");
  assert.equal(shared.relativeTime("2026-12-10T12:00:00Z", now), "3 days ago");
  assert.equal(shared.relativeTime(null, now), "never");
});

test("system filters and payload", async () => {
  const { systemFiltersToQuery, systemFiltersFromQuery, SYSTEM_FILTER_DEFAULTS } = await import("../../../src/views/systems/systemsView.js");
  assert.equal(systemFiltersToQuery({ ...SYSTEM_FILTER_DEFAULTS }), "");
  assert.equal(systemFiltersFromQuery(new URLSearchParams("cloud_provider=aws")).cloud_provider, "aws");
  const { systemPayload } = await import("../../../src/views/systems/systemForm.js");
  const p = systemPayload({
    name: " web-01 ", system_type: "host", hostname: "", fqdn: "web-01.example", ip_addresses: "10.0.0.1, 10.0.0.2",
    image_ref: "", environment: "production", criticality: "", tags: "pci internet", description: "",
    cloud_provider: "", cloud_account_id: "", cloud_region: "", cloud_resource_id: "", team_id: "4",
  }, { creating: true });
  assert.equal(p.name, "web-01");
  assert.deepEqual(p.ip_addresses, ["10.0.0.1", "10.0.0.2"]);
  assert.deepEqual(p.tags, ["pci", "internet"]);
  assert.equal(p.hostname, null);
  assert.equal(p.team_id, 4);
});

test("AWS console links for known resource types only", async () => {
  const { awsConsoleLink } = await import("../../../src/views/systems/systemDetailView.js");
  assert.match(awsConsoleLink({ cloud_resource_type: "AwsEcsService", cloud_region: "us-east-1",
    cloud_resource_id: "arn:aws:ecs:us-east-1:123456789012:service/prod/payments-api" }), /ecs\/v2\/clusters\/prod\/services\/payments-api/);
  assert.match(awsConsoleLink({ cloud_resource_type: "AwsEc2Instance", cloud_region: "us-east-1",
    cloud_resource_id: "arn:aws:ec2:us-east-1:123456789012:instance/i-0abc" }), /instanceId=i-0abc/);
  assert.equal(awsConsoleLink({ cloud_resource_type: "AwsS3Bucket", cloud_resource_id: "arn:aws:s3:::logs" }), null);
});

test("findings and systems are in the navigation", async () => {
  const { NAV_GROUPS } = await import("../../../src/ui/layout/sidebar.js");
  const paths = NAV_GROUPS.flatMap((g) => g.items.map((i) => i.path));
  assert.ok(paths.includes("/findings") && paths.includes("/systems"));
});

test("notifications link to their finding first", async () => {
  const { notificationLink } = await import("../../../src/api/notifications.js");
  assert.equal(notificationLink({ finding_id: 9, vulnerability_id: 3 }), "/findings/9");
  assert.equal(notificationLink({ vulnerability_id: 3 }), "/vulnerabilities/3");
  assert.equal(notificationLink({}), null);
});

test("catalog filters: URL round-trip, scope maps to in_environment", async () => {
  const { catalogFiltersFromQuery, catalogFiltersToQuery, catalogFiltersToApi, CATALOG_FILTER_DEFAULTS, formatEpss } =
    await import("../../../src/views/vulnerabilities/catalogView.js");
  assert.equal(catalogFiltersToQuery({ ...CATALOG_FILTER_DEFAULTS }), "");
  // Links from products and the dependency graph keep working.
  const f = catalogFiltersFromQuery(new URLSearchParams("component_name=openssl&product_id=3&status=Open"));
  assert.equal(f.component_name, "openssl");
  assert.equal(f.product_id, "3");
  assert.equal(f.status, undefined);
  const api = catalogFiltersToApi({ ...CATALOG_FILTER_DEFAULTS, scope: "mine", severity: "High" });
  assert.equal(api.in_environment, "true");
  assert.equal(api.scope, undefined);
  assert.equal(api.severity, "High");
  assert.equal(api.sort, "affected_systems");
  assert.equal(catalogFiltersToApi({ ...CATALOG_FILTER_DEFAULTS }).in_environment, undefined);
  assert.equal(formatEpss(0.4312), "43%");
  assert.equal(formatEpss(0.0123), "1.2%");
  assert.equal(formatEpss(0.00042), "0.04%");
  assert.equal(formatEpss(null), null);
});

test("vulnerability references: only http(s) become links", async () => {
  const { referenceUrls } = await import("../../../src/views/vulnerabilities/vulnDetailView.js");
  const refs = referenceUrls(["https://nvd.nist.gov/x", { url: "javascript:alert(1)" }, { url: "http://a.example" }, null]);
  assert.deepEqual(refs.map((r) => r.linkable), [true, false, true]);
});

test("deployment sources read as what the system runs (v4.9.0)", () => {
  const { findingSourceLabel, isDeploymentSource } = shared;
  assert.equal(findingSourceLabel("deployment:Portal 1.0"), "Deployment of Portal 1.0");
  assert.equal(findingSourceLabel("scanner:nessus"), "scanner:nessus");
  assert.equal(findingSourceLabel(null), "-");
  assert.equal(isDeploymentSource("deployment:x 1"), true);
  assert.equal(isDeploymentSource("manual"), false);
});

test("deployment sync summary names only what changed", () => {
  const { deploymentSyncSummary } = shared;
  assert.equal(deploymentSyncSummary({ findings_created: 1, findings_reopened: 0, findings_resolved: 2 }), "1 new finding, 2 resolved");
  assert.equal(deploymentSyncSummary({ findings_created: 3, findings_reopened: 1 }), "3 new findings, 1 reopened");
  assert.equal(deploymentSyncSummary({ findings_created: 0 }), "");
  assert.equal(deploymentSyncSummary(null), "");
});

test("tracker issues: label and safe links (v4.12.0)", () => {
  const { ticketLabel, ticketHref } = shared;
  assert.equal(ticketLabel({ tracker: "jira", issue_key: "SEC-12", state: "open" }), "SEC-12 (Jira, open)");
  assert.equal(ticketLabel({ tracker: "linear", issue_key: "ENG-3", state: "closed" }), "ENG-3 (Linear, closed)");
  assert.equal(ticketHref({ url: "https://x.atlassian.net/browse/SEC-12" }), "https://x.atlassian.net/browse/SEC-12");
  assert.equal(ticketHref({ url: "javascript:alert(1)" }), null);
  assert.equal(ticketHref({}), null);
});

test("awaiting sign-off links preserve scope and exclude signed decisions", () => {
  const href = shared.findingsLink({ risk_signed_off: "false", severity: "Critical", system_id: "7" });
  const api = shared.findingFiltersToApi(shared.findingFiltersFromQuery(new URLSearchParams(href.split("?")[1])));
  assert.equal(api.risk_signed_off, "false");
  assert.equal(api.status, "Open,In Progress");
  assert.equal(api.severity, "Critical");
  assert.equal(api.system_id, "7");
});
