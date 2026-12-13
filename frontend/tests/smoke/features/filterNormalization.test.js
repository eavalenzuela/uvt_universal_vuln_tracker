import test from "node:test";
import assert from "node:assert/strict";
import { collectFilterValues, applyFilterValues } from "../../../src/features/vulnerabilities/selectors/filterNormalization.js";

function control(value = "") { return { value }; }

test("collectFilterValues trims and omits empties", () => {
  const values = collectFilterValues({
    searchInput: control("  abc  "),
    statusSelect: control("Open"),
    severitySelect: control(""),
    attackComplexitySelect: control("Low"),
    confidentialitySelect: control(""),
    integritySelect: control(""),
    availabilitySelect: control(""),
    componentEcosystemInput: control(" npm "),
    componentNameInput: control("lodash"),
    componentDepthInput: control("2"),
  });
  assert.equal(values.search, "abc");
  assert.equal(values.severity, undefined);
  assert.equal(values.component_ecosystem, "npm");
});

test("applyFilterValues restores values to controls", () => {
  const controls = {
    searchInput: control(), statusSelect: control(), severitySelect: control(), attackComplexitySelect: control(),
    confidentialitySelect: control(), integritySelect: control(), availabilitySelect: control(),
    componentEcosystemInput: control(), componentNameInput: control(), componentDepthInput: control(),
  };
  applyFilterValues({ search: "x", status: "Open", component_depth_max: "4" }, controls);
  assert.equal(controls.searchInput.value, "x");
  assert.equal(controls.componentDepthInput.value, "4");
});

test("new filters round-trip through the URL", async () => {
  const { filtersToQuery, filtersFromQuery } = await import("../../../src/features/vulnerabilities/selectors/filterNormalization.js");
  const controls = {
    searchInput: control(" log4j "), statusSelect: control("Open,In Progress"), productSelect: control("3"),
    slaStateSelect: control("breached,due_soon"), epssMinInput: control("0.1"),
    createdFromInput: control("2026-01-01"), publishedToInput: control(""),
  };
  const values = collectFilterValues(controls);
  assert.equal(values.published_to, undefined);
  const qs = filtersToQuery(values);
  assert.equal(qs.includes("published_to"), false);
  const back = filtersFromQuery(new URLSearchParams(qs));
  assert.deepEqual(back, {
    search: "log4j", status: "Open,In Progress", product_id: "3",
    sla_state: "breached,due_soon", epss_min: "0.1", created_from: "2026-01-01",
  });
  assert.equal(filtersFromQuery(new URLSearchParams("page=2")), null);
});
