export function collectFilterValues({
  searchInput,
  statusSelect,
  severitySelect,
  attackComplexitySelect,
  confidentialitySelect,
  integritySelect,
  availabilitySelect,
  componentEcosystemInput,
  componentNameInput,
  componentDepthInput,
  riskAcceptedSelect,
  knownExploitedSelect,
}) {
  return {
    search: searchInput.value.trim() || undefined,
    status: statusSelect.value || undefined,
    severity: severitySelect.value || undefined,
    attack_complexity: attackComplexitySelect.value || undefined,
    confidentiality_impact: confidentialitySelect.value || undefined,
    integrity_impact: integritySelect.value || undefined,
    availability_impact: availabilitySelect.value || undefined,
    component_ecosystem: componentEcosystemInput.value.trim() || undefined,
    component_name: componentNameInput.value.trim() || undefined,
    component_depth_max: componentDepthInput.value || undefined,
    risk_accepted: riskAcceptedSelect?.value || undefined,
    known_exploited: knownExploitedSelect?.value || undefined,
  };
}

export function applyFilterValues(values, controls) {
  controls.searchInput.value = values?.search || "";
  controls.statusSelect.value = values?.status || "";
  controls.severitySelect.value = values?.severity || "";
  controls.attackComplexitySelect.value = values?.attack_complexity || "";
  controls.confidentialitySelect.value = values?.confidentiality_impact || "";
  controls.integritySelect.value = values?.integrity_impact || "";
  controls.availabilitySelect.value = values?.availability_impact || "";
  controls.componentEcosystemInput.value = values?.component_ecosystem || "";
  controls.componentNameInput.value = values?.component_name || "";
  controls.componentDepthInput.value = values?.component_depth_max || "";
  if (controls.riskAcceptedSelect) controls.riskAcceptedSelect.value = values?.risk_accepted || "";
  if (controls.knownExploitedSelect) controls.knownExploitedSelect.value = values?.known_exploited || "";
}

const LINKABLE_FILTERS = [
  "search", "status", "severity", "attack_complexity", "confidentiality_impact",
  "integrity_impact", "availability_impact", "component_ecosystem",
  "component_name", "component_depth_max", "risk_accepted", "known_exploited",
];

/** Filter values from a route's query string, or null if it carries none. */
export function filtersFromQuery(params) {
  if (!params) return null;
  const values = {};
  for (const key of LINKABLE_FILTERS) {
    const v = params.get(key);
    if (v) values[key] = v;
  }
  return Object.keys(values).length ? values : null;
}
