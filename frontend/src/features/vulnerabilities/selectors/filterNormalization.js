// One table drives collecting, restoring and linking list filters, so adding a
// filter is one line here (plus its control in the view).
// [filter key, control name in the view's filterControls]
const FILTER_FIELDS = [
  ["search", "searchInput"],
  ["status", "statusSelect"],
  ["severity", "severitySelect"],
  ["product_id", "productSelect"],
  ["sla_state", "slaStateSelect"],
  ["attack_complexity", "attackComplexitySelect"],
  ["confidentiality_impact", "confidentialitySelect"],
  ["integrity_impact", "integritySelect"],
  ["availability_impact", "availabilitySelect"],
  ["component_ecosystem", "componentEcosystemInput"],
  ["component_name", "componentNameInput"],
  ["component_depth_max", "componentDepthInput"],
  ["risk_accepted", "riskAcceptedSelect"],
  ["known_exploited", "knownExploitedSelect"],
  ["epss_min", "epssMinInput"],
  ["created_from", "createdFromInput"],
  ["created_to", "createdToInput"],
  ["published_from", "publishedFromInput"],
  ["published_to", "publishedToInput"],
];

const LINKABLE_FILTERS = FILTER_FIELDS.map(([key]) => key);

/** Current filter values from the controls; empty ones are left out. */
export function collectFilterValues(controls) {
  const values = {};
  for (const [key, name] of FILTER_FIELDS) {
    const control = controls?.[name];
    if (!control) continue;
    const value = String(control.value ?? "").trim();
    values[key] = value || undefined;
  }
  return values;
}

/** Put saved or linked filter values back into the controls. */
export function applyFilterValues(values, controls) {
  for (const [key, name] of FILTER_FIELDS) {
    const control = controls?.[name];
    if (!control) continue;
    const value = values?.[key] ?? "";
    control.value = value;
    // A <select> silently ignores a value it has no option for (e.g. a
    // product id from a link before the product list loads, or a status
    // combination). Add the option rather than drop the filter.
    if (value && control.options && control.value !== value && typeof control.appendChild === "function"
        && typeof document !== "undefined") {
      const option = document.createElement("option");
      option.value = value;
      option.textContent = value;
      control.appendChild(option);
      control.value = value;
    }
  }
}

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

/** Query string for the current filters, so the URL can be shared. */
export function filtersToQuery(values) {
  const params = new URLSearchParams();
  for (const key of LINKABLE_FILTERS) {
    const v = values?.[key];
    if (v !== undefined && v !== null && v !== "") params.set(key, v);
  }
  return params.toString();
}
