// Filter choices for reports, and a readable summary of a stored filter.
// Pure functions (no DOM) so they can be unit-tested.

export const BUILTIN_REPORT_FILTERS = [
  { id: "all", label: "All findings", filters: {} },
  { id: "unresolved", label: "Unresolved (Open + In Progress)", filters: { status: "Open,In Progress" } },
  {
    id: "urgent",
    label: "Unresolved, SLA breached or due soon",
    filters: { status: "Open,In Progress", sla_state: "breached,due_soon" },
  },
  {
    id: "critical_high",
    label: "Unresolved Critical + High",
    filters: { status: "Open,In Progress", severity: "Critical,High" },
  },
];

/** Built-ins plus the user's saved list filters, as { id, label, filters }. */
export function reportFilterChoices(savedFilters = []) {
  return [
    ...BUILTIN_REPORT_FILTERS,
    ...savedFilters.map((f) => ({
      id: `saved:${f.id}`,
      label: `Saved: ${f.name}`,
      filters: cleanFilters(f.filter_json || {}),
    })),
  ];
}

/** Drop empty values so equal filters compare equal. */
export function cleanFilters(filters) {
  const out = {};
  for (const [k, v] of Object.entries(filters || {})) {
    if (v !== undefined && v !== null && v !== "") out[k] = String(v);
  }
  return out;
}

function sameFilters(a, b) {
  const x = cleanFilters(a);
  const y = cleanFilters(b);
  const keys = new Set([...Object.keys(x), ...Object.keys(y)]);
  for (const k of keys) if (x[k] !== y[k]) return false;
  return true;
}

/** The choice whose filters equal these, or null for a custom filter. */
export function matchFilterChoice(filters, choices) {
  return choices.find((c) => sameFilters(c.filters, filters)) || null;
}

const LABELS = {
  search: "Search",
  status: "Status",
  severity: "Severity",
  product_id: "Product",
  sla_state: "SLA",
  risk_accepted: "Risk accepted",
  known_exploited: "Known exploited",
  epss_min: "EPSS ≥",
  created_from: "Recorded from",
  created_to: "Recorded to",
  published_from: "Published from",
  published_to: "Published to",
  assigned_to: "Assignee",
  component_name: "Component",
  component_ecosystem: "Ecosystem",
};

const VALUE_LABELS = {
  sla_state: { breached: "breached", due_soon: "due soon", on_track: "on track", accepted: "risk accepted", met: "met" },
  risk_accepted: { true: "yes", false: "no" },
  known_exploited: { true: "yes", false: "no" },
};

/** "Status: Open, In Progress · SLA: breached, due soon", or "All findings". */
export function describeFilters(filters, { productNames = {} } = {}) {
  const parts = [];
  for (const [key, raw] of Object.entries(cleanFilters(filters))) {
    const label = LABELS[key] || key.replace(/_/g, " ");
    const values = raw.split(",").map((v) => v.trim()).filter(Boolean).map((v) => {
      if (key === "product_id") return productNames[v] || `#${v}`;
      return VALUE_LABELS[key]?.[v] ?? v;
    });
    parts.push(`${label}: ${values.join(", ")}`);
  }
  return parts.length ? parts.join(" · ") : "All findings";
}
