// The vulnerability catalog (v4): one row per CVE with its facts, and how
// many of your systems and app versions it shows up in. Triage happens on
// findings; this page answers "what is this, and where do we have it?".
import { el, setChildren } from "../../ui/dom/el.js";
import { toast } from "../../ui/components/toast.js";
import { formModal } from "../../ui/components/modal.js";
import { createDataTable } from "../../ui/components/dataTable.js";
import { createFilterBar } from "../../ui/primitives/filters.js";
import { currentQuery, navigate, replaceQuery } from "../../router/router.js";
import { getState } from "../../state/store.js";
import { canWrite } from "../../state/permissions.js";
import { createVulnerability, listVulnerabilities } from "../../api/vulnerabilities.js";
import { SEVERITIES, findingsLink, formatDate, kevBadge, severityBadge } from "../../features/findings/findingShared.js";
import { pager } from "../findings/findingsView.js";

export const CATALOG_FILTER_DEFAULTS = Object.freeze({
  search: "", severity: "", scope: "all", known_exploited: "", epss_min: "",
  product_id: "", component_name: "", component_ecosystem: "",
  sort: "affected_systems", order: "desc", page: "1", page_size: "50",
});

// Filters that arrive only through links (product card, dependency graph):
// shown as removable chips rather than controls.
const LINK_FILTERS = { product_id: "Product", component_name: "Component", component_ecosystem: "Ecosystem" };

export function catalogFiltersFromQuery(query) {
  const out = { ...CATALOG_FILTER_DEFAULTS };
  for (const key of Object.keys(out)) if (query.get(key) !== null) out[key] = query.get(key);
  return out;
}

export function catalogFiltersToQuery(filters) {
  const q = new URLSearchParams();
  for (const [key, def] of Object.entries(CATALOG_FILTER_DEFAULTS)) {
    if (String(filters[key] ?? def) !== String(def)) q.set(key, String(filters[key]));
  }
  return q.toString();
}

/** URL filters -> list API parameters. */
export function catalogFiltersToApi(filters) {
  const api = {};
  for (const [key, value] of Object.entries(filters)) {
    if (value === "" || key === "scope") continue;
    api[key] = value;
  }
  if (filters.scope === "mine") api.in_environment = "true";
  api.page = Number(filters.page) || 1;
  api.page_size = Number(filters.page_size) || 50;
  return api;
}

export function formatEpss(score) {
  if (score === null || score === undefined) return null;
  const pct = Number(score) * 100;
  return pct >= 10 ? `${pct.toFixed(0)}%` : pct >= 1 ? `${pct.toFixed(1)}%` : `${pct.toFixed(2)}%`;
}

function select(options, value, label) {
  const s = el("select", { class: "input", "aria-label": label },
    ...options.map((o) => el("option", { value: o.value, text: o.label })));
  s.value = value ?? "";
  return s;
}

async function addVulnerability() {
  const created = await formModal({
    title: "Add a vulnerability",
    message: "Scanner imports and the NVD/KEV feeds fill the catalog. Add one by hand for an internal advisory or a CVE nothing has reported yet; with a CVE id, the facts are fetched from NVD.",
    confirmText: "Add",
    fields: [
      { name: "cve_id", label: "CVE", placeholder: "CVE-2024-12345", help: "Leave blank for an advisory without a CVE." },
      { name: "title", label: "Title", required: true },
      { name: "severity", label: "Severity", type: "select", value: "Medium", options: SEVERITIES.map((s) => ({ value: s, label: s })) },
      { name: "description", label: "Description", type: "textarea", rows: 4 },
    ],
    validate: (v) => (v.cve_id.trim() && !/^CVE-\d{4}-\d{4,}$/i.test(v.cve_id.trim()) ? "A CVE id looks like CVE-2024-12345." : null),
    onSubmit: (v) => createVulnerability({
      title: v.title.trim(), severity: v.severity,
      ...(v.cve_id.trim() ? { cve_id: v.cve_id.trim().toUpperCase() } : {}),
      ...(v.description.trim() ? { description: v.description.trim() } : {}),
    }),
  });
  if (created?.id) {
    toast({ title: "Vulnerability added", variant: "success" });
    navigate(`/vulnerabilities/${created.id}`);
  }
}

export async function CatalogView() {
  const writable = canWrite(getState());
  let filters = catalogFiltersFromQuery(currentQuery());
  let loadSeq = 0;

  const search = el("input", { class: "input", type: "search", placeholder: "CVE or title", value: filters.search });
  const severity = select([{ value: "", label: "Any severity" }, ...SEVERITIES.map((s) => ({ value: s, label: s }))], filters.severity, "Severity");
  const scope = select([{ value: "all", label: "Whole catalog" }, { value: "mine", label: "On my systems" }], filters.scope, "Scope");
  const kev = select([{ value: "", label: "Any" }, { value: "true", label: "Known exploited (KEV)" }, { value: "false", label: "Not in KEV" }],
    filters.known_exploited, "Known exploited");
  const epss = select([{ value: "", label: "Any" }, { value: "0.1", label: "10% or more" }, { value: "0.01", label: "1% or more" }],
    filters.epss_min, "EPSS");
  const controls = { search, severity, scope, known_exploited: kev, epss_min: epss };

  const read = () => {
    const next = { ...filters, page: "1" };
    for (const [k, c] of Object.entries(controls)) next[k] = c.value;
    return next;
  };
  let timer = null;
  search.addEventListener("input", () => { clearTimeout(timer); timer = setTimeout(() => { filters = read(); load(); }, 300); });
  for (const [k, c] of Object.entries(controls)) if (k !== "search") c.addEventListener("change", () => { filters = read(); load(); });

  const chips = el("div", { class: "row gap-6 flex-wrap" });
  const tableWrap = el("div", { class: "mt-8" });
  const pagerWrap = el("div");

  function renderChips() {
    const active = Object.entries(LINK_FILTERS).filter(([k]) => filters[k]);
    setChildren(chips, ...active.map(([k, label]) => el("span", { class: "chip" },
      `${label}: ${filters[k]}`,
      el("button", { class: "chip-remove", type: "button", "aria-label": `Remove ${label} filter`,
        onClick: () => { filters = { ...filters, [k]: "", page: "1" }; load(); } }, "×"))));
    chips.hidden = !active.length;
  }

  async function load() {
    const seq = ++loadSeq;
    replaceQuery(catalogFiltersToQuery(filters));
    renderChips();
    try {
      const res = await listVulnerabilities(catalogFiltersToApi(filters));
      if (seq !== loadSeq) return;
      const rows = res?.items || [];
      const narrowed = filters.search || filters.severity || filters.known_exploited || filters.epss_min
        || Object.keys(LINK_FILTERS).some((k) => filters[k]);
      setChildren(tableWrap, createDataTable({
        density: "compact",
        sortKey: filters.sort,
        sortDir: filters.order,
        onSort: (key, dir) => { filters = { ...filters, sort: key, order: dir, page: "1" }; load(); },
        onRowClick: (v) => navigate(`/vulnerabilities/${v.id}`),
        rows,
        emptyText: filters.scope === "mine" && !narrowed
          ? "No open findings on your systems. Switch to the whole catalog to browse every vulnerability."
          : narrowed ? "No vulnerabilities match these filters." : "The catalog is empty. Import scan results, or enable the NVD and KEV feeds under Plugins.",
        columns: [
          { key: "cve_id", label: "Vulnerability", render: (v) => el("div", { class: "flex-col-2" },
            el("a", { href: `#/vulnerabilities/${v.id}`, class: "font-semibold", text: v.cve_id || v.title, onClick: (e) => e.stopPropagation() }),
            v.cve_id ? el("span", { class: "muted text-truncate", title: v.title || "", text: v.title || "" }) : null) },
          { key: "severity", label: "Severity", render: (v) => el("div", { class: "row gap-6 items-center" }, severityBadge(v.severity),
            v.cvss_score != null ? el("span", { class: "muted text-sm", text: Number(v.cvss_score).toFixed(1) }) : null) },
          { key: "epss_score", label: "EPSS", render: (v) => (v.epss_score != null
            ? el("span", { title: v.epss_percentile != null ? `${Math.round(v.epss_percentile * 100)}th percentile` : "", text: formatEpss(v.epss_score) })
            : el("span", { class: "muted", text: "-" })) },
          { key: "kev", label: "KEV", sortable: false, render: (v) => kevBadge(v) || el("span", { class: "muted", text: "-" }) },
          { key: "affected_systems", label: "Your systems", render: (v) => {
            const f = v.findings || {};
            if (!f.affected_systems) return el("span", { class: "muted", text: f.total_findings ? "resolved" : "-" });
            return el("a", { href: `#${findingsLink({ vulnerability_id: String(v.id) })}`, class: "font-semibold",
              title: `${f.open_findings} open finding${f.open_findings === 1 ? "" : "s"}`, onClick: (e) => e.stopPropagation(),
              text: `${f.affected_systems} system${f.affected_systems === 1 ? "" : "s"}` });
          } },
          { key: "versions", label: "App versions", sortable: false, render: (v) => (v.affected_versions_count
            ? el("span", { text: String(v.affected_versions_count) }) : el("span", { class: "muted", text: "-" })) },
          { key: "published_date", label: "Published", render: (v) => formatDate(v.published_date) },
        ],
      }));
      setChildren(pagerWrap, pager({
        page: Number(filters.page) || 1, pageSize: Number(filters.page_size) || 50, total: res?.total || 0,
        onPage: (p) => { filters = { ...filters, page: String(p) }; load(); },
      }));
    } catch (e) {
      if (seq !== loadSeq) return;
      setChildren(tableWrap, el("div", { class: "card" }, el("p", { class: "text-danger", text: `Could not load vulnerabilities: ${e?.message || "error"}` })));
    }
  }

  const page = el("div", {},
    el("div", { class: "row flex-between items-center flex-wrap gap-8" },
      el("div", {},
        el("h1", { class: "page-title", text: "Vulnerabilities" }),
        el("p", { class: "muted mt-0", text: "The catalog: what each vulnerability is, and where it shows up in your systems and apps. Work on it from Findings." })),
      writable ? el("button", { class: "btn", type: "button", onClick: addVulnerability }, "Add vulnerability") : null),
    el("div", { class: "card" }, createFilterBar({
      primary: [{ label: "Search", control: search }, { label: "Show", control: scope }, { label: "Severity", control: severity }],
      advanced: [{ label: "Known exploited", control: kev }, { label: "EPSS", control: epss }],
    }), chips),
    tableWrap,
    pagerWrap,
  );
  await load();
  return page;
}
