// Findings: every vulnerability on every system you can see, in one dense,
// filterable table. Filters live in the URL, so links and reloads keep them.
import { el, setChildren } from "../../ui/dom/el.js";
import { toast } from "../../ui/components/toast.js";
import { createDataTable } from "../../ui/components/dataTable.js";
import { createFilterBar } from "../../ui/primitives/filters.js";
import { currentQuery, navigate, replaceQuery } from "../../router/router.js";
import { getState } from "../../state/store.js";
import { canWrite } from "../../state/permissions.js";
import { bulkUpdateFindings, findingsSummary, listFindings } from "../../api/findings.js";
import { getSystem } from "../../api/systems.js";
import { getVulnerability } from "../../api/vulnerabilities.js";
import { downloadExport } from "../../features/reports/exportDownload.js";
import { campaignPanel } from "../../features/findings/campaigns.js";
import { scanImportDialog } from "../../features/imports/importDialogs.js";
import {
  ENVIRONMENTS,
  FINDING_FILTER_DEFAULTS,
  FINDING_STATUSES,
  SEVERITIES,
  SLA_STATES,
  SYSTEM_TYPES,
  capitalize,
  findingFiltersFromQuery,
  findingFiltersToApi,
  findingFiltersToQuery,
  formatDate,
  kevBadge,
  packageLine,
  relativeTime,
  severityBadge,
  slaBadge,
  statusPill,
  systemTypeLabel,
} from "../../features/findings/findingShared.js";

function select(options, value, label) {
  const s = el("select", { class: "input", "aria-label": label },
    ...options.map((o) => (typeof o === "string" ? { value: o, label: o } : o))
      .map((o) => el("option", { value: o.value, text: o.label })));
  if (value && !Array.from(s.options).some((o) => o.value === value)) s.append(el("option", { value, text: value }));
  s.value = value ?? "";
  return s;
}

export function pager({ page, pageSize, total, onPage }) {
  const pages = Math.max(1, Math.ceil((total || 0) / pageSize));
  const first = total ? (page - 1) * pageSize + 1 : 0;
  const last = Math.min(total, page * pageSize);
  return el("div", { class: "row gap-8 items-center mt-8" },
    el("span", { class: "muted", text: total ? `${first}–${last} of ${total}` : "No results" }),
    el("div", { class: "spacer" }),
    el("button", { class: "btn btn-sm", type: "button", disabled: page <= 1 ? "disabled" : null,
      "aria-label": "Previous page", onClick: () => onPage(page - 1) }, "‹ Prev"),
    el("span", { class: "muted", text: `Page ${page} of ${pages}` }),
    el("button", { class: "btn btn-sm", type: "button", disabled: page >= pages ? "disabled" : null,
      "aria-label": "Next page", onClick: () => onPage(page + 1) }, "Next ›"),
  );
}

export async function FindingsView() {
  const state = getState();
  const writable = canWrite(state);
  let filters = findingFiltersFromQuery(currentQuery());
  const selected = new Set();
  let rows = [];
  let loadSeq = 0;

  // --- controls ------------------------------------------------------------
  const search = el("input", { class: "input", type: "search", placeholder: "CVE, title, system, package", value: filters.search });
  const status = select([
    { value: "Open,In Progress", label: "Unresolved" },
    { value: "all", label: "Any status" },
    ...FINDING_STATUSES.map((s) => ({ value: s, label: s })),
  ], filters.status, "Status");
  const severity = select([{ value: "", label: "Any severity" },
    { value: "Critical,High", label: "Critical + High" }, ...SEVERITIES.map((s) => ({ value: s, label: s }))],
  filters.severity, "Severity");
  const sla = select([{ value: "", label: "Any SLA state" }, { value: "breached,due_soon", label: "Breached or due soon" },
    ...SLA_STATES], filters.sla_state, "SLA");
  const assigned = select([{ value: "", label: "Anyone" }, { value: "me", label: "Me" },
    { value: "unassigned", label: "Unassigned" }], filters.assigned_to, "Assigned to");
  const systemType = select([{ value: "", label: "Any type" }, ...SYSTEM_TYPES], filters.system_type, "System type");
  const environment = select([{ value: "", label: "Any environment" },
    ...ENVIRONMENTS.map((e) => ({ value: e, label: capitalize(e) }))], filters.environment, "Environment");
  const accepted = select([{ value: "", label: "Any" }, { value: "true", label: "Accepted" },
    { value: "false", label: "Not accepted" }], filters.risk_accepted, "Risk acceptance");
  const signoff = select([{ value: "", label: "Any" }, { value: "false", label: "Awaiting sign-off" },
    { value: "true", label: "Signed off" }], filters.risk_signed_off, "Admin sign-off");
  const kev = select([{ value: "", label: "Any" }, { value: "true", label: "Known exploited only" }],
    filters.known_exploited, "Known exploited");

  const controls = { search, status, severity, sla_state: sla, assigned_to: assigned, system_type: systemType,
    environment, risk_accepted: accepted, risk_signed_off: signoff, known_exploited: kev };

  function readControls() {
    const next = { ...filters, page: "1" };
    for (const [key, control] of Object.entries(controls)) next[key] = control.value;
    return next;
  }

  let searchTimer = null;
  search.addEventListener("input", () => {
    clearTimeout(searchTimer);
    searchTimer = setTimeout(() => { filters = readControls(); load(); }, 300);
  });
  for (const [key, control] of Object.entries(controls)) {
    if (key !== "search") control.addEventListener("change", () => { filters = readControls(); load(); });
  }

  const resetBtn = el("button", { class: "btn", type: "button", onClick: () => {
    filters = { ...FINDING_FILTER_DEFAULTS };
    for (const [key, control] of Object.entries(controls)) control.value = filters[key];
    load();
  } }, "Reset");

  const exportBtn = el("button", { class: "btn", type: "button", onClick: async () => {
    try {
      const api = findingFiltersToApi(filters);
      delete api.page; delete api.page_size;
      await downloadExport({ kind: "findings", filters: api, format: "csv" });
    } catch (e) {
      toast({ title: "Export failed", message: e?.message || "", variant: "error" });
    }
  } }, "Export CSV");
  const importBtn = writable
    ? el("button", { class: "btn", type: "button", onClick: async () => { if (await scanImportDialog()) load(); } }, "Import scan results")
    : null;

  const filterBar = createFilterBar({
    primary: [
      { label: "Search", control: search },
      { label: "Status", control: status },
      { label: "Severity", control: severity },
      { label: "SLA", control: sla },
      { label: "Assigned to", control: assigned },
    ],
    advanced: [
      { label: "System type", control: systemType },
      { label: "Environment", control: environment },
      { label: "Risk acceptance", control: accepted },
      { label: "Admin sign-off", control: signoff },
      { label: "Known exploited", control: kev },
    ],
    actions: [resetBtn, exportBtn, importBtn].filter(Boolean),
  });

  // --- layout ----------------------------------------------------------------
  const campaigns = campaignPanel({
    writable,
    onFilter: (id) => {
      filters = { ...FINDING_FILTER_DEFAULTS, status: "all", campaign_id: String(id) };
      for (const [key, control] of Object.entries(controls)) control.value = filters[key];
      load();
    },
    onSaved: () => { selected.clear(); load(); },
  });
  const scopeChips = el("div", { class: "row gap-8 flex-wrap" });
  const summaryWrap = el("div", { class: "summary-strip mt-8", "aria-label": "Unresolved findings summary" });
  const bulkBar = el("div", { class: "card action-bar mt-8", role: "group", "aria-label": "Bulk actions", hidden: "hidden" });
  const tableWrap = el("div", { class: "mt-8" });
  const pagerWrap = el("div");

  async function chipFor(key, fetcher, label) {
    if (!filters[key]) return null;
    let name = `#${filters[key]}`;
    try { name = label(await fetcher(Number(filters[key]))); } catch { /* keep the id */ }
    return el("span", { class: "chip" }, name,
      el("button", { class: "chip-remove", type: "button", "aria-label": `Remove filter ${name}`,
        onClick: () => { filters = { ...filters, [key]: "", page: "1" }; load(); } }, "×"));
  }

  async function renderChips() {
    await campaigns.refresh();
    const chips = await Promise.all([
      chipFor("campaign_id", campaigns.label, (name) => `Campaign: ${name}`),
      chipFor("system_id", getSystem, (s) => `System: ${s.name}`),
      chipFor("vulnerability_id", getVulnerability, (v) => `Vulnerability: ${v.cve_id || v.title}`),
    ]);
    setChildren(scopeChips, ...chips.filter(Boolean));
  }

  function tile(label, value, nextFilters, cls = "") {
    return el("button", { class: `summary-tile ${cls}`, disabled: value ? null : "disabled", type: "button", title: `Show: ${label}`,
      onClick: () => {
        filters = { ...filters, ...nextFilters, page: "1" };
        for (const [key, control] of Object.entries(controls)) control.value = filters[key];
        load();
      } },
    el("span", { class: "summary-value", text: String(value ?? 0) }),
    el("span", { class: "summary-label", text: label }));
  }

  function renderSummary(s) {
    if (!s) { setChildren(summaryWrap); return; }
    const open = { status: "Open,In Progress" };
    setChildren(summaryWrap, 
      tile("Unresolved", s.open_total, open),
      tile("Critical", s.open_by_severity?.Critical, { ...open, severity: "Critical" }, "tile-critical"),
      tile("High", s.open_by_severity?.High, { ...open, severity: "High" }, "tile-high"),
      tile("SLA breached", s.sla?.breached, { ...open, sla_state: "breached" }, "tile-breached"),
      tile("Due soon", s.sla?.due_soon, { ...open, sla_state: "due_soon" }),
      tile("Known exploited", s.known_exploited_open, { ...open, known_exploited: "true" }),
      tile("Unassigned", s.unassigned_open, { ...open, assigned_to: "unassigned" }),
      tile("Awaiting sign-off", s.risk?.awaiting_signoff, { ...open, risk_signed_off: "false" }),
    );
  }

  function renderBulkBar() {
    if (!writable || !selected.size) { bulkBar.setAttribute("hidden", "hidden"); return; }
    bulkBar.removeAttribute("hidden");
    const statusPick = select([{ value: "", label: "Set status…" }, ...FINDING_STATUSES.map((s) => ({ value: s, label: s }))], "", "Set status");
    const me = state?.session?.user?.id;
    async function apply(changes, label) {
      try {
        const res = await bulkUpdateFindings([...selected], changes);
        const failed = (res?.errors?.length || 0) + (res?.not_found?.length || 0);
        toast({ title: `${label}: ${res?.updated ?? 0} updated`, message: failed ? `${failed} could not be changed.` : "",
          variant: failed ? "warning" : "success" });
        selected.clear();
        await load();
      } catch (e) {
        toast({ title: "Bulk update failed", message: e?.message || "", variant: "error" });
      }
    }
    statusPick.addEventListener("change", () => { if (statusPick.value) apply({ status: statusPick.value }, `Status ${statusPick.value}`); });
    setChildren(bulkBar, 
      el("strong", { text: `${selected.size} selected` }),
      statusPick,
      ...campaigns.actions([...selected]),
      me ? el("button", { class: "btn", type: "button", onClick: () => apply({ assigned_to: me }, "Assigned to you") }, "Assign to me") : null,
      el("button", { class: "btn", type: "button", onClick: () => apply({ assigned_to: null }, "Unassigned") }, "Unassign"),
      el("button", { class: "btn", type: "button", onClick: () => { selected.clear(); renderTable(); renderBulkBar(); } }, "Clear selection"),
    );
  }

  function selectBox(row) {
    const box = el("input", { type: "checkbox", "aria-label": `Select finding ${row.id}`, checked: selected.has(row.id) ? "checked" : null });
    box.addEventListener("click", (e) => e.stopPropagation());
    box.addEventListener("change", () => {
      if (box.checked) selected.add(row.id); else selected.delete(row.id);
      renderBulkBar();
    });
    return box;
  }

  function renderTable() {
    const columns = [
      writable ? { key: "__select", label: "", sortable: false, width: "32px", render: selectBox } : null,
      { key: "severity", label: "Severity", render: (f) => el("span", { class: "row gap-4" }, severityBadge(f.severity),
        f.severity_override ? el("span", { class: "muted", title: `Overridden from ${f.vulnerability_severity || "-"}`, text: "*" }) : null) },
      { key: "cve_id", label: "Vulnerability", render: (f) => el("div", { class: "flex-col-2" },
        el("a", { href: `#/findings/${f.id}`, class: "font-semibold", text: f.vulnerability?.cve_id || f.vulnerability?.title || `#${f.vulnerability_id}`,
          onClick: (e) => e.stopPropagation() }),
        f.vulnerability?.cve_id ? el("span", { class: "muted text-truncate", text: f.vulnerability?.title || "" }) : null,
        el("span", { class: "row gap-4" }, kevBadge(f.vulnerability))) },
      { key: "system", label: "System", render: (f) => el("div", { class: "flex-col-2" },
        el("a", { href: `#/systems/${f.system_id}`, text: f.system?.name || `#${f.system_id}`, onClick: (e) => e.stopPropagation() }),
        el("span", { class: "muted", text: [systemTypeLabel(f.system?.system_type), f.system?.environment].filter(Boolean).join(" · ") })) },
      { key: "package", label: "Package", sortable: false, render: (f) => el("span", { class: "text-mono text-sm", text: packageLine(f) }) },
      { key: "status", label: "Status", render: (f) => el("span", { class: "row gap-4" }, statusPill(f.status),
        f.risk_approval_pending ? el("span", { class: "badge badge-none" }, "Approval pending") : null,
        f.risk_accepted ? el("span", { class: "badge badge-sla-accepted", title: `Until ${formatDate(f.risk_accepted_until)}` }, "Accepted") : null) },
      { key: "sla_due_at", label: "SLA", render: (f) => el("div", { class: "flex-col-2" },
        el("span", { class: "row gap-4" }, slaBadge(f.sla_state)),
        el("span", { class: "muted", text: f.sla_due_at ? formatDate(f.sla_due_at) : "" })) },
      { key: "assignee", label: "Assignee", sortable: false, render: (f) => f.assignee?.username || el("span", { class: "muted", text: "-" }) },
      { key: "last_seen_at", label: "Last seen", render: (f) => el("span", { title: f.last_seen_at || "", text: relativeTime(f.last_seen_at) }) },
    ].filter(Boolean);
    setChildren(tableWrap, createDataTable({
      columns,
      rows,
      density: "compact",
      sortKey: filters.sort,
      sortDir: filters.order,
      onSort: (key, dir) => { filters = { ...filters, sort: key, order: dir, page: "1" }; load(); },
      onRowClick: (f) => navigate(`/findings/${f.id}`),
      emptyText: filters.status === "Open,In Progress" && !filters.search
        ? "No unresolved findings match. Findings appear when scans are imported, webhooks deliver results, or an analyst records one on a system."
        : "No findings match these filters.",
    }));
  }

  async function load() {
    const seq = ++loadSeq;
    replaceQuery(findingFiltersToQuery(filters));
    const api = findingFiltersToApi(filters);
    const summaryParams = { ...api };
    delete summaryParams.status;
    delete summaryParams.page; delete summaryParams.page_size; delete summaryParams.sort; delete summaryParams.order;
    tableWrap.setAttribute("aria-busy", "true");
    try {
      const [list, summary] = await Promise.all([
        listFindings(api),
        findingsSummary(summaryParams).catch(() => null),
        renderChips(),
      ]);
      if (seq !== loadSeq) return;
      rows = list?.items || [];
      const visible = new Set(rows.map((r) => r.id));
      for (const id of [...selected]) if (!visible.has(id)) selected.delete(id);
      renderSummary(summary);
      renderTable();
      renderBulkBar();
      setChildren(pagerWrap, pager({
        page: Number(filters.page) || 1, pageSize: Number(filters.page_size) || 50, total: list?.total || 0,
        onPage: (p) => { filters = { ...filters, page: String(p) }; load(); },
      }));
    } catch (e) {
      if (seq !== loadSeq) return;
      setChildren(tableWrap, el("div", { class: "card" }, el("p", { class: "text-danger", text: `Could not load findings: ${e?.message || "error"}` })));
    } finally {
      if (seq === loadSeq) tableWrap.removeAttribute("aria-busy");
    }
  }

  const page = el("div", { class: "page" },
    el("div", { class: "row flex-between items-center" },
      el("div", {},
        el("h1", { class: "page-title", text: "Findings" }),
        el("p", { class: "muted mt-0", text: "Vulnerabilities on your systems. Each finding has its own status, owner, SLA and risk decision." })),
    ),
    el("div", { class: "card" }, filterBar),
    campaigns.panel,
    scopeChips,
    summaryWrap,
    bulkBar,
    tableWrap,
    pagerWrap,
  );
  await load();
  return page;
}
