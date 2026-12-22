// Systems inventory: hosts, VMs, images, containers, services and cloud
// resources, with their open findings. Filters live in the URL.
import { el, setChildren } from "../../ui/dom/el.js";
import { toast } from "../../ui/components/toast.js";
import { createDataTable } from "../../ui/components/dataTable.js";
import { createFilterBar } from "../../ui/primitives/filters.js";
import { currentQuery, navigate, replaceQuery } from "../../router/router.js";
import { getState } from "../../state/store.js";
import { canWrite } from "../../state/permissions.js";
import { infoModal } from "../../ui/components/modal.js";
import { listImportHistory } from "../../api/imports.js";
import { listSystems } from "../../api/systems.js";
import { scanImportDialog } from "../../features/imports/importDialogs.js";
import {
  ENVIRONMENTS,
  SYSTEM_TYPES,
  capitalize,
  findingsLink,
  relativeTime,
  severityCounts,
  systemTypeLabel,
} from "../../features/findings/findingShared.js";
import { pager } from "../findings/findingsView.js";
import { systemDialog } from "./systemForm.js";

export const SYSTEM_FILTER_DEFAULTS = Object.freeze({
  search: "", quality: "", system_type: "", environment: "", cloud_provider: "", is_active: "true",
  sort: "name", order: "asc", page: "1", page_size: "50",
});

export function systemFiltersFromQuery(query) {
  const out = { ...SYSTEM_FILTER_DEFAULTS };
  for (const key of Object.keys(out)) if (query.get(key) !== null) out[key] = query.get(key);
  return out;
}

export function systemFiltersToQuery(filters) {
  const q = new URLSearchParams();
  for (const [key, def] of Object.entries(SYSTEM_FILTER_DEFAULTS)) {
    if (String(filters[key] ?? def) !== String(def)) q.set(key, String(filters[key]));
  }
  return q.toString();
}

function select(options, value, label) {
  const s = el("select", { class: "input", "aria-label": label },
    ...options.map((o) => el("option", { value: o.value, text: o.label })));
  s.value = value ?? "";
  return s;
}

export async function SystemsView() {
  const state = getState();
  const writable = canWrite(state);
  const multiTeam = (state?.session?.teams || []).length > 1 || state?.session?.user?.role === "Admin";
  let filters = systemFiltersFromQuery(currentQuery());
  let loadSeq = 0;

  const search = el("input", { class: "input", type: "search", placeholder: "Name, hostname, image, ARN", value: filters.search });
  const type = select([{ value: "", label: "Any type" }, ...SYSTEM_TYPES], filters.system_type, "Type");
  const environment = select([{ value: "", label: "Any environment" }, ...ENVIRONMENTS.map((e) => ({ value: e, label: capitalize(e) }))],
    filters.environment, "Environment");
  const cloud = select([{ value: "", label: "Any" }, { value: "aws", label: "AWS" }], filters.cloud_provider, "Cloud");
  const active = select([{ value: "true", label: "Active" }, { value: "false", label: "Retired" }, { value: "", label: "All" }],
    filters.is_active, "Lifecycle");
  const quality = select([
    { value: "", label: "Any" }, { value: "gaps", label: "Any gap" },
    { value: "unowned", label: "No owner" }, { value: "never", label: "Never seen" },
    { value: "stale", label: "Last seen over 30 days ago" },
  ], filters.quality, "Data quality");
  const controls = { quality, search, system_type: type, environment, cloud_provider: cloud, is_active: active };

  const read = () => {
    const next = { ...filters, page: "1" };
    for (const [k, c] of Object.entries(controls)) next[k] = c.value;
    return next;
  };
  let timer = null;
  search.addEventListener("input", () => { clearTimeout(timer); timer = setTimeout(() => { filters = read(); load(); }, 300); });
  for (const [k, c] of Object.entries(controls)) if (k !== "search") c.addEventListener("change", () => { filters = read(); load(); });

  const addBtn = writable ? el("button", { class: "btn primary", type: "button", onClick: async () => {
    const created = await systemDialog();
    if (created?.id) {
      toast({ title: "System added", variant: "success" });
      navigate(`/systems/${created.id}`);
    }
  } }, "Add system") : null;
  const importBtn = writable ? el("button", { class: "btn", type: "button", onClick: async () => {
    if (await scanImportDialog()) load();
  } }, "Import scan results") : null;

  async function history() {
    const body = el("div", {});
    async function show(page) {
      try {
        const data = await listImportHistory(page);
        setChildren(body, el("p", { class: "muted", text: "Completed uploads retained in the audit log. Previews are excluded." }),
          ...data.items.map(({ created_at, team_id, result: r }) =>
            el("div", { class: "card mt-8" },
              el("strong", { text: `${r.scanner} · ${r.filename}` }),
              el("div", { class: "muted", text: `${new Date(created_at).toLocaleString()} · Team #${team_id ?? "—"} · ${r.resolve_missing ? "Full rescan" : "Partial"}` }),
              el("div", { text: `${r.systems_covered ?? "—"} systems covered · ${r.findings_created ?? 0} new · ${r.findings_updated ?? 0} updated · ${r.findings_reopened ?? 0} reopened · ${r.findings_resolved ?? 0} resolved` }))),
          pager({ page, pageSize: 25, total: data.total, onPage: show }));
      } catch (e) {
        body.textContent = e.message || "Could not load import history.";
      }
    }
    await show(1);
    await infoModal({ title: "Import history", body, wide: true });
  }

  const tableWrap = el("div", { class: "mt-8" });
  const pagerWrap = el("div");

  async function load() {
    const seq = ++loadSeq;
    replaceQuery(systemFiltersToQuery(filters));
    const api = {};
    for (const [k, v] of Object.entries(filters)) if (v !== "") api[k] = v;
    try {
      const res = await listSystems({ ...api, pageSize: Number(filters.page_size) || 50 });
      if (seq !== loadSeq) return;
      const rows = res?.items || [];
      setChildren(tableWrap, createDataTable({
        density: "compact",
        sortKey: filters.sort,
        sortDir: filters.order,
        onSort: (key, dir) => { filters = { ...filters, sort: key, order: dir, page: "1" }; load(); },
        onRowClick: (s) => navigate(`/systems/${s.id}`),
        rows,
        emptyText: filters.quality || filters.search || filters.system_type || filters.environment || filters.cloud_provider
          ? "No systems match these filters."
          : "No systems yet. Import a scan (hosts, images and AWS resources become systems) or add one by hand.",
        columns: [
          { key: "name", label: "System", render: (s) => el("div", { class: "flex-col-2" },
            el("a", { href: `#/systems/${s.id}`, class: "font-semibold", text: `${s.name} · #${s.id}`, onClick: (e) => e.stopPropagation() }),
            s.identifier && s.identifier !== s.name.toLowerCase() ? el("span", { class: "muted text-sm text-truncate", title: s.identifier, text: s.identifier }) : null) },
          { key: "system_type", label: "Type", render: (s) => systemTypeLabel(s.system_type) },
          { key: "environment", label: "Environment", sortable: false, render: (s) =>
            [capitalize(s.environment), s.criticality ? `${s.criticality} criticality` : null].filter(Boolean).join(" · ") || el("span", { class: "muted", text: "-" }) },
          { key: "cloud", label: "Cloud", sortable: false, render: (s) => (s.cloud_provider
            ? el("span", { class: "text-sm", title: s.cloud_resource_id || "", text: [s.cloud_provider.toUpperCase(), s.cloud_account_id, s.cloud_region].filter(Boolean).join(" · ") })
            : el("span", { class: "muted", text: "-" })) },
          multiTeam ? { key: "team_name", label: "Team", sortable: false, render: (s) => s.team_name || "-" } : null,
          { key: "owner", label: "Owner", sortable: false, render: (s) => s.owner?.username || "Unassigned" },
          { key: "open_total", label: "Unresolved", sortable: false, render: (s) => severityCounts(s.open_by_severity,
            { link: (sev) => findingsLink({ system_id: String(s.id), severity: sev }) }) },
          { key: "last_seen_at", label: "Last seen", render: (s) => el("span", { title: s.last_seen_at || "", text: s.coverage === "never" ? "Never seen" : `${s.coverage === "stale" ? "Stale · " : ""}${relativeTime(s.last_seen_at)}` }) },
        ].filter(Boolean),
      }));
      setChildren(pagerWrap, pager({
        page: Number(filters.page) || 1, pageSize: Number(filters.page_size) || 50, total: res?.total || 0,
        onPage: (p) => { filters = { ...filters, page: String(p) }; load(); },
      }));
    } catch (e) {
      if (seq !== loadSeq) return;
      setChildren(tableWrap, el("div", { class: "card" }, el("p", { class: "text-danger", text: `Could not load systems: ${e?.message || "error"}` })));
    }
  }

  const page = el("div", {},
    el("div", { class: "row flex-between items-center flex-wrap gap-8" },
      el("div", {},
        el("h1", { class: "page-title", text: "Systems" }),
        el("p", { class: "muted mt-0", text: "Where your software runs. Each system's findings are tracked separately." })),
      el("div", { class: "row gap-8" }, writable ? el("button", { class: "btn", onClick: history }, "Import history") : null, importBtn, addBtn)),
    el("div", { class: "card" }, createFilterBar({
      primary: [{ label: "Search", control: search }, { label: "Type", control: type }, { label: "Environment", control: environment }, { label: "Data quality", control: quality }],
      advanced: [{ label: "Cloud", control: cloud }, { label: "Lifecycle", control: active }],
    })),
    tableWrap,
    pagerWrap,
  );
  await load();
  return page;
}
