import { el } from "../../../ui/dom/el.js";
import { toast } from "../../../ui/components/toast.js";
import { confirmModal, promptModal } from "../../../ui/components/modal.js";
import {
  listVulnerabilities,
  createVulnerability,
  batchUpdateVulnerabilities,
  listSavedVulnerabilityFilters,
  getDefaultVulnerabilityFilter,
  createSavedVulnerabilityFilter,
  updateSavedVulnerabilityFilter,
  deleteSavedVulnerabilityFilter,
} from "../../../api/vulnerabilities.js";
import { getState } from "../../../state/store.js";
import { listActiveUsers } from "../../../api/users.js";
import { canWrite, isAdmin } from "../../../state/permissions.js";
import { downloadReportArtifact, exportVulnerabilities, waitForReportArtifact } from "../../../api/reports.js";
import { currentPath, currentQuery, navigate, replaceQuery } from "../../../router/router.js";
import { pathOnly } from "../../../router/location.js";
import { listProducts } from "../../../api/products.js";
import {
  collectFilterValues,
  applyFilterValues,
  filtersFromQuery,
  filtersToQuery,
} from "../selectors/filterNormalization.js";
import { createFilterBar } from "../../../ui/primitives/filters.js";
import {
  STATUS_OPTIONS,
  SEVERITY_OPTIONS,
  ATTACK_COMPLEXITY_OPTIONS,
  IMPACT_OPTIONS,
  ensureProductVersions,
} from "./vulnShared.js";
import { renderVulnerabilityCard } from "./vulnCard.js";

export async function VulnListView(params = {}) {
  const state = getState();
  const writable = canWrite(state);
  const targetId = params?.id ? Number(params.id) : null;

  const searchInput = el("input", { class: "input", type: "search", placeholder: "Search by title or CVE" });
  const statusSelect = el(
    "select",
    { class: "input" },
    el("option", { value: "", text: "Status" }),
    el("option", { value: "Open,In Progress", text: "Unresolved (Open + In Progress)" }),
    ...STATUS_OPTIONS.map((s) => el("option", { value: s, text: s }))
  );
  const severitySelect = el(
    "select",
    { class: "input" },
    el("option", { value: "", text: "Severity" }),
    ...SEVERITY_OPTIONS.map((s) => el("option", { value: s, text: s }))
  );
  const attackComplexitySelect = el(
    "select",
    { class: "input" },
    el("option", { value: "", text: "Attack complexity" }),
    ...ATTACK_COMPLEXITY_OPTIONS.map((c) => el("option", { value: c, text: c }))
  );
  const confidentialitySelect = el(
    "select",
    { class: "input" },
    el("option", { value: "", text: "Confidentiality impact" }),
    ...IMPACT_OPTIONS.map((c) => el("option", { value: c, text: c }))
  );
  const integritySelect = el(
    "select",
    { class: "input" },
    el("option", { value: "", text: "Integrity impact" }),
    ...IMPACT_OPTIONS.map((c) => el("option", { value: c, text: c }))
  );
  const availabilitySelect = el(
    "select",
    { class: "input" },
    el("option", { value: "", text: "Availability impact" }),
    ...IMPACT_OPTIONS.map((c) => el("option", { value: c, text: c }))
  );
  const componentEcosystemInput = el("input", { class: "input", placeholder: "Component ecosystem (e.g. npm)" });
  const componentNameInput = el("input", { class: "input", placeholder: "Component package name" });
  const componentDepthInput = el("input", { class: "input", type: "number", min: "0", placeholder: "Max transitive depth" });
  const riskAcceptedSelect = el(
    "select",
    { class: "input", "aria-label": "Risk acceptance" },
    el("option", { value: "", text: "Any risk status" }),
    el("option", { value: "true", text: "Risk accepted" }),
    el("option", { value: "false", text: "Not accepted" }),
  );
  const knownExploitedSelect = el(
    "select",
    { class: "input", "aria-label": "Known exploited" },
    el("option", { value: "", text: "Any exploit status" }),
    el("option", { value: "true", text: "Known exploited (KEV)" }),
    el("option", { value: "false", text: "Not in KEV" }),
  );
  const productSelect = el(
    "select",
    { class: "input", "aria-label": "Product" },
    el("option", { value: "", text: "Any product" }),
  );
  const slaStateSelect = el(
    "select",
    { class: "input", "aria-label": "SLA state" },
    el("option", { value: "", text: "Any SLA state" }),
    el("option", { value: "breached", text: "Breached" }),
    el("option", { value: "due_soon", text: "Due soon" }),
    el("option", { value: "breached,due_soon", text: "Breached or due soon" }),
    el("option", { value: "on_track", text: "On track" }),
    el("option", { value: "accepted", text: "Risk accepted" }),
    el("option", { value: "met", text: "Met (resolved/closed)" }),
  );
  const epssMinInput = el("input", {
    class: "input", type: "number", min: "0", max: "1", step: "0.01", placeholder: "e.g. 0.1",
  });
  const createdFromInput = el("input", { class: "input", type: "date" });
  const createdToInput = el("input", { class: "input", type: "date" });
  const publishedFromInput = el("input", { class: "input", type: "date" });
  const publishedToInput = el("input", { class: "input", type: "date" });
  // One set of filter controls, shared by load/save/apply below (this object
  // used to be spelled out six times).
  const filterControls = {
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
    productSelect,
    slaStateSelect,
    epssMinInput,
    createdFromInput,
    createdToInput,
    publishedFromInput,
    publishedToInput,
  };

  const list = el("div", { class: "flex-col-12 mt-8" },
    el("div", { class: "muted", text: "Loading vulnerabilities..." }),
  );
  // Primary page actions live beside the title, not at the tail of the filters.
  const headerActions = el("div", { class: "page-header-actions" });
  const resultCount = el("p", { class: "muted result-count", "aria-live": "polite", text: "" });
  const selectedIds = new Set();
  let currentItems = [];

  // Paging + sorting. The list used to request page 1 only, so analysts could
  // never reach anything past the 25 most recently updated records.
  const paging = { page: 1, pageSize: 25, pages: 1 };
  const sortSelect = el("select", { class: "input max-w-170", "aria-label": "Sort by" },
    ...[
      ["updated_at", "Last updated"],
      ["severity", "Severity"],
      ["cvss_score", "CVSS"],
      ["epss_score", "EPSS"],
      ["sla_due_at", "SLA due"],
      ["created_at", "Created"],
      ["status", "Status"],
      ["title", "Title"],
    ].map(([value, text]) => el("option", { value, text })),
  );
  const orderSelect = el("select", { class: "input max-w-120", "aria-label": "Sort order" },
    el("option", { value: "desc", text: "Descending" }),
    el("option", { value: "asc", text: "Ascending" }),
  );
  const pageSizeSelect = el("select", { class: "input max-w-120", "aria-label": "Rows per page" },
    ...["25", "50", "100"].map((n) => el("option", { value: n, text: `${n} / page` })),
  );
  const prevPageBtn = el("button", { class: "btn", type: "button", "aria-label": "Previous page" }, "‹ Prev");
  const nextPageBtn = el("button", { class: "btn", type: "button", "aria-label": "Next page" }, "Next ›");
  const pageLabel = el("span", { class: "muted", "aria-live": "polite", text: "" });
  const pager = el("nav", { class: "flex-row-8 flex-wrap mt-8", "aria-label": "Vulnerability pages" },
    prevPageBtn, pageLabel, nextPageBtn,
  );
  const sortBar = el("div", { class: "flex-row-6" },
    el("span", { class: "filter-label", text: "Sort" }), sortSelect, orderSelect, pageSizeSelect,
  );
  const goToPage = (page) => {
    paging.page = Math.min(Math.max(1, page), paging.pages || 1);
    load();
  };
  prevPageBtn.addEventListener("click", () => goToPage(paging.page - 1));
  nextPageBtn.addEventListener("click", () => goToPage(paging.page + 1));
  sortSelect.addEventListener("change", () => {
    // Sensible default direction per field: urgent-first for severity and
    // scores, soonest-first for SLA due dates, A→Z for titles.
    orderSelect.value = sortSelect.value === "sla_due_at" || sortSelect.value === "title" ? "asc" : "desc";
    paging.page = 1;
    load();
  });
  orderSelect.addEventListener("change", () => { paging.page = 1; load(); });
  pageSizeSelect.addEventListener("change", () => {
    paging.pageSize = Number(pageSizeSelect.value) || 25;
    paging.page = 1;
    load();
  });

  const selectAllCheckbox = el("input", { type: "checkbox" });
  const selectedCountLabel = el("span", { class: "muted", text: "0 selected" });
  const bulkSeveritySelect = el(
    "select",
    { class: "input max-w-170", "aria-label": "Set severity on selected" },
    el("option", { value: "", text: "Severity (no change)" }),
    ...SEVERITY_OPTIONS.map((value) => el("option", { value, text: value })),
  );
  const bulkStatusSelect = el(
    "select",
    { class: "input max-w-170", "aria-label": "Set status on selected" },
    el("option", { value: "", text: "Status (no change)" }),
    ...STATUS_OPTIONS.map((value) => el("option", { value, text: value })),
  );
  // Was a bare "Assignee user ID" number field. Analysts — the role that does
  // the triage — had no way to discover that integer inside the product, so
  // the control was unusable for exactly the people who needed it.
  const bulkAssigneeSelect = el(
    "select",
    { class: "input max-w-220", id: "bulk-assignee", "aria-label": "Assign to" },
    el("option", { value: "", text: "Assignee (no change)" }),
  );
  const bulkSlaInput = el("input", { class: "input max-w-220", type: "datetime-local", id: "bulk-sla-due" });
  const applyBulkBtn = el("button", { class: "btn", type: "button" }, "Apply to selected");

  const bulkToolbar = el(
    "div",
    { class: "card mt-8 p-10 flex-row-8 flex-wrap items-center" },
    el("label", { class: "row gap-6 items-center" }, selectAllCheckbox, el("span", { text: "Select all on page" })),
    selectedCountLabel,
    bulkSeveritySelect,
    bulkStatusSelect,
    bulkAssigneeSelect,
    el("label", { class: "row gap-6 items-center" },
      el("span", { class: "filter-label", text: "SLA due" }), bulkSlaInput),
    applyBulkBtn,
  );

  const refreshSelectionUi = () => {
    selectedCountLabel.textContent = `${selectedIds.size} selected`;
    if (!currentItems.length) {
      selectAllCheckbox.checked = false;
      selectAllCheckbox.indeterminate = false;
      return;
    }
    const selectedOnPage = currentItems.filter((item) => selectedIds.has(item.id)).length;
    selectAllCheckbox.checked = selectedOnPage > 0 && selectedOnPage === currentItems.length;
    selectAllCheckbox.indeterminate = selectedOnPage > 0 && selectedOnPage < currentItems.length;
  };

  const toggleSelection = (id, checked) => {
    if (checked) selectedIds.add(id);
    else selectedIds.delete(id);
    refreshSelectionUi();
  };

  selectAllCheckbox.addEventListener("change", () => {
    if (selectAllCheckbox.checked) {
      currentItems.forEach((item) => selectedIds.add(item.id));
    } else {
      currentItems.forEach((item) => selectedIds.delete(item.id));
    }
    load();
  });

  applyBulkBtn.addEventListener("click", async () => {
    if (!selectedIds.size) {
      toast({ title: "Nothing selected", message: "Select at least one vulnerability." });
      return;
    }

    const updates = {};
    if (bulkSeveritySelect.value) updates.severity = bulkSeveritySelect.value;
    if (bulkStatusSelect.value) updates.status = bulkStatusSelect.value;
    if (bulkAssigneeSelect.value !== "") updates.assigned_to = Number(bulkAssigneeSelect.value);
    if (bulkSlaInput.value) updates.sla_due_at = new Date(bulkSlaInput.value).toISOString();

    if (!Object.keys(updates).length) {
      toast({ title: "No changes selected", message: "Choose one or more fields to update." });
      return;
    }

    applyBulkBtn.disabled = true;
    try {
      const result = await batchUpdateVulnerabilities({
        vulnerability_ids: Array.from(selectedIds),
        ...updates,
      });
      const updatedCount = Number(result?.updated_count || 0);
      const missingCount = Number(result?.missing_count || 0);
      const skippedCount = Number(result?.skipped_count || 0);
      const failedCount = Number(result?.failed_count || 0);

      if (updatedCount > 0 && missingCount === 0 && skippedCount === 0 && failedCount === 0) {
        toast({ title: "Bulk update completed", message: `Updated ${updatedCount} vulnerabilities.` });
      }
      if (missingCount > 0 || skippedCount > 0 || failedCount > 0) {
        toast({
          title: "Bulk update partial",
          message: `Updated ${updatedCount}. Missing ${missingCount}. Unchanged ${skippedCount}. Failed ${failedCount}.`,
        });
      }
      if (updatedCount === 0 && missingCount === 0 && skippedCount === 0 && failedCount === 0) {
        toast({ title: "Bulk update", message: "No vulnerabilities were changed." });
      }

      selectedIds.clear();
      refreshSelectionUi();
      await load();
    } catch (e) {
      toast({ title: "Bulk update failed", message: e?.message || "Unable to apply bulk mutation" });
    } finally {
      applyBulkBtn.disabled = false;
    }
  });

  async function load() {
    list.innerHTML = "";
    list.appendChild(el("div", { class: "muted", text: "Loading vulnerabilities..." }));
    const filters = collectFilterValues(filterControls);
    // Keep the filters in the URL (only while this list is still the page).
    if (pathOnly(currentPath()) === "/vulnerabilities") replaceQuery(filtersToQuery(filters));
    try {
      const data = await listVulnerabilities({
        ...filters,
        sort: sortSelect.value,
        order: orderSelect.value,
        page: paging.page,
        page_size: paging.pageSize,
      });

      list.innerHTML = "";
      const total = Number(data?.total ?? data?.items?.length ?? 0);
      const shown = data?.items?.length || 0;
      paging.pages = Math.max(1, Math.ceil(total / paging.pageSize));
      const first = total ? (paging.page - 1) * paging.pageSize + 1 : 0;
      resultCount.textContent = total
        ? `Showing ${first}–${first + shown - 1} of ${total} ${total === 1 ? "vulnerability" : "vulnerabilities"}`
        : "";
      pageLabel.textContent = `Page ${paging.page} of ${paging.pages}`;
      prevPageBtn.disabled = paging.page <= 1;
      nextPageBtn.disabled = paging.page >= paging.pages;
      pager.hidden = paging.pages <= 1;

      if (!data?.items?.length) {
        currentItems = [];
        refreshSelectionUi();
        resultCount.textContent = "No vulnerabilities match these filters";
        list.appendChild(el("div", { class: "muted", text: "No vulnerabilities found." }));
        return;
      }

      currentItems = data.items || [];
      refreshSelectionUi();
      data.items.forEach((v) => list.appendChild(renderVulnerabilityCard(v, load, {
        autoOpen: targetId === v.id,
        writable,
        selectedIds,
        onToggleSelect: toggleSelection,
      })));
    } catch (e) {
      list.innerHTML = "";
      currentItems = [];
      refreshSelectionUi();
      toast({ title: "Failed to load", message: e?.message || "Unable to fetch vulnerabilities" });
      list.appendChild(el("div", { class: "muted", text: "Unable to load vulnerabilities." }));
    }
  }

  const applyBtn = el("button", { class: "btn" }, "Apply filters");
  // New filters mean a new result set: start again from page 1.
  applyBtn.addEventListener("click", () => { paging.page = 1; load(); });

  const exportFormatSelect = el("select", { class: "input max-w-120", "aria-label": "Export format" },
    el("option", { value: "csv", text: "CSV" }),
    el("option", { value: "json", text: "JSON" }),
    el("option", { value: "pdf", text: "PDF" }),
  );
  const pdfLayoutSelect = el("select", { class: "input max-w-180", style: "display: none;", "aria-label": "PDF layout" },
    el("option", { value: "default", text: "Default layout" }),
    el("option", { value: "executive_summary", text: "Executive summary" }),
  );
  exportFormatSelect.addEventListener("change", () => {
    pdfLayoutSelect.style.display = exportFormatSelect.value === "pdf" ? "" : "none";
  });
  const exportBtn = el("button", { class: "btn", type: "button" }, "Export current view");
  exportBtn.addEventListener("click", async () => {
    exportBtn.disabled = true;
    const filters = collectFilterValues(filterControls);
    try {
      const fmt = exportFormatSelect.value;
      const opts = fmt === "pdf" && pdfLayoutSelect ? { pdfLayout: pdfLayoutSelect.value } : {};
      const response = await exportVulnerabilities(filters, fmt, opts);
      let artifact = response?.artifact;
      if (!artifact) throw new Error("Export artifact missing");
      if (artifact.status && artifact.status !== "ready") {
        toast({ title: "Generating report", message: "Rendering PDF — this can take a few seconds…" });
        artifact = await waitForReportArtifact(artifact.id);
      }
      if (!artifact?.download_url) throw new Error("Export artifact missing download URL");
      const blob = await downloadReportArtifact(artifact.download_url);
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `vulnerabilities_export.${artifact.format || fmt}`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      toast({ title: "Export ready", message: `Downloaded vulnerabilities ${String((artifact.format || fmt)).toUpperCase()}.` });
    } catch (e) {
      toast({ title: "Export failed", message: e?.message || "Unable to export vulnerabilities" });
    } finally {
      exportBtn.disabled = false;
    }
  });

  const savedFiltersSelect = el("select", { class: "input", "aria-label": "Saved filters" },
    el("option", { value: "", text: "Saved filters" }),
  );
  const saveCurrentBtn = el("button", { class: "btn", type: "button" }, "Save current filter");
  const setDefaultBtn = el("button", { class: "btn", type: "button" }, "Set default");
  const deleteSavedBtn = el("button", { class: "btn", type: "button" }, "Delete saved");

  let savedFilters = [];
  const refreshSavedFilters = async () => {
    const result = await listSavedVulnerabilityFilters();
    savedFilters = Array.isArray(result) ? result : result?.items || [];
    const selected = savedFiltersSelect.value;
    savedFiltersSelect.innerHTML = "";
    savedFiltersSelect.appendChild(el("option", { value: "", text: "Saved filters" }));
    savedFilters.forEach((item) => {
      const owner = item?.owner?.username ? ` (${item.owner.username})` : "";
      const sharedFlag = item.visibility === "shared" ? " [shared]" : "";
      savedFiltersSelect.appendChild(el("option", { value: String(item.id), text: `${item.name}${sharedFlag}${owner}` }));
    });
    if (savedFilters.some((item) => String(item.id) === selected)) {
      savedFiltersSelect.value = selected;
    }
  };

  saveCurrentBtn.addEventListener("click", async () => {
    const name = await promptModal({ title: "Save filter", inputLabel: "Filter name", placeholder: "Name for this saved filter", required: true });
    if (name === null) return;
    const visibility = (await promptModal({ title: "Filter visibility", inputLabel: "Visibility", defaultValue: "private", message: "Enter 'private' or 'shared'." }) || "private").toLowerCase();
    try {
      await createSavedVulnerabilityFilter({
        name: name.trim(),
        filter_json: collectFilterValues(filterControls),
        visibility,
      });
      await refreshSavedFilters();
      toast({ title: "Saved", message: "Filter preset saved." });
    } catch (e) {
      toast({ title: "Save failed", message: e?.message || "Unable to save filter preset" });
    }
  });

  savedFiltersSelect.addEventListener("change", async () => {
    const id = Number(savedFiltersSelect.value);
    if (!id) return;
    const selected = savedFilters.find((f) => f.id === id);
    if (!selected) return;
    applyFilterValues(selected.filter_json || {}, filterControls);
    await load();
  });

  setDefaultBtn.addEventListener("click", async () => {
    const id = Number(savedFiltersSelect.value);
    if (!id) {
      toast({ title: "Select filter", message: "Choose a saved filter first." });
      return;
    }
    try {
      await updateSavedVulnerabilityFilter(id, { is_default: true });
      await refreshSavedFilters();
      toast({ title: "Default updated", message: "This filter is now your default." });
    } catch (e) {
      toast({ title: "Update failed", message: e?.message || "Unable to set default filter" });
    }
  });

  deleteSavedBtn.addEventListener("click", async () => {
    const id = Number(savedFiltersSelect.value);
    if (!id) {
      toast({ title: "Select filter", message: "Choose a saved filter first." });
      return;
    }
    if (!(await confirmModal({ title: "Delete saved filter", message: "Delete selected saved filter?", confirmText: "Delete", danger: true }))) return;
    try {
      await deleteSavedVulnerabilityFilter(id);
      savedFiltersSelect.value = "";
      await refreshSavedFilters();
      toast({ title: "Deleted", message: "Saved filter deleted." });
    } catch (e) {
      toast({ title: "Delete failed", message: e?.message || "Unable to delete saved filter" });
    }
  });

  // Search / status / severity are what triage actually filters on; the CVSS
  // sub-scores and component lookups are occasional, so they go behind a
  // disclosure instead of pushing the results below the fold.
  const controls = createFilterBar({
    primary: [
      { label: "Search", control: searchInput },
      { label: "Status", control: statusSelect },
      { label: "Severity", control: severitySelect },
      { label: "Product", control: productSelect },
      { label: "SLA", control: slaStateSelect },
    ],
    advanced: [
      { label: "Min EPSS (0–1)", control: epssMinInput },
      { label: "Recorded from", control: createdFromInput },
      { label: "Recorded to", control: createdToInput },
      { label: "Published from", control: publishedFromInput },
      { label: "Published to", control: publishedToInput },
      { label: "Attack complexity", control: attackComplexitySelect },
      { label: "Confidentiality impact", control: confidentialitySelect },
      { label: "Integrity impact", control: integritySelect },
      { label: "Availability impact", control: availabilitySelect },
      { label: "Component ecosystem", control: componentEcosystemInput },
      { label: "Component package", control: componentNameInput },
      { label: "Max transitive depth", control: componentDepthInput },
      { label: "Risk acceptance", control: riskAcceptedSelect },
      { label: "Known exploited", control: knownExploitedSelect },
    ],
    actions: [applyBtn, exportFormatSelect, pdfLayoutSelect, exportBtn, savedFiltersSelect, saveCurrentBtn, setDefaultBtn, deleteSavedBtn],
  });
  controls.classList.add("my-12");

  let creationCard = null;
  if (writable) {
    const titleInput = el("input", { class: "input", placeholder: "Title", required: "true", "aria-label": "Title" });
    const cveInput = el("input", { class: "input", placeholder: "CVE-2024-0001", "aria-label": "CVE identifier" });
    const severityInput = el(
      "select",
      { class: "input", "aria-label": "Severity" },
      ...SEVERITY_OPTIONS.map((s) => el("option", { value: s, text: s, selected: s === "Medium" }))
    );
    const attackComplexityInput = el(
      "select",
      { class: "input", "aria-label": "Attack complexity" },
      ...ATTACK_COMPLEXITY_OPTIONS.map((c) => el("option", { value: c, text: c, selected: c === "Not Defined" }))
    );
    const confidentialityInput = el(
      "select",
      { class: "input", "aria-label": "Confidentiality impact" },
      ...IMPACT_OPTIONS.map((c) => el("option", { value: c, text: c, selected: c === "Not Defined" }))
    );
    const integrityInput = el(
      "select",
      { class: "input", "aria-label": "Integrity impact" },
      ...IMPACT_OPTIONS.map((c) => el("option", { value: c, text: c, selected: c === "Not Defined" }))
    );
    const availabilityInput = el(
      "select",
      { class: "input", "aria-label": "Availability impact" },
      ...IMPACT_OPTIONS.map((c) => el("option", { value: c, text: c, selected: c === "Not Defined" }))
    );
    const statusInput = el(
      "select",
      { class: "input", "aria-label": "Status" },
      ...STATUS_OPTIONS.map((s) => el("option", { value: s, text: s, selected: s === "Open" }))
    );
    const cvssInput = el("input", { class: "input", type: "number", step: "0.1", min: "0", max: "10", placeholder: "CVSS (optional)", "aria-label": "CVSS base score" });
    const publishedInput = el("input", { class: "input", type: "date", "aria-label": "Published date" });
    const modifiedInput = el("input", { class: "input", type: "date", "aria-label": "Last modified date" });
    const descInput = el("textarea", { class: "input", placeholder: "Description", "aria-label": "Description" });
    const versionSelect = el("select", { class: "input", multiple: "true", size: "6", "aria-label": "Affected product versions" });

    const fillVersions = async () => {
      const options = await ensureProductVersions();
      versionSelect.innerHTML = "";
      if (!options.length) {
        versionSelect.appendChild(el("option", { text: "No product versions available", disabled: "true" }));
        return;
      }
      options.forEach((pv) => versionSelect.appendChild(el("option", { value: pv.id, text: `${pv.product_name || "Product"} ${pv.version}` })));
    };

    const cancelBtn = el("button", { class: "btn", type: "button" }, "Cancel");
    const submitBtn = el("button", { class: "btn primary", type: "submit" }, "Save vulnerability");

    const form = el(
      "form",
      { class: "flex-col-10" },
      el("div", {}, el("div", { class: "muted", text: "Title" }), titleInput),
      el("div", {}, el("div", { class: "muted", text: "CVE" }), cveInput),
      el("div", { class: "row gap-10 flex-wrap" },
        el("div", { class: "form-field" }, el("div", { class: "muted", text: "Severity" }), severityInput),
        el("div", { class: "form-field" }, el("div", { class: "muted", text: "Attack complexity" }), attackComplexityInput),
        el("div", { class: "form-field" }, el("div", { class: "muted", text: "Confidentiality impact" }), confidentialityInput),
        el("div", { class: "form-field" }, el("div", { class: "muted", text: "Integrity impact" }), integrityInput),
        el("div", { class: "form-field" }, el("div", { class: "muted", text: "Availability impact" }), availabilityInput),
        el("div", { class: "form-field" }, el("div", { class: "muted", text: "Status" }), statusInput),
        el("div", { class: "form-field-sm" }, el("div", { class: "muted", text: "CVSS" }), cvssInput),
      ),
      el("div", { class: "row gap-10 flex-wrap" },
        el("div", { class: "form-field" }, el("div", { class: "muted", text: "Published" }), publishedInput),
        el("div", { class: "form-field" }, el("div", { class: "muted", text: "Last modified" }), modifiedInput),
      ),
      el("div", {}, el("div", { class: "muted", text: "Description" }), descInput),
      el("div", {}, el("div", { class: "muted", text: "Link product versions (optional)" }), versionSelect, el("div", { class: "muted", text: "Hold Ctrl/Cmd to select multiple" })),
      el("div", { class: "row flex-end gap-8" }, cancelBtn, submitBtn),
    );

    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      const title = titleInput.value.trim();
      if (!title) {
        toast({ title: "Title required", message: "Please enter a title." });
        titleInput.focus();
        return;
      }

      const versionIds = Array.from(versionSelect.selectedOptions || []).map((o) => Number(o.value));

      submitBtn.disabled = true;
      cancelBtn.disabled = true;
      submitBtn.textContent = "Saving...";

      try {
        await createVulnerability({
          title,
          cve_id: cveInput.value.trim() || undefined,
          severity: severityInput.value,
          attack_complexity: attackComplexityInput.value,
          confidentiality_impact: confidentialityInput.value,
          integrity_impact: integrityInput.value,
          availability_impact: availabilityInput.value,
          status: statusInput.value,
          cvss_score: cvssInput.value || undefined,
          published_date: publishedInput.value || undefined,
          last_modified_date: modifiedInput.value || undefined,
          description: descInput.value,
          affected_versions: versionIds,
        });
        toast({ title: "Vulnerability added", message: `${title} created.` });
        titleInput.value = "";
        cveInput.value = "";
        cvssInput.value = "";
        descInput.value = "";
        publishedInput.value = "";
        modifiedInput.value = "";
        attackComplexityInput.value = "Not Defined";
        confidentialityInput.value = "Not Defined";
        integrityInput.value = "Not Defined";
        availabilityInput.value = "Not Defined";
        versionSelect.selectedIndex = -1;
        creationCard.style.display = "none";
        await load();
      } catch (err) {
        toast({ title: "Failed", message: err?.message || "Unable to create vulnerability" });
      } finally {
        submitBtn.disabled = false;
        cancelBtn.disabled = false;
        submitBtn.textContent = "Save vulnerability";
      }
    });

    cancelBtn.addEventListener("click", () => {
      creationCard.style.display = "none";
    });

    creationCard = el(
      "div",
      { class: "card mt-12 mb-12", style: "display: none;" },
      el("h3", { class: "mt-0", text: "Add vulnerability" }),
      el("p", { class: "muted", text: "Create and optionally link affected product versions." }),
      form,
    );

    const addBtn = el("button", { class: "btn primary", type: "button" }, "Add vulnerability");
    addBtn.addEventListener("click", () => {
      creationCard.style.display = "block";
      fillVersions();
      titleInput.focus();
    });

    // Header, not the tail of the filter block: this was an outline button
    // sitting below "Delete saved", which made the page's primary action read
    // as its least important control.
    headerActions.appendChild(addBtn);
  }

  // Populate the bulk assignee picker once, at view load. This block used to
  // sit inside the "Save current filter" click handler, so the picker stayed
  // empty until a filter was saved and gained duplicates on every later save.
  try {
    const users = await listActiveUsers();
    const items = Array.isArray(users) ? users : (users?.items ?? []);
    items.forEach((u) => bulkAssigneeSelect.appendChild(
      el("option", { value: String(u.id), text: u.full_name || u.username || u.email || `User ${u.id}` }),
    ));
  } catch {
    // Non-fatal: the rest of the toolbar still works without the picker.
  }

  // Product filter options. Up to 100 products (the API page cap); past that
  // a product can still be filtered on from its card's link.
  try {
    const res = await listProducts({ page: 1, per_page: 100 });
    (res?.items || []).forEach((p) => productSelect.appendChild(
      el("option", { value: String(p.id), text: p.name }),
    ));
  } catch {
    // Non-fatal: the list works without the product filter.
  }

  // A failure here used to throw out of the view and leave the page blank.
  try {
    await refreshSavedFilters();
  } catch (e) {
    toast({ title: "Saved filters unavailable", message: e?.message || "Could not load saved filters." });
  }
  // Filters in the link ("#/vulnerabilities?component_name=openssl", as the
  // dependency graph produces) take precedence over the saved default.
  const linkFilters = filtersFromQuery(currentQuery());
  if (linkFilters) {
    applyFilterValues(linkFilters, filterControls);
  }
  if (!linkFilters) try {
    const defaultPayload = await getDefaultVulnerabilityFilter();
    const defaultFilter = defaultPayload?.default;
    if (defaultFilter?.id) {
      savedFiltersSelect.value = String(defaultFilter.id);
      applyFilterValues(defaultFilter.filter_json || {}, filterControls);
    }
  } catch (_e) {
    // Non-fatal
  }
  await load();

  return el(
    "div",
    { class: "card" },
    el("div", { class: "page-header" },
      el("div", { class: "flex-col" },
        el("h1", { class: "page-title", text: "Vulnerabilities" }),
        el("p", { class: "muted", text: "Review, triage, and track vulnerability records." }),
      ),
      headerActions,
    ),
    controls,
    el("div", { class: "flex-between flex-wrap gap-12" }, resultCount, sortBar),
    writable ? bulkToolbar : null,
    creationCard,
    list,
    pager,
  );
}
