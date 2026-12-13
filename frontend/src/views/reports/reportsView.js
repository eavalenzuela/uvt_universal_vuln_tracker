import { el } from "../../ui/dom/el.js";
import { toast } from "../../ui/components/toast.js";
import { confirmModal, formModal } from "../../ui/components/modal.js";
import { createDataTable } from "../../ui/components/dataTable.js";
import {
  createReportSchedule,
  createReportTemplate,
  deleteReportSchedule,
  deleteReportTemplate,
  listReportSchedules,
  listReportTemplates,
  runReportSchedule,
  updateReportSchedule,
  updateReportTemplate,
} from "../../api/reports.js";
import { listProducts } from "../../api/products.js";
import { getState } from "../../state/store.js";
import { canWrite, isAdmin } from "../../state/permissions.js";
import { downloadExport } from "../../features/reports/exportDownload.js";
import {
  choiceFitsReport,
  cleanFilters,
  describeFilters,
  matchFilterChoice,
  reportFilterChoices,
} from "../../features/reports/reportFilters.js";

const REPORT_TYPES = [
  { value: "findings", label: "Findings" },
  { value: "dashboard_summary", label: "Findings summary (counts)" },
  { value: "vulnerabilities", label: "Vulnerability catalog" },
];
const FREQUENCIES = [
  { value: "daily", label: "Daily" },
  { value: "weekly", label: "Weekly" },
];
const CHANNELS = [
  { value: "email", label: "Email" },
  { value: "slack", label: "Slack" },
];
const FORMATS = [
  { value: "csv", label: "CSV" },
  { value: "json", label: "JSON" },
  { value: "pdf", label: "PDF" },
];
const VISIBILITY = [
  { value: "private", label: "Only me" },
  { value: "team", label: "My team" },
];

const labelOf = (list, value) => list.find((o) => o.value === value)?.label || value || "—";
const items = (res) => (Array.isArray(res) ? res : res?.items || []);
const CUSTOM = "__custom";

function fmtDateTime(iso) {
  if (!iso) return "Never";
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleString();
}

function selectOf(options, value, attrs = {}) {
  return el("select", { class: "input", ...attrs },
    ...options.map((o) => el("option", { value: o.value, selected: o.value === value || undefined }, o.label)));
}

function parseRecipients(text) {
  return String(text || "").split(/[,\n]/).map((s) => s.trim()).filter(Boolean);
}

function recipientProblem(channel, recipients) {
  if (!recipients.length) return "Add at least one recipient.";
  if (channel === "email") {
    const bad = recipients.find((r) => !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(r));
    if (bad) return `"${bad}" is not an email address.`;
  } else if (recipients.length !== 1 || !/^https:\/\//.test(recipients[0])) {
    return "Slack delivery needs one incoming-webhook URL (https://hooks.slack.com/…).";
  }
  return null;
}

function statusBadge(schedule) {
  const status = schedule.last_run_status || "never";
  const cls = { success: "badge-low", failed: "badge-critical", retrying: "badge-high", never: "badge-none" }[status] || "badge-none";
  const text = { success: "Sent", failed: "Failed", retrying: "Retrying", never: "Not run yet" }[status] || status;
  return el("span", { class: `badge ${cls}`, title: schedule.last_failure_reason || "" }, text);
}

export async function ReportsView() {
  const state = getState();
  const writable = canWrite(state);
  const admin = isAdmin(state);
  const me = state?.session?.user?.id;

  let filterChoices = reportFilterChoices("findings");
  const productNames = {};
  let templates = [];

  // ---- Download now ------------------------------------------------------
  const kindSelect = selectOf(REPORT_TYPES, "findings", { "aria-label": "Report" });
  const filterSelect = el("select", { class: "input", "aria-label": "Include" });
  const formatSelect = selectOf(FORMATS, "csv", { "aria-label": "Format" });
  const layoutSelect = selectOf([
    { value: "default", label: "Standard layout" },
    { value: "executive_summary", label: "Executive summary" },
  ], "default", { "aria-label": "PDF layout", hidden: true });
  // The executive summary is a findings report.
  const syncLayout = () => { layoutSelect.hidden = formatSelect.value !== "pdf" || kindSelect.value !== "findings"; };
  formatSelect.addEventListener("change", syncLayout);
  kindSelect.addEventListener("change", () => {
    filterChoices = reportFilterChoices(kindSelect.value);
    fillFilterSelect();
    syncLayout();
  });
  const downloadBtn = el("button", { class: "btn primary", type: "button" }, "Download");

  function fillFilterSelect() {
    const current = filterSelect.value;
    filterSelect.innerHTML = "";
    filterChoices.forEach((c) => filterSelect.appendChild(el("option", { value: c.id }, c.label)));
    const fallback = kindSelect.value === "vulnerabilities" ? "catalog:mine" : "unresolved";
    filterSelect.value = filterChoices.some((c) => c.id === current) ? current : fallback;
  }

  downloadBtn.addEventListener("click", async () => {
    const choice = filterChoices.find((c) => c.id === filterSelect.value) || filterChoices[0];
    downloadBtn.disabled = true;
    try {
      const delivered = await downloadExport({
        kind: kindSelect.value,
        filters: choice.filters,
        format: formatSelect.value,
        pdfLayout: layoutSelect.hidden ? undefined : layoutSelect.value,
        onPending: () => toast({ title: "Generating report", message: "Rendering PDF — this can take a few seconds…" }),
      });
      toast({ title: "Report downloaded", message: `${labelOf(REPORT_TYPES, kindSelect.value)} (${String(delivered).toUpperCase()})`, variant: "success" });
    } catch (e) {
      toast({ title: "Download failed", message: e?.message || "Unable to build the report", variant: "error" });
    } finally {
      downloadBtn.disabled = false;
    }
  });

  const field = (label, control) => el("label", { class: "flex-col-4" }, el("span", { class: "muted", text: label }), control);
  const downloadCard = el("section", { class: "card" },
    el("h2", { text: "Download a report" }),
    el("div", { class: "row gap-12 flex-wrap items-end mt-8" },
      field("Report", kindSelect),
      field("Include", filterSelect),
      field("Format", formatSelect),
      field(" ", layoutSelect),
      downloadBtn,
    ),
    el("p", { class: "muted mt-8" },
      "To export exactly what you are looking at, use Export CSV on the ",
      el("a", { href: "#/findings" }, "Findings"),
      " page. Reports only include findings on your teams' systems; the catalog counts them the same way.",
    ),
  );

  // ---- Scheduled reports -------------------------------------------------
  const scheduleWrap = el("div", { class: "mt-8" });
  const templateWrap = el("div", { class: "flex-col-8 mt-8" });
  const templateSummary = el("summary", {}, "Report templates");

  // The report type can change inside the form, so it offers both sets.
  const formChoices = reportFilterChoices();
  function filterFieldFor(currentFilters, reportType = "findings") {
    const match = currentFilters
      ? matchFilterChoice(currentFilters, reportFilterChoices(reportType))
      : formChoices.find((c) => c.id === "unresolved");
    const options = formChoices.map((c) => ({ value: c.id, label: c.label }));
    if (currentFilters && !match) {
      options.unshift({ value: CUSTOM, label: `Keep current: ${describeFilters(currentFilters, { productNames })}` });
    }
    return {
      name: "filter", label: "Include", type: "select", options,
      value: match ? match.id : CUSTOM,
      help: "\"Catalog:\" choices are for the vulnerability catalog report; the others are for findings.",
    };
  }

  function resolveFilters(choiceId, existing) {
    if (choiceId === CUSTOM) return cleanFilters(existing || {});
    return { ...(formChoices.find((c) => c.id === choiceId)?.filters || {}) };
  }

  function filterProblem(v) {
    const choice = formChoices.find((c) => c.id === v.filter);
    if (choice && !choiceFitsReport(choice, v.report_type)) {
      return v.report_type === "vulnerabilities"
        ? "Pick a \"Catalog:\" choice for the vulnerability catalog report."
        : "\"Catalog:\" choices only apply to the vulnerability catalog report.";
    }
    return null;
  }

  async function editSchedule(schedule = null) {
    const fields = [
      { name: "name", label: "Name", required: true, value: schedule?.name || "" },
      { name: "report_type", label: "Report", type: "select", options: REPORT_TYPES, value: schedule?.report_type || "findings" },
      filterFieldFor(schedule ? schedule.filters : null, schedule?.report_type),
      { name: "frequency", label: "Send", type: "select", options: FREQUENCIES, value: schedule?.frequency || "weekly" },
      { name: "delivery_channel", label: "Deliver by", type: "select", options: CHANNELS, value: schedule?.delivery_channel || "email" },
      {
        name: "recipients", label: "Recipients", type: "textarea", rows: 2, required: !templates.length,
        value: (schedule?.recipients || []).join(", "),
        help: "Email addresses separated by commas, or one Slack incoming-webhook URL.",
      },
    ];
    if (templates.length) {
      fields.push({
        name: "report_template_id", label: "Template (overrides report, delivery and filters)", type: "select",
        options: [{ value: "", label: "None" }, ...templates.map((t) => ({ value: t.id, label: t.name }))],
        value: schedule?.report_template_id ?? "",
      });
    }
    const values = await formModal({
      title: schedule ? `Edit "${schedule.name}"` : "New scheduled report",
      message: "Scheduled reports are sent as CSV and contain only findings you can see.",
      confirmText: schedule ? "Save" : "Create",
      fields,
      validate: (v) => (v.report_template_id ? null : (filterProblem(v) || recipientProblem(v.delivery_channel, parseRecipients(v.recipients)))),
    });
    if (!values) return;
    const payload = {
      name: values.name.trim(),
      report_type: values.report_type,
      frequency: values.frequency,
      delivery_channel: values.delivery_channel,
      recipients: parseRecipients(values.recipients),
      filters: resolveFilters(values.filter, schedule?.filters),
      report_template_id: values.report_template_id ? Number(values.report_template_id) : null,
    };
    // With a template, its recipients apply unless the user typed their own.
    if (payload.report_template_id && !payload.recipients.length) delete payload.recipients;
    if (!schedule) payload.timezone = Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC";
    try {
      if (schedule) await updateReportSchedule(schedule.id, payload);
      else await createReportSchedule(payload);
      toast({ title: schedule ? "Scheduled report saved" : "Scheduled report created", variant: "success" });
      await refresh();
    } catch (e) {
      toast({ title: "Save failed", message: e?.message || "Unable to save the scheduled report", variant: "error" });
    }
  }

  async function runSchedule(schedule, btn) {
    btn.disabled = true;
    try {
      const result = await runReportSchedule(schedule.id);
      if (result?.status === "sent") {
        toast({ title: "Report sent", message: `"${schedule.name}" was delivered.`, variant: "success" });
      } else {
        const err = result?.delivery?.error;
        const reason = (typeof err === "string" ? err : err?.message) || result?.schedule?.last_failure_reason || "Delivery failed";
        toast({ title: "Report not delivered", message: String(reason), variant: "error" });
      }
      await refresh();
    } catch (e) {
      toast({ title: "Run failed", message: e?.message || "Unable to run the report", variant: "error" });
    } finally {
      btn.disabled = false;
    }
  }

  async function removeSchedule(schedule) {
    const ok = await confirmModal({
      title: "Delete scheduled report",
      message: `Stop sending "${schedule.name}"? This cannot be undone.`,
      confirmText: "Delete",
      danger: true,
    });
    if (!ok) return;
    try {
      await deleteReportSchedule(schedule.id);
      toast({ title: "Scheduled report deleted", variant: "success" });
      await refresh();
    } catch (e) {
      toast({ title: "Delete failed", message: e?.message || "Unable to delete", variant: "error" });
    }
  }

  function renderSchedules(schedules) {
    scheduleWrap.innerHTML = "";
    const canManage = (s) => admin || s.created_by === me;
    scheduleWrap.appendChild(createDataTable({
      columns: [
        { key: "name", label: "Name", sortable: false, render: (s) => el("strong", { text: s.name }) },
        { key: "report_type", label: "Report", sortable: false, render: (s) => labelOf(REPORT_TYPES, s.report_template?.report_type || s.report_type) },
        { key: "filters", label: "Include", sortable: false, render: (s) => (s.report_template ? `Template: ${s.report_template.name}` : describeFilters(s.filters, { productNames, kind: s.report_type })) },
        { key: "frequency", label: "Send", sortable: false, render: (s) => labelOf(FREQUENCIES, s.frequency) },
        {
          key: "recipients", label: "Delivered to", sortable: false,
          render: (s) => `${labelOf(CHANNELS, s.delivery_channel)}: ${s.delivery_channel === "slack" ? "webhook" : (s.recipients || []).join(", ")}`,
        },
        {
          key: "last_run_at", label: "Last run", sortable: false,
          render: (s) => el("div", { class: "flex-col-4" }, statusBadge(s),
            el("span", { class: "muted", text: fmtDateTime(s.last_run_at || s.last_attempted_at) })),
        },
      ],
      rows: schedules,
      emptyText: "No scheduled reports yet.",
      rowActions: (s) => {
        if (!canManage(s)) return el("span", { class: "muted", text: "—" });
        const runBtn = el("button", { class: "btn btn-sm", type: "button" }, "Send now");
        runBtn.addEventListener("click", () => runSchedule(s, runBtn));
        return el("div", { class: "row gap-6" },
          runBtn,
          el("button", { class: "btn btn-sm", type: "button", onclick: () => editSchedule(s) }, "Edit"),
          el("button", { class: "btn btn-sm", type: "button", onclick: () => removeSchedule(s) }, "Delete"),
        );
      },
    }));
  }

  // ---- Templates (advanced) ---------------------------------------------
  async function editTemplate(template = null) {
    const values = await formModal({
      title: template ? `Edit template "${template.name}"` : "New report template",
      message: "A template is a reusable report setup that scheduled reports can share.",
      confirmText: template ? "Save" : "Create",
      fields: [
        { name: "name", label: "Name", required: true, value: template?.name || "" },
        { name: "report_type", label: "Report", type: "select", options: REPORT_TYPES, value: template?.report_type || "findings" },
        filterFieldFor(template ? template.filters : null, template?.report_type),
        { name: "format", label: "Format", type: "select", options: FORMATS, value: template?.format || "csv" },
        { name: "delivery_channel", label: "Deliver by", type: "select", options: CHANNELS, value: template?.delivery_channel || "email" },
        {
          name: "recipients", label: "Recipients", type: "textarea", rows: 2, required: true,
          value: (template?.recipients || []).join(", "),
          help: "Email addresses separated by commas, or one Slack incoming-webhook URL.",
        },
        { name: "visibility", label: "Visible to", type: "select", options: VISIBILITY, value: template?.visibility || "private" },
      ],
      validate: (v) => filterProblem(v) || recipientProblem(v.delivery_channel, parseRecipients(v.recipients)),
    });
    if (!values) return;
    const payload = {
      name: values.name.trim(),
      report_type: values.report_type,
      format: values.format,
      delivery_channel: values.delivery_channel,
      recipients: parseRecipients(values.recipients),
      visibility: values.visibility,
      filters: resolveFilters(values.filter, template?.filters),
    };
    try {
      if (template) await updateReportTemplate(template.id, payload);
      else await createReportTemplate({ ...payload, fields: [], delivery_preferences: {} });
      toast({ title: template ? "Template saved" : "Template created", variant: "success" });
      await refresh();
    } catch (e) {
      toast({ title: "Save failed", message: e?.message || "Unable to save the template", variant: "error" });
    }
  }

  async function removeTemplate(template) {
    const ok = await confirmModal({
      title: "Delete template",
      message: `Delete "${template.name}"? Scheduled reports using it fall back to their own settings.`,
      confirmText: "Delete",
      danger: true,
    });
    if (!ok) return;
    try {
      await deleteReportTemplate(template.id);
      toast({ title: "Template deleted", variant: "success" });
      await refresh();
    } catch (e) {
      toast({ title: "Delete failed", message: e?.message || "Unable to delete", variant: "error" });
    }
  }

  function renderTemplates() {
    templateSummary.textContent = `Report templates (${templates.length})`;
    templateWrap.innerHTML = "";
    if (!templates.length) {
      templateWrap.appendChild(el("p", { class: "muted", text: "No templates yet." }));
      return;
    }
    templates.forEach((t) => {
      const mine = admin || t.owner_id === me || t.owner?.id === me;
      templateWrap.appendChild(el("div", { class: "row flex-between items-center gap-8 flex-wrap template-row" },
        el("div", { class: "flex-col-4" },
          el("strong", { text: t.name }),
          el("span", {
            class: "muted",
            text: `${labelOf(REPORT_TYPES, t.report_type)} · ${String(t.format || "csv").toUpperCase()} · ${labelOf(CHANNELS, t.delivery_channel)} · ${labelOf(VISIBILITY, t.visibility)}${t.owner?.username ? ` · by ${t.owner.username}` : ""}`,
          }),
          el("span", { class: "muted", text: describeFilters(t.filters, { productNames, kind: t.report_type }) }),
        ),
        writable && mine
          ? el("div", { class: "row gap-6" },
            el("button", { class: "btn btn-sm", type: "button", onclick: () => editTemplate(t) }, "Edit"),
            el("button", { class: "btn btn-sm", type: "button", onclick: () => removeTemplate(t) }, "Delete"))
          : null,
      ));
    });
  }

  async function refresh() {
    const [scheduleRes, templateRes] = await Promise.all([
      writable ? listReportSchedules() : Promise.resolve([]),
      listReportTemplates(),
    ]);
    templates = items(templateRes);
    if (writable) renderSchedules(items(scheduleRes));
    renderTemplates();
  }

  // Product names make older stored filters (product_id) readable.
  await listProducts({ page: 1, per_page: 100 }).then((res) => {
    items(res).forEach((p) => { productNames[String(p.id)] = p.name; });
  }).catch(() => {});
  fillFilterSelect();
  try {
    await refresh();
  } catch (e) {
    toast({ title: "Failed to load reports", message: e?.message || "Unknown error", variant: "error" });
  }

  const newScheduleBtn = el("button", { class: "btn primary", type: "button", onclick: () => editSchedule() }, "New scheduled report");
  const newTemplateBtn = el("button", { class: "btn", type: "button", onclick: () => editTemplate() }, "New template");

  return el("div", { class: "flex-col-12" },
    el("div", { class: "card" },
      el("div", { class: "page-header" },
        el("div", { class: "flex-col" },
          el("h1", { class: "page-title", text: "Reports" }),
          el("p", { class: "muted", text: "Download reports now, or have them delivered on a schedule." }),
        ),
      ),
    ),
    downloadCard,
    writable
      ? el("section", { class: "card" },
        el("div", { class: "row flex-between items-center gap-8 flex-wrap" },
          el("h2", { text: "Scheduled reports" }),
          newScheduleBtn,
        ),
        el("p", { class: "muted", text: admin ? "All scheduled reports in your teams." : "Scheduled reports you created." }),
        scheduleWrap,
      )
      : null,
    el("details", { class: "card" },
      templateSummary,
      el("p", { class: "muted mt-8", text: "Optional. Share one report setup across several schedules." }),
      writable ? el("div", { class: "mt-8" }, newTemplateBtn) : null,
      templateWrap,
    ),
  );
}
