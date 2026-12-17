import { el } from "../../ui/dom/el.js";
import { toast } from "../../ui/components/toast.js";
import { exportAuditLogsCsv, listAuditLogs } from "../../api/auditLogs.js";
import { createDataTable, createDensityToggle, createTablePagination } from "../../ui/components/dataTable.js";

export async function AdminLogsView() {
  // Fixed widths keep the filters on one line with the buttons; .input alone
  // is full-width, which stacked every filter on its own row.
  const filterStyle = "width: 170px; flex: 0 0 auto;";
  const pageSizeInput = el("input", { class: "input", type: "number", min: 1, max: 500, value: 100, "aria-label": "Page size", style: "width: 90px; flex: 0 0 auto;" });
  const actionInput = el("input", { class: "input", placeholder: "Action", "aria-label": "Filter by action", style: filterStyle });
  const tableInput = el("input", { class: "input", placeholder: "Table", "aria-label": "Filter by table", style: filterStyle });
  const ipInput = el("input", { class: "input", placeholder: "IP address", "aria-label": "Filter by IP address", style: filterStyle });
  const filtered = () => Boolean(actionInput.value.trim() || tableInput.value.trim() || ipInput.value.trim());
  const refreshBtn = el("button", { class: "btn" }, "Refresh logs");
  const exportBtn = el("button", { class: "btn" }, "Export CSV");
  const tableContainer = el("div", { class: "flex-col-8" });
  const paginationContainer = el("div");

  let currentPage = 1;
  let density = "comfortable";

  const columns = [
    {
      key: "action",
      label: "Action",
      render: (log) => el("span", { class: "font-bold", text: log.action || "(unknown)" }),
    },
    {
      key: "table_name",
      label: "Table",
      render: (log) => log.table_name || "n/a",
    },
    {
      key: "record_id",
      label: "Record ID",
      render: (log) => String(log.record_id ?? "-"),
    },
    {
      key: "actor",
      label: "Actor",
      render: (log) => log.user?.username || "Unknown",
    },
    {
      key: "ip_address",
      label: "Source",
      // The IP the request came from; hover for the browser or client.
      render: (log) => log.ip_address
        ? el("span", { title: log.user_agent || "", text: log.ip_address })
        : el("span", { class: "muted", title: "Background job or command line", text: "\u2014" }),
    },
    {
      key: "created_at",
      label: "Timestamp",
      render: (log) => el("span", { style: "white-space: nowrap", text: (log.created_at || "").replace("T", " ").slice(0, 19) }),
    },
    {
      key: "details",
      label: "Details",
      sortable: false,
      render: (log) => {
        const detail = [];
        if (log.new_values?.reason) detail.push(`Reason: ${log.new_values.reason}`);
        if (log.new_values?.impersonated) detail.push(`Impersonated: ${log.new_values.impersonated}`);
        if (log.old_values?.password_reset || log.action === "RESET_PASSWORD") detail.push("Password reset");
        if (log.action === "TOGGLE_ACTIVE") detail.push(`Active: ${log.new_values?.is_active}`);
        if (!detail.length) return "\u2014";
        return el("span", { class: "font-semibold", text: detail.join(" \u2022 ") });
      },
    },
  ];

  const densityToggle = createDensityToggle(density, (newDensity) => {
    density = newDensity;
    load();
  });

  async function load() {
    tableContainer.innerHTML = "";
    tableContainer.appendChild(
      createDataTable({ columns, rows: [], loading: true, density }),
    );
    paginationContainer.innerHTML = "";

    try {
      const pageSize = Math.min(Math.max(parseInt(pageSizeInput.value || "0", 10) || 100, 1), 500);
      const res = await listAuditLogs({
        page: currentPage,
        page_size: pageSize,
        action: actionInput.value.trim() || undefined,
        table: tableInput.value.trim() || undefined,
        ip: ipInput.value.trim() || undefined,
      });

      const items = res?.items || [];
      const total = res?.total || 0;
      const page = res?.page || currentPage;
      const effectiveSize = res?.page_size || pageSize;
      const totalPages = Math.max(1, Math.ceil(total / effectiveSize));

      currentPage = page;

      tableContainer.innerHTML = "";
      tableContainer.appendChild(
        createDataTable({
          columns,
          rows: items,
          emptyText: filtered() ? "No audit entries match these filters." : "No audit logs yet.",
          density,
        }),
      );

      paginationContainer.innerHTML = "";
      paginationContainer.appendChild(
        createTablePagination({
          page,
          totalPages,
          total,
          onPage: (newPage) => {
            currentPage = newPage;
            load();
          },
        }),
      );
    } catch (e) {
      tableContainer.innerHTML = "";
      toast({ title: "Failed to load logs", message: e?.message || "Unable to fetch audit logs" });
      tableContainer.appendChild(el("div", { class: "muted", text: "Unable to load audit logs." }));
    }
  }

  refreshBtn.addEventListener("click", () => {
    currentPage = 1;
    load();
  });
  for (const input of [actionInput, tableInput, ipInput]) {
    input.addEventListener("keydown", (event) => {
      if (event.key !== "Enter") return;
      currentPage = 1;
      load();
    });
  }

  exportBtn.addEventListener("click", async () => {
    exportBtn.disabled = true;
    try {
      const blob = await exportAuditLogsCsv({
        action: actionInput.value.trim() || undefined,
        table: tableInput.value.trim() || undefined,
        ip: ipInput.value.trim() || undefined,
      });
      const objectUrl = URL.createObjectURL(blob);
      const link = el("a", { href: objectUrl, download: "audit-logs.csv" });
      document.body.appendChild(link);
      link.click();
      link.remove();
      URL.revokeObjectURL(objectUrl);
      toast({ title: "Export ready", message: "audit-logs.csv downloaded (current filters applied)." });
    } catch (e) {
      toast({ title: "Export failed", message: e?.message || "Unable to export audit logs" });
    } finally {
      exportBtn.disabled = false;
    }
  });

  await load();

  return el("div", { class: "flex-col-12" },
    el("div", { class: "card" },
      el("h1", { class: "page-title", text: "Admin: Logs" }),
      el("p", { class: "muted", text: "Review sensitive actions, including sign-ins, impersonation, access changes and password resets, with the IP each came from." }),
    ),
    el("div", { class: "card" },
      el("div", { class: "row items-center gap-8 flex-wrap" },
        el("div", { class: "font-bold", text: "Audit log feed" }),
        el("div", { class: "muted", text: "Latest entries from audit_logs" }),
        el("div", { class: "spacer" }),
        actionInput,
        tableInput,
        ipInput,
        el("label", { class: "muted", text: "Rows/page" }),
        pageSizeInput,
        densityToggle,
        refreshBtn,
        exportBtn,
      ),
      tableContainer,
      paginationContainer,
    ),
  );
}
