// Dashboard widgets. Since v4.6.0 every number here is about findings (a
// vulnerability on one of your systems), scoped to your teams like the
// Findings page; each widget links into that page.
import { el } from "../../../ui/dom/el.js";
import { navigate } from "../../../router/router.js";
import { getDashboardSummary } from "../../../api/reports.js";
import { findingsSummary, listFindings } from "../../../api/findings.js";
import { findingsLink } from "../../findings/findingShared.js";
import { findingLabel, riskSeries, formatAge, formatDate, parseDueHorizon, parseFilterList } from "../selectors/dashboardLogic.js";
import { loadRiskTrendData } from "../effects/dashboardEffects.js";
import {
  STATUS_OPTIONS,
  SEVERITY_OPTIONS,
  DASHBOARD_SUMMARY_POLL_MS,
  renderSparkline,
  severityBadge,
} from "./dashboardConstants.js";

const csv = (values) => (values?.length ? values.join(",") : undefined);

/** The widget's free-text filter ("Open,Critical") as findings API params. */
function filterParams(widgetSettings) {
  return {
    status: csv(parseFilterList(widgetSettings.filter, STATUS_OPTIONS)),
    severity: csv(parseFilterList(widgetSettings.filter, SEVERITY_OPTIONS)),
  };
}

function message(node, text) {
  node.replaceChildren(el("div", { class: "muted", text }));
}

function openFindingButton(finding) {
  return el("button", { class: "btn", text: "Open", onClick: () => navigate(`/findings/${finding.id}`) });
}

function findingTitle(finding, sub) {
  return el("div", { class: "flex-col-2" },
    el("span", { class: "font-semibold", text: findingLabel(finding) }),
    el("span", { class: "muted", text: sub }),
  );
}

/** Link to the Findings page with the same filters (no status filter = all). */
function viewAll(filters, text = "View all findings") {
  return el("a", { class: "muted", href: `#${findingsLink({ ...filters, status: filters.status || "all" })}`, text });
}

export function renderRiskOverviewWidget(widgetSettings) {
  const container = el("div", { class: "flex-col-10" });
  const content = el("div", { class: "muted", text: "Loading risk overview..." });
  container.append(content);
  let syncing = false;

  const render = (summary) => {
    const counts = (summary?.trend?.buckets || []).map((bucket) => bucket.count || 0);
    const totalUpdates = counts.reduce((sum, value) => sum + value, 0);
    const status = summary.scope?.status;
    const scope = { status: status || "all", severity: summary.scope?.severity || "" };
    const tile = (label, value, cls, severity) => el("a", { class: "widget-surface",
      href: `#${findingsLink({ ...scope, severity: severity || scope.severity })}` },
      el("div", { class: "muted", text: label }),
      el("div", { class: cls, text: value ?? 0 }),
    );
    content.replaceChildren(
      el("div", { class: "widget-kpi-grid" },
        // Name what is being counted: the widget's status filter applies.
        tile(status === "Open,In Progress" ? "Unresolved findings" : status ? `${status} findings` : "Findings", summary.total, "kpi-value"),
        ...["Critical", "High"].filter((s) => !scope.severity || scope.severity.split(",").includes(s))
          .map((s) => tile(s, summary.by_severity?.[s], `kpi-value-${s.toLowerCase()}`, s)),
      ),
      el("div", { class: "widget-surface flex-row-12" },
        el("div", { class: "flex-col-4" },
          el("div", { class: "muted", text: `Updated (${widgetSettings.range})` }),
          el("div", { class: "font-semibold", style: "font-size:16px;", text: `${totalUpdates} findings` }),
        ),
        renderSparkline(counts),
      ),
    );
  };

  const load = async () => {
    if (syncing) return;
    syncing = true;
    try {
      const { status, severity } = filterParams(widgetSettings);
      render(await getDashboardSummary({
        status, severity,
        group_by: widgetSettings.grouping || "Severity",
        range: widgetSettings.range,
      }));
    } catch (error) {
      console.warn("Unable to load risk overview.", error);
      message(content, "Unable to load risk overview.");
    } finally {
      syncing = false;
    }
  };

  load();
  // The dashboard re-creates widgets on every layout change: stop polling
  // once this instance has left the DOM.
  const pollTimer = setInterval(() => {
    if (!container.isConnected) {
      clearInterval(pollTimer);
      return;
    }
    load();
  }, DASHBOARD_SUMMARY_POLL_MS);
  return container;
}

export function renderRecentlyUpdatedWidget(widgetSettings) {
  const container = el("div", { class: "flex-col-8" });
  const list = el("div", { class: "muted", text: "Loading updates..." });
  container.append(list);

  (async () => {
    try {
      const params = filterParams(widgetSettings);
      const data = await listFindings({ ...params, sort: "updated_at", order: "desc", page_size: 8 });
      const items = data.items || [];
      if (!items.length) {
        message(list, "No findings yet.");
        return;
      }
      list.replaceChildren(
        ...items.map((f) => el("div", { class: "flex-between gap-8 widget-row" },
          findingTitle(f, `${f.status} · updated ${formatAge(f.updated_at) === "Today" ? "today" : `${formatAge(f.updated_at)} ago`}`),
          el("div", { class: "flex-row-6" }, severityBadge(f.severity), openFindingButton(f)),
        )),
        viewAll({ ...params, sort: "updated_at", order: "desc" }),
      );
    } catch (error) {
      console.warn("Unable to load updates.", error);
      message(list, "Unable to load recent updates.");
    }
  })();
  return container;
}

export function renderSlaWidget(widgetSettings) {
  const container = el("div", { class: "flex-col-8" });
  const list = el("div", { class: "muted", text: "Loading SLA items..." });
  container.append(list);

  (async () => {
    try {
      const params = filterParams(widgetSettings);
      params.status = params.status || "Open,In Progress";
      const [data, summary] = await Promise.all([
        listFindings({ ...params, sla_state: "breached,due_soon,on_track", sort: "sla_due_at", order: "asc", page_size: 8 }),
        findingsSummary(params),
      ]);
      const bySeverity = Object.entries(summary.breaches_by_severity || {}).map(([name, count]) =>
        ({ name, count, filters: { severity: name } }));
      const byOwner = (summary.breaches_by_owner || []).map(({ id, name, count }) =>
        ({ name, count, filters: { assigned_to: String(id ?? "unassigned") } }));
      const rollupColumn = (title, groups) => el("div", { class: "flex-col-4" },
        el("div", { class: "font-semibold", text: title }),
        ...(groups.length
          ? groups.map(({ name, count, filters }) => viewAll({ ...params, ...filters, sla_state: "breached" }, `${name}: ${count}`))
          : [el("div", { class: "muted", text: "No breaches." })]),
      );

      const horizon = parseDueHorizon(widgetSettings.range);
      const now = new Date();
      const dueSoon = (data.items || [])
        .filter((f) => f.sla_due_at && f.sla_state !== "accepted")
        .map((f) => ({ ...f, dueDate: new Date(f.sla_due_at) }))
        .filter((f) => !Number.isNaN(f.dueDate.getTime()) && (!horizon || f.dueDate <= horizon))
        .slice(0, 8);

      const rows = dueSoon.map((f) => {
        const days = Math.ceil((f.dueDate - now) / (1000 * 60 * 60 * 24));
        return el("div", { class: "widget-grid-sla widget-row" },
          findingTitle(f, `Due ${formatDate(f.dueDate)}`),
          severityBadge(f.severity),
          el("div", { class: "muted", text: days < 0 ? `Overdue by ${Math.abs(days)}d` : `${days}d left` }),
          openFindingButton(f),
        );
      });
      list.replaceChildren(
        el("div", { class: "widget-surface widget-rollup" },
          rollupColumn("Breaches by severity", bySeverity),
          rollupColumn("Top owners by breaches", byOwner),
        ),
        ...(rows.length ? rows : [el("div", { class: "muted", text: "No upcoming SLA deadlines." })]),
        viewAll({ ...params, sort: "sla_due_at", order: "asc" }),
      );
    } catch (error) {
      console.warn("Unable to load SLA widget.", error);
      message(list, "Unable to load SLA items.");
    }
  })();
  return container;
}

/** Systems (or system types) with the most open findings. */
export function renderTopAssetsWidget(widgetSettings) {
  const container = el("div", { class: "flex-col-8" });
  const list = el("div", { class: "muted", text: "Loading affected systems..." });
  container.append(list);

  (async () => {
    try {
      const { severity } = filterParams(widgetSettings);
      const summary = await findingsSummary({ severity });
      const byType = widgetSettings.grouping === "System type";
      const entries = byType
        ? Object.entries(summary.open_by_system_type || {}).map(([label, count]) => ({
          label, count, href: `#${findingsLink({ severity, system_type: label, status: "Open,In Progress" })}`,
        }))
        : (summary.top_systems || []).map((s) => ({ label: s.name, count: s.open, href: `#${findingsLink({ severity, system_id: String(s.system_id) })}` }));
      const sorted = entries.sort((a, b) => b.count - a.count).slice(0, 6);
      if (!sorted.length) {
        message(list, "No unresolved findings.");
        return;
      }
      const max = Math.max(...sorted.map((entry) => entry.count), 1);
      list.replaceChildren(...sorted.map((entry) => el("div", { class: "flex-col-4 widget-row" },
        el("div", { class: "flex-between gap-8" },
          el("a", { class: "font-semibold", href: entry.href, text: entry.label }),
          el("span", { class: "muted", text: `${entry.count} unresolved` }),
        ),
        el("div", { class: "progress-track" },
          el("div", { class: "progress-fill", style: `width:${(entry.count / max) * 100}%;` }),
        ),
      )));
    } catch (error) {
      console.warn("Unable to load top affected systems.", error);
      message(list, "Unable to load top affected systems.");
    }
  })();
  return container;
}

export function renderRiskTrendsWidget(widgetSettings) {
  const container = el("div", { class: "flex-col-8" });
  const body = el("div", { class: "muted", text: "Loading risk trend data..." });
  container.append(body);

  (async () => {
    try {
      const data = await loadRiskTrendData(widgetSettings);
      const topSeries = riskSeries(data.items || [], data.measurements?.at(-1)?.bucket).slice(0, 3);
      if (!topSeries.length) {
        message(body, "No risk measurements in this range.");
        return;
      }
      body.replaceChildren(...topSeries.map((series) => el("div", { class: "widget-surface" },
        el("div", { class: "font-semibold", text: series.name }),
        el("div", { class: "muted", text: `${series.last.live ? "Live" : series.last.bucket} · Risk score ${series.last.weighted_risk_score}` }),
        series.items.length > 1
          ? renderSparkline(series.items.map((row) => row.weighted_risk_score))
          : el("div", { class: "muted", text: "One measurement in this range." }),
        el("details", {},
          el("summary", {}, "Measurements"),
          ...series.items.map((row) => el("div", { text:
            `${row.as_of.slice(0, 10)} UTC · ${row.weighted_risk_score} risk · ${row.open_count} unresolved · ${row.overdue_sla_count} overdue`,
          }))),

      )));
    } catch {
      message(body, "Unable to load risk trends.");
    }
  })();
  return container;
}

export function renderTopRiskProductsWidget(widgetSettings) {
  const container = el("div", { class: "flex-col-8" });
  const body = el("div", { class: "muted", text: "Loading top-risk products..." });
  container.append(body);

  (async () => {
    try {
      const data = await loadRiskTrendData(widgetSettings);
      const rows = data.top_risk_products || [];
      if (!rows.length) {
        message(body, "No unresolved findings in the latest measurement.");
        return;
      }
      body.replaceChildren(...rows.map((item, idx) => el("div", { class: "widget-grid-top-risk widget-row" },
        el("div", { text: `${idx + 1}.` }),
        el("a", { href: `#/products/${item.product_id}`, text: `${item.product_name || "Unknown"} ${item.product_version || ""}`.trim() }),
        el("div", { class: "muted", text: `Critical: ${item.open_critical_count}` }),
        el("div", { class: "muted", text: `Overdue: ${item.overdue_sla_count}` }),
        el("div", { class: "font-semibold", text: `Score: ${item.weighted_risk_score}` }),
      )));
    } catch {
      message(body, "Unable to load top-risk products.");
    }
  })();
  return container;
}

export function renderMyWorkWidget(widgetSettings, ctx) {
  const { user } = ctx;
  const container = el("div", { class: "flex-col-8" });
  const list = el("div", { class: "muted", text: "Loading assigned work..." });
  container.append(list);

  (async () => {
    if (!user?.id) {
      message(list, "Sign in to view assigned work.");
      return;
    }
    try {
      const params = { ...filterParams(widgetSettings), assigned_to: "me" };
      const data = await listFindings({ ...params, sort: "sla_due_at", order: "asc", page_size: 8 });
      const items = data.items || [];
      if (!items.length) {
        message(list, "Nothing assigned to you.");
        return;
      }
      list.replaceChildren(
        ...items.map((f) => el("div", { class: "widget-grid-sla widget-row" },
          findingTitle(f, f.sla_due_at ? `Due ${formatDate(f.sla_due_at)}` : "No SLA due date"),
          severityBadge(f.severity),
          el("div", { class: "muted", text: f.status || "-" }),
          openFindingButton(f),
        )),
        viewAll(params, "View all my findings"),
      );
    } catch (error) {
      console.warn("Unable to load assigned work.", error);
      message(list, "Unable to load assigned work.");
    }
  })();
  return container;
}
