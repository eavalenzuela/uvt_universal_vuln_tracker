// Shared pieces for the Systems and Findings pages: option lists, labels,
// small renderers, and the URL <-> filter mapping (pure, unit-tested).
import { el } from "../../ui/dom/el.js";
import { severityBadge, slaBadge, statusPill, kevBadge } from "../vulnerabilities/view/vulnShared.js";

export { severityBadge, slaBadge, statusPill, kevBadge };

export const FINDING_STATUSES = ["Open", "In Progress", "Resolved", "Closed"];
export const OPEN_STATUSES = ["Open", "In Progress"];
export const SEVERITIES = ["Critical", "High", "Medium", "Low", "None"];
export const SLA_STATES = [
  { value: "breached", label: "SLA breached" },
  { value: "due_soon", label: "Due soon" },
  { value: "on_track", label: "On track" },
  { value: "accepted", label: "Risk accepted" },
  { value: "met", label: "SLA met" },
];
export const SYSTEM_TYPES = [
  { value: "host", label: "Host" },
  { value: "vm", label: "VM / instance" },
  { value: "container", label: "Container" },
  { value: "image", label: "Image" },
  { value: "service", label: "Service" },
  { value: "cloud_resource", label: "Cloud resource" },
  { value: "other", label: "Other" },
];
export const ENVIRONMENTS = ["production", "staging", "development", "test", "other"];
export const CRITICALITIES = ["critical", "high", "medium", "low"];

export const systemTypeLabel = (t) => SYSTEM_TYPES.find((x) => x.value === t)?.label || t || "-";
export const capitalize = (s) => (s ? s.charAt(0).toUpperCase() + s.slice(1) : "");

// v4.9.0: findings implied by what a system runs carry the source
// "deployment:<App> <version>".
const DEPLOYMENT_PREFIX = "deployment:";
export const isDeploymentSource = (source) => typeof source === "string" && source.startsWith(DEPLOYMENT_PREFIX);
export function findingSourceLabel(source) {
  if (isDeploymentSource(source)) return `Deployment of ${source.slice(DEPLOYMENT_PREFIX.length)}`;
  return source || "-";
}

// v4.12.0: issues a finding has in external trackers.
const TRACKER_NAMES = { jira: "Jira", linear: "Linear" };
export function ticketLabel(t) {
  const tracker = TRACKER_NAMES[t?.tracker] || t?.tracker || "Issue";
  return `${t?.issue_key || "?"} (${tracker}, ${t?.state === "closed" ? "closed" : "open"})`;
}
/** Only http(s) links to a tracker are rendered as links. */
export const ticketHref = (t) => (typeof t?.url === "string" && /^https?:\/\//.test(t.url) ? t.url : null);

/** "1 new finding, 2 resolved" from a deployment-sync response, or "". */
export function deploymentSyncSummary(res) {
  const parts = [];
  const created = Number(res?.findings_created) || 0;
  const reopened = Number(res?.findings_reopened) || 0;
  const resolved = Number(res?.findings_resolved) || 0;
  if (created) parts.push(`${created} new finding${created === 1 ? "" : "s"}`);
  if (reopened) parts.push(`${reopened} reopened`);
  if (resolved) parts.push(`${resolved} resolved`);
  return parts.join(", ");
}

export function formatDate(value) {
  if (!value) return "-";
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return String(value).slice(0, 10);
  const pad = (n) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
}

export function formatDateTime(value) {
  if (!value) return "-";
  const d = new Date(value);
  return Number.isNaN(d.getTime()) ? "-" : d.toLocaleString();
}

/** "3 days ago" style, for last-seen columns. */
export function relativeTime(value, now = Date.now()) {
  if (!value) return "never";
  const t = new Date(value).getTime();
  if (Number.isNaN(t)) return "-";
  const s = Math.round((now - t) / 1000);
  if (s < 0) return "just now";
  if (s < 90) return "just now";
  const m = Math.round(s / 60);
  if (m < 60) return `${m} min ago`;
  const h = Math.round(m / 60);
  if (h < 36) return `${h} h ago`;
  const d = Math.round(h / 24);
  if (d < 60) return `${d} days ago`;
  return formatDate(value);
}

/** Compact "C 2 · H 5 · M 1" chips for open findings by severity. */
export function severityCounts(bySeverity = {}, { link = null } = {}) {
  const order = ["Critical", "High", "Medium", "Low", "None"];
  const cls = { Critical: "badge-critical", High: "badge-high", Medium: "badge-medium", Low: "badge-low", None: "badge-none" };
  const chips = order
    .filter((s) => (bySeverity?.[s] || 0) > 0)
    .map((s) => {
      const text = `${s[0]} ${bySeverity[s]}`;
      const attrs = { class: `badge ${cls[s]}`, title: `${bySeverity[s]} unresolved ${s}` };
      return link ? el("a", { ...attrs, href: `#${link(s)}` }, text) : el("span", attrs, text);
    });
  return chips.length ? el("span", { class: "row gap-4 flex-wrap" }, ...chips) : el("span", { class: "muted", text: "None unresolved" });
}

/** "pkg 1.2 → 1.3" or just the package. */
export function packageLine(f) {
  if (!f?.package_name) return f?.location || "";
  const v = f.installed_version ? ` ${f.installed_version}` : "";
  const fix = f.fixed_version ? ` → ${f.fixed_version}` : "";
  return `${f.package_name}${v}${fix}`;
}

// ---------------------------------------------------------------------------
// Findings list filters <-> URL query
// ---------------------------------------------------------------------------

/** Filters the Findings page keeps in its URL, with their defaults. */
export const FINDING_FILTER_DEFAULTS = Object.freeze({
  search: "",
  status: "Open,In Progress",
  severity: "",
  sla_state: "",
  system_type: "",
  environment: "",
  assigned_to: "",
  risk_accepted: "",
  risk_signed_off: "",
  campaign_id: "",
  known_exploited: "",
  system_id: "",
  vulnerability_id: "",
  sort: "severity",
  order: "desc",
  page: "1",
  page_size: "50",
});

/** URLSearchParams -> filter object (unknown keys ignored). "status=all" means no status filter. */
export function findingFiltersFromQuery(query) {
  const out = { ...FINDING_FILTER_DEFAULTS };
  for (const key of Object.keys(FINDING_FILTER_DEFAULTS)) {
    const v = query.get(key);
    if (v !== null) out[key] = v;
  }
  return out;
}

/** Filter object -> query string holding only non-default values. */
export function findingFiltersToQuery(filters) {
  const q = new URLSearchParams();
  for (const [key, def] of Object.entries(FINDING_FILTER_DEFAULTS)) {
    const v = filters[key] ?? def;
    if (String(v) !== String(def)) q.set(key, String(v));
  }
  return q.toString();
}

/** Filter object -> API params (status "all" dropped, empties dropped). */
export function findingFiltersToApi(filters) {
  const out = {};
  for (const [key, value] of Object.entries(filters)) {
    if (value === "" || value === null || value === undefined) continue;
    if (key === "status" && value === "all") continue;
    out[key] = value;
  }
  return out;
}

/** Link to the findings list with these filters (defaults omitted). */
export function findingsLink(filters = {}) {
  const q = findingFiltersToQuery({ ...FINDING_FILTER_DEFAULTS, ...filters });
  return q ? `/findings?${q}` : "/findings";
}
