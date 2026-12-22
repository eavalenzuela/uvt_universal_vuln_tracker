import { el } from "../../../ui/dom/el.js";
import { listActiveUsers } from "../../../api/users.js";

export const DEFAULT_WIDGETS = [
  {
    id: "risk-overview",
    title: "Risk Overview Summary",
    description: "Findings on your systems, with recent activity.",
    settings: { filter: "Open,In Progress", range: "Last 14 days", grouping: "Severity" },
    groupings: ["Severity", "Status"],
  },
  {
    id: "recent-updates",
    title: "Recently Updated Findings",
    description: "Latest changes to findings on your systems.",
    settings: { filter: "All", range: "Last 7 days", grouping: "Severity" },
    groupings: ["Severity", "Status"],
  },
  {
    id: "sla-due",
    title: "SLA / Due Soon",
    description: "Finding deadlines from the severity SLA windows.",
    settings: { filter: "Open,In Progress", range: "Last 14 days", grouping: "Severity" },
    groupings: ["Severity", "Status", "Assignee"],
  },
  {
    id: "top-assets",
    title: "Top Affected Systems",
    description: "Systems with the most unresolved findings.",
    settings: { filter: "All", range: "Last 30 days", grouping: "System" },
    groupings: ["System", "System type"],
  },
  {
    id: "risk-trends",
    title: "Risk Trends by Product",
    description: "Risk from findings on systems that run each product version.",
    settings: { filter: "All", range: "Last 30 days", grouping: "week", productFilter: "" },
    groupings: ["day", "week", "month"],
  },
  {
    id: "top-risk-products",
    title: "Top Risk Products",
    description: "Product versions whose systems carry the most weighted risk.",
    settings: { filter: "All", range: "Last 30 days", grouping: "week", productFilter: "" },
    groupings: ["day", "week", "month"],
  },
  {
    id: "my-work",
    title: "My Assigned Work",
    description: "Findings assigned to you, soonest due first.",
    settings: { filter: "Open,In Progress", range: "Last 30 days", grouping: "Status" },
    groupings: ["Status", "Severity"],
  },
];

export const STATUS_OPTIONS = ["Open", "In Progress", "Resolved", "Closed"];
export const SEVERITY_OPTIONS = ["Critical", "High", "Medium", "Low", "None"];
export const RANGE_OPTIONS = ["Last 7 days", "Last 14 days", "Last 30 days", "Quarter to date", "Month to date"];
export const WIDGET_BORDER = "rgba(148, 163, 184, 0.25)";
export const WIDGET_BG = "rgba(15, 23, 42, 0.7)";
export const WIDGET_SURFACE = "rgba(30, 41, 59, 0.7)";
export const WIDGET_SUBTLE = "rgba(148, 163, 184, 0.18)";
export const WIDGET_BORDER_HIGHLIGHT = "rgba(106, 169, 255, 0.9)";
export const DASHBOARD_SUMMARY_POLL_MS = 30000;

export function renderSparkline(values) {
  const width = 140;
  const height = 38;
  if (!values.length) {
    return el("div", { class: "muted", text: "No trend data." });
  }
  const max = Math.max(...values, 1);
  const min = Math.min(...values, 0);
  const scale = max - min || 1;
  const points = values.map((value, index) => {
    const x = (index / (values.length - 1 || 1)) * (width - 8) + 4;
    const y = height - ((value - min) / scale) * (height - 8) - 4;
    return `${x},${y}`;
  });
  // Real SVG elements: el() makes HTML ones, which an <svg> does not draw, so
  // the trend lines rendered as an empty box until v4.8.0.
  const SVG_NS = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(SVG_NS, "svg");
  for (const [k, v] of Object.entries({ width, height, viewBox: `0 0 ${width} ${height}`, style: "display:block;", role: "img",
    "aria-label": `Trend over ${values.length} points` })) svg.setAttribute(k, String(v));
  const line = document.createElementNS(SVG_NS, "polyline");
  for (const [k, v] of Object.entries({ class: "sparkline-line", points: points.join(" "), fill: "none", stroke: "#2563eb",
    "stroke-width": "2", "stroke-linecap": "round", "stroke-linejoin": "round" })) line.setAttribute(k, v);
  svg.append(line);
  return svg;
}

export function severityBadge(severity) {
  const cls = {
    Critical: "badge-critical",
    High: "badge-high",
    Medium: "badge-medium",
    Low: "badge-low",
    None: "badge-none",
  };
  return el(
    "span",
    { class: `badge ${cls[severity] || "badge-none"}` },
    severity || "Unknown",
  );
}

let cachedUsers = null;

/**
 * Active users as an array, for resolving owner names.
 *
 * Two bugs lived here. The API returns `{items: [...]}` and this returned that
 * envelope unchanged, so callers doing `users.map(...)` threw
 * "users.map is not a function" — which is what broke the SLA widget. And a
 * failed request cached `[]` forever, so one transient error meant every
 * breach was silently attributed to "Unassigned" for the rest of the session.
 * Failures are no longer cached.
 */
export async function ensureActiveUsers() {
  if (cachedUsers) return cachedUsers;
  try {
    const payload = await listActiveUsers();
    cachedUsers = Array.isArray(payload) ? payload : (payload?.items ?? []);
    return cachedUsers;
  } catch (error) {
    console.warn("Unable to load active users.", error);
    return [];
  }
}

export function clearActiveUsersCache() {
  cachedUsers = null;
}
