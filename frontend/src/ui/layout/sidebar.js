import { el } from "../dom/el.js";
import { getState, clearLiveNotifications } from "../../state/store.js";
import { isAuthed, isAdmin } from "../../state/permissions.js";
import { currentPath } from "../../router/router.js";
import { pathOnly } from "../../router/location.js";

// 24×24 stroke icons (feather-style path data). Inline so there is no icon
// font or sprite to load.
const ICONS = {
  dashboard: "M3 3h7v7H3zM14 3h7v7h-7zM14 14h7v7h-7zM3 14h7v7H3z",
  shield: "M12 2l8 4v6c0 5-3.5 9-8 10-4.5-1-8-5-8-10V6l8-4z",
  bell: "M18 8a6 6 0 10-12 0c0 7-3 9-3 9h18s-3-2-3-9M13.7 21a2 2 0 01-3.4 0",
  box: "M21 16V8l-9-5-9 5v8l9 5 9-5zM3.3 7L12 12l8.7-5M12 22V12",
  compare: "M18 21a3 3 0 100-6 3 3 0 000 6zM6 9a3 3 0 100-6 3 3 0 000 6zM13 6h3a2 2 0 012 2v7M11 18H8a2 2 0 01-2-2V9",
  check: "M9 11l3 3L22 4M21 12v7a2 2 0 01-2 2H5a2 2 0 01-2-2V5a2 2 0 012-2h11",
  report: "M14 2H6a2 2 0 00-2 2v16a2 2 0 002 2h12a2 2 0 002-2V8zM14 2v6h6M16 13H8M16 17H8M10 9H8",
  sliders: "M4 21v-7M4 10V3M12 21v-9M12 8V3M20 21v-5M20 12V3M1 14h6M9 8h6M17 16h6",
  key: "M21 2l-2 2m-7.6 7.6a5.5 5.5 0 11-7.8 7.8 5.5 5.5 0 017.8-7.8zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4",
  users: "M17 21v-2a4 4 0 00-4-4H5a4 4 0 00-4 4v2M9 11a4 4 0 100-8 4 4 0 000 8zM23 21v-2a4 4 0 00-3-3.9M16 3.1a4 4 0 010 7.8",
  layers: "M12 2L2 7l10 5 10-5-10-5zM2 17l10 5 10-5M2 12l10 5 10-5",
  list: "M8 6h13M8 12h13M8 18h13M3 6h.01M3 12h.01M3 18h.01",
  zap: "M13 2L3 14h9l-1 8 10-12h-9l1-8z",
  filter: "M22 3H2l8 9.5V19l4 2v-8.5L22 3z",
  send: "M22 2L11 13M22 2l-7 20-4-9-9-4 20-7z",
  clock: "M12 22a10 10 0 100-20 10 10 0 000 20zM12 6v6l4 2",
  link: "M10 13a5 5 0 007.5.5l3-3a5 5 0 00-7-7l-1.7 1.7M14 11a5 5 0 00-7.5-.5l-3 3a5 5 0 007 7l1.7-1.7",
  target: "M12 22a10 10 0 100-20 10 10 0 000 20zM12 18a6 6 0 100-12 6 6 0 000 12zM12 14a2 2 0 100-4 2 2 0 000 4z",
  server: "M20 3H4a1 1 0 00-1 1v5a1 1 0 001 1h16a1 1 0 001-1V4a1 1 0 00-1-1zM20 14H4a1 1 0 00-1 1v5a1 1 0 001 1h16a1 1 0 001-1v-5a1 1 0 00-1-1zM7 6.5h.01M7 17.5h.01",
  image: "M19 3H5a2 2 0 00-2 2v14a2 2 0 002 2h14a2 2 0 002-2V5a2 2 0 00-2-2zM8.5 10a1.5 1.5 0 100-3 1.5 1.5 0 000 3zM21 15l-5-5L5 21",
};

const SVG_NS = "http://www.w3.org/2000/svg";

function icon(name) {
  const svg = document.createElementNS(SVG_NS, "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("class", "nav-icon");
  svg.setAttribute("aria-hidden", "true");
  svg.setAttribute("focusable", "false");
  const path = document.createElementNS(SVG_NS, "path");
  path.setAttribute("d", ICONS[name] || ICONS.list);
  svg.appendChild(path);
  return svg;
}

/** Navigation groups; `admin: true` groups are shown to Admins only. */
export const NAV_GROUPS = [
  {
    label: "Work",
    items: [
      { label: "Dashboard", path: "/", icon: "dashboard" },
      { label: "Findings", path: "/findings", icon: "target" },
      { label: "Vulnerabilities", path: "/vulnerabilities", icon: "shield" },
      { label: "Notifications", path: "/notifications", icon: "bell" },
    ],
  },
  {
    label: "Inventory",
    items: [
      { label: "Systems", path: "/systems", icon: "server" },
      { label: "Products", path: "/products", icon: "box" },
      { label: "Component diff", path: "/products/component-diff", icon: "compare" },
      { label: "Controls", path: "/controls", icon: "check" },
    ],
  },
  {
    label: "Reports",
    items: [{ label: "Reports", path: "/reports", icon: "report" }],
  },
  {
    label: "Account",
    items: [
      { label: "Settings", path: "/settings", icon: "sliders" },
      { label: "API tokens", path: "/admin/api-tokens", icon: "key" },
    ],
  },
  {
    label: "Admin",
    admin: true,
    items: [
      { label: "Users", path: "/admin/users", icon: "users" },
      { label: "Teams", path: "/admin/teams", icon: "layers" },
      { label: "Audit log", path: "/admin/logs", icon: "list" },
      { label: "SLA policy", path: "/admin/sla-policy", icon: "clock" },
      { label: "Plugins", path: "/admin/plugins", icon: "zap" },
      { label: "Webhooks", path: "/admin/webhooks", icon: "link" },
      { label: "Notification rules", path: "/admin/notification-rules", icon: "filter" },
      { label: "Notification delivery", path: "/admin/notification-delivery", icon: "send" },
      { label: "PDF branding", path: "/admin/branding", icon: "image" },
    ],
  },
];

/**
 * The nav path to highlight for `current`: the longest item path that equals
 * it or is a parent of it. "/products/component-diff" lights up Component
 * diff only, not Products as well; "/vulnerabilities/12" lights up
 * Vulnerabilities.
 */
export function activeNavPath(current, paths) {
  const path = pathOnly(current || "/");
  let best = null;
  for (const p of paths) {
    const hit = p === path || (p !== "/" && path.startsWith(`${p}/`));
    if (hit && (!best || p.length > best.length)) best = p;
  }
  return best;
}

function navLink(item, activePath) {
  const active = item.path === activePath;
  return el("a", {
    // Real hrefs: middle-click / open in new tab work, and the hash router
    // picks up the change itself.
    href: `#${item.path}`,
    class: active ? "active" : "",
    "aria-current": active ? "page" : undefined,
    title: item.label,
    onclick: () => document.getElementById("app-sidebar")?.classList.remove("open"),
  }, icon(item.icon), el("span", { class: "nav-label", text: item.label }));
}

function eventSummary(entry) {
  const type = entry?.type;
  const payload = entry?.payload || {};
  if (type === "mention_notification_created") {
    return payload?.notification?.message || "You were mentioned.";
  }
  if (type === "rule_triggered") {
    return `Rule event on vulnerability #${payload?.vulnerability_id || "?"}`;
  }
  if (type === "scheduled_scan_escalation_logged") {
    return payload?.finding_id
      ? `Escalation step ${payload?.escalation_step || 0} on finding #${payload.finding_id}`
      : `Escalation step ${payload?.escalation_step || 0} on #${payload?.vulnerability_id || "?"}`;
  }
  if (type === "risk_acceptance_expired") {
    return `Risk acceptance expired on #${payload?.vulnerability_id || "?"}`;
  }
  return "Live notification";
}

export function renderSidebar() {
  const root = document.getElementById("app-sidebar");
  if (!root) return;
  root.innerHTML = "";

  const state = getState();
  const authed = isAuthed(state);
  const admin = isAdmin(state);

  if (!authed) {
    root.style.display = "none";
    return;
  }
  root.style.display = "";

  const groups = NAV_GROUPS.filter((g) => !g.admin || admin);
  const activePath = activeNavPath(currentPath(), groups.flatMap((g) => g.items.map((i) => i.path)));

  const nav = el("nav", { class: "nav", "aria-label": "Main" },
    ...groups.map((g) => el("div", { class: "nav-group", role: "group", "aria-label": g.label },
      el("div", { class: "nav-heading", text: g.label }),
      ...g.items.map((item) => navLink(item, activePath)),
    )),
  );
  root.appendChild(nav);

  const liveItems = state.liveNotifications || [];
  const inbox = el("div", { class: "inbox card" },
    el("div", { class: "row" },
      el("strong", {}, `Inbox (${liveItems.length})`),
      el("div", { class: "spacer" }),
      el("button", { class: "btn", onclick: () => clearLiveNotifications() }, "Clear"),
    ),
  );

  const list = el("div", { class: "inbox-list" });
  if (!liveItems.length) {
    list.appendChild(el("div", { class: "muted" }, "No live notifications yet."));
  } else {
    liveItems.slice(0, 5).forEach((item) => {
      list.appendChild(el("div", { class: "inbox-item" }, eventSummary(item)));
    });
  }

  inbox.appendChild(list);
  root.appendChild(el("div", { class: "mt-8" }));
  root.appendChild(inbox);
}
