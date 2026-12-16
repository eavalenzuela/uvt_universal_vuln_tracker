import { ROUTES } from "./routes.js";
import { renderShell } from "../ui/layout/shell.js";
import { toast } from "../ui/components/toast.js";
import { closeNotificationDropdown } from "../ui/layout/header.js";
import { requireAuth } from "./guards.js";
import { el } from "../ui/dom/el.js";
import { pathOnly, queryOf, rememberReturnPath } from "./location.js";

let _currentPath = "/";
let _currentParams = {};

export function currentPath() {
  return _currentPath;
}

export function currentParams() {
  return _currentParams;
}

/** Query parameters of the current route ("#/vulnerabilities?severity=High"). */
export function currentQuery() {
  return queryOf(_currentPath);
}

/**
 * Send the user to the login page and bring them back here afterwards.
 * Used for guard failures and for a session that expires mid-use.
 */
export function redirectToLogin() {
  const here = getHashPath();
  if (pathOnly(here) === "/login") return;
  rememberReturnPath(here);
  navigate(`/login?next=${encodeURIComponent(here)}`);
}

// Incremented per navigation. A slow view that resolves after the user has
// already moved on must not overwrite the page they navigated to.
let _routeSeq = 0;

function getHashPath() {
  const raw = window.location.hash || "";
  const h = raw.startsWith("#") ? raw.slice(1) : raw;
  const path = h.startsWith("/") ? h : `/${h}`;
  return path === "/" ? "/" : path;
}

/**
 * Rewrite the current route's query string in place: no re-render, no new
 * history entry. Lets a list keep its filters in the URL, so a reload, the
 * back button or a copied link brings the same view back.
 */
export function replaceQuery(query) {
  const path = pathOnly(_currentPath);
  const next = query ? `${path}?${query}` : path;
  if (next === _currentPath) return;
  _currentPath = next;
  window.history.replaceState(window.history.state, "", `#${next}`);
}

export function navigate(path) {
  if (!path.startsWith("/")) path = `/${path}`;
  window.location.hash = path;
}

function splitPath(p) {
  return (p || "/")
    .split("?")[0]
    .split("#")[0]
    .split("/")
    .filter(Boolean);
}

function matchPattern(pattern, actual) {
  // pattern: "/vulnerabilities/:id"
  // actual:  "/vulnerabilities/123"
  const pSeg = splitPath(pattern);
  const aSeg = splitPath(actual);

  if (pSeg.length !== aSeg.length) return null;

  const params = {};
  for (let i = 0; i < pSeg.length; i++) {
    const p = pSeg[i];
    const a = aSeg[i];

    if (p.startsWith(":")) {
      params[p.slice(1)] = decodeURIComponent(a);
      continue;
    }
    if (p !== a) return null;
  }
  return params;
}

function matchRoute(fullPath) {
  // Match on the path alone. Comparing the whole hash, query included, sent
  // "/products/component-diff?from=1&to=2" to the product page (as id
  // "component-diff") and "/vulnerabilities?component_name=x" to Not Found.
  const pathname = pathOnly(fullPath);
  // exact match first
  const exact = ROUTES.find(r => r.path === pathname);
  if (exact) return { route: exact, params: {} };

  // pattern match
  for (const r of ROUTES) {
    if (!r.path.includes(":")) continue;
    const params = matchPattern(r.path, pathname);
    if (params) return { route: r, params };
  }

  return null;
}

export async function route() {
  const seq = ++_routeSeq;
  _currentPath = getHashPath();
  _currentParams = {};
  closeNotificationDropdown();

  const matched = matchRoute(_currentPath);
  const main = document.getElementById("app-main");
  if (!main) return;

  renderShell();

  if (!matched) {
    main.innerHTML = "";
    const { NotFoundView } = await import("../views/notFoundView.js");
    if (seq !== _routeSeq) return;
    main.appendChild(NotFoundView({}));
    return;
  }

  const { route: routeDef, params } = matched;
  _currentParams = params;

  if (routeDef.guard && !routeDef.guard()) {
    if (!requireAuth()) {
      redirectToLogin();
    } else {
      toast({ title: "Access denied", message: "You do not have permission to view that page.", variant: "error" });
      navigate("/");
    }
    return;
  }

  main.innerHTML = "";
  main.appendChild(el("div", { class: "card muted route-loading", role: "status", "aria-live": "polite" }, "Loading\u2026"));
  main.setAttribute("aria-busy", "true");

  let node;
  try {
    node = await routeDef.view(params);
  } catch (err) {
    if (seq !== _routeSeq) return;
    main.removeAttribute("aria-busy");
    main.innerHTML = "";
    main.appendChild(el("div", { class: "card" },
      el("h1", { class: "page-title", text: "Something went wrong" }),
      el("p", { class: "muted", text: err?.message || "This page failed to load." }),
    ));
    return;
  }
  if (seq !== _routeSeq) return; // user navigated away while this loaded

  main.removeAttribute("aria-busy");
  main.innerHTML = "";
  if (node) main.appendChild(node);

  // Focus for screen readers, without scrolling: a plain focus() scrolled
  // the page so #app-main sat at the top, hiding the header (search,
  // account) after every navigation. Start the new page at its top instead
  // (body is the scroll container: base.css sets its overflow-x).
  main.focus({ preventScroll: true });
  for (const box of [main, document.body, document.documentElement]) box.scrollTop = 0;
}

export function startRouter() {
  window.addEventListener("hashchange", () => route());

  if (!window.location.hash) {
    window.location.hash = "/";
  } else {
    route();
  }
}
