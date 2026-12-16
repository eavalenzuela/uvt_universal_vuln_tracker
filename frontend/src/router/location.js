// Pure helpers for the hash router: no DOM, so they are unit-testable.

const RETURN_KEY = "uvt:return-to";
const AUTH_PAGES = new Set(["/login", "/forgot-password", "/setup"]);
const AUTH_PREFIXES = ["/reset-password/", "/verify-email/"];

/** "/products/component-diff?from=1" -> "/products/component-diff". */
export function pathOnly(path) {
  return String(path || "/").split("?")[0].split("#")[0] || "/";
}

/** Query parameters of a hash path ("/x?a=1" -> URLSearchParams{a: "1"}). */
export function queryOf(path) {
  const s = String(path || "");
  const i = s.indexOf("?");
  return new URLSearchParams(i >= 0 ? s.slice(i + 1) : "");
}

/**
 * A post-login destination, or "/" if it is not a same-app route.
 * Rejects anything that could leave the app ("//evil", "https:", "\\") and
 * the auth pages themselves, which would loop.
 */
export function safeReturnPath(raw) {
  if (typeof raw !== "string" || !raw) return "/";
  if (!raw.startsWith("/") || raw.startsWith("//") || raw.includes("\\")) return "/";
  // Control characters in a return path are refused on purpose.
  // eslint-disable-next-line no-control-regex
  if (/[\u0000-\u001f]/.test(raw)) return "/";
  const base = pathOnly(raw);
  if (AUTH_PAGES.has(base) || AUTH_PREFIXES.some((p) => base.startsWith(p))) return "/";
  return raw;
}

function storage() {
  try {
    return globalThis.sessionStorage || null;
  } catch {
    return null;
  }
}

/** Remember where to go after login (survives the SSO round trip). */
export function rememberReturnPath(path) {
  const safe = safeReturnPath(path);
  const s = storage();
  if (!s) return;
  if (safe === "/") s.removeItem(RETURN_KEY);
  else s.setItem(RETURN_KEY, safe);
}

/** The remembered destination (query `next` wins), cleared once read. */
export function takeReturnPath(next) {
  const s = storage();
  const stored = s ? s.getItem(RETURN_KEY) : null;
  if (s) s.removeItem(RETURN_KEY);
  return safeReturnPath(next || stored || "/");
}
