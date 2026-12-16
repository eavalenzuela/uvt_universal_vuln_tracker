// UI skins (v4.8.0): an optional skin pack changes the whole look of the app.
//
// A skin is a stylesheet under assets/skins/<name>/ whose rules are all scoped
// to html[data-skin="<name>"], so it is inert until chosen; index.html links
// it, and its fonts only download once the skin is on. The choice is saved
// per account (PUT /api/me/preferences {skin}) and cached in this browser so
// the page does not flash the standard look before the account loads.
// Keep SKINS in step with backend/api/user_preferences.py.

const KEY = "uvt.skin.v1";

export const SKINS = [
  { value: "standard", label: "Standard", description: "The default look, light or dark." },
  {
    value: "console",
    label: "Command console",
    description: "Dark amber console with condensed type and alert pulses. Always dark: the light/dark switch is hidden while it is on.",
  },
];

const KNOWN = new Set(SKINS.map((s) => s.value));

export function normalizeSkin(skin) {
  return KNOWN.has(skin) ? skin : "standard";
}

/** The skin cached in this browser ("standard" if none). */
export function loadSkin() {
  try {
    return normalizeSkin(localStorage.getItem(KEY));
  } catch {
    return "standard";
  }
}

/** Apply a skin to the document without saving it. */
export function applySkin(skin, root = globalThis.document?.documentElement) {
  const value = normalizeSkin(skin);
  if (!root) return value;
  if (value === "standard") root.removeAttribute("data-skin");
  else root.setAttribute("data-skin", value);
  return value;
}

/** Apply a skin and cache it in this browser. */
export function setSkin(skin) {
  const value = applySkin(skin);
  try {
    localStorage.setItem(KEY, value);
  } catch {
    // Ignore: the skin still applies for this page.
  }
  return value;
}

export function currentSkin(root = globalThis.document?.documentElement) {
  return normalizeSkin(root?.getAttribute("data-skin") || "standard");
}
