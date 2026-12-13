import { CONFIG } from "../config.js";
import { getState, logoutSession, setSession } from "../state/store.js";

let refreshInFlight = null;

export async function parsePayload(res) {
  if (res.status === 204 || res.status === 205) return null;
  const contentType = res.headers.get("content-type") || "";
  const isJson = contentType.includes("application/json");
  if (isJson) {
    return res.json().catch(() => null);
  }
  const text = await res.text().catch(() => null);
  return text === "" ? null : text;
}

export async function tryRefreshToken() {
  if (refreshInFlight) return refreshInFlight;

  const state = getState();
  const refreshToken = state?.session?.refreshToken;
  // After a reload the token is no longer in memory; the HttpOnly
  // uvt_refresh_token cookie carries it instead. With no signed-in user there
  // is no session to refresh (e.g. the login page probing /me).
  if (!refreshToken && !state?.session?.user) return false;

  refreshInFlight = (async () => {
    const url = `${CONFIG.API_BASE}/api/auth/refresh`;
    const res = await fetch(url, {
      method: "POST",
      headers: {
        "Accept": "application/json",
        "Content-Type": "application/json",
      },
      // JSON content type is required for the cookie path (CSRF), so send
      // a JSON body even when the token comes from the cookie.
      body: JSON.stringify(refreshToken ? { refresh_token: refreshToken } : {}),
      credentials: "include",
    });
    const payload = await parsePayload(res);
    if (!res.ok || !payload?.token) {
      logoutSession();
      // The session ran out while the user was working. Without this the
      // page stayed put, every call failed, and nothing said why; main.js
      // listens and sends them to login, then back to where they were.
      globalThis.dispatchEvent?.(new CustomEvent("uvt:session-expired"));
      return false;
    }

    setSession({
      token: payload.token,
      refreshToken: payload.refresh_token || refreshToken || null,
      user: payload.user || state?.session?.user || null,
    });
    return true;
  })();

  try {
    return await refreshInFlight;
  } finally {
    refreshInFlight = null;
  }
}
