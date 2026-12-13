import { apiFetch } from "./client.js";

export async function listUsers({ search, role, status, page, page_size } = {}) {
  const params = new URLSearchParams();
  if (search) params.set("search", search);
  if (role) params.set("role", role);
  if (status) params.set("status", status);
  if (page) params.set("page", page);
  if (page_size) params.set("page_size", page_size);

  const qs = params.toString();
  const suffix = qs ? `?${qs}` : "";
  return apiFetch(`/api/users${suffix}`, { method: "GET" });
}

export async function inviteUser(payload) {
  return apiFetch("/api/users/invite", { method: "POST", body: payload });
}

export async function toggleUserActive(userId) {
  return apiFetch(`/api/users/${userId}/toggle-active`, { method: "POST" });
}

export async function impersonateUser(userId, { reason } = {}) {
  return apiFetch(`/api/users/${userId}/impersonate`, { method: "POST", body: { reason } });
}

export async function updateUser(userId, data) {
  return apiFetch(`/api/users/${userId}`, { method: "PATCH", body: data });
}

export async function exportUsers({ search, role, status } = {}) {
  const params = new URLSearchParams();
  if (search) params.set("search", search);
  if (role) params.set("role", role);
  if (status) params.set("status", status);

  const qs = params.toString();
  const suffix = qs ? `?${qs}` : "";
  return apiFetch(`/api/users/export${suffix}`, { method: "GET" });
}

// Directory lookup for pickers: ask for the endpoint's maximum page so
// organisations past the default page size (50) still see everyone.
export async function listActiveUsers() {
  return apiFetch("/api/users/active?per_page=200", { method: "GET" });
}

export async function listMyApiTokens() {
  return apiFetch("/api/users/me/api-tokens", { method: "GET" });
}

export async function createMyApiToken({ name, scopes, expires_in_days } = {}) {
  return apiFetch("/api/users/me/api-tokens", {
    method: "POST",
    body: { name, scopes, expires_in_days },
  });
}

export async function revokeMyApiToken(tokenId) {
  return apiFetch(`/api/users/me/api-tokens/${tokenId}/revoke`, { method: "POST" });
}
