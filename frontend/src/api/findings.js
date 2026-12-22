import { apiFetch } from "./client.js";

/** Build a query string from a filter object, skipping empty values. */
export function findingQuery(params = {}) {
  const q = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value === undefined || value === null || value === "") continue;
    q.set(key, Array.isArray(value) ? value.join(",") : String(value));
  }
  const s = q.toString();
  return s ? `?${s}` : "";
}

export function listFindings(params = {}) {
  return apiFetch(`/api/findings${findingQuery(params)}`, { method: "GET" });
}

export function findingsSummary(params = {}) {
  return apiFetch(`/api/findings/summary${findingQuery(params)}`, { method: "GET" });
}

export function getFinding(id) {
  return apiFetch(`/api/findings/${id}`, { method: "GET" });
}

export function createFinding(payload) {
  return apiFetch("/api/findings", { method: "POST", body: payload });
}

export function updateFinding(id, payload) {
  return apiFetch(`/api/findings/${id}`, { method: "PATCH", body: payload });
}

export function deleteFinding(id) {
  return apiFetch(`/api/findings/${id}`, { method: "DELETE" });
}

export function bulkUpdateFindings(ids, changes) {
  return apiFetch("/api/findings/bulk", { method: "POST", body: { ids, ...changes } });
}

export function listFindingActivity(id) {
  return apiFetch(`/api/findings/${id}/activity`, { method: "GET" });
}

export function acceptFindingRisk(id, { reason, until }) {
  return apiFetch(`/api/findings/${id}/risk-acceptance`, { method: "POST", body: { reason, until } });
}

export function revokeFindingRisk(id) {
  return apiFetch(`/api/findings/${id}/risk-acceptance`, { method: "DELETE" });
}

export function signOffFindingRisk(id, note = "") {
  return apiFetch(`/api/findings/${id}/risk-signoff`, { method: "POST", body: { note } });
}

export function clearFindingSignoff(id) {
  return apiFetch(`/api/findings/${id}/risk-signoff`, { method: "DELETE" });
}

export function listFindingComments(id) {
  return apiFetch(`/api/findings/${id}/comments`, { method: "GET" });
}

export function addFindingComment(id, body) {
  return apiFetch(`/api/findings/${id}/comments`, { method: "POST", body: { body } });
}

export function deleteFindingComment(id, commentId) {
  return apiFetch(`/api/findings/${id}/comments/${commentId}`, { method: "DELETE" });
}

export function listCampaigns() {
  return apiFetch("/api/findings/campaigns");
}

export function saveCampaign(id, body) {
  return apiFetch(`/api/findings/campaigns${id ? `/${id}` : ""}`, { method: id ? "PATCH" : "POST", body, retries: 0 });
}
