import { apiFetch } from "./client.js";

// Filters passed straight through when set. risk_accepted / known_exploited
// only accept "true" / "false"; anything else is dropped.
const LIST_FILTER_PARAMS = [
  "search", "severity", "status", "attack_complexity", "confidentiality_impact",
  "integrity_impact", "availability_impact", "assigned_to", "component_ecosystem",
  "component_name", "component_depth_max", "product_id", "sla_state", "epss_min",
  "created_from", "created_to", "published_from", "published_to",
];
const BOOLEAN_FILTER_PARAMS = ["risk_accepted", "known_exploited", "in_environment"];

export async function listVulnerabilities({
  sort = "updated_at",
  order = "desc",
  page = 1,
  page_size = 25,
  ...filters
} = {}) {
  const params = new URLSearchParams();
  for (const key of LIST_FILTER_PARAMS) {
    const value = filters[key];
    if (value !== undefined && value !== null && value !== "") params.set(key, value);
  }
  for (const key of BOOLEAN_FILTER_PARAMS) {
    if (filters[key] === "true" || filters[key] === "false") params.set(key, filters[key]);
  }
  if (sort) params.set("sort", sort);
  if (order) params.set("order", order);
  params.set("page", page);
  params.set("page_size", page_size);

  return apiFetch(`/api/vulnerabilities?${params.toString()}`, { method: "GET" });
}

export async function listOpenHighCriticalVulnerabilities({ page = 1, page_size = 10, sort = "updated_at", order = "desc" } = {}) {
  return listVulnerabilities({
    severity: "Critical,High",
    status: "Open",
    page,
    page_size,
    sort,
    order,
  });
}

export async function createVulnerability(data) {
  return apiFetch("/api/vulnerabilities", { method: "POST", body: data });
}

export async function getVulnerability(id) {
  return apiFetch(`/api/vulnerabilities/${id}`, { method: "GET" });
}

export async function updateVulnerability(id, data) {
  return apiFetch(`/api/vulnerabilities/${id}`, { method: "PUT", body: data });
}

export async function batchUpdateVulnerabilities(data) {
  return apiFetch("/api/vulnerabilities/bulk", { method: "PATCH", body: data });
}

export async function listVulnerabilityActivity(id) {
  return apiFetch(`/api/vulnerabilities/${id}/activity`, { method: "GET" });
}

export async function listVulnerabilityHistory(id) {
  return apiFetch(`/api/vulnerabilities/${id}/history`, { method: "GET" });
}

export async function deleteVulnerability(id) {
  return apiFetch(`/api/vulnerabilities/${id}`, { method: "DELETE" });
}

export async function listProductVersions({ includeInactive = false } = {}) {
  const params = new URLSearchParams();
  if (includeInactive) params.set("include_inactive", "true");
  return apiFetch(`/api/product_versions?${params.toString()}`, { method: "GET" });
}

export async function listAttackVectors() {
  return apiFetch("/api/attack_vectors", { method: "GET" });
}

export async function listTerminalImpacts() {
  return apiFetch("/api/terminal_impacts", { method: "GET" });
}

export async function attachVulnerabilityVersions(id, productVersionIds) {
  return apiFetch(`/api/vulnerabilities/${id}/versions`, {
    method: "POST",
    body: { product_version_ids: productVersionIds },
  });
}

export async function updateVulnerabilityVersion(id, mappingId, data) {
  return apiFetch(`/api/vulnerabilities/${id}/versions/${mappingId}`, { method: "PATCH", body: data });
}

export async function deleteVulnerabilityVersion(id, mappingId) {
  return apiFetch(`/api/vulnerabilities/${id}/versions/${mappingId}`, { method: "DELETE" });
}

export async function attachVulnerabilityAttackVectors(id, mappings) {
  return apiFetch(`/api/vulnerabilities/${id}/attack_vectors`, {
    method: "POST",
    body: { mappings },
  });
}

export async function updateVulnerabilityAttackVector(id, mappingId, data) {
  return apiFetch(`/api/vulnerabilities/${id}/attack_vectors/${mappingId}`, { method: "PATCH", body: data });
}

export async function deleteVulnerabilityAttackVector(id, mappingId) {
  return apiFetch(`/api/vulnerabilities/${id}/attack_vectors/${mappingId}`, { method: "DELETE" });
}

export async function attachVulnerabilityTerminalImpacts(id, terminalImpactIds) {
  return apiFetch(`/api/vulnerabilities/${id}/terminal_impacts`, {
    method: "POST",
    body: { terminal_impact_ids: terminalImpactIds },
  });
}

export async function updateVulnerabilityTerminalImpact(id, mappingId, data) {
  return apiFetch(`/api/vulnerabilities/${id}/terminal_impacts/${mappingId}`, { method: "PATCH", body: data });
}

export async function deleteVulnerabilityTerminalImpact(id, mappingId) {
  return apiFetch(`/api/vulnerabilities/${id}/terminal_impacts/${mappingId}`, { method: "DELETE" });
}

export async function listSavedVulnerabilityFilters() {
  return apiFetch("/api/vulnerabilities/filters", { method: "GET" });
}

export async function getDefaultVulnerabilityFilter() {
  return apiFetch("/api/vulnerabilities/filters/default", { method: "GET" });
}

export async function createSavedVulnerabilityFilter(data) {
  return apiFetch("/api/vulnerabilities/filters", { method: "POST", body: data });
}

export async function updateSavedVulnerabilityFilter(id, data) {
  return apiFetch(`/api/vulnerabilities/filters/${id}`, { method: "PUT", body: data });
}

export async function deleteSavedVulnerabilityFilter(id) {
  return apiFetch(`/api/vulnerabilities/filters/${id}`, { method: "DELETE" });
}



export async function listMergeCandidates(id, { limit = 20 } = {}) {
  const params = new URLSearchParams();
  if (limit) params.set("limit", String(limit));
  return apiFetch(`/api/vulnerabilities/${id}/merge_candidates?${params.toString()}`, { method: "GET" });
}

export async function mergeVulnerability(targetId, sourceVulnerabilityId, reason) {
  return apiFetch(`/api/vulnerabilities/${targetId}/merge`, {
    method: "POST",
    body: { source_vulnerability_id: sourceVulnerabilityId, reason },
  });
}

export async function listVulnerabilityComments(id) {
  return apiFetch(`/api/vulnerabilities/${id}/comments`, { method: "GET" });
}

export async function createVulnerabilityComment(id, body) {
  return apiFetch(`/api/vulnerabilities/${id}/comments`, {
    method: "POST",
    body: { body },
  });
}

export async function updateVulnerabilityComment(id, commentId, body) {
  return apiFetch(`/api/vulnerabilities/${id}/comments/${commentId}`, {
    method: "PUT",
    body: { body },
  });
}

export async function deleteVulnerabilityComment(id, commentId) {
  return apiFetch(`/api/vulnerabilities/${id}/comments/${commentId}`, { method: "DELETE" });
}

export async function listVulnerabilityWatchers(id) {
  return apiFetch(`/api/vulnerabilities/${id}/watchers`, { method: "GET" });
}

export async function watchVulnerability(id) {
  return apiFetch(`/api/vulnerabilities/${id}/watch`, { method: "POST", body: {} });
}

export async function unwatchVulnerability(id, userId) {
  return apiFetch(`/api/vulnerabilities/${id}/watch/${userId}`, { method: "DELETE" });
}

export async function acceptVulnerabilityRisk(id, { reason, until }) {
  return apiFetch(`/api/vulnerabilities/${id}/risk-acceptance`, { method: "POST", body: { reason, until } });
}

export async function revokeVulnerabilityRiskAcceptance(id) {
  return apiFetch(`/api/vulnerabilities/${id}/risk-acceptance`, { method: "DELETE" });
}

/** Re-fetch the CVE's facts (NVD, EPSS, KEV) now. */
export async function enrichVulnerability(id) {
  return apiFetch(`/api/vulnerabilities/${id}/enrich`, { method: "POST", body: {} });
}
