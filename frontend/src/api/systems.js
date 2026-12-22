import { apiFetch } from "./client.js";
import { findingQuery } from "./findings.js";

/** Systems visible to the caller (their teams; Admins see all). */
export function listSystems({ search = "", teamId = null, pageSize = 100, ...rest } = {}) {
  return apiFetch(`/api/systems${findingQuery({ page_size: pageSize, sort: "name", search, team_id: teamId, ...rest })}`, { method: "GET" });
}

export function getSystem(id) {
  return apiFetch(`/api/systems/${id}`, { method: "GET" });
}

export function createSystem(payload) {
  return apiFetch("/api/systems", { method: "POST", body: payload });
}

export function updateSystem(id, payload) {
  return apiFetch(`/api/systems/${id}`, { method: "PATCH", body: payload });
}

export function deleteSystem(id) {
  return apiFetch(`/api/systems/${id}`, { method: "DELETE" });
}

export function addDeployment(systemId, productVersionId) {
  return apiFetch(`/api/systems/${systemId}/deployments`, { method: "POST", body: { product_version_id: productVersionId } });
}

export function removeDeployment(systemId, deploymentId) {
  return apiFetch(`/api/systems/${systemId}/deployments/${deploymentId}`, { method: "DELETE" });
}

export function mergeSystem(id, targetId) {
  return apiFetch(`/api/systems/${id}/merge`, { method: "POST", body: { target_id: targetId }, retries: 0 });
}
