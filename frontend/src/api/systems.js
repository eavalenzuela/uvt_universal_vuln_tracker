import { apiFetch } from "./client.js";

/** Systems visible to the caller (their teams; Admins see all). */
export function listSystems({ search = "", teamId = null, pageSize = 100 } = {}) {
  const params = new URLSearchParams({ page_size: String(pageSize), sort: "name" });
  if (search) params.set("search", search);
  if (teamId) params.set("team_id", String(teamId));
  return apiFetch(`/api/systems?${params}`, { method: "GET" });
}
