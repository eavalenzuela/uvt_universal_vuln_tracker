import { apiFetch } from "./client.js";

export function getSlaPolicy() {
  return apiFetch("/api/sla_policy", { method: "GET" });
}

/** Save the policy; recomputeOpen also re-dates open / in-progress findings. */
export function updateSlaPolicy(policy, { recomputeOpen = false } = {}) {
  return apiFetch("/api/sla_policy", { method: "PUT", body: { ...policy, recompute_open: recomputeOpen } });
}
