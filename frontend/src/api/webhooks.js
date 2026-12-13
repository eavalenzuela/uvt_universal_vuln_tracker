import { apiFetch } from "./client.js";

export function listWebhooks() {
  return apiFetch("/api/webhooks", { method: "GET" });
}

export function createWebhook(payload) {
  return apiFetch("/api/webhooks", { method: "POST", body: payload });
}

export function updateWebhook(id, payload) {
  return apiFetch(`/api/webhooks/${id}`, { method: "PATCH", body: payload });
}

export function deleteWebhook(id) {
  return apiFetch(`/api/webhooks/${id}`, { method: "DELETE" });
}

export function rotateWebhookSecret(id) {
  return apiFetch(`/api/webhooks/${id}/rotate-secret`, { method: "POST" });
}

export function listWebhookDeliveries(id) {
  return apiFetch(`/api/webhooks/${id}/deliveries`, { method: "GET" });
}
