import { apiFetch } from "./client.js";

export async function listProducts({ page = 1, per_page = 50 } = {}) {
  const params = new URLSearchParams({ page: String(page), per_page: String(per_page) });
  return apiFetch(`/api/products?${params.toString()}`, { method: "GET" });
}

export async function createProduct(data) {
  return apiFetch("/api/products", { method: "POST", body: data });
}

export async function getProduct(productId) {
  return apiFetch(`/api/products/${productId}`, { method: "GET" });
}

export async function updateProduct(productId, data) {
  return apiFetch(`/api/products/${productId}`, { method: "PATCH", body: data });
}

export async function deleteProduct(productId) {
  return apiFetch(`/api/products/${productId}`, { method: "DELETE" });
}

export async function createProductVersion(productId, data) {
  return apiFetch(`/api/products/${productId}/versions`, { method: "POST", body: data });
}

export async function updateProductVersion(productId, versionId, data) {
  return apiFetch(`/api/products/${productId}/versions/${versionId}`, { method: "PATCH", body: data });
}

export async function deleteProductVersion(productId, versionId) {
  return apiFetch(`/api/products/${productId}/versions/${versionId}`, { method: "DELETE" });
}

/** Vulnerabilities recorded against each version of a product, with
 * owner/SLA and how many visible systems run each version. */
export async function listProductVulnerabilities(productId) {
  return apiFetch(`/api/products/${productId}/vulnerabilities`, { method: "GET" });
}
