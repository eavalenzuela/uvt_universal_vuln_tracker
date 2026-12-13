import { apiFetch } from "./client.js";

export function listSupportedScanners() {
  return apiFetch("/api/imports", { method: "GET" });
}

/** Upload a scanner export (multipart); productVersionId is optional. */
export function importScannerFile(scanner, file, { productVersionId } = {}) {
  const form = new FormData();
  form.append("file", file);
  if (productVersionId) form.append("product_version_id", String(productVersionId));
  return apiFetch(`/api/imports/${encodeURIComponent(scanner)}`, { method: "POST", body: form });
}
