import { apiFetch } from "./client.js";

export function listSupportedScanners() {
  return apiFetch("/api/imports", { method: "GET" });
}

/**
 * Upload a scanner export (multipart). All options are optional:
 * productVersionId links results to an app version, systemId records every
 * result on that system, resolveMissing resolves this scanner's findings that
 * the file no longer reports on the systems it covers.
 */
export function importScannerFile(scanner, file, { productVersionId, systemId, resolveMissing, preview, previewRevision } = {}) {
  const form = new FormData();
  form.append("file", file);
  if (productVersionId) form.append("product_version_id", String(productVersionId));
  if (systemId) form.append("system_id", String(systemId));
  if (resolveMissing) form.append("resolve_missing", "true");
  if (preview) form.append("preview", "true");
  if (previewRevision) form.append("preview_revision", previewRevision);
  return apiFetch(`/api/imports/${encodeURIComponent(scanner)}`, { method: "POST", body: form, retries: 0, timeoutMs: 120000 });
}

export function listImportHistory(page = 1) {
  return apiFetch(`/api/imports/history?page=${page}`);
}
