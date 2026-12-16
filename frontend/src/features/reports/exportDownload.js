import {
  downloadReportArtifact,
  exportDashboardSummary,
  exportFindings,
  exportVulnerabilities,
  waitForReportArtifact,
} from "../../api/reports.js";

const EXPORTERS = {
  vulnerabilities: exportVulnerabilities,
  dashboard_summary: exportDashboardSummary,
  findings: exportFindings,
};

/**
 * Build a report and hand it to the browser as a download.
 * PDFs, and (with a worker running) findings and vulnerability exports in any
 * format, are built in the worker, so the artifact may start "pending"; onPending
 * lets the caller say so. Returns the format actually delivered.
 */
export async function downloadExport({ kind = "vulnerabilities", filters = {}, format = "csv", pdfLayout, onPending } = {}) {
  const exporter = EXPORTERS[kind];
  if (!exporter) throw new Error(`Unknown report type: ${kind}`);
  const opts = format === "pdf" && pdfLayout ? { pdfLayout } : {};
  const response = await exporter(filters, format, opts);
  let artifact = response?.artifact;
  if (!artifact) throw new Error("Export artifact missing");
  if (artifact.status && artifact.status !== "ready") {
    onPending?.();
    artifact = await waitForReportArtifact(artifact.id);
  }
  if (!artifact?.download_url) throw new Error("Export artifact missing download URL");
  const blob = await downloadReportArtifact(artifact.download_url);
  const delivered = artifact.format || format;
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `${kind}_export.${delivered}`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
  return delivered;
}
