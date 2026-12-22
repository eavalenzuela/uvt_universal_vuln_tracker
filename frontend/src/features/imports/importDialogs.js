import { confirmModal, formModal } from "../../ui/components/modal.js";
import { toast } from "../../ui/components/toast.js";
import { importSbom } from "../../api/components.js";
import { importScannerFile } from "../../api/imports.js";
import { listProductVersions } from "../../api/vulnerabilities.js";
import { listSystems } from "../../api/systems.js";

const MAX_SCAN_MB = 25;

export const SCANNERS = [
  { value: "trivy", label: "Trivy (JSON)", accept: ".json,application/json" },
  { value: "nessus", label: "Nessus (.nessus XML)", accept: ".nessus,.xml" },
  { value: "qualys", label: "Qualys (CSV)", accept: ".csv,text/csv" },
  { value: "aws_securityhub", label: "AWS Security Hub (ASFF JSON)", accept: ".json,application/json" },
  { value: "aws_inspector", label: "Amazon Inspector / ECR enhanced scan (JSON)", accept: ".json,application/json" },
  { value: "aws_ecr", label: "Amazon ECR basic scan (JSON)", accept: ".json,application/json" },
  { value: "aws_guardduty", label: "Amazon GuardDuty (JSON)", accept: ".json,application/json" },
];

const n = (value) => Number(value) || 0;
const plural = (count, word) => `${count} ${word}${count === 1 ? "" : "s"}`;

/** One-line summary of an import or webhook result. */
export function describeIngestResult(res = {}) {
  const parts = [];
  const created = n(res.findings_created);
  const updated = n(res.findings_updated);
  const reopened = n(res.findings_reopened);
  const resolved = n(res.findings_resolved);
  if (created || updated || reopened || resolved) {
    const bits = [`${created} new`, `${updated} seen again`];
    if (reopened) bits.push(`${reopened} reopened`);
    if (resolved) bits.push(`${resolved} resolved`);
    parts.push(`Findings: ${bits.join(", ")}.`);
  }
  const sysNew = n(res.systems_created);
  const sysKnown = n(res.systems_matched);
  if (sysNew || sysKnown) parts.push(`Systems: ${sysNew} new, ${sysKnown} known.`);
  const loose = n(res.results_without_system);
  if (loose) {
    parts.push(`${plural(loose, "result")} named no system${sysNew || sysKnown ? "" : " (are you in a team?)"}; recorded as vulnerabilities only.`);
  }
  if (!parts.length) parts.push(`${plural(n(res.vulnerabilities_ingested), "vulnerability")} added or updated.`);
  return parts.join(" ");
}

/** "cyclonedx", "spdx", or null, from the document itself. */
export function detectSbomFormat(doc) {
  if (!doc || typeof doc !== "object") return null;
  if (doc.bomFormat === "CycloneDX" || (Array.isArray(doc.components) && doc.specVersion)) return "cyclonedx";
  if (doc.spdxVersion || doc.SPDXID) return "spdx";
  return null;
}

/** Upload a CycloneDX or SPDX JSON SBOM for one product version. */
export function sbomImportDialog(version, { productName = "" } = {}) {
  const label = [productName, version.version].filter(Boolean).join(" ");
  return formModal({
    title: `Import SBOM for ${label || "this version"}`,
    message: "CycloneDX or SPDX, JSON format. Components are added or updated for this version, and known vulnerabilities are matched to them.",
    confirmText: "Import",
    fields: [
      { name: "file", label: "SBOM file", type: "file", accept: ".json,application/json", required: true },
      {
        name: "format", label: "Format", type: "select", value: "auto",
        options: [
          { value: "auto", label: "Detect from file" },
          { value: "cyclonedx", label: "CycloneDX" },
          { value: "spdx", label: "SPDX" },
        ],
      },
    ],
    validate: (v) => (v.file ? null : "Choose a file."),
    onSubmit: async (v) => {
      let doc;
      try {
        doc = JSON.parse(await v.file.text());
      } catch {
        throw new Error("That file is not valid JSON. Export the SBOM as JSON (XML is not supported).");
      }
      const format = v.format === "auto" ? detectSbomFormat(doc) : v.format;
      if (!format) throw new Error("Could not tell whether this is CycloneDX or SPDX; pick the format.");
      const res = await importSbom(version.id, { format, sbom: doc });
      const s = res?.stats || {};
      toast({
        title: "SBOM imported",
        message: `${s.components_ingested ?? 0} components, ${s.dependencies_ingested ?? 0} dependencies; ${s.vulnerabilities_mapped ?? 0} vulnerability matches.`,
        variant: "success",
      });
      return res;
    },
  });
}

/**
 * Upload a scanner export. Each result's host, image or cloud resource is
 * matched to a system in your team (or created), and its finding is added,
 * refreshed or reopened. Optionally link to a product version, send every
 * result to one system, or resolve findings the scan no longer reports.
 */
export async function scanImportDialog({ productVersionId = null, systemId = null } = {}) {
  let versions = [];
  let systems = [];
  const [vRes, sRes] = await Promise.allSettled([listProductVersions(), listSystems()]);
  // Both pickers are optional; the import works without them.
  if (vRes.status === "fulfilled") versions = Array.isArray(vRes.value) ? vRes.value : vRes.value?.items || [];
  if (sRes.status === "fulfilled") systems = sRes.value?.items || [];
  return formModal({
    title: "Import scan results",
    message: `Hosts, images and cloud resources in the file become systems in your team; their vulnerabilities become findings. Up to ${MAX_SCAN_MB} MB.`,
    confirmText: "Import",
    fields: [
      { name: "scanner", label: "Scanner", type: "select", options: SCANNERS, value: "trivy" },
      {
        name: "system_id", label: "Systems", type: "select",
        value: systemId ?? "",
        options: [
          { value: "", label: "From the file (match or create)" },
          ...systems.map((s) => ({ value: s.id, label: `All results on: ${s.name}${s.team_name ? ` (${s.team_name})` : ""}` })),
        ],
        help: "Pick a system when the file does not say what was scanned.",
      },
      {
        name: "resolve_missing", label: "Findings this scan no longer reports", type: "select", value: "",
        options: [
          { value: "", label: "Leave as they are" },
          { value: "1", label: "Resolve them (full re-scan of those systems)" },
        ],
        help: "Only this scanner's open findings on the systems in the file. Accepted risks are kept.",
      },
      {
        name: "product_version_id", label: "Scanned product version", type: "select",
        value: productVersionId ?? "",
        options: [
          { value: "", label: "Not tied to a product" },
          ...versions.map((v) => ({ value: v.id, label: `${v.product_name} ${v.version}` })),
        ],
        help: "Also lists the vulnerabilities against that version, with its SLA overrides.",
      },
      { name: "file", label: "Export file", type: "file", accept: [...new Set(SCANNERS.map((s) => s.accept))].join(","), required: true },
    ],
    validate: (v) => {
      if (!v.file) return "Choose a file.";
      if (v.file.size > MAX_SCAN_MB * 1024 * 1024) return `The file is larger than ${MAX_SCAN_MB} MB.`;
      return null;
    },
    onSubmit: async (v) => {
      const options = {
        productVersionId: v.product_version_id || null,
        systemId: v.system_id || null,
        resolveMissing: v.resolve_missing === "1",
      };
      if (options.resolveMissing) {
        const preview = await importScannerFile(v.scanner, v.file, { ...options, preview: true });
        if (!preview.systems_covered) throw new Error("No systems matched. Choose a target or leave missing findings unchanged.");
        const ids = preview.resolved_finding_ids || [];
        const list = ids.slice(0, 10).map((id) => `#${id}`).join(", ") + (ids.length > 10 ? "…" : "");
        const confirmed = await confirmModal({
          title: "Confirm full rescan",
          message: `This report covers ${plural(preview.systems_covered, "system")}. It would retire ${preview.evidence_retired} evidence records and resolve ${plural(preview.findings_resolved, "finding")}${list ? ` (${list})` : ""}. Continue only if the report is complete.`,
          confirmText: "Apply rescan",
        });
        if (!confirmed) return false;
        options.previewRevision = preview.preview_revision;
      }
      const res = await importScannerFile(v.scanner, v.file, options);
      toast({ title: `Imported ${v.file.name}`, message: describeIngestResult(res), variant: "success" });
      return res;
    },
  });
}
