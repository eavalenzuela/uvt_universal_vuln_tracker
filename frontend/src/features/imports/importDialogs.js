import { formModal } from "../../ui/components/modal.js";
import { toast } from "../../ui/components/toast.js";
import { importSbom } from "../../api/components.js";
import { importScannerFile } from "../../api/imports.js";
import { listProductVersions } from "../../api/vulnerabilities.js";

const MAX_SCAN_MB = 25;

export const SCANNERS = [
  { value: "trivy", label: "Trivy (JSON)", accept: ".json,application/json" },
  { value: "nessus", label: "Nessus (.nessus XML)", accept: ".nessus,.xml" },
  { value: "qualys", label: "Qualys (CSV)", accept: ".csv,text/csv" },
];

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
 * Upload a scanner export. Findings are linked to the chosen product version
 * (optional) and get SLA due dates.
 */
export async function scanImportDialog({ productVersionId = null } = {}) {
  let versions = [];
  try {
    const res = await listProductVersions();
    versions = Array.isArray(res) ? res : res?.items || [];
  } catch {
    // The import still works without a target version.
  }
  return formModal({
    title: "Import scan results",
    message: `Findings from the file are added or updated. Up to ${MAX_SCAN_MB} MB.`,
    confirmText: "Import",
    fields: [
      { name: "scanner", label: "Scanner", type: "select", options: SCANNERS, value: "trivy" },
      {
        name: "product_version_id", label: "Scanned product version", type: "select",
        value: productVersionId ?? "",
        options: [
          { value: "", label: "Not tied to a product" },
          ...versions.map((v) => ({ value: v.id, label: `${v.product_name} ${v.version}` })),
        ],
        help: "Links the findings to that version, so they count on its product and get its SLA overrides.",
      },
      { name: "file", label: "Export file", type: "file", accept: SCANNERS.map((s) => s.accept).join(","), required: true },
    ],
    validate: (v) => {
      if (!v.file) return "Choose a file.";
      if (v.file.size > MAX_SCAN_MB * 1024 * 1024) return `The file is larger than ${MAX_SCAN_MB} MB.`;
      return null;
    },
    onSubmit: async (v) => {
      const res = await importScannerFile(v.scanner, v.file, { productVersionId: v.product_version_id || null });
      const n = res?.vulnerabilities_ingested ?? 0;
      toast({
        title: "Scan imported",
        message: `${n} finding${n === 1 ? "" : "s"} added or updated from ${v.file.name}.`,
        variant: "success",
      });
      return res;
    },
  });
}
