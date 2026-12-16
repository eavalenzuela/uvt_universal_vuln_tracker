// Turn audit records into sentences ("Severity: High → Critical") instead of
// the raw JSON the detail page used to print. Pure functions: unit-tested.

const FIELD_LABELS = {
  severity: "Severity",
  status: "Status",
  assigned_to: "Assignee",
  cvss_score: "CVSS",
  sla_due_at: "SLA due",
  title: "Title",
  cve_id: "CVE",
  description: "Description",
  attack_complexity: "Attack complexity",
  confidentiality_impact: "Confidentiality impact",
  integrity_impact: "Integrity impact",
  availability_impact: "Availability impact",
  until: "Accepted until",
  reason: "Reason",
  team_id: "Team",
  body: "Comment",
  accepted_by: "Accepted by",
  note: "Note",
  severity_override: "Severity override",
  severity_override_reason: "Override reason",
  package_name: "Package",
  installed_version: "Installed version",
  fixed_version: "Fixed version",
  vulnerability_id: "Vulnerability",
  system_id: "System",
};

const ACTION_LABELS = {
  CREATE: "Created",
  UPDATE: "Updated",
  DELETE: "Deleted",
  "vulnerability.risk_accepted": "Risk accepted",
  "vulnerability.risk_acceptance_revoked": "Risk acceptance revoked",
  "vulnerability.risk_acceptance_expired": "Risk acceptance expired",
  "finding.create": "Finding recorded",
  "finding.update": "Updated",
  "finding.bulk_update": "Updated (bulk)",
  "finding.reopened": "Reopened: seen again by a scan",
  "finding.auto_resolved": "Resolved: no longer reported by the scanner",
  "finding.resolved_at_source": "Resolved at the source",
  "finding.risk_accepted": "Risk accepted",
  "finding.risk_revoked": "Risk acceptance revoked",
  "finding.risk_acceptance_expired": "Risk acceptance expired",
  "finding.risk_signed_off": "Risk acceptance signed off",
  "finding.risk_signoff_withdrawn": "Sign-off withdrawn",
  "finding.comment_add": "Comment added",
  "finding.comment_delete": "Comment deleted",
  "finding.attachment_add": "Evidence attached",
  "finding.attachment_delete": "Evidence removed",
};

// Bookkeeping that changes on every save and says nothing to a reader.
const IGNORED_FIELDS = new Set(["field_diff", "updated_at", "created_at", "id", "previous_signoff_cleared", "vulnerability_id", "mapping_id"]);
// Fields holding a user id, shown as the user's name.
const USER_FIELDS = new Set(["assigned_to", "accepted_by", "risk_accepted_by", "severity_override_by", "signed_off_by", "author_id"]);
const ISO_DATETIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}/;
const MAX_TEXT = 80;

export function fieldLabel(field) {
  return FIELD_LABELS[field] || String(field).replace(/_/g, " ").replace(/^\w/, (c) => c.toUpperCase());
}

export function actionLabel(action, tableName) {
  if (ACTION_LABELS[action]) {
    const base = ACTION_LABELS[action];
    return tableName && tableName !== "vulnerabilities" && /^[A-Z]+$/.test(action)
      ? `${base} ${tableName.replace(/_/g, " ").replace(/s$/, "")}`
      : base;
  }
  return String(action || "Change").replace(/[._]/g, " ").replace(/^\w/, (c) => c.toUpperCase());
}

export function formatValue(field, value, userName = () => null) {
  if (value === null || value === undefined || value === "") return "—";
  if (USER_FIELDS.has(field)) return userName(value) || `User ${value}`;
  if (typeof value === "string" && ISO_DATETIME.test(value)) {
    // The user's local date, matching the date they picked.
    const d = new Date(value);
    if (!Number.isNaN(d.getTime())) {
      const pad = (n) => String(n).padStart(2, "0");
      return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
    }
    return value.slice(0, 10);
  }
  if (typeof value === "object") return JSON.stringify(value);
  const text = String(value);
  return text.length > MAX_TEXT ? `${text.slice(0, MAX_TEXT - 1)}…` : text;
}

/** [{field, label, before, after}] from a {field: {before, after}} diff. */
export function changesFromDiff(diff, userName) {
  if (!diff || typeof diff !== "object") return [];
  return Object.entries(diff)
    .filter(([field]) => !IGNORED_FIELDS.has(field))
    .map(([field, change]) => ({
      field,
      label: fieldLabel(field),
      before: formatValue(field, change?.before, userName),
      after: formatValue(field, change?.after, userName),
    }));
}

/** Changes from an audit row's old/new values (uses its field_diff when present). */
export function changesFromAudit(oldValues, newValues, userName) {
  if (newValues?.field_diff && Object.keys(newValues.field_diff).length) {
    return changesFromDiff(newValues.field_diff, userName);
  }
  const before = oldValues || {};
  const after = newValues || {};
  const fields = [...new Set([...Object.keys(before), ...Object.keys(after)])];
  return fields
    .filter((f) => !IGNORED_FIELDS.has(f))
    .filter((f) => JSON.stringify(before[f] ?? null) !== JSON.stringify(after[f] ?? null))
    .map((field) => ({
      field,
      label: fieldLabel(field),
      before: field in before ? formatValue(field, before[field], userName) : null,
      after: formatValue(field, after[field], userName),
    }));
}

/** "Severity: High → Critical", or "Reason: x" when there was no prior value. */
export function describeChange(change) {
  if (change.before === null || change.before === "—") return `${change.label}: ${change.after}`;
  return `${change.label}: ${change.before} → ${change.after}`;
}
