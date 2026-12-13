# v4: Vulnerabilities, Findings, Systems

Decided 2026-12-13 (uvt_fixup.md Phase B). This replaces the v3 model, where
one `vulnerabilities` row mixed CVE facts with per-instance workflow (status,
assignee, SLA, risk acceptance, team).

## The model

| Concept | What it is | Owned by | Workflow lives here |
|---|---|---|---|
| **Vulnerability** | A CVE (or a scanner/internal advisory without a CVE id). Facts: title, description, CVSS, CWE, references, KEV, EPSS, dates. One row per CVE. | Nobody: shared knowledge, readable by every signed-in user | No |
| **Product / Product version** (apps) | Software we build. A version *is affected by* vulnerabilities in its code (SBOM matching or manual link: `vulnerability_versions`, with `fixed_in_version`, `mitigation_status`, notes). | A team | App-level fix tracking only (existing fields) |
| **System** | A deployed thing: host, VM, container, image, cloud resource, service. Identified by hostname / IP / FQDN / image reference. May *run* product versions (`system_deployments`). | A team (required) | No |
| **Finding** | A vulnerability *in a specific system*. One per (vulnerability, system). | The system's team | **Yes:** status, assignee, SLA, severity override, risk acceptance (+ Admin sign-off), comments, attachments, history |

Wording: per-system instances are always "findings" in UI, API and docs; a
"vulnerability" is the CVE.

### Finding fields

- `vulnerability_id`, `system_id`, `team_id` (copied from the system; kept in sync on reassignment, used for scoping)
- `status` (Open / In Progress / Resolved / Closed), `resolved_at`
- Severity: inherits the vulnerability's; optional `severity_override` + `severity_override_reason` (+ who/when). **Effective severity** = override or inherited; SLA, filters and reports use it.
- `sla_due_at` from the SLA policy on effective severity (product overrides apply through deployments, system criticality later)
- Where on the system: `package_name`, `installed_version`, `fixed_version`, `location` (path/port), free-text `details`
- `first_seen_at`, `last_seen_at`, `source` (latest observation); raw observations in `finding_observations`
- Risk acceptance: `risk_accepted`, `_at`, `_until` (required), `_by`, `risk_acceptance_reason`. **Takes effect immediately**; Admin sign-off is a separate, non-blocking record: `risk_signoff_by`, `risk_signoff_at`, `risk_signoff_note`, cleared when the acceptance is revoked, expires or is re-made. Audited.
- `assigned_to`, `created_by`, timestamps

### Teams (isolation)

- Products, systems and findings always belong to exactly one team; no NULL "shared pool" for them. Findings take the system's team.
- Users see only their teams' products/systems/findings; Admins see all. Vulnerabilities (CVE facts) are visible to all, but "affected" counts and finding lists on a vulnerability page are scoped.
- New users are no longer auto-enrolled in the Default team; Admins assign teams (and OIDC group → team mapping assigns them at SSO login). A user with no team sees CVE data only.
- Each user has a default team for new records; multi-team users pick per record.

## Data migration

None ("start fresh", per decision). Migration 0004 creates the new tables;
existing `vulnerabilities` rows remain as CVE records. A later migration drops
the workflow columns from `vulnerabilities` (status, assignee, SLA, risk,
team, merge) and the tables that hang off the old instance model.

## Ingest

| Source | Writes |
|---|---|
| NVD / KEV / EPSS feeds | Vulnerabilities only |
| SBOM import | Product version components; matched vulnerabilities link to the version (app level) |
| Scanner import (Nessus, Qualys) | Matches or creates a **system** per host (by hostname/IP, within the importer's team) and upserts **findings** |
| Scanner import (Trivy) | System per scanned image/container (by image reference) + findings |
| Webhooks | Endpoint targets a system (or creates systems from the payload, per format) + findings |
| Manual | Analysts add a finding to a system from the system or the vulnerability page |

Re-imports update `last_seen_at`; a finding absent from a full re-scan of its
system can be auto-resolved (per-import option, later step).

## Steps (each a v4.x minor, shipped working)

1. ✅ **Schema + API foundation** (v4.0.0). Models and migration 0004 for `systems`,
   `system_deployments`, `findings`, `finding_comments`,
   `finding_attachments`, `finding_observations`. `/api/systems` CRUD,
   `/api/findings` list/filter/detail/update/bulk, comments, attachments, risk
   accept/revoke/**sign-off**. Team-scoped from the start. The v3 vulnerability
   workflow keeps working alongside.
2. ✅ **Services on findings** (v4.1.0, v4.1.1). SLA (effective severity), risk expiry job,
   notification rules and overdue scan, dashboard, reports and exports, search.
3. **Ingest.** Scanner imports and webhooks create systems and findings;
   import UI gains a target system.
4. **Frontend.** Systems inventory (list, detail with its findings); Findings
   list (dense table, filters in URL) and detail (triage bar, sign-off);
   Vulnerabilities page becomes the CVE catalog (facts, affected app versions,
   findings across systems); products show vulnerabilities per version.
5. **Remove the v3 instance model.** Drop workflow columns from
   `vulnerabilities`, old endpoints and UI, dedup/merge of instances.
6. **Team isolation hardening.** No auto-enroll, per-user default team, OIDC
   group mapping, no NULL-team products; scope review with tests per endpoint.
7. **Deployments → findings** (approved 2026-12-13). When a system runs a product version
   that is affected by a vulnerability, create the finding on the system
   automatically (source "deployment of App 1.2"), and resolve it when the
   system moves to a fixed version.

## Decided along the way

- 2026-12-13: automatic findings from deployments (step 7) approved.
- 2026-12-13: app-level vulnerability links (`vulnerability_versions`) get an
  optional **owner** and **SLA due date**, blank by default and never set
  automatically (v4.0.1).

## Open (decide when reached)

- System criticality / environment influencing SLA.
