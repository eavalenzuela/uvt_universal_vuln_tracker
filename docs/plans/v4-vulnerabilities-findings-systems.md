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
existing `vulnerabilities` rows remain as CVE records. Migration 0009 (v4.6.1) drops
the workflow columns from `vulnerabilities` (status, assignee, SLA, risk,
merge) and the tables that hang off the old instance model; `team_id` stays,
see "Decided along the way".

## Ingest

| Source | Writes |
|---|---|
| NVD / KEV / EPSS feeds | Vulnerabilities only |
| SBOM import | Product version components; matched vulnerabilities link to the version (app level) |
| Scanner import (Nessus, Qualys) | Matches or creates a **system** per host (by FQDN/hostname, else IP, within the importer's team) and upserts **findings**, one per CVE |
| Scanner import (Trivy) | System per scanned image (ECR images get the AWS identity) + findings with package/installed/fixed |
| AWS (Security Hub, Inspector, ECR scan, GuardDuty) | Systems per AWS resource (by ARN; ECR images by digest) + findings; see below |
| Webhooks | Endpoint targets a system (or creates systems from the payload, per format) + findings |
| Manual | Analysts add a finding to a system from the system or the vulnerability page |

Re-imports update `last_seen_at`; a finding absent from a full re-scan of its
system can be auto-resolved (per-import option).

### AWS is first-class (requested 2026-12-13)

AWS resources are systems and AWS security findings are findings, not an
afterthought:

| AWS source | Format accepted | Systems | Findings |
|---|---|---|---|
| ECR image scanning, basic | `describe-image-scan-findings` JSON | ECR image (repository:tag) | One per CVE, with package/version |
| ECR enhanced scanning / Amazon Inspector | Inspector v2 findings (`list-findings`, EventBridge "Inspector2 Finding") | ECR image, EC2 instance, Lambda function | One per CVE, package, fixed version |
| AWS Security Hub | ASFF (`get-findings`, EventBridge "Security Hub Findings - Imported") | Every resource type in the finding (ECS cluster/service/task, EC2, ECR image, Lambda, S3, IAM, ...) | CVEs from Inspector; non-CVE findings (GuardDuty threats, CSPM controls) as advisories keyed by type/control |
| Amazon GuardDuty | GuardDuty finding JSON (`get-findings`, EventBridge "GuardDuty Finding") | The affected resource (EC2, ECS cluster/task, EKS, S3, access key...) | One per finding type per resource |

Systems carry `cloud_provider`, `cloud_account_id`, `cloud_region`,
`cloud_resource_type` and the ARN (`cloud_resource_id`), and match on the ARN
(ECR images on repository:tag, so a re-pushed tag is the same system). When AWS
reports a finding archived/resolved/passed, the finding is resolved here too.
✅ v4.3.0: pull connector (plugin `aws-security-findings`: Security Hub,
Inspector, GuardDuty, ECR basic; assumed role per account, per-account teams,
incremental cursors) and EventBridge-friendly webhook auth (static-key
endpoints, events older than 24 h refused). Operator guide: `docs/AWS.md`.

## Steps (each a v4.x minor, shipped working)

1. ✅ **Schema + API foundation** (v4.0.0). Models and migration 0004 for `systems`,
   `system_deployments`, `findings`, `finding_comments`,
   `finding_attachments`, `finding_observations`. `/api/systems` CRUD,
   `/api/findings` list/filter/detail/update/bulk, comments, attachments, risk
   accept/revoke/**sign-off**. Team-scoped from the start. The v3 vulnerability
   workflow keeps working alongside.
2. ✅ **Services on findings** (v4.1.0, v4.1.1). SLA (effective severity), risk expiry job,
   notification rules and overdue scan, dashboard, reports and exports, search.
3. ✅ **Ingest** (v4.2.0). Scanner imports and webhooks create systems and findings;
   import UI gains a target system and "resolve what the scan no longer
   reports". AWS resources and findings are first-class (Security Hub,
   Inspector/ECR enhanced, ECR basic, GuardDuty; files and EventBridge events).
4. ✅ **Frontend** (v4.4.0, v4.5.0). Systems inventory (list, detail with its
   findings, cloud identity, deployments); Findings list (dense table, filters
   in URL, summary tiles, bulk triage) and detail (triage bar, severity
   override, risk acceptance and sign-off, sightings, comments, history);
   notifications link to findings. Vulnerabilities page is the CVE catalog
   (facts, systems and app versions affected, team-scoped counts); products
   show vulnerabilities per version. Ingested CVEs are shared catalog rows.
5. **Remove the v3 instance model.** Drop workflow columns from
   `vulnerabilities`, old endpoints and UI, dedup/merge of instances.
   Two releases. ✅ v4.6.0: dashboard, risk trends, remediation metrics,
   the executive-summary PDF and scheduled summaries are computed from
   findings; the vulnerability export is a catalog export (EPSS, KEV, CWE,
   open findings, affected systems; no status/assignee); product cards
   count unmitigated app-version links instead of v3 status. ✅ v4.6.1:
   migration 0009 drops the workflow columns (status, SLA, assignee, risk
   acceptance, merge bookkeeping) and the per-vulnerability attachment and
   notification-checkpoint tables; bulk/batch, merge, risk-acceptance and
   attachment endpoints on vulnerabilities are gone (findings have them);
   rule notifications, test-send and retry run on findings; the catalog
   refuses finding fields/filters with a pointer to `/api/findings`.
6. **Team isolation hardening.** No auto-enroll, per-user default team, OIDC
   group mapping, no NULL-team products; scope review with tests per endpoint.
   ✅ v4.7.0 (membership): nobody joins a team automatically (registration,
   admin create, boot); admin create/invite take `team_ids`; `seed-admin`
   puts the bootstrap Admin in the Default team. A user's first team is their
   default; `PUT /api/me/teams/default` changes it. Members can leave the
   Default team like any other. A team that owns products, systems, findings
   or advisories cannot be deleted (409 with counts). Products always have a
   team (migration 0010 moves NULL-team ones to Default, then NOT NULL).
   A CVE row never has a team (manual create, an edit that adds a CVE id,
   ingest; 0010 clears existing stamps); non-CVE advisories belong to the
   creator's team. `OIDC_TEAM_MAPPING` (group → team slug) syncs membership
   of the mapped teams at every SSO sign-in and leaves other memberships
   alone. A user in no team sees the CVE catalog only and is told so.
   ✅ v4.7.1 (scope review): a shared CVE row (no team) is edited and
   deleted by Admins only, as are its catalog-level attack vectors (no app
   version) and impacts; Analysts override severity on their findings,
   still refresh facts from the feeds, and manage their own app-version links
   and a team advisory's facts. Notes carry a team (migration 0011: the
   advisory's team, else the author's default) and each team sees only its
   own (Admins all), in the list, search and mentions; a mention reaches only
   people who can read the note. The watcher list shows teammates and Admins;
   nobody is made to watch an advisory they cannot see, and a watcher who
   left the team is not notified. Activity and history hide other teams' app
   links (an Admin's attach across teams is cut to the caller's versions) and
   name people outside the caller's teams "someone in another team".
   Version-link audits are recorded against the vulnerability with its id in
   the values (older edits/removals of links are left out). Deleting a team
   deletes its notes. The isolation matrix (`test_scope_review.py`) calls
   every route taking a team-owned id as another team's Analyst and Viewer
   and expects 404; it found product-version list/create/edit/delete
   unscoped and the attack-vector mapping service looking vulnerabilities up
   unscoped, both fixed.
   (Between steps 6 and 7, at the user's request: ✅ v4.8.0, the optional
   "Command console" skin pack; see docs/CHANGELOG.md.)
7. ✅ **Deployments → findings** (v4.9.0; approved 2026-12-13). When a system runs a product version
   that is affected by a vulnerability, create the finding on the system
   automatically (source "deployment of App 1.2"), and resolve it when the
   system moves to a fixed version. Shipped as `services/deployment_findings.py`:
   source `deployment:<App> <version>` (shown "Deployment of ..."); every
   path that changes a deployment or a version link syncs the systems
   involved, and a nightly task plus `flask sync-deployment-findings` re-run
   it everywhere. "Mitigated" / "Not Applicable" / not affected on the link
   count as not exposed.

## Decided along the way

- 2026-12-16 (v4.7.1): a CVE row is shared, so only Admins change its facts
  or delete it (also its catalog-level attack vectors and impacts). An
  Analyst who disagrees for one system overrides the severity on that
  finding; refreshing facts from NVD/EPSS/KEV stays open to Analysts, and a
  team's own advisory stays editable by its Analysts. Notes on a vulnerability
  belong to a team; Admins see everyone, everyone sees Admins.

- 2026-12-13 (v4.6.1): `vulnerabilities.team_id` stays, though the plan
  listed it with the workflow columns to drop: NULL for a CVE (shared catalog), a team id for a
  team's own non-CVE advisory ("GuardDuty: ...", a scanner check), which is
  how ingest matches those. Changing a vulnerability's severity (edit,
  enrichment, a feed re-scoring it) re-dates its open findings' SLAs.
  Retrying a failed delivery now redelivers for real (before, retry and
  test-send only ran a dry run); attempts from before v4 cannot be retried.
  Files of v3 vulnerability attachments are left in storage, unreferenced.

- 2026-12-13 (v4.6.0): the executive summary is a findings report, so its
  PDF layout moved to the findings export; product cards count
  vulnerabilities marked affecting a version and not yet "Mitigated" or
  "Not Applicable" there (app-level tracking), since status lives on findings.

- 2026-12-13: automatic findings from deployments (step 7) approved.
- 2026-12-13: app-level vulnerability links (`vulnerability_versions`) get an
  optional **owner** and **SLA due date**, blank by default and never set
  automatically (v4.0.1).

- 2026-12-16 (v4.9.0): deployment findings belong to deployments only. A
  finding a scanner (or a person) already tracks is left to that source; a
  Closed one is a human decision and stays closed. When the exposure goes
  away an open deployment finding is resolved even if its risk was accepted,
  since nothing on the system is affected any more. Resolving a deployment
  finding by hand while the affected version still runs lasts until the next
  sync of that system (Close it instead to dismiss it). A team's own advisory
  becomes a finding only on that team's systems.

- 2026-12-16 (v4.10.0): system criticality and environment influence SLA as
  multipliers in the policy (`system_factors`, default 1, range 0.1–10):
  base days (severity default, or the shortest product override) times the
  environment factor times the criticality factor, rounded up, at least one
  day. Factors can loosen as well as tighten (e.g. development ×2). Changing
  a system's environment or criticality re-dates its open findings; changing
  the policy re-dates them only when "recalculate" is ticked, as before.

## Open (decide when reached)

- (none left from the v4 plan)
