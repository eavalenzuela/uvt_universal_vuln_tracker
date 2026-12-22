# Backend Architecture

High-level documentation for the UVT Python/Flask backend.

---

## App Factory (`uvt_app.py`)

`create_app()` bootstraps the Flask application:

1. Loads typed config via `load_config()` / `apply_config()`
2. Initializes CORS (credentials, custom headers)
3. Registers CLI commands (`seed-admin`, `setup-code`, `run-plugins`, `run-notification-scan`, ...)
4. Initializes SQLAlchemy via `init_database(app)`
5. Loads plugin registry via `init_plugin_registry(app)`
6. Registers all API blueprints via `register_api(app)`
7. Installs `before_request` scope enforcement and CSRF validation
8. Adds error handlers (ValidationError, 404, 500) and `/api/health`

---

## Configuration (`config.py`)

Frozen `AppConfig` dataclass loaded from environment variables.

| Group | Key Settings |
|-------|-------------|
| Secrets | `SECRET_KEY`, `JWT_SECRET` (fail-fast in production if dev defaults) |
| Auth | `ALLOW_PUBLIC_REGISTRATION`, refresh token lifetime, cookie security |
| OIDC | issuer, client ID/secret, redirect URL, scopes, groups claim, role mapping |
| CORS | `CORS_ALLOWED_ORIGINS` (comma-separated) |
| Database | `DATABASE_URL` (default: `sqlite:///uvt.db`, supports PostgreSQL) |
| Rate Limiting | per-endpoint limits & windows, memory or Redis backend |
| Plugins | `PLUGIN_IMPORT_PATHS` for custom plugin modules |

---

## Three-Layer Design

```
Blueprints (routes)  ->  Services (business logic)  ->  Models (data)
```

### API Blueprints (`api/`)

33 route modules organized by domain. Every route is also reachable under `/api/v1/*` via WSGI alias middleware (F18).

| Module | Prefix | Purpose |
|--------|--------|---------|
| `auth_routes.py` | `/api/auth` | Login, refresh, logout, register, OIDC SSO, CSRF token, password reset |
| `products.py` | `/api/products` | Product CRUD, versions; `GET /products/:id/vulnerabilities` lists vulnerabilities per version with owner/SLA and visible deployments |
| `components.py` | `/api` | SBOM upload, component listing, dependency graphs, version comparison |
| `controls.py` | `/api/controls` | Security control CRUD |
| `attack_vectors.py` | `/api/attack_vectors` | Attack vector CRUD + vulnerability mapping |
| `terminal_impacts.py` | `/api/terminal_impacts` | Terminal impact CRUD + vulnerability mapping |
| `vuln_crud.py` | `/api/vulnerabilities` | Vulnerability (catalog) CRUD, enrich, activity/history. Status, assignee, SLA and risk acceptance are findings' since v4.6.1: the catalog refuses those fields and filters with a 400 that points to `/api/findings`; a severity change re-dates open findings' SLAs. v4 catalog: each row and the detail carry `findings` {open_findings, total_findings, affected_systems} and rows `affected_versions_count`, all scoped to the caller's teams (`services/vuln_catalog.py`); `in_environment=true` keeps CVEs open on the caller's systems; `sort=affected_systems|open_findings` |
| `systems.py` | `/api/systems` | Systems (hosts, VMs, containers, images, cloud resources, services): CRUD, open-finding counts, deployments of product versions (v4) |
| `findings.py` | `/api/findings` | Findings (a vulnerability in a system): list/filter, summary, CRUD, bulk, severity override, risk acceptance + Admin sign-off, comments, attachments (v4). Exports: `/api/reports/findings/export` (report type `findings`, also for templates and schedules) |
| `vuln_comments.py` | `/api/vulnerabilities` | Comment threads on vulnerabilities |
| `vuln_versions.py` | `/api/vulnerabilities` | Affected product version associations |
| `vuln_watchers.py` | `/api/vulnerabilities` | Watchers (in-app notice when the catalog entry changes). Bulk edits are on findings: `POST /api/findings/bulk` |
| `vuln_epss.py` | `/api/vulnerabilities/epss-refresh` | Refresh EPSS scores from FIRST.org |
| `vulnerability_filters.py` | `/api/vulnerabilities/filters` | Saved filter presets |
| `users_crud.py` | `/api/users` | User CRUD, invite, impersonate, toggle active, export |
| `users_tokens.py` | `/api/users` | API token management (personal + admin) |
| `user_preferences.py` | `/api/users/me/preferences` | Per-user settings (timezone, default filter, channels) |
| `audit_logs.py` | `/api/audit-logs` | Audit log listing and CSV export; filters `action`, `table`, `record_id`, `ip`. CSV cells that would start a spreadsheet formula are prefixed with `'` |
| `plugins.py` | `/api/plugins` | Plugin listing, run, config, artifact download, import |
| `notification_rules.py` | `/api/notification-rules` | Notification rule CRUD, test-send (a dry run on the rule's team's latest finding), delivery logs |
| `notification_delivery.py` | `/api` | Delivery attempt retry/replay: redelivers for real to the same rule and finding; pre-v4 attempts (no finding) get a 409 |
| `notifications.py` | `/api/notifications` | In-app notification CRUD, read-all |
| `live_notifications.py` | `/api/notifications/stream` | SSE real-time event stream |
| `sla_policy.py` | `/api/sla_policy` | SLA policy get/set |
| `report_exports.py` | `/api/reports`, `/api/dashboard/summary` | Dashboard summary, risk trends and remediation metrics (all over findings since v4.6.0); vulnerability-catalog and findings-summary exports (CSV/JSON/PDF); artifact status + download |
| `report_templates.py` | `/api/reports/templates` | Report template CRUD |
| `report_schedules.py` | `/api/reports/schedules` | Report schedule CRUD + manual run |
| `dashboard_layout_presets.py` | `/api/dashboard/layout-presets` | Dashboard layout preset CRUD |
| `webhooks.py` | `/api/webhooks` | Inbound webhook receiver + endpoint CRUD (F14) |
| `scanner_imports.py` | `/api/imports` | Scanner file import (Nessus / Qualys / Trivy / AWS Security Hub, Inspector, ECR scan, GuardDuty) into systems and findings; optional target system and resolve-missing (F19, v4.2.0) |
| `teams.py` | `/api/teams`, `/api/me/teams` | Team CRUD + memberships, current-user team list (F15) |
| `branding.py` | `/api/admin/branding` | PDF report branding settings + logo upload (F17 Slice 3, admin-only) |
| `tasks.py` | `/api/tasks` | Background Celery task status |
| `search.py` | `/api/search` | Cross-entity full-text search (F9) |

Helpers: `validation.py` — `ValidationError`, `error_response()`, request parsing. `vulnerability_query.py` — service-level query builder (no blueprint).

### Services (`services/`)

| Service | Responsibility |
|---------|---------------|
| `vulnerability_service.py` | Vulnerability CRUD with validation and SLA recomputation |
| `vulnerability_query.py` | Dynamic query builder for vulnerability filtering |
| `vuln_ingest.py` | Normalized vulnerability ingestion from any source |
| `findings.py` | Systems and findings: team resolution, effective severity, finding SLA, list query builder (v4) |
| `finding_reports.py` | Findings export rows (CSV/JSON/PDF, schedules) and the findings dashboard summary, scoped to a user's teams (v4) |
| `finding_notifications.py` | Finding events to notification rules (team-scoped, effective severity, product scope via deployments), assignee notifications, scheduled overdue/high-risk scan with per-rule checkpoints (v4) |
| `product_service.py` | Product CRUD, versions, owners, control associations |
| `sbom_ingest.py` | CycloneDX/SPDX SBOM parsing, component + dependency creation |
| `component_correlation.py` | Links vulnerabilities to affected components (PURL/CPE matching) |
| `component_diff.py` | Compares component lists between product versions |
| `controls_ingest.py` | Security control framework ingestion and upsert |
| `cve_enrichment.py` | Upstream CVE data enrichment |
| `sla.py` | SLA due-date computation from severity-based policy |
| `audit.py` | Audit log recording with model snapshots and secret filtering |
| `notification_rules.py` | Shared notification plumbing: channel senders (Slack, Jira, webhook, email), mentions, watcher notices; `run_scheduled_notification_scan` runs the findings scan |
| `email_delivery.py` | SMTP email delivery |
| `slack_alerts.py` | Slack webhook message delivery |
| `jira_sync.py` | Jira API integration (create/update issues) |
| `oidc.py` | OIDC authorization flow, user creation from claims |
| `oidc_mapping.py` | Maps OIDC group claims to UVT roles |
| `password_reset.py` | Forgot-password / reset-password token lifecycle |
| `reporting_service.py` | Dashboard and report numbers over the caller's findings (v4.6.0), accepting the `/api/findings` filters; severity is the effective one (override wins) — `dashboard_aggregate()`, `risk_trends()` (findings on systems that run each product version, via deployments), `executive_summary()` (KPIs + severity + SLA buckets + most affected packages), `remediation_metrics()` (time to remediate = `resolved_at − first_seen_at`, open aging since first seen) |
| `url_guard.py` | SSRF guard for operator-supplied delivery URLs (Slack/Jira/notification webhooks); syntactic-only, `OUTBOUND_ALLOW_PRIVATE_URLS` opt-out |
| `pdf_renderer.py` | F17 Slice 1: WeasyPrint + Jinja2 renderer. Auto-loads `OrganizationBranding` row, exposes `render_pdf(layout_name, context) -> bytes` |
| `pdf_charts.py` | F17 Slice 2: Matplotlib (`Agg` backend) chart helpers — `severity_donut()`, `sla_bar()` returning base64 PNG data URIs |
| `team_scope.py` | F15: `team_scope(query, model, user, allow_null_team=False)` filters every query site to the user's team membership; Admin and Default-team posture handled centrally |
| `webhook_ingest.py` | F14: dispatches inbound webhook payloads (generic, GitHub/Dependabot, Trivy, AWS) to format adapters; results carry the asset (`system` object in generic payloads) |
| `scanner_imports.py` | F19: parses Nessus `.nessus` XML (per ReportHost), Qualys CSV, Trivy JSON and AWS JSON into normalized results with their asset, one per CVE |
| `aws_findings.py` | v4.2.0: AWS Security Hub (ASFF), GuardDuty, Inspector v2 (incl. ECR enhanced) and ECR basic scan parsers; CLI output, EventBridge events, lists or single findings. AWS resources keyed by ARN (ECR images by `ecr:<account>/<repo>@<digest>`; GuardDuty ECS tasks recorded on their service); archived/resolved/passed findings resolve ours; suppressed ones are ignored |
| `finding_evidence.py` | Per-source occurrences, active packages and withdrawal of individual or missing evidence |
| `risk_history.py` | Daily product measurements and the live reading for the current reporting period |
| `finding_ingest.py` | v4.2.0: matches or creates systems within the importing team, upserts findings (new / seen again / reopened if Resolved; Closed and accepted risks untouched), observation row per sighting, optional resolve of findings a re-scan no longer reports; one transaction, no per-finding notifications |

### Models (`models/`)

Organized by bounded context. All use SQLAlchemy ORM with UTC-aware timestamps (`TZDateTime`).

**Auth** (`models/auth.py`, `models/password_reset.py`):
- `User` — username, email, password_hash, role, token_version
- `ApiToken` — hashed secret, scopes, expiry, usage tracking
- `RefreshToken` — hashed token, expiry, revocation
- `AuditLog` — action, table, record, old/new values (JSON), team_id, and (v4.19.0) `ip_address` / `user_agent` of the request that wrote it, filled by `services/audit.log_audit_event` for every row written during a request (NULL for Celery tasks and CLI commands). Indexed by `(table_name, record_id)` for a record's history, by `created_at`, and by IP
- `PasswordResetToken` — single-use, hashed, 60-minute TTL (F2)

**Teams** (`models/teams.py`, F15):
- `Team` — name, slug, description, `is_default` (singleton-Default-team enforced via partial unique index)
- `UserTeam` — user↔team membership with `is_default` (per-user active team)

**Products** (`models/products.py`):
- `Product` — name, description, owners, versions, controls
- `ProductVersion` — version string, release date, active flag, components
- `ProductOwner` — product-to-user ownership link
- `Control` — security control with framework affiliation
- `ControlSource` — external source tracking for controls
- `ProductControl` — product-to-control link with implementation status
- `SoftwareComponent` — SBOM component (name, version, PURL, CPE, ecosystem)
- `ComponentDependency` — parent/child dependency edges with depth tracking

**Vulnerabilities** (`models/vulnerabilities.py`):
- `Vulnerability` — the catalog entry: CVE ID, severity, CVSS, EPSS, KEV, CWE, references. `team_id` is NULL for a CVE (shared by all teams) and a team id for a team's own non-CVE advisory. No workflow: status, assignee, SLA and risk acceptance live on `Finding` (dropped from vulnerabilities in migration 0009, v4.6.1)
- `VulnerabilityVersion` — affected product version link with mitigation status, fixed-in version, and optional app-level `owner_id` / `sla_due_at` (blank by default, v4.0.1)
- `VulnerabilityComment` — threaded comments with edit tracking
- `VulnerabilityWatcher` — per-user watch subscriptions
- `VulnerabilityComponent` — component correlation links (match type, dependency path)
- `VulnerabilitySource` — external source tracking with raw JSON
- `AttackVector` / `VulnerabilityAttackVector` — attack vector associations
- `TerminalImpact` / `VulnerabilityTerminalImpact` — terminal impact associations
- `SlaPolicy` — severity-based SLA policy (JSON)
- `SavedVulnerabilityFilter` — saved filter presets (private/team)
- `DashboardLayoutPreset` — dashboard widget layout presets

**Systems and findings** (`models/systems.py`, `models/findings.py`, v4; see
[the v4 plan](plans/done/v4-vulnerabilities-findings-systems.md)). A vulnerability is
the CVE; a finding is that vulnerability in one system and carries the workflow:
- `System` — host / vm / container / image / cloud_resource / service / other; `identifier` (import matching key, unique per team and type), hostname, FQDN, IPs, image ref, cloud identity (`cloud_provider`, account, region, resource type, ARN in `cloud_resource_id`), environment, criticality; always owned by one team
- `SystemDeployment` — a system runs a product version
- `Finding` — unique per (vulnerability, system); status, SLA, `severity_override` + reason (effective severity drives SLA and filters), package/version/location, first/last seen, risk acceptance and configurable Admin sign-off (`risk_signoff_by/at/note`, cleared when the acceptance is replaced or revoked); `team_id` follows the system
- `FindingComment`, `FindingAttachment`, `FindingObservation`, `FindingEvidence`

**Notifications** (`models/notifications.py`):
- `Notification` — per-user in-app notifications
- `NotificationRule` — delivery rules (adapter, severity, scope, escalation)
- `NotificationDeliveryLog` — delivery attempt records
- `FindingNotificationCheckpoint` — per-rule per-finding scan state (v4); `Notification` and `NotificationDeliveryLog` also carry `finding_id`

**Plugins** (`models/plugins.py`):
- `PluginConfig` — plugin settings, schedule, enabled flag
- `PluginRun` — execution records with status and stats
- `PluginRunArtifact` — files produced by plugin runs
- `PluginRunArtifactLink` — links artifacts to vulns/product versions
- `ExternalSourceState` — incremental sync cursors per plugin

**Reports** (`models/reports.py`):
- `ReportTemplate` — saved report configurations (fields, filters, delivery)
- `ReportSchedule` — scheduled report execution with retry tracking
- `ReportArtifact` — generated report files with checksums; F17 Slice 2 added `status` (`pending`/`ready`/`failed`), `error`, `celery_task_id` for the async PDF lifecycle

**Branding** (`models/branding.py`, F17 Slice 3):
- `OrganizationBranding` — singleton row with `primary_color`, `footer_text`, `logo_path`. `logo_data_uri()` helper inlines the logo as base64 so WeasyPrint never needs filesystem access from templates.

**Webhooks** (`models/webhooks.py`, F14):
- `WebhookEndpoint` — token-authenticated inbound endpoint (scoped per format); `team_id` owns what it creates, optional `system_id` sends every finding to one system (must be in the endpoint's team); `auth_mode` `hmac` (signed, default) or `api_key` (static `X-UVT-Webhook-Key`, for EventBridge API destinations; EventBridge events older than 24 h refused)
- `WebhookDeliveryLog` — per-payload ingest results

**User Preferences** (`models/user_preferences.py`, F16):
- `UserPreferences` — JSON blob per user: timezone, default vulnerability filter, notification channel preferences

### Serializers (`serializers/`)

JSON response helpers per domain: `product_serializers.py`, `vulnerability_serializers.py`, `users_serializers.py`, `control_serializers.py`, `notification_rule_serializers.py`, `plugin_serializers.py`, `report_serializers.py`.

---

## Authentication & Authorization

### Auth Module (`auth.py`)

- **JWT tokens**: HS256, 12h expiry, claims include user ID, role, token_version
- **Cookie auth**: `uvt_auth_token` cookie with CSRF validation (`X-CSRF-Token` header vs `uvt_csrf_token` cookie)
- **API tokens**: SHA256-hashed `uvt_*` format, scoped, revocable, tracks last_used_at
- **Refresh tokens**: Hashed, rotated on use, configurable lifetime (default 30 days)
- **Token revocation**: Incrementing `token_version` invalidates all prior JWTs
- **Password hashing**: Werkzeug `generate_password_hash` / `check_password_hash`
- **Request auth**: `authenticate_request()` checks Bearer header then auth cookie
- **Decorators**: `@login_required`, `@admin_required`, `@role_required(*roles)`

### Permissions (`permissions.py`)

Three roles with 16 scopes across 8 resource types:

| Role | Access |
|------|--------|
| **Admin** | All scopes (read + write for all resources) |
| **Analyst** | All except `users:write` |
| **Viewer** | Read-only (all `:read` scopes) |

`scope_for_request(path, method)` maps each request to its required scope.
`enforce_scopes(app)` runs as a `before_request` hook.

### Team Scope (`services/team_scope.py`, F15)

A second access layer on top of roles. Every query that returns team-scoped data passes through `team_scope(query, model, user, allow_null_team=False)`, which:

- Lets Admins see every row.
- For non-Admins, restricts to rows where `model.team_id` is in the user's `UserTeam` set, optionally including `team_id IS NULL` (e.g. CVE intel that's globally visible).
- Reads the active team from the `X-UVT-Team-Id` request header (set by the frontend's top-nav team selector), falling back to the user's default team.

Membership (v4.7.0): nobody joins a team automatically. Admins add people (Admin → Teams, or `team_ids` on user create/invite), or `OIDC_TEAM_MAPPING` (IdP group → team slug) syncs membership of the mapped teams at each SSO sign-in, leaving other memberships alone. `seed-admin` and the first-run setup put the bootstrap Admin in the Default team. A user's first team is their default (`PUT /api/me/teams/default` changes it); a user in no team sees the CVE catalog only.

Shared CVEs (v4.7.1): only Admins change or delete a CVE row (`team_id` NULL) and its catalog-level attack vectors and impacts (`team_scope.can_edit_vulnerability`; the detail response carries `can_edit`). Notes on a vulnerability belong to a team (`vulnerability_comments.team_id`): each team sees its own, Admins all; mentions reach only people who can read the note. Watcher lists, activity and history show only the caller's teammates and Admins by name, and only the caller's app-version links (`services/vuln_activity.py`). `backend/tests/test_scope_review.py` holds the per-endpoint cross-team matrix: every route taking a team-owned id must answer another team with 404.

Issue trackers (v4.12.0, `services/ticketing.py`): a finding has at most one issue per tracker and target (`finding_tickets`: Jira site + project). `sync_finding_ticket` creates it while the finding is open, then comments on later events, renames it when the severity changes, closes it (Jira: the `close_transition`, else the first transition into a Done-category status) when the finding is Resolved or Closed, and reopens it if the finding reopens. A resolved finding never gets a new issue. Notification rules with the `jira` adapter call it for every event they match (config: the rule's `delivery_config` over the Jira Sync plugin's settings); the Jira Sync plugin reconciles on its schedule (open findings at or above `min_severity`, optionally one team, at most `max_issues_per_run` new issues, commits per issue). `JiraClient` uses API v3 with rich-text documents for Jira Cloud (a user email is set) and v2 with plain text for Data Center. The finding detail lists its issues (`tickets`).

Linear (v4.13.0): `services/linear_client.py` talks GraphQL to `https://api.linear.app/graphql` (a personal API key as is in `Authorization`, an OAuth token as `Bearer`; `errors` arrays raise even on HTTP 200; 429 reports Retry-After). `LinearTracker` is the second tracker: target is the team id (a key like `ENG` is resolved once via `teams(filter: {key: {eq}})`), priority follows severity (Critical 1 … Low 4, None 0), close moves to `done_state` or the first `completed` state by position, reopen to `reopen_state` or the first `unstarted`/`backlog` state, never `canceled`/`duplicate`. The `linear` rule adapter and the Linear Sync plugin work like their Jira counterparts and share issues with each other.

SLA by system (v4.10.0): the SLA policy's `system_factors` (`{environment: {...}, criticality: {...}}`, each 0.1–10, default 1) multiply a finding's base days (severity default, or the shortest matching product override) by its system's environment and criticality factors, rounded up, at least 1 (`services/findings.resolve_finding_sla_days`). Editing a system's environment or criticality re-dates its open findings (`recompute_system_finding_slas`).

Deployment findings (v4.9.0, `services/deployment_findings.py`): a system running a product version (`system_deployments`) is exposed to every vulnerability linked to that version as affected and not "Mitigated" or "Not Applicable". Each change that can alter that (adding or removing a deployment; attaching, editing or removing a version link; creating a vulnerability with versions; a scan import tied to a version; deleting a version or product) syncs the systems involved: a finding is created with source `deployment:<App> <version>`, a Resolved deployment finding is reopened with a fresh SLA, and open deployment findings no longer exposed are resolved (accepted risks included: the exposure is gone). Findings from other sources and Closed ones are never touched; a team's own advisory only reaches that team's systems. The endpoints return `findings_created`, `findings_reopened` and `findings_resolved`. No per-finding notifications, as with scanner imports. A nightly beat task (`uvt.sync_deployment_findings`, 03:10 UTC) and the CLI command re-run it for every system as a safety net.

New records go through `team_for_new_record(requested)`: the requested team or the caller's active team; non-admins must be members; an Admin in no team falls back to the Default team. Products, systems and findings always have a team. A CVE row never has one (shared catalog data); a non-CVE advisory belongs to the creator's team. A team that still owns products, systems, findings or advisories cannot be deleted (409 with counts).

---

## Plugin Framework (`plugins/`)

### Architecture

- **BasePlugin** — abstract base with `plugin_id`, `display_name`, `version`, `capabilities`, `config_schema`
- **VulnerabilityFeedPlugin** — `run()` yields normalized vulnerability dicts
- **ControlsImportPlugin** — `run()` yields normalized control dicts
- **PluginRegistry** — registers, lists, and instantiates plugins by ID
- **Runner** — executes plugins, records `PluginRun` + artifacts, respects schedules

### Built-in Plugins

| Plugin ID | Type | Description |
|-----------|------|-------------|
| `nvd` | VulnerabilityFeed | NVD CVE feed |
| `exploitdb` | VulnerabilityFeed | ExploitDB feed |
| `slack` | Integration | Slack webhook notifications |
| `jira` | Integration | Jira issue sync |
| `cis_controls` | ControlsImport | CIS controls framework |
| `pci_dss_controls` | ControlsImport | PCI-DSS controls framework |
| `stig_controls` | ControlsImport | STIG controls framework |
| `aws-security-findings` | Findings source | Pulls Security Hub, Inspector, GuardDuty and ECR basic-scan findings (assumed role per account, incremental cursors) into systems and findings; see [AWS.md](AWS.md) |

Custom plugins loaded via `PLUGIN_IMPORT_PATHS` env var.

---

## Infrastructure Modules

### Rate Limiting (`rate_limiter.py`)

Sliding-window rate limiting with pluggable backends:
- **MemoryRateLimitStore** — in-memory deque (thread-safe)
- **RedisRateLimitStore** — atomic Lua script for distributed deployments

Per-endpoint limits configured in `AppConfig` (auth: 5/60s, vuln list: 60/60s, exports: 20/60s, writes: 30/60s, sensitive: 10/60s).

### Live Notifications (`live_notifications.py`)

SSE (Server-Sent Events) real-time push:
- **LiveNotificationHub** — thread-safe pub/sub with per-user queues
- 25s heartbeat, used for dashboard metric updates
- Endpoint: `GET /api/notifications/stream`

### Database (`database.py`)

- **TZDateTime** — custom SQLAlchemy type ensuring UTC timezone-aware datetimes
- **init_database(app)** — creates tables, backfills columns for SQLite dev databases
- Default: SQLite; production: PostgreSQL

### CLI (`cli.py`)

- `flask seed-admin` — create/update admin user
- `flask setup-code` — the code the browser's first-run setup asks for (`services/first_run_setup.py`). While no active Admin exists, `GET /api/auth/setup` says `{needed: true}` and `POST /api/auth/setup` (username, email, password, `setup_code`) creates the first Admin in the Default team and signs them in; it returns 409 once an active Admin exists and 403 for a wrong code. The code is an HMAC of `SECRET_KEY`, so it is the same in every worker and pod without shared state, and the backend logs it at startup while setup is needed.
- `flask run-plugins` — execute plugins (with filtering options)
- `flask run-notification-scan` — evaluate and deliver scheduled notifications
- `flask purge-old-data` — apply retention policies (audit logs, plugin runs, report artifacts); a purge that deletes anything writes a `DATA_PURGED` audit row
- `flask sync-deployment-findings` — create, reopen or resolve the findings implied by what each system runs (run once after upgrading to v4.9.0; Celery beat also runs it nightly)
- `flask seed-demo` — load demo data (`services/demo_data.py`): two teams of their own ("Demo: Payments", "Demo: Platform") with apps, systems, real CVEs and six months of findings. `--reset` reloads it, `--remove` deletes it (also CVEs the demo added, unless something outside the demo uses them by then), `--seed N` picks another random layout, `--yes` skips the question. Findings implied by deployments are made by the real deployment sync at their historical dates, so the nightly sync leaves them alone. The demo people are inactive with an unknown random password.

---

## PDF Reports (F17)

Three components work together to produce branded PDFs:

1. **`services/pdf_renderer.py`** — `render_pdf(layout_name, context)` looks up `backend/templates/reports/<layout_name>.html`, renders it with Jinja2, and pipes the HTML through WeasyPrint. Auto-loads the `OrganizationBranding` row when no explicit `branding` key is in the context.
2. **`services/pdf_charts.py`** — Matplotlib helpers for severity donut and SLA bar that emit base64-encoded PNG data URIs (so templates stay self-contained).
3. **`templates/reports/`** — Jinja layouts:
   - `default.html` — findings table, vulnerability-catalog table (CVSS, EPSS, KEV, your systems) or findings summary; branded header rule and footer.
   - `executive_summary.html` — a findings report: KPI tiles (open / critical open / SLA compliance / first seen in period), severity donut + SLA bar, most affected packages, findings appendix on its own page.

### Sync vs. async path

`/api/reports/{findings,vulnerabilities,dashboard}/export?format=pdf&pdf_layout={default,executive_summary}` (`executive_summary` only on the findings export; the catalog export answers it with a 400 that says so):

- When `CELERY_ENABLED=false` (default in dev / tests): renders inline and returns `200` with a ready artifact.
- When `CELERY_ENABLED=true`: creates a `pending` `ReportArtifact`, dispatches `uvt.generate_report` with `artifact_id`, returns **`202 Accepted`**. The worker calls `_finalize_artifact()`, which re-applies `team_scope()` using `artifact.created_by` (no request context), renders, writes the file, and flips status to `ready` (or `failed` with an `error` message ≤ 500 chars).

The frontend polls `GET /api/reports/artifacts/<id>` until `status == "ready"`, then downloads via the signed download URL. `GET /artifacts/<id>/download` returns `409 Conflict` if the artifact is still pending.

CSV and JSON exports of findings and vulnerabilities (up to 50,000 rows) take the same worker path when `CELERY_ENABLED=true` (v4.14.0); the small dashboard-summary CSV/JSON stays inline. Either way the file is written as rows are read (`iter_finding_rows` loads findings 2,000 at a time in the export's order; a 50,000-finding CSV peaked at ~215 MB of Python memory before, ~25 MB now). Filters are validated before queueing, so a bad one is still a 400.

### Scale notes (v4.14.0)

Measured on PostgreSQL with 60,000 findings over 2,000 systems:

- `GET /api/dashboard/summary` counts in SQL (`GROUP BY` severity, status, assignee; the trend reads only `updated_at` within the range): 1.6 s → 0.06 s. `risk-trends` selects columns instead of loading findings.
- Scanner imports (`finding_ingest.ingest_results`) upsert each vulnerability once per run, look up existing findings 500 results at a time, read the SLA policy and each system's products once, and flush once per chunk; audit rows are written after the chunk flush. 2,000 results on 10 hosts: 9.6 s and 24,000 statements → 0.8 s and ~640; 5,000 new CVEs on 500 hosts: 26 s → 7 s.
- Composite indexes: not added. Effective severity is not a column (it is the override or the CVE's), the list page answers in ~45 ms on the existing `(team_id, status)` and `sla_due_at` indexes, and the findings summary's queries are whole-set aggregates (~30 ms each) that an index does not shorten.

## Scanner reconciliation and historical reports

`POST /api/imports/<scanner>` defaults to a partial import. A positive result creates or refreshes an occurrence identified by the finding, source family, provider reference, package, installed version and location. A fixed result withdraws matching occurrences from its own source. The finding remains open while another occurrence is active. Human closures and accepted risks are preserved. Deployment synchronization keeps its existing ownership rules.

- With `resolve_missing=true`, send a complete export for the systems it covers. A selected `system_id` is covered even when there are no positive rows. A Nessus host, Trivy artifact or ECR image can also establish coverage without findings. An empty report without an identifiable system never sweeps a team. Paginated AWS results and single AWS events cannot establish complete coverage.
- Send `preview=true` with the same multipart upload for a rollback-only preview. It returns counts, existing `resolved_finding_ids` and `preview_revision`. Resubmit with the revision and omit `preview` to apply. Changed counts or resolution IDs return HTTP 409. Imports and their audit entries commit together. The audit log stores totals and a bounded sample of system IDs.
- `GET /api/findings/{id}` includes `active_evidence`. The existing package fields describe a single representative occurrence. Search covers all active package names. `observations` remains the history of positive sightings.
- `GET /api/reports/risk-trends` returns measurements per product version for the selected product IDs and version IDs. It uses the last recorded point in each UTC day, ISO week or month and live data for the current bucket when the range includes now. Date-only end dates include the whole UTC day. Each item has `as_of`, `live`, `open_count`, `open_critical_count`, `overdue_sla_count` and `weighted_risk_score`. Rankings use the latest period. Accepted risk pauses the SLA count. Product and finding team membership both apply.
- The dashboard activity sparkline still groups findings by their latest update. Only the product risk widgets use the daily measurements. See [deployment](DEPLOYMENT.md#product-risk-collection) for scheduling and migration guidance.

### Inventory and import history

`GET /api/imports/history?page=1` lists committed scanner uploads visible to an Analyst or Admin in pages of 25. Retention follows the audit log. Previews and failed uploads never enter that history.

`GET /api/systems?quality=gaps` returns systems with no owner, no recorded sighting or a last sighting more than 30 days ago. Use `unowned`, `never` or `stale` for individual filters. The Systems page defaults to active inventory. Retiring or reactivating via `PATCH` changes inventory visibility and preserves the findings and scan matching.

Migration `0016` keeps previous import identifiers. A merge via `POST /api/systems/{id}/merge` takes a `target_id` in the same team and system type. The active destination retains its settings and gains the duplicate’s findings, deployments, webhooks, aliases, addresses, tags, latest sighting and any missing owner. The duplicate is deleted. Two workflows for one vulnerability block the transaction. An alias stays in its original team. Downgrading discards aliases and does not undo a merge.

### Remediation campaigns and risk approval

Migration `0017` adds team campaigns and a per-decision approval flag. Select findings on the Findings page to create a campaign or add to an existing one. Expand **Remediation campaigns** to edit the owner or deadline and see progress. The owner must be an active team member or Admin. Resolved and Closed count as complete. Reopening reverses progress. Transferring a system to another team removes its findings from their old campaigns.

`GET /api/findings/campaigns` lists campaigns. POST to the same URL with `name`, `deadline` (UTC date), `owner_id` and `finding_ids` (up to 500 per request). PATCH a campaign by ID to edit details or add members. Use `campaign_id` to filter findings, summaries and exports.

Set `RISK_APPROVAL_SEVERITIES=Critical,High` to require an independent Admin to approve requests for those effective severities. Blank keeps the default of immediate acceptance and optional review. The rule is recorded on each new request. Config changes leave existing decisions intact. Pending requests appear under Awaiting sign-off and the SLA continues. Withdrawing mandatory sign-off resumes the SLA. Revocation and expiry clear the request. Downgrading loses campaigns and the stored rules.
