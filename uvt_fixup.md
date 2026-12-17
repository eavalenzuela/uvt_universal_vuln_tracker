# UVT Fixup Plan — getting to company-ready

Assessment date: 2026-12-13, against v2.24.0 (`1830db4`).
Method: ran the Docker stack with seeded demo data and screenshotted every page
(desktop 1440px + mobile 390px); parallel code reviews of backend, frontend, and
ops/deploy; critical claims re-verified by hand. Backend suite: 436 pass / 2 fail
(both test bugs), 86% coverage. Frontend: 43/43 pass.

**Verdict:** not yet. The security plumbing (scopes, sessions, MFA, CSP, schema
guard) is solid, but several core workflows are broken today, team isolation is
largely nominal, and there's an open domain-model decision that should precede
UI polish.

Status legend: `[ ]` todo · `[x]` done · `[~]` partial / deferred with note

---

## Phase A — Stabilization (v2.25.0)

Broken-today defects and cross-team data leaks. No design decisions required.

### A1. Dependencies & build
- [x] **Celery worker crash-loops on fresh build.** `kombu` floated to 5.7, which
  requires `redis>=6.1`; `requirements.txt` caps `redis<6`. Plugins, scans, async
  PDFs, retention purge all dead; `/api/health` still green.
- [x] **No lockfile** — every dep is a range, which is how A1 happened. Generate a
  hashed lock (`uv pip compile`) and install from it in the Dockerfile.
- [x] Pin `nginx`, `postgres`, `redis` images to a minor version. _(nginx 1.31, redis 7.4; postgres stays on 16 — minor releases are bugfix-only)_

### A2. File storage in Docker
- [x] Container user `app` can't create `/app/instance` (root-owned `/app`), so report
  exports, branding uploads, attachments fail.
- [x] No shared volume: async PDFs written by the worker can't be served by the backend.
- [x] `REPORT_ARTIFACT_DIR` / `BRANDING_DIR` read from `app.config` but never loaded
  from env (`config.py`).

### A3. OIDC / SSO
- [x] Nonce stored in state but never sent in the authorize URL, then required back
  (`services/oidc.py:49-55,141`) — every real IdP login fails.
- [x] `FRONTEND_LOGIN_SUCCESS_URL` never loaded from env → redirects to
  `127.0.0.1:5173` (`auth_routes.py:457`).
- [x] Account linking by email *or* `preferred_username`/`name` with no
  `email_verified` check — takeover path (`oidc.py:89-95`).
- [x] Every OIDC login re-activates admin-disabled users (`oidc.py:107`).
- [x] `OIDC_ROLE_MAPPING` example in `.env.example` isn't valid JSON → silently Viewer.
- [x] _(found while fixing)_ Token exchange POSTed JSON; RFC 6749 requires
  form-encoding and major IdPs reject JSON.
- [x] _(found while fixing)_ OIDC state not bound to the browser (login CSRF);
  SSO callback set no CSRF cookie, so every write from an SSO session failed.

### A4. Frontend workflow bugs
- [x] Editing a vuln/product **wipes its description** — `el("textarea", {value})`
  uses `setAttribute`, which textareas ignore (`vulnCard.js:111`,
  `productCard.js:451`, `vulnVersions.js:20`).
- [x] Bulk "Assign to" picker is populated inside the *Save filter* click handler
  (`vulnListView.js:353`) — empty until a filter is saved, duplicates after.
- [x] Vulnerability list hard-capped at 25 with no pagination or sorting; products at 50.
- [x] One failing `refreshSavedFilters()` blanks the whole vuln page (`vulnListView.js:601`).

### A5. Cross-team data leaks (team scoping)
- [x] `PATCH /api/vulnerabilities/bulk` + `/batch` load by raw ID, unscoped, uncapped
  (`vuln_bulk.py:267`).
- [x] Report-schedule "run" exports every team's vulns to caller-chosen recipients
  (`report_schedules.py:489`).
- [x] `/api/dashboard/summary` unscoped and its cache key ignores user/team
  (`reporting_service.py:106`, `report_exports.py:942`).
- [x] `/api/reports/risk-trends` unscoped (`reporting_service.py:301`).
- [x] Merge candidates list every vuln system-wide and load the full table per
  request (`services/dedup.py:98-103`).
- [x] Component compare unscoped (`api/components.py:207`).
- [x] _(found while fixing)_ Products list cache key ignored the caller (scoped
  query, unscoped key) — cross-team disclosure whenever `CACHE_ENABLED=true`.
- [x] Analysts can edit org-wide plugin config / `config_override`; feed URLs use raw
  `urlopen` (no `url_guard`, `file://` works) (`plugins.py:269,381`,
  `vuln_feed_plugins.py:199`, `controls_import_plugins.py:169`).

### A6. Insecure defaults
- [x] `.env.example` ships `FLASK_ENV=development`, which skips the secret check;
  the placeholder `CHANGE-ME-…` secrets pass the production check anyway
  (`config.py:305-307`). Reject short / placeholder secrets.
- [x] Compose publishes Postgres (`uvt_pass`) and Redis (no auth) on all interfaces.
- [x] `/api/health` doesn't reflect Celery worker liveness.

### A7. Tests & CI
- [x] CI runs only 28/43 frontend tests — `**` glob without globstar
  (`repo-hygiene.yml:57`, `package.json`).
- [x] Two time-bombed / environment-dependent backend tests (hard-coded
  `2026-12-01`; attachment test writes into repo `instance/`).
- [x] CI never builds/boots the Docker image and never runs against Postgres —
  either would have caught A1/A2.

---

## Phase B — Decisions needed (blocks Phase C data-model work)

### B1. Finding model: one record per CVE vs one finding per (CVE × asset)
Today `cve_id` is globally unique and status/assignee/SLA/team live on that one
record; ingest matches by CVE then **by title alone** (`vuln_ingest.py:119-125`).
Consequences: a scanner import from team A overwrites team B's record; you can't
say "fixed in product A, open in product B"; scanner host/asset data is dropped
(`scanner_imports.py:83`). Enterprise VM tools track findings per asset.
**Interim fix landed (batch 2):** CVE findings match only on CVE; title-only
matches are restricted to CVE-less records in the same team.
**Recommendation:** introduce a `Finding` (vuln × product-version/asset) carrying
status/assignee/SLA/risk-acceptance/team; keep `Vulnerability` as the shared
CVE knowledge record. Interim (Phase A-safe) fix: stop title-only matching.

**Decided 2026-12-13:** a *vulnerability* is the CVE (industry usage). Apps
(products/versions) are affected by vulnerabilities; **systems** (hosts,
containers, images, …) are the deployed instances and have **findings**, one per
system per vulnerability, carrying the workflow. Findings may override
severity. No data migration ("start fresh"). Plan:
[docs/plans/done/v4-vulnerabilities-findings-systems.md](docs/plans/done/v4-vulnerabilities-findings-systems.md).

### B2. Team isolation semantics
Every user is force-enrolled in Default on every boot, can't be removed, and new
records default to Default — so isolation is nominal (`team_scope.py:44-52,179-200`,
`teams.py:214`). Decide: single security team (simplify teams) vs real multi-team
(Default becomes opt-in, per-user default team, OIDC group→team mapping).

**Decided 2026-12-13:** real isolation (v4 plan step 6).

### B3. Risk acceptance approver
**Decided 2026-12-13:** an acceptance takes effect without Admin approval, but
carries a separate Admin sign-off (who, when, note) captured for audit. Lands
with findings (v4 plan step 1).

---

## Phase C — Analyst workflow & UI (v3.x)

- [x] Vulnerability list → dense sortable/paged **table** (shared `dataTable` exists);
  collapse filter/saved-filter/bulk toolbars; ~~filters in the URL~~ _(done, batch 8:
  reload, back button and copied links keep the view)_. _(the v4 catalog and
  Findings lists are dense sortable tables with filters behind "More filters")_
- [x] Vulnerability detail: action bar (status, assignee, severity, SLA, accept risk);
  cap merge candidates (top 5, min score) in a collapsible section; render history
  as a readable timeline instead of raw JSON; confirm comment delete.
  _(found while fixing: risk acceptance had a complete API but no UI at all;
  PUT ignores `sla_due_at` although its OpenAPI lists it — SLA is policy-derived,
  so the bar shows it read-only; SLA still shows "breached" while risk is
  accepted — belongs to the risk-acceptance workflow item below.)_
- [x] ~~Single-item edit form gains assignee~~ (obsolete in v4: assignment is per
  finding, set from the finding's action bar); real `<label>`s on all edit forms.
  _(v4.11.0: a browser audit of every page and the main edit dialogs found 7
  places with captions not tied to their controls; all fixed with `fieldLabel()`,
  audit now clean)_
- [x] Import UI: SBOM upload per product version; scanner import (Nessus/Qualys/Trivy).
  _(found while fixing: a webhook's product version was stored but never applied,
  and imported findings never got an SLA due date)_
- [x] UIs for webhooks and SLA policy. _(saving the policy can also re-date open
  findings; before, a policy change only affected new ones)_
- [x] Dashboard: data first; move layout/preset controls behind an "Edit layout" toggle;
  wider widgets / 2–3 column grid. _(v4.11.0; export moved into an "Export" menu)_
- [x] Navigation: grouped sections (Work / Inventory / Reports / Admin) with icons;
  fix ≤1024px first-letter collapse; real `href`s + `aria-current`.
- [x] Products list: fix "Components: –", add open-vuln counts by severity; remove
  "Write access granted" debug text. _(counts link into the filtered list)_
- [x] Reports available to Analysts (scoped), not admin-only. _(the old page also
  never loaded: it treated the `{items}` responses as arrays)_
- [x] Session expiry → redirect to login and return to the original route.
- [x] Header re-render on live events wipes global search input (`main.js:131`).
- [x] Toasts: error styling, dismiss button, longer timeout for errors.
- [x] Router: drop stale view renders on rapid navigation; show a loading state.
- [x] Risk acceptance as a workflow: ~~mandatory expiry~~ (already enforced), expiry
  job, SLA exclusion, list filter. **Approver left open — needs a decision:** should
  an Analyst's acceptance need Admin sign-off (pending state), or stay as today
  (any Analyst/Admin, audited)?
- [x] Vuln list filters: product, risk-accepted, SLA state, EPSS, date ranges; escape
  LIKE wildcards in search. _(also an "Unresolved" status choice; all filters
  apply to exports and are linkable)_
- [x] Jira: store issue key, update/close instead of creating a new issue per event.
  _(v4.12.0: `finding_tickets`; also found: descriptions were plain strings,
  which Jira Cloud's v3 API rejects, and the Jira plugin only ever created or
  updated one hard-coded issue)_

---

## Phase D — Operations hardening

- [x] Live notifications via Redis pub/sub (today in-process only — events from Celery
  or other gunicorn workers never reach browsers).
- [x] Beat schedule for report schedules (stored daily/weekly but never run).
- [x] Audit: ~~login success/failure~~ _(done, with IP + user agent)_, ~~API token
  create/revoke, SBOM import, report schedules~~ _(done, batch 11, plus report
  templates and PDF branding)_, ~~IP + user-agent as columns on every row,
  `(table_name, record_id)` index, review the 365-day default retention~~
  _(v4.19.0: columns filled for every request, indexes on record, created_at
  and IP; 365 kept, warning under 90 days, purges audited)_
- [x] API tokens: default expiry.
- [x] `RATE_LIMIT_TRUSTED_PROXIES` documented; default matches the documented
  Caddy→nginx (2-hop) topology. _(default stays 1 = the shipped compose, which
  has only nginx; the docs give a topology table, say to set 2 behind Caddy/LB,
  and how to check; compose passes the variable through)_
- [x] nginx `Cache-Control: no-cache` for JS/CSS/HTML (repeat security headers in the
  location block); stop shipping `frontend/tests` + `package.json` in the web root.
- [x] Scale: streaming/async exports, SQL aggregates for dashboard, batch commits in
  scanner import, composite indexes (`team_id, status, severity`). _(v4.14.0;
  indexes measured and not added: severity is not a column, see BACKEND.md)_
- [x] Real Kubernetes/Helm manifests (worker, beat singleton, migration Job, pinned tags).
  _(v4.15.0: `deploy/helm/uvt`; migrations are per-pod init containers under
  a PostgreSQL advisory lock instead of a Job: the app checks its schema once
  at start, so pods must not start before migrating, and a hook Job could not
  read the chart's own Secret on first install)_
- [x] Lint/format (ruff, eslint), container scan (trivy), SHA-pinned actions.
  _(v4.16.0: ruff lint + format and ESLint in CI; Trivy scans both images and
  the Dockerfile/Helm chart, failing on fixable HIGH/CRITICAL; every action,
  tool and CI image pinned by SHA, digest, checksum or hash)_
- [x] Docs: _(README quick start + setup-dev scripts fixed in batch 4)_ ~~fix DEPLOYMENT quick-start + false "refuses to start" claim, complete the
  env-var table (Celery, CACHE, RETENTION, METRICS_TOKEN, SMTP…), fix
  `setup-dev.sh` dev.env path, README dev setup; archive stale root planning docs;
  add SECURITY.md~~ _(v4.19.0: every backend setting documented, SECURITY.md,
  finished plans in docs/plans/done/)_. Not done, by choice: LICENSE (the user
  keeps the repo unlicensed for now); git tags for releases (not asked for).
- [x] Demo-data seeder (`flask seed-demo`). _(v4.17.0: two demo teams,
  real CVEs, deployment history run through the real sync; `--reset`,
  `--remove`)_
- [x] First-run setup: create the first Admin in the browser. _(v4.18.0:
  setup code from the backend log or `flask setup-code`; closes once an
  active Admin exists)_

---

## What's solid (keep)

Deny-by-default route→scope map with boot audit; DB-fresh roles each request;
token revocation; hashed/rotating refresh tokens; HttpOnly cookies + double-submit
CSRF; lockout with constant-time dummy hashing; TOTP + hashed recovery codes;
Alembic + fail-closed schema guard + drift test; SSRF guard on deliveries; zero
raw-HTML rendering in the frontend; strict CSP; EPSS/KEV/SLA/MTTR/SBOM graph/dedup
already implemented.

---

## Progress log

_(updated as items land)_

- **2026-12-13 — batch 1** (A1, A2, A3, A6 partial, A7 partial). Hashed
  `requirements.lock` + `redis>=6.1`; worker verified healthy on a fresh build.
  `DATA_DIR` storage root + `uvt-data` volume shared by backend/worker; async PDF
  verified end-to-end on the Postgres stack (worker renders, backend serves).
  OIDC rewritten: nonce sent, form-encoded token request, `(iss, sub)` identity
  (migration 0003), verified-email-only linking, no re-activation, role sync only
  with a mapping, browser-bound state, CSRF cookie on callback, login audited.
  Production refuses placeholder/short secrets; `.env.example` defaults to
  production; DB/Redis ports loopback-only. Frontend CI glob fixed (43/43 run);
  test data dir isolated; dated test fixed. Backend: 454 passed.
- **2026-12-13 — WeasyPrint 70.0** for an SSRF advisory (Dependabot #1).
- **2026-12-13 — batch 2** (A5 complete + B1 interim). Bulk update team-scoped
  and capped at 500; schedule runs scoped to the creator; dashboard summary,
  risk trends scoped, dashboard cache key per user; merge candidates scoped,
  SQL-prefiltered, pool-capped and thresholded (score ≥ 20, more than severity);
  component compare checks both versions; plugin config edits/overrides
  Admin-only; feed/controls URLs go through `safe_urlopen`. Ingest no longer
  falls back from CVE to title. 12 regression tests — verified failing on the
  old code. Backend: 466 passed.
  _Open note:_ schedule recipients are still free-form addresses (content is now
  scoped to the creator); consider a recipient-domain allowlist.
- **2026-12-13 — batch 3** (A4 complete). `el()` writes textarea values as
  text content (descriptions/notes no longer wiped on edit); bulk assignee picker
  filled at load; saved-filter failure no longer blanks the page. Vuln list gets
  paging (25/50/100) + sort (severity, CVSS, EPSS, SLA due, created, status,
  title); backend sorts severity/status by rank, NULLs last, id tiebreak for
  stable pages; `sla_due_at`/`epss_score` sortable. Products list paged.
  Products/dashboard cache keys carry the caller scope. Verified in the browser
  on the Postgres stack. Backend 469 passed; frontend 44/44.
- **2026-12-13 — batch 4** (Phase A complete + D quick wins). CI: new
  `backend-tests-postgres` job (conftest honors `UVT_TEST_DATABASE_URL`, disposes
  engines per test) and `docker-smoke` job (`scripts/ci-docker-smoke.sh`: builds
  images, boots compose, checks health, login, worker heartbeat, async PDF via the
  shared volume — passing locally). Worker heartbeat task every 60s, reported on
  `/api/health` as `checks.worker` (informational). Report schedules now run from
  beat every 15 min (due daily/weekly + retries), sharing one code path with
  "Run now". Logins audited (success/failure/lockout, password/MFA/SSO, IP, UA).
  API tokens default to 90 days, capped at 365. nginx `Cache-Control: no-cache`;
  frontend image no longer ships `tests/`/`package.json`.
  Also: live events fan out over Redis pub/sub (`LIVE_EVENTS_BACKEND`, defaults to
  redis whenever Redis is in use) — verified an event raised inside the Celery
  worker reaching a browser SSE stream through nginx; the per-user stream cap now
  actually returns 429 (subscribe was deferred inside a generator). First full
  run on PostgreSQL: 474/476 — surfaced a real bug (API-token `last_used_at` never
  persisted on read-only requests), fixed. README quick start + setup scripts
  fixed (wrong dev.env path, `create_all` instead of migrations → 503,
  registration instructions while registration is off). Backend 480 passed.
- **2026-12-13 — batch 5** (Phase C reliability). Router matched the whole hash
  including the query, so two shipped links were broken (component diff opened
  the product page as id "component-diff"; "vulns for this component" was Not
  Found) — fixed, and the vuln list now takes filters from the link. Logged-out
  deep links go to login and back (`?next=`, open-redirect-safe, survives SSO).
  Session expiry: the refresh token lived only in page memory, so after any
  reload the session died silently at the 12h access-token expiry, and SSO
  logins never got a refresh token — now an HttpOnly `uvt_refresh_token` cookie
  (path `/api/auth`, JSON-only for CSRF) that refresh/logout accept; on real
  expiry the user gets a toast and is returned after re-login. Stale view renders
  dropped, loading state + error card per route. Header search keeps text and
  focus across live-event re-renders. Toasts: error/warning styling (inferred
  for the ~200 legacy calls), dismiss button, longer error timeout, pause on
  hover, capped at five. All verified in the browser. Backend 484, frontend 49;
  CI green for batch 4 including the new Postgres and Docker smoke jobs.
- **2026-12-13 — batch 6** (vulnerability detail). Triage bar on the detail page:
  status, severity, assignee (+ "Assign to me"), SLA at a glance, accept/revoke
  risk (form with reason ≥10 chars and a review-by date, default 90 days, max
  365) — the backend API existed but nothing in the UI called it. Risk banner
  (amber; red when expired). Possible duplicates folded into a collapsed section,
  top 5. History and Activity (which listed every event twice) merged into one
  readable timeline ("Severity: High → Critical", user names, local dates) —
  no raw JSON left. Comment delete asks first. Dates show the user's local day
  (slicing UTC showed the 14th for a choice of the 13th). Viewers keep the
  read-only page. New `formModal` for multi-field dialogs. Browser-verified;
  frontend 53.
- **2026-12-13 — batch 7** (risk acceptance workflow). An unexpired acceptance
  pauses the SLA: state "accepted" (purple "Risk accepted" badge) instead of
  "breached", excluded from executive-summary SLA buckets, risk-trend overdue
  counts and notification-scan overdue escalation. Hourly beat task
  `uvt.expire_risk_acceptances` returns lapsed acceptances to the queue, audits
  the old reason/expiry, and notifies the accepter and assignee (live toast too).
  List filters for risk acceptance and KEV (also linkable); the not-accepted
  filter is NULL-safe. The vuln list's filter-control object, copied six times, is
  now one. New tests pass on SQLite and PostgreSQL; backend 488, frontend 53.
- **2026-12-13 — batch 8** (products + list filters). Product cards show the
  component count (was "–": only the detail view computed it) and open findings
  by severity, each a link to the matching filtered list; counts come from two
  grouped queries per page, are team-scoped like the list, and are computed
  outside the 60s product-list cache so a closed finding drops off at once.
  "Write access granted" debug text gone. New list filters: product, SLA state
  (SQL twin of `compute_sla_state`, tested to agree for every state), minimum
  EPSS, recorded/published date ranges, "Unresolved (Open + In Progress)".
  Search escapes `%`/`_` (a bare `_` matched every row). Filters now live in the
  URL. Filter collect/restore/link driven by one table. Browser-verified;
  backend 493 (new tests also on PostgreSQL), frontend 54.
- **2026-12-13 — batch 9** (reports + navigation). New `/reports` page for every
  signed-in user (`/admin/reports` redirects): download now (report, built-in or
  saved filter, CSV/JSON/PDF); Admins and Analysts get a scheduled-reports table
  with create/edit forms (filter picked from built-ins or saved filters, email
  validation, Slack webhook), send now, delete with confirm; templates in a
  collapsed section. The old Admin page had raw-JSON textareas, created
  placeholder records addressed to team@example.com, and in fact never loaded
  (it read `{items}` responses as arrays). Delivery failures now record the
  message ("Missing sender email") instead of a JSON blob. Sidebar grouped into
  Work / Inventory / Reports / Account / Admin with inline SVG icons, real
  `href`s, `aria-current`, most-specific active item, icon-only rail at ≤1024px
  (labels kept for screen readers). `formModal` gained select fields; export
  download shared by the list and the reports page. Browser-verified as Admin
  and Viewer; backend 495, frontend 57.
- **2026-12-13 — batch 10** (admin screens). `/admin/sla-policy`: days per
  severity, due-soon window, product overrides, and an option (on by default) to
  recalculate due dates of open/in-progress findings — `PUT /api/sla_policy`
  accepts `recompute_open` and returns `recomputed_count`; it updates with
  `updated_at` left alone, so a policy change does not float every finding to
  the top of "Last updated". `/admin/webhooks`: list with delivery counts,
  create (secret and ingest URL shown once, with a signing example that was run
  verbatim against the endpoint and accepted), edit target version,
  enable/disable, rotate secret, delivery log, delete. New `infoModal`;
  clipboard helper shared with API tokens. Backend 496, frontend 57.
- **2026-12-13 — batch 11** (audit + proxies). **Fixed a cross-team write:** SBOM
  import never checked the product version's team, so any Analyst could replace
  another team's component inventory (now 404, test added). Audit rows for API
  token create/revoke (no plaintext; a repeat revoke adds none), report
  schedule and template create/update/delete (with recipients and filters),
  SBOM import, PDF branding changes. Trusted-proxy docs as above. Backend 500
  (new tests also on PostgreSQL).
- **2026-12-13 — batch 12** (imports). "Import SBOM" and "Import scan" on each
  product version, "Import scan results" on the Vulnerabilities page: file
  picker, CycloneDX/SPDX auto-detection, errors shown in the dialog, result
  counts in a toast. Scanner import takes an optional, team-checked
  `product_version_id`. Fixed underneath: webhook endpoints stored a product
  version that ingest never applied (findings arrived unlinked; the new
  Webhooks screen's "Findings go to" was a promise the backend did not keep),
  and scanner/webhook findings never got an SLA due date (only manual
  create/edit set one), so they could never become overdue. New
  `attach_finding()` links the version and dates the finding, re-dating when a
  new product link brings a stricter override; feed imports (NVD/KEV) are left
  alone. Webhook create/update reject a nonexistent version. First tests for
  webhook ingest and scanner import. Browser-verified; backend 504, frontend 58.
- **2026-12-13 — v4.0.0** (findings model, step 1 of the
  [v4 plan](docs/plans/done/v4-vulnerabilities-findings-systems.md)). Phase B
  decisions recorded above. New `systems`, `system_deployments`, `findings`,
  `finding_comments`, `finding_attachments`, `finding_observations` (migration
  0004, additive; up/down/up verified on PostgreSQL). `/api/systems` (CRUD,
  open counts by effective severity, deployments of team-visible product
  versions; moving a system moves its findings) and `/api/findings` (filters
  incl. SLA state, effective severity, system type/environment, assignee
  me/unassigned, awaiting sign-off; bulk; severity override with a required
  reason that re-dates the SLA; risk acceptance in effect immediately; Admin
  sign-off and withdrawal, cleared when the acceptance is replaced or revoked;
  comments; attachments). Isolated from the start: no NULL team, assignees must
  be in the finding's team. All writes audited. The v3 vulnerability workflow
  is untouched until step 5. Backend 521 (new tests also on PostgreSQL).
- **2026-12-13 — v4.0.1** (decisions: automatic findings from deployments
  approved for v4 step 7; app-level vulnerabilities get optional owner + SLA).
  `vulnerability_versions` gains `owner_id` and `sla_due_at` (migration 0005),
  blank by default and never set automatically; owner must be an active,
  non-Viewer member of the product's team. Editable on each affected version
  of a vulnerability, shown with an SLA badge (met once mitigated / not
  applicable / not affected). Fixed along the way: the affected-version,
  attack-vector and terminal-impact lists had no ORDER BY, so on PostgreSQL a
  just-saved row jumped position; user pickers only ever received the first
  50 users (the frontend sent `page_size`, the endpoint reads `per_page`, and
  its OpenAPI documented the wrong name); the user directory now includes
  `role` so pickers can leave out Viewers. Browser-verified.
- **2026-12-13 — v4.1.0** (v4 step 2, part 1: alerting on findings).
  Findings raise events (created, status change, assignment) to notification
  rules; a newly assigned user gets an in-app notification linking the finding.
  The scheduled scan now also covers findings (overdue and not risk-accepted,
  or High/Critical by *effective* severity), throttled per rule per finding by
  a new `finding_notification_checkpoints` table, escalating as the breach ages;
  failed deliveries leave the checkpoint for a retry. Rules respect team
  isolation for findings: a team's rule fires only for that team's findings
  (the old vulnerability path ignores `rule.team_id`; it goes in step 5).
  Product scope matches the app versions the finding's system runs. Expired
  finding acceptances lapse with their Admin sign-off, audited, and notify the
  accepter and assignee. SLA policy "recompute open" also re-dates open
  findings (updated_at untouched). Migration 0006: `finding_id` on
  notifications and delivery logs (named FKs). Backend tests on SQLite and
  PostgreSQL.
- **2026-12-13 — v4.1.1** (v4 step 2, part 2: reporting on findings).
  `GET /api/findings/summary` (same filters as the list): totals, status,
  open by effective severity, SLA states, open by system type, top systems,
  awaiting sign-off, acceptances expiring within 30 days, KEV open,
  unassigned, new/resolved in 7 days. New report type `findings`:
  `/api/reports/findings/export` as CSV/JSON/PDF (async PDF via the worker
  when enabled), report templates and schedules; scoped to the caller or the
  schedule/artifact owner. Global search returns systems and findings
  (CVE, title, system, package, or a comment on the finding). Fixed along the
  way: schedules and templates always defaulted to the vulnerability columns,
  so a findings schedule would have mailed six columns; defaults now follow
  the report type. **Ops fix found while
  verifying on the Docker stack:** worker and beat share the backend image and
  entrypoint, so all three ran `flask db upgrade` at boot and raced on each new
  revision (duplicate `CREATE TABLE`); now only the backend migrates and the
  others wait for it to be healthy (DEPLOYMENT.md updated). Backend 539,
  frontend 58; new tests also on PostgreSQL; smoke-tested on the Docker stack
  (system → finding → summary → search → CSV and async PDF export).
- **2026-12-13 — v4.2.0** (v4 step 3: ingest creates systems and findings;
  AWS first-class). Scanner imports and webhooks now record *where* each
  result was seen. Nessus reads every `ReportHost` (FQDN/hostname/IP/OS,
  protocol/port) and expands multi-CVE plugins (it used to keep the first
  CVE and lose the host); informational items without a CVE are dropped.
  Qualys reads IP/DNS/NetBIOS/OS/port and expands its comma-separated CVEs
  (also first-only before); a "Fixed" row resolves an existing finding.
  Trivy records the image and package/installed/fixed versions. **AWS**
  (requested mid-step): new parsers for Security Hub (ASFF), GuardDuty,
  Inspector v2 (incl. ECR enhanced scanning) and ECR basic scans, as CLI
  output or EventBridge events, via import and webhook. ECR images, ECS
  services/clusters, EC2, Lambda, EKS, S3, RDS and IAM principals become
  systems with account/region/resource type/ARN (migration 0007); an ECR
  image is one system whether Trivy, Inspector or ECR reports it (keyed by
  digest); GuardDuty findings on an ECS task land on its service.
  Non-CVE findings (GuardDuty types, Security Hub controls) are team-owned
  advisories with the occurrence on the finding. Archived/resolved/passed
  AWS findings resolve ours; suppressed ones are ignored; a "resolved"
  result never creates anything. `finding_ingest` matches or creates systems
  in the importer's team, upserts findings (seen again → last seen; Resolved
  → reopened with a fresh SLA; Closed and accepted risks untouched), writes
  an observation per sighting and audits creates/reopens/auto-resolves;
  optional "resolve findings this scan no longer reports" per import.
  Imports are now one transaction (were a commit per row). Import and
  webhook responses add per-outcome counts. Webhook endpoints can target a
  system (must be in the endpoint's team). **Fixed:** webhook endpoints could
  be created as `nessus`/`qualys`, which no JSON payload could ever satisfy
  (every delivery failed); no longer offered. UI: import dialog has AWS
  formats, target system, resolve-missing and a counts toast; webhook form
  has AWS formats and target system. **Noted, not fixed:** importing
  `backend.services.vuln_ingest` before the app fails on a pre-existing
  circular import (`vuln_ingest` → `backend.api` package → plugins →
  `vuln_ingest`); harmless in the app, worth untangling in step 5.
  **Next for AWS:** pull connector (Security Hub `GetFindings` / Inspector
  `ListFindings` with an assumed role) and EventBridge-friendly webhook auth.
  Backend 561 (SQLite); new and affected tests also on PostgreSQL (69);
  frontend 59; browser-checked on the Docker stack.
- **2026-12-13 — v4.3.0** (AWS follow-ups: pull connector, EventBridge
  webhooks). New plugin `aws-security-findings` pulls Security Hub
  (`GetFindings`, ACTIVE and ARCHIVED, sorted by UpdatedAt), Inspector
  (`ListFindings`, ACTIVE and CLOSED), GuardDuty (`ListFindings` +
  `GetFindings` per detector) and ECR basic scans (newest N tagged images per
  repository) into systems and findings via the existing parsers. Credentials
  from the default AWS chain; `sts:AssumeRole` per configured role ARN with
  optional external ID; no AWS keys stored. Per-account team mapping, minimum
  severity (server-side filters), optional control checks, incremental
  cursors in `external_source_state` (per source/account/region, advanced per
  page where AWS sorts), a per-run cap that resumes, and per-region error
  isolation (a run fails only if every pull fails). Inspector/GuardDuty are
  excluded from the Security Hub pull when pulled directly, so nothing is
  ingested twice. Every request the connector makes is checked in tests
  against botocore's service models. Webhook endpoints gain `auth_mode`
  (migration 0008): `api_key` accepts the secret in `X-UVT-Webhook-Key` /
  Bearer (stored only as SHA-256) for EventBridge API destinations, and
  refuses EventBridge events older than 24 hours so captured events cannot be
  replayed. ECR "Image Scan" events (counts only) get an explanatory 422.
  Webhook UI: auth mode and step-by-step EventBridge setup with the rule
  pattern; plugin settings show field help and required markers, with labels
  tied to inputs. New dependency boto3 (lock regenerated; only boto3,
  botocore, jmespath, s3transfer, urllib3 added). Operator guide
  `docs/AWS.md` (IAM permissions, trust policy, EventBridge, CLI exports).
  **Fixed while verifying:** the Plugins page's own dialogs ignored Escape
  and stayed over the next page after navigating away, blocking every click;
  they now close on Escape and on navigation. Backend 573 (SQLite); new
  tests and migration 0008 also on PostgreSQL; frontend 60; Docker image
  rebuilt from the new lock; static-key EventBridge delivery verified end to
  end over HTTP on the stack.
- **2026-12-13 — v4.4.0** (v4 step 4, first half: findings and systems UI).
  New pages `/findings` (filters in the URL, summary tiles that apply
  filters, bulk status/assign, CSV export, scan import), `/findings/:id`
  (status, severity override with reason, assignee, SLA, risk accept/revoke,
  admin sign-off/withdraw, vulnerability card, sightings, comments, history),
  `/systems` and `/systems/:id` (identity and matching key, AWS account,
  region, ARN with copy and console link, deployed product versions, the
  system's findings, record a manual finding). Sidebar entries and `g f` /
  `g y` shortcuts. API: `GET /api/findings/:id/activity`; finding detail
  includes the latest 20 observations. Notifications about a finding link to
  it. GuardDuty findings record the ECS task or access key as the location.
  Fixed along the way: the `hidden` attribute now always wins over component
  `display` rules (the empty bulk bar showed as a blank strip); history shows
  user names for `accepted_by` and similar fields. Remaining in step 4: the
  Vulnerabilities page as the CVE catalog, products per version.
  Backend 574 (SQLite); findings/systems/ingest/connector tests also on
  PostgreSQL (59); frontend 68; browser-checked on the Docker stack.
- **2026-12-13 — v4.5.0** (v4 step 4 done: the CVE catalog). `/vulnerabilities`
  is now the catalog: one row per CVE with severity/CVSS, EPSS, KEV, how many
  of your systems have it open and how many app versions it affects; sorted by
  "your systems" by default, with "On my systems" (`in_environment=true`).
  The detail page is about the CVE: facts and references (only http(s) links),
  "Refresh facts", the findings on your systems, your app versions with
  owner/fix-by date, the per-version threat model, notes, history. The v3
  list (cards, inline workflow edits, bulk bar) is gone from the UI.
  Products show vulnerabilities per version from one new endpoint
  `GET /api/products/:id/vulnerabilities` (the page used to run one search
  per component). Counts are scoped to the caller's teams
  (`services/vuln_catalog.py`). Ingested CVEs are now shared catalog rows
  (`team_id` NULL), as the v4 plan says; before, the first importing team
  owned the CVE and other teams' findings pointed at a vulnerability they
  could not open. Because CVE rows are shared, links from a CVE to app
  versions and per-version attack vectors are now limited to the caller's
  products (read, attach, edit, delete), and the list's `product_id` filter
  matches nothing for a product the caller cannot see. CVSS vector and CWE are editable.
  Fixed: native `replaceChildren` turned conditional `null` sections into
  "null" text on the v4.4.0 pages (a system without cloud details showed it);
  new `setChildren` helper in `ui/dom/el.js`.
- **2026-12-13 — v4.6.0** (v4 step 5, part 1: reports on findings). The
  dashboard summary, risk trends, remediation metrics, the executive-summary
  PDF and scheduled summaries are computed from findings, scoped to the
  caller's teams and accepting the `/api/findings` filters (a bad filter is a
  400). Severity is the finding's effective severity. Risk trends reach
  products through system deployments; remediation time is
  `resolved_at − first_seen_at`. The executive summary is a findings report:
  its PDF layout moved to `/api/reports/findings/export` (the catalog export
  answers it with a 400 that says so), and its appendix lists findings and
  the most affected packages. The vulnerability export is a catalog export:
  EPSS, KEV, CWE, open findings and affected systems for the caller, no
  status or assignee; `in_environment=true` works there too, through one
  `catalog_export_query` used by the export, the PDF worker and schedules.
  Dashboard widgets list findings and link into the Findings page ("Top
  affected assets" is now top systems, from the findings summary); the
  never-shown high-risk widget and the live metric deltas (fed by v3
  vulnerability events) are gone. The Reports page offers Findings,
  Findings summary and Vulnerability catalog, each with filters that fit it;
  v3 saved list filters are no longer offered. Product cards count
  vulnerabilities affecting a version and not yet mitigated there, instead of
  v3 status. New `sample_findings` test fixture.
- **2026-12-13 — v4.6.1** (v4 step 5, part 2: the v3 workflow is gone).
  Migration 0009 drops status, SLA, assignee, risk acceptance and merge
  bookkeeping from `vulnerabilities` (with their indexes, CHECK and FKs) and
  the `vulnerability_attachments` and `notification_delivery_checkpoints`
  tables; tested up and down on SQLite and PostgreSQL, and on the dev stack.
  `team_id` stays on vulnerabilities (NULL = shared CVE, a team id = that
  team's own advisory), a deviation from the plan, recorded there. Removed:
  bulk/batch edits, merge candidates/merge (and `services/dedup.py`), risk
  acceptance and attachments on vulnerabilities, the live dashboard metric
  events. The catalog refuses status/assignee/SLA/risk fields and filters
  (API, exports, schedules) with a 400 that points to `/api/findings`; a
  catalog schedule with finding filters is refused when saved instead of
  failing every run. A vulnerability's severity change (edit, enrichment, a
  feed re-score) now re-dates its open findings' SLAs. Rule notifications are
  findings-only: test-send dry-runs on the rule's team's latest finding, and
  retry/replay now really redeliver (before, both only ran a dry run); pre-v4
  attempts get a 409. Watchers hear about catalog edits; live toasts listen
  for assignments and watched changes (`rule_triggered` was no longer sent).
  `vuln_bulk.py` → `vuln_watchers.py`, `vuln_risk.py` → `vuln_epss.py`; an
  import cycle (vuln_ingest → api → plugins → vuln_ingest) broken. Frontend:
  v3 adapters and the unused v3 list-filter module removed. Backend: 591
  passed on SQLite and on PostgreSQL; frontend 65; browser walkthrough on the
  migrated dev stack clean (no page or API errors).
- **2026-12-14 — v4.7.0** (v4 step 6, part 1: team membership). Nobody joins
  a team automatically any more: the new-user auto-enroll listener and the
  boot-time backfill into the Default team are gone. Admins add people (Admin
  → Teams, or `team_ids` on user create/invite); `OIDC_TEAM_MAPPING` (IdP
  group → team slug, JSON or `group:slug` pairs) syncs membership of the
  mapped teams at every SSO sign-in, audited, leaving other memberships
  alone; `seed-admin` puts the bootstrap Admin in the Default team. A user's
  first team is their default; `PUT /api/me/teams/default` changes it, and
  removing a default membership promotes another. Members can leave the
  Default team. A team that owns products, systems, findings or advisories
  cannot be deleted (409 with counts; its advisories would otherwise have
  become shared). New records go through `team_scope.team_for_new_record`:
  products now always have a team (migration 0010 moves NULL-team products to
  the Default team, recreating it if needed, then sets NOT NULL), a manual
  CVE never has one (create, an edit that adds a CVE id, and ingest all keep
  CVE rows shared; 0010 clears existing stamps, 42 on the dev DB), and a
  non-CVE advisory belongs to the creator's team, whose app versions it may
  link to. A user in no team sees the CVE catalog only, is refused creates
  with "ask an Admin", and the header and Settings say so; Settings picks the
  default team; the header labels the user's own default. Tests: fixture users
  join the Default team explicitly (`team=None` for none); new
  `test_team_membership.py` and a 0010 data test. Backend 608 passed on
  SQLite and on PostgreSQL; frontend 66; 0010 applied on the dev stack and a
  browser walkthrough (admin, a member, a user in no team) was clean.
- **2026-12-16 — v4.7.1** (v4 step 6, part 2: scope review). A shared CVE
  row (no team) is changed and deleted by Admins only, as are its
  catalog-level attack vectors (no app version) and impacts; Analysts
  override severity on their findings, still refresh facts from the feeds,
  manage their own app-version links and edit their team's advisories (the
  detail response carries `can_edit`; the page hides Edit and says why).
  Notes carry a team (migration 0011 backfills: the advisory's team, else the
  author's default team, else NULL = Admins only): each team sees its own in
  the list and in search, Admins see all, a note goes to the caller's active
  team (or a team advisory's own), and deleting a team deletes its notes.
  Mentions reach only people who can read the note. Watcher lists show
  teammates and Admins; an Admin cannot make someone watch an advisory they
  cannot see; a watcher who left the team is not notified. Activity and
  history hide other teams' app links (an Admin's attach across teams is cut
  to the caller's versions) and show people outside the caller's teams as
  "someone in another team"; version-link audits are now recorded against
  the vulnerability with its id (older link edits/removals are left out).
  New `test_scope_review.py`: an isolation matrix that calls every route
  taking a team-owned id as another team's Analyst and Viewer and expects
  404 (or a role refusal). It found two leaks, both fixed: product-version
  list/create/edit/delete did not check the product's team, and the
  attack-vector mapping service looked vulnerabilities up unscoped. Also: a
  new note no longer shows "(edited)". Backend 626 passed on PostgreSQL
  (SQLite 625 plus the 0011 test run on its own); frontend 66; 0011 applied
  on the dev stack and a browser walkthrough with two Analysts in different
  teams on one shared CVE was clean.
- **2026-12-16 — v4.8.0** (requested between v4 steps 6 and 7: an optional
  UI skin pack). "Command console", a dark amber console look adapted from
  Evangelion UI (MIT; no code copied), chosen per account in Settings → Skin
  (`user_preferences.skin`, migration 0012, cached in the browser). Packs
  live in `frontend/assets/skins/<name>/`, every rule scoped to
  `html[data-skin]`, fonts bundled under OFL (CSP allows same-origin fonts
  only). Fixed along the way: dashboard sparklines never drew (HTML instead
  of SVG elements) and every navigation scrolled the header out of view
  (`main.focus()` without `preventScroll`). Before/after screenshots in
  docs/CHANGELOG.md. Backend 628 passed on SQLite and on PostgreSQL;
  frontend 70; 0012 applied on the dev stack, every main page checked in
  both skins in a browser.
- **2026-12-16 — v4.9.0** (v4 step 7: deployments → findings). A system
  running a product version linked to a vulnerability as affected (and not
  Mitigated / Not Applicable) gets the finding, source
  `deployment:<App> <version>`; moving off it resolves it, moving back
  reopens it with a fresh SLA. `services/deployment_findings.py`, synced from
  every deployment/link change (systems, vuln_versions, vulnerability create,
  scan import with a version, version/product delete), plus a nightly beat
  task and `flask sync-deployment-findings`. Scanner-owned and Closed
  findings untouched; team advisories stay in their team. Version/product
  delete now removes deployments explicitly (SQLite does not enforce the FK
  cascade). Browser-checked: deploying Mobile App 1.0.0 on Web-01 made 7
  findings, removing it resolved all 7. Backend 637 passed on SQLite and
  PostgreSQL; frontend 72.
- **2026-12-16 — v4.10.0** (the v4 plan's last open item: system
  criticality/environment influencing SLA). Policy `system_factors`
  multiply base days (severity default or shortest product override) by
  the system's environment and criticality factors, rounded up, ≥1 day;
  defaults 1. System edits re-date open findings. SLA page "By system"
  card with a live example. Backend 643 passed on SQLite and PostgreSQL;
  frontend 74.
- **2026-12-16 — v4.11.0** (Phase C analyst workflow, the remaining UI items).
  Dashboard data first: "Edit layout" toggle hides presets and widget
  hide/move/drag controls (CSS on `.dashboard.is-editing-layout`), Export
  menu, 3/2-column grid (`minmax(340px)`). Labels: `fieldLabel()` in
  `ui/dom/el.js`; a Playwright audit (no accessible name on any visible
  input/select/textarea across 24 pages and the main edit dialogs) went from
  7 places to none. Frontend-only; frontend 75 passed, plus the backend tests
  that read frontend files.
- **2026-12-16 — v4.12.0** (Phase C: Jira). `finding_tickets` (migration
  0013) keeps one issue per finding, tracker and target; `services/ticketing.py`
  `sync_finding_ticket` creates / comments / renames / closes / reopens, used
  by the `jira` rule adapter (each matched event) and the rewritten Jira Sync
  plugin (`reconcile_tickets`, scheduled; min severity, team, per-run cap,
  commit per issue). `JiraClient` gained v2/v3 (ADF documents for Cloud),
  comments and transitions. Finding detail lists its issues. Built so Linear
  plugs in as a second `Tracker` (next). Backend 652 passed on SQLite and
  PostgreSQL; frontend 76.
- **2026-12-16 — v4.13.0** (requested: a Linear plug-in). `linear_client.py`
  (GraphQL; API details checked against Linear's developer docs: personal key
  without Bearer, `teams(filter:)` to resolve a key since `team(id:)` takes
  ids only, state `type` values incl. `duplicate`, which is never a target;
  429 + Retry-After), `LinearTracker` in `ticketing.py`, Linear Sync plugin,
  `linear` rule adapter. Same `finding_tickets` store as Jira.
  Built-in tracker plugins with no connection settings skip quietly (they
  start enabled and used to fail hourly). Backend 660 passed on SQLite and
  PostgreSQL; frontend 76.
- **2026-12-16 — v4.14.0** (Phase D scale). Measured first on a scratch
  Postgres with 60k findings: dashboard summary 1.6 s (loaded every finding),
  risk trends 1.8 s, import 12 statements per result. Dashboard and risk
  trends now aggregate/select columns in SQL; imports run per-run caches and
  chunked lookups/flushes; CSV/JSON exports stream to disk and go to the
  worker when Celery is on. Export trades some time for memory (2.8 s → ~3.5 s
  inline, 215 MB → 25 MB). `test_scale.py` (5) checks the counts against the
  per-finding values and the import's records. Backend 665 passed on
  SQLite and PostgreSQL; frontend 76. Queued CSV/JSON exports checked
  against the real Celery worker (API and the findings page button).
- **2026-12-16 — v4.15.0** (Phase D Kubernetes). Helm chart; advisory lock in
  `migrations/env.py` (`test_concurrent_upgrades_take_turns` starts three
  `flask db upgrade` processes on an empty Postgres database: fails without
  the lock, passes with it); nginx config is now a template (resolver from
  resolv.conf, backend URL from env), Compose output unchanged and
  `ci-docker-smoke.sh` passes. Installed on a local kind cluster, which found
  three things fixed here: rolling restarts dropped requests (preStop delay
  added; 219 of 6,447 failed without it, 0 of 18,071 with it), a fresh install
  crashed a pod once on a race creating the Default team (now race-safe), and
  in-process migrations silenced every `backend.*` logger (alembic fileConfig;
  `env.py` now leaves app logging alone). The schema check no longer logs
  "SCHEMA CHECK FAILED" from migration runs for a fresh/behind schema. Three
  fresh installs with 3–4 replicas: one migrator each, no restarts. Backend 672
  passed on SQLite (+1 Postgres-only skip), 673 on PostgreSQL; frontend 76.
- **2026-12-16 — v4.16.0** (Phase D tooling). `ruff format` as its own commit
  (AST-identical, in `.git-blame-ignore-revs`), then ruff lint fixes (E/F/B/I/UP;
  no real bugs found — side-effect and re-export imports kept explicitly) and
  ESLint (12 dead-code findings). Trivy found 80 fixable HIGH/CRITICAL OS
  packages in the backend image (base digest from March) and 3 in the
  frontend: bases bumped and OS updates applied at build, now 0. Its chart
  scan found nginx running as root and no read-only root filesystems: fixed,
  checked on kind (PDF exports, matplotlib/WeasyPrint, rolling restart under
  load: 0 failures). Actions moved to checkout/setup-python/setup-node v7,
  pinned by SHA, read-only token, no persisted credentials.
- **2026-12-16 — v4.17.0** (demo data). `flask seed-demo` (`services/demo_data.py`):
  two marked demo teams, 6 inactive people, 6 apps, 21 systems (incl. ECR/ECS/
  EC2/Lambda with AWS's documentation account ids), 24 real CVEs, ~53 findings.
  App links and deployments replay on a dated timeline through the real
  deployment sync, so the nightly sync changes nothing afterwards (tested).
  `--remove` deletes through every foreign key by hand (SQLite does not enforce
  them), keeps a CVE the demo added if something outside it uses it, and
  refuses a real team or user with a demo name. Loaded on the dev stack (and in
  a read-only container, as on Kubernetes): it showed the executive PDF's trend
  chart running off the page and the system page's KEV/SLA badges stretching;
  both fixed (a WeasyPrint layout test fails on the old template). Removed
  again afterwards. Backend 681 passed on SQLite (+1 skip), 683 on PostgreSQL;
  frontend 76; Docker smoke test passed.
- **2026-12-16 — v4.18.0** (first-run setup). `services/first_run_setup.py`,
  `GET/POST /api/auth/setup`, `flask setup-code`, `#/setup`. Setup is needed
  while no active Admin exists; the code is an HMAC of `SECRET_KEY` (same in
  every worker and pod), logged at startup and when the login page asks, and
  compared in constant time; Postgres takes an advisory lock so two
  submissions cannot both create an Admin. Checked on an empty throwaway
  stack: fresh install opens setup, a wrong code is refused, the right one
  signs in and returns to the page first asked for, setup then sends a
  stranger to login. The local `build.sh` (gitignored, never committed) no
  longer holds credentials.
- **2026-12-17 — v4.19.0** (audit log, docs). Migration 0014: `audit_logs`
  gains `ip_address` / `user_agent` (filled by `log_audit_event` whenever there
  is a request, honouring trusted proxies), indexes on `(table_name,
  record_id)`, `created_at` and `ip_address`; login rows' values copied over
  from `new_values`, which stay untouched. `/api/audit-logs` filters `ip` and
  `record_id`; CSV export escapes formula cells. Purges write `DATA_PURGED`;
  audit retention under 90 days warns at startup. DEPLOYMENT.md documents every
  setting the backend reads; SECURITY.md added; finished plans moved to
  `docs/plans/done/`. On the dev stack the migration filled 87 of 211 rows.
