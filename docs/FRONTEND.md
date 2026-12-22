# Frontend Architecture

High-level documentation for the UVT vanilla JavaScript frontend.

---

## Overview

Single-page application — vanilla JS with ES modules, hash-based routing, no framework or bundler. Dark theme, responsive layout.

---

## Bootstrap

**`index.html`** — HTML shell with zones for header, sidebar, main content, toast, and modal overlays. Loads four CSS files and boots via `src/main.js`.

**`src/main.js`** — Initializes router, renders shell (header + sidebar), manages session, sets up SSE live notification stream (mentions, finding assignments, watched-vulnerability changes, expired acceptances, escalations), periodically refreshes session.

**`src/config.js`** — Reads API base from `window.__UVT_API_BASE__` (default: `""` — same-origin via nginx). Run `python -m scripts.serve_frontend` from the project root for local development. It sets the API base only in the development server response. Set the global before the app boots when running the SPA against a separate backend (e.g. dev mode without nginx, or the screenshot tool which injects it via Playwright `add_init_script`).

---

## Router (`src/router/`)

| File | Purpose |
|------|---------|
| `router.js` | Hash-based router, listens to `hashchange`, parses dynamic params (`:id`), enforces guards |
| `routes.js` | Route table mapping hashes to views with guards |
| `guards.js` | `requireAuth()` and `requireRole(role)` guard functions |

---

## Pages & Routes

### Public

| Route | View | Description |
|-------|------|-------------|
| `/login` | LoginView | Username/password form, SSO button if OIDC enabled |

### Authenticated (all users)

| Route | View | Description |
|-------|------|-------------|
| `/` | DashboardView | Multi-widget executive summary with configurable layout |
| `/vulnerabilities` | CatalogView | The CVE catalog: facts, systems affected, app versions affected |
| `/vulnerabilities/:id` | VulnDetailView | One CVE: facts, findings on your systems, your app versions, threat model, notes, history |
| `/findings` | FindingsView | Findings (a vulnerability on a system): filters in the URL, summary tiles, bulk triage, CSV export, scan import |
| `/findings/:id` | FindingDetailView | Triage (status, severity override, assignee), risk acceptance and admin sign-off, sightings, comments, history |
| `/systems` | SystemsView | Systems inventory (hosts, images, containers, services, AWS resources) with open-finding counts |
| `/systems/:id` | SystemDetailView | Identity and cloud details (ARN, console link), deployed product versions, the system's findings, record a manual finding |
| `/products` | ProductsView | Product catalog as cards with create/edit/delete |
| `/products/:id` | ProductDetailView | Product metadata, versions, components per version |
| `/products/component-diff` | ProductComponentDiffView | Side-by-side component comparison between two versions |
| `/products/:id/versions/:pvId/dependency-graph` | ProductDependencyGraphView | Interactive dependency tree with severity coloring |
| `/controls` | ControlsView | Security control catalog with framework filter |
| `/notifications` | NotificationsView | Paginated inbox with mark read/archive actions |
| `/settings` | SettingsView | User preferences: timezone, default vulnerability filter, notification channels (F16) |
| `/admin/api-tokens` | AdminApiTokensView | Personal API token management (create, revoke, copy) |
| `/reports` | ReportsView | Download reports (all users); scheduled reports and templates (Admin/Analyst). `/admin/reports` redirects here |

### Admin Only

| Route | View | Description |
|-------|------|-------------|
| `/admin/users` | AdminUsersView | User list with invite, impersonate, toggle active, export CSV |
| `/admin/logs` | AdminLogsView | Paginated audit logs with action/table filters |
| `/admin/plugins` | AdminPluginsView | Plugin config, enable/disable, run, import from sources |
| `/admin/notification-rules` | AdminNotificationRulesView | Notification rule CRUD, test-send, delivery logs |
| `/admin/notification-delivery` | AdminNotificationDeliveryView | Delivery attempt table with retry/replay |
| `/admin/teams` | AdminTeamsView | Team CRUD + memberships (F15 Phase 2) |
| `/admin/sla-policy` | AdminSlaPolicyView | Days-to-fix per severity, product overrides, due-soon window; optionally re-date open findings |
| `/admin/webhooks` | AdminWebhooksView | Inbound scanner webhooks: create (secret shown once, with signing example), enable/disable, rotate secret, delivery log |
| `/admin/branding` | AdminBrandingView | PDF report branding: primary color, footer text, logo upload (F17 Slice 3) |

### Catch-all

| Route | View | Description |
|-------|------|-------------|
| `*` | NotFoundView | 404 page |

---

## Page Details

### Dashboard (`/`)

Seven default widgets, all configurable. Since v4.6.0 every number is about findings on your teams' systems, and lists link into Findings (`features/dashboard/view/dashboardWidgets.js`):

| Widget | Content |
|--------|---------|
| Risk Overview | Findings by severity (`GET /api/dashboard/summary`), findings updated per day as a sparkline. Polls every 30 seconds |
| Recently Updated Findings | Latest-changed findings |
| SLA / Due Soon | Open findings by SLA due date, plus breaches by severity and owner |
| Top Affected Systems | Systems (or system types) with the most open findings, from `GET /api/findings/summary` |
| Risk Trends | Latest weighted score per product version with dated daily, weekly or monthly measurements. The current reading is marked Live. |
| Top Risk Products | Product versions whose systems carry the most weighted risk |
| My Assigned Work | Findings assigned to you, soonest due first |

Each widget's filter takes statuses and severities ("Open,Critical"). Features: drag-to-reorder, toggle visibility, save/load layout presets (local + server), export the findings summary as CSV/JSON/PDF.

### Vulnerability catalog (`/vulnerabilities`, `/vulnerabilities/:id`)

One row per CVE (v4): severity and CVSS, EPSS, KEV, how many of your systems have it open (`findings.affected_systems`, team-scoped) and how many app versions it affects. Default sort is "your systems", most first; "Show: On my systems" sends `in_environment=true`. Filters live in the URL (`catalogFiltersToQuery` in `views/vulnerabilities/catalogView.js`); `product_id`, `component_name` and `component_ecosystem` arrive from product and dependency-graph links and show as removable chips.

The detail page is about the CVE, not a work item: facts (description, references, CVSS vector, CWE, EPSS percentile, KEV date), "Refresh facts" (NVD/EPSS/KEV), the findings on your systems (link into Findings), your app versions with optional owner and fix-by date (`vulnVersions.js`), the per-version threat model (attack vectors, impacts), notes visible to everyone who can see the vulnerability, and history. Status, assignee, SLA and risk acceptance are on findings.

### Findings (`/findings`, `/findings/:id`)

A finding is one vulnerability on one system (v4 model). The list keeps every filter in the URL (`findingFiltersToQuery` in `features/findings/findingShared.js`), so links from the dashboard, systems and notifications land on a filtered view. Default status filter is "Open,In Progress". Summary tiles come from `GET /api/findings/summary` with the current filters minus status and paging; clicking one applies it. Bulk bar: set status, assign to me, unassign.

The detail page shows the effective severity (and the scanner's, when overridden with a reason), the SLA, the risk banner (accept/revoke for analysts; sign off/withdraw for admins, non-blocking), the vulnerability card, sightings (`observations`, latest 20), comments, and history from `GET /api/findings/:id/activity`.

### Systems (`/systems`, `/systems/:id`)

Imports create systems automatically; "Add system" covers anything no scanner reports. The detail page shows the matching key imports use, the cloud identity (provider, account, region, resource type, ARN with copy and an AWS console link for ECS services, EC2 instances and Lambda functions), deployed product versions (add/remove), and the system's findings (unresolved by default). Keyboard: `g f` Findings, `g y` Systems.

### Vulnerability Detail (`/vulnerabilities/:id`)

Sections: metadata editing, affected product versions, attack vectors (per version), terminal impacts, threaded comments, watchers, activity/history log.

### Products (`/products`, `/products/:id`)

The detail page lists vulnerabilities per version from `GET /api/products/:id/vulnerabilities` (one request; affecting first, then assessed-not-affected), with fixed-in, mitigation, owner and fix-by date, and how many visible systems run each version.

Card-based catalog. Detail page shows versions table, components per version with SBOM data, linked vulnerabilities.

### Component Diff (`/products/component-diff`)

Select two product versions, compare added/removed/modified components and dependencies.

### Dependency Graph (`/products/:id/versions/:pvId/dependency-graph`)

Interactive tree visualization with severity-colored nodes, zoom/pan, click-to-highlight paths, depth tracking.

### Admin: Users (`/admin/users`)

Stats cards (total/active/pending/disabled), search + filter, invite modal, impersonate with reason, toggle active, export CSV.

### Admin: Notification Rules (`/admin/notification-rules`)

Per-rule: adapter (slack/email/webhook/jira), severity threshold, event triggers, frequency/escalation cadence, channels/recipients, product scope, test-send.

### Reports (`/reports`)

Download now: Findings, Findings summary (counts) or Vulnerability catalog; a built-in filter that fits the type (`reportFilterChoices(kind)` in `features/reports/reportFilters.js`); CSV/JSON/PDF, with the executive-summary PDF layout for findings. Scheduled reports table for Admins and Analysts (Analysts see and manage their own; Admins see all in their teams): create/edit in a form (report type, filter — "Catalog:" choices are for the catalog report and the form says so if they're mixed up —, frequency, email recipients or a Slack webhook), send now, delete. Templates in a collapsed section. Viewers get the download card only. Saved list filters from the v3 vulnerability list are no longer offered; schedules that used one keep it as "Keep current: …".

### Admin: Teams (`/admin/teams`, F15 Phase 2)

Create / rename / delete teams; add or remove members. Combined with the top-nav team selector (visible to multi-team users and Admins), the active team is persisted in `localStorage` and attached to every API call as `X-UVT-Team-Id`.

### Admin: PDF Branding (`/admin/branding`, F17 Slice 3)

Theme card (primary-color picker + hex input, footer text) and logo card (upload PNG/SVG/JPEG, ≤ 1 MB, with remove). Applies to every rendered PDF (default and executive_summary layouts).

### Settings (`/settings`, F16)

Per-user preferences: timezone, default vulnerability filter, notification channels.

---

## State Management (`src/state/`)

| File | Purpose |
|------|---------|
| `store.js` | Centralized reactive store with pub/sub. Holds session, liveNotifications (30-item ring), notifications (50-item list + pagination) |
| `session.js` | Persists/loads user session from `localStorage` (`uvt_session_v1`) |
| `permissions.js` | Helpers: `isAuthed()`, `role()`, `canWrite()`, `isAdmin()` |

---

## API Adapters (`src/api/`)

| File | Domain |
|------|--------|
| `client.js` | Core `apiFetch()` — cookie auth, CSRF, retry (3x on 502/503/504), 15s timeout, abort support |
| `errors.js` | `ApiError` class |
| `authRetry.js` | Token refresh with mutex, auto-logout on failure |
| `auth.js` | Login, refresh, logout, register, OIDC providers, `/me` |
| `vulnerabilities.js` | Catalog CRUD and list (catalog filters only: status, assignee, SLA state and risk acceptance are findings filters), versions, attack vectors, terminal impacts, comments, watchers, enrich, activity |
| `products.js` | Product + version CRUD |
| `components.js` | Component listing, SBOM import, version diff, dependency graph |
| `controls.js` | Control CRUD |
| `notifications.js` | List, mark read/unread, mark all read, delete |
| `notificationRules.js` | Rule CRUD, test-send, delivery logs |
| `notificationDelivery.js` | Delivery attempts, retry, replay |
| `users.js` | User CRUD, invite, impersonate, toggle active, export, API tokens, active user list |
| `auditLogs.js` | Audit log listing with filters |
| `plugins.js` | Plugin listing, config, import sources, validate, register |
| `reports.js` | Export vulns/findings/dashboard (CSV/JSON/PDF), `waitForReportArtifact()` polling helper, templates, schedules, dashboard summary, risk trends |
| `dashboardLayoutPresets.js` | Layout preset CRUD |
| `teams.js` | Team CRUD + member management (F15) |
| `branding.js` | PDF branding GET/PUT + logo upload/delete (F17 Slice 3) |
| `userPreferences.js` | Per-user preferences GET/PATCH (F16) |
| `search.js` | Cross-entity search (F9) |
| `findings.js` | Findings list/summary/detail/update/bulk, activity, risk accept/revoke, admin sign-off, comments (v4) |
| `systems.js` | Systems CRUD and deployments (v4) |

---

## UI Primitives (`src/ui/`)

| File | Purpose |
|------|---------|
| `dom/el.js` | Lightweight DOM builder: `el(tag, attrs, ...children)` |
| `components/modal.js` | `promptModal()` — centered dialog with input, confirm/cancel, escape key |
| `components/toast.js` | `toast()` — temporary notification (2.6s auto-dismiss) |
| `components/loading.js` | `withLoading()` — disables button during async operations |
| `primitives/filters.js` | `createFilterRow()` — flex row with controls and actions |
| `primitives/table.js` | `createTableHeader()`, `createEmptyState()` |

---

## Layout (`src/ui/layout/`)

| File | Purpose |
|------|---------|
| `shell.js` | Renders header + sidebar together |
| `header.js` | Brand, notification dropdown (5 latest, mark read, keyboard nav), user display, logout |
| `sidebar.js` | Navigation links (all users + admin section), live notification inbox (last 5 SSE events) |

---

## Styling (`assets/styles/`)

Four CSS files: `base.css` (reset, dark theme vars), `layout.css` (grid, responsive), `components.css` (buttons, inputs, cards, badges), `pages.css` (page-specific, tables, modals).

Theme: dark background (#0b0d12), light text (#e6e8ee), blue accent (#2563eb).

### Skin packs (`assets/skins/`, v4.8.0)

An optional skin replaces the whole look; "standard" (the light/dark theme above) is the default. Each pack is `assets/skins/<name>/skin.css` plus its bundled fonts and their licenses. Every rule is scoped to `html[data-skin="<name>"]`, so `index.html` links every pack and an unchosen one does nothing (its fonts never download). A smoke test fails if a pack is not linked or has an unscoped rule.

`state/skin.js` lists the skins (`SKINS`, kept in step with `SKINS` in `backend/api/user_preferences.py`; a backend test checks they agree), applies one by setting `data-skin` on `<html>`, and caches the choice in `localStorage` (`uvt.skin.v1`). `main.js` applies the cached skin before first render, then the account's (`GET /api/me/preferences` → `skin`) once per signed-in user. Settings → Skin saves it to the account.

To add a skin: create `assets/skins/<name>/skin.css` (re-point the `base.css` tokens under `html[data-skin="<name>"]`, then restyle what tokens cannot reach), link it in `index.html`, and add `<name>` to both `SKINS` lists. No migration is needed.

`console` ("Command console"): dark amber console, adapted from Evangelion UI (https://www.ff.bio/ui/evangelion, MIT; no code copied). Fonts: Barlow Condensed, League Gothic, Share Tech Mono (OFL 1.1). Always dark, so it hides the light/dark switch.

---

## Key Patterns

- **Cookie auth** — `credentials: "include"` on all API calls, CSRF token from cookie
- **Lazy views** — dynamic imports per route, no global bundle
- **Reactive state** — pub/sub store drives header/sidebar updates
- **SSE notifications** — `EventSource` for real-time notification toasts and the sidebar inbox
- **Closure-free widgets** — dashboard widgets receive `ctx = { user, writable }` as parameter
- **Re-export shims** — `views/` re-exports from `features/` to avoid router changes after module splits
- **Teams** — the header shows a team switcher for members of several teams (labelled with the user's own default, `is_my_default`) and a "No team yet" badge for a user in no team; Settings → Teams picks the default team (`PUT /api/me/teams/default`); the invite form takes teams.
- **Active team header** — when a non-Default team is selected in the top nav, `apiFetch()` reads `session.currentTeamId` and attaches it as `X-UVT-Team-Id`. The backend resolves it in `auth._populate_current_team` before scope checks.
- **Async PDF polling** — for large PDF exports, the backend may return `202 Accepted` with a pending artifact. Use `waitForReportArtifact(artifactId)` from `api/reports.js` to poll `/api/reports/artifacts/<id>` until status is `ready` (or `failed`), then trigger the file download. The existing CSV/JSON paths stay synchronous.

## Reviewing a full rescan

Use **Import scan results** on Findings or Systems. Leave missing findings unchanged for partial exports. For a complete rescan, select **Resolve them** and review the system count, retired evidence count and proposed resolutions. Cancel to leave the records untouched. If the proposed impact changes before confirmation, preview the import again.

On a finding, **Active evidence** lists each reporting source and affected package, version and location. **Sightings** shows when sources reported it, including previous reports.
