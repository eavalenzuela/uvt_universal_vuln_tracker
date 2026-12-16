# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

Universal Vulnerability Tracker (UVT) — a full-stack vulnerability management platform with a Python/Flask API backend and vanilla JavaScript frontend (no bundler, ES modules).

## Common Commands

### Backend

```bash
# Setup
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

# Run API server (http://127.0.0.1:5000)
export FLASK_APP=backend.uvt_app
flask run --debug

# First admin: open the frontend and enter the setup code (first-run setup),
# or seed one from the command line
flask setup-code
flask seed-admin --username admin --email admin@example.com --password 'CHOOSE-A-STRONG-PASSPHRASE'

# Run plugins / notification scan
flask run-plugins [--plugin-id ID] [--include-disabled] [--only-due]
flask run-notification-scan [--dry-run]
flask purge-old-data [--dry-run]   # data-retention purge of old audit/delivery/plugin/report rows
flask sync-deployment-findings     # findings implied by what each system runs (also nightly)
flask seed-demo [--reset|--remove] [--yes]   # demo teams, apps, systems and findings; removable
```

### Frontend

```bash
# Serve frontend (http://127.0.0.1:5173)
cd frontend && python -m http.server 5173
```

### Testing

```bash
# Backend tests with coverage
pytest --cov=backend --cov-report=term-missing

# Run a single test file or test
pytest backend/tests/test_auth.py
pytest backend/tests/test_auth.py::test_function_name -v

# Same suite against PostgreSQL (CI does this too; see docs/TESTING_README.md)
UVT_TEST_DATABASE_URL=postgresql+psycopg://uvt:uvt@127.0.0.1:55432/uvt_test pytest -q

# Frontend smoke tests
node --test "frontend/tests/**/*.test.js"   # quoted: Node expands the glob
# or: npm run test:smoke

# Build + boot the real Docker stack and exercise it end to end
./scripts/ci-docker-smoke.sh
```

Dependencies: edit ranges in `requirements*.txt`, then regenerate the hashed
`requirements.lock` (command in its header). Docker and CI install from the lock.

### Lint / format (CI fails on either)

```bash
# Python: ruff, config in pyproject.toml (installed by requirements-dev.txt)
ruff check .            # add --fix for the safe automatic fixes
ruff format .           # CI runs `ruff format --check .`

# Frontend: ESLint, config in frontend/eslint.config.js
cd frontend && npm ci --ignore-scripts && npm run lint
```

CI tool versions are pinned with hashes in `requirements-ci.lock` (ruff,
pip-audit) and `frontend/package-lock.json` (ESLint). GitHub Actions are pinned
to commit SHAs, and Trivy and Helm by digest or checksum: bump them in
`.github/workflows/repo-hygiene.yml`, keeping the version comment. The
`container-scan` job fails on fixable HIGH/CRITICAL issues in the images, the
Dockerfile or the Helm chart; for OS packages the fix is usually a newer
base-image digest in the Dockerfile.

### Visual Review

Screenshot all frontend pages for visual inspection. Requires the app to be running (e.g. `docker compose up`).

```bash
# One-time setup
pip install -r requirements-dev.txt
playwright install chromium

# Take screenshots of all pages
python scripts/screenshot-pages.py --user admin --pass 'CHOOSE-A-STRONG-PASSPHRASE'

# Custom URL (default: http://localhost:8080)
python scripts/screenshot-pages.py --url http://localhost:5173 --user admin --pass 'CHOOSE-A-STRONG-PASSPHRASE'

# Specific pages only
python scripts/screenshot-pages.py --pages dashboard,vulnerabilities --user admin --pass 'CHOOSE-A-STRONG-PASSPHRASE'

# Persist snapshots for changelog records
python scripts/screenshot-pages.py --save-as v2.12.0-before --user admin --pass 'CHOOSE-A-STRONG-PASSPHRASE'
```

Screenshots land in `screenshots/` (gitignored). Use `--save-as <label>` to copy them to `docs/images/<label>/` for permanent records.

**Before/after workflow for visual changes:**
1. Before making changes: `python scripts/screenshot-pages.py --save-as <version>-before --user <u> --pass <p>`
2. Make the visual changes
3. After changes: `python scripts/screenshot-pages.py --save-as <version>-after --user <u> --pass <p>`
4. Add a Before | After table in `docs/CHANGELOG.md` for the version entry:
   ```markdown
   | Before | After |
   |--------|-------|
   | ![before](images/<version>-before/<page>.png) | ![after](images/<version>-after/<page>.png) |
   ```

### Repository Hygiene

```bash
./scripts/check-no-artifacts.sh   # CI runs this — no .pyc or __pycache__ in repo
```

## Architecture

### Backend (`/backend/`)

**App factory** in `backend/uvt_app.py` — initializes CORS, auth, DB, plugins.

**Three-layer design:** Blueprints → Services → Models

- **`/backend/api/`** — Flask blueprints (32 route modules: auth, products, vulnerabilities, vuln_comments/versions/bulk, reports (exports/templates/schedules), plugins, notifications (rules/delivery/live), users, users_tokens, audit_logs, controls, components, attack_vectors, terminal_impacts, sla_policy, vulnerability_filters, dashboard_layout_presets, tasks, search, webhooks, teams, branding, user_preferences) plus `validation.py` (input parsers)
- **`/backend/services/`** — Business logic (auth, notifications, findings, SBOM ingest, CVE enrichment, Jira sync, email, Slack, reporting, SLA tracking, team scoping (`team_scope`), data retention, scanner imports, webhook ingest)
- **`/backend/models/`** — SQLAlchemy models organized by bounded context:
  - `auth.py` — User, ApiToken, RefreshToken, AuditLog
  - `teams.py` — Team, UserTeam
  - `products.py` — Product, ProductVersion, Control, SoftwareComponent, ComponentDependency
  - `vulnerabilities.py` — Vulnerability, VulnerabilityComment, AttackVector, SlaPolicy, SavedVulnerabilityFilter
  - `notifications.py` — Notification, NotificationRule, NotificationDeliveryLog
  - `plugins.py` — PluginConfig, PluginRun, PluginRunArtifact, ExternalSourceState
  - `reports.py` — ReportSchedule, ReportTemplate, ReportArtifact
  - `webhooks.py`, `user_preferences.py`, `branding.py`, `email_verification.py`, `password_reset.py` — webhooks, per-user prefs, PDF branding, and email-verification / password-reset tokens
- **`/backend/serializers/`** — JSON schema definitions
- **`/backend/plugins/`** — Plugin execution framework
- **`backend/auth.py`** — Token generation, password hashing, scope enforcement
- **`backend/permissions.py`** — Role-based access control (Admin/Analyst/Viewer)

**Cross-context model rules:** Use string relationship targets (`db.relationship("User")`) and table-name foreign keys (`db.ForeignKey("users.id")`). Import models from `backend/models/__init__.py`.

### Frontend (`/frontend/`)

Vanilla JS with hash-based routing, no framework or bundler.

- **`/frontend/src/main.js`** — Bootstrap, live notifications, session refresh
- **`/frontend/src/router/`** — Hash router with auth/role guards
- **`/frontend/src/state/`** — Centralized store, permissions, session management
- **`/frontend/src/api/`** — API adapters per domain
- **`/frontend/src/features/`** — Feature modules (dashboard, vulnerabilities)
- **`/frontend/src/views/`** — Page components
- **`/frontend/src/ui/`** — Shared UI primitives (modals, forms, toast)

### Configuration

Key env vars (see `/backend/dev.env` for full list):

- `DATABASE_URL` — default: `sqlite:///uvt.db`; supports PostgreSQL
- `SECRET_KEY` / `JWT_SECRET` — signing secrets (have dev defaults)
- `ALLOW_PUBLIC_REGISTRATION` — enables `/api/auth/register` (default: `false`; tests set `true`)
- `CORS_ALLOWED_ORIGINS` — comma-separated origins
- `RATE_LIMIT_ENABLED` / `RATE_LIMIT_BACKEND` — `memory` or `redis`
- `OIDC_*` — Optional SSO configuration
- `PLUGIN_IMPORT_PATHS` — comma-separated Python module paths for custom plugins
- Frontend API base override: `window.__UVT_API_BASE__`

### Testing Notes

- Backend tests use in-memory SQLite with shared fixtures in `/backend/tests/conftest.py`
- Key fixtures: `app`, `client`, `user_factory`, `admin_user`, `auth_header`, `sample_product_version`, `sample_vulnerabilities`
- Frontend smoke tests validate router guards, API adapter contracts, query composition
- CI workflow (`repo-hygiene.yml`) prevents Python bytecode/build artifacts from being committed
