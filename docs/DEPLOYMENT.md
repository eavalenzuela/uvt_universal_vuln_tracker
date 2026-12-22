# Production Deployment Guide

Operational documentation for deploying and running the Universal Vulnerability Tracker (UVT) in production.

---

## Quick Start (Docker Compose)

```bash
# 1. Clone and enter the repo
git clone https://github.com/eavalenzuela/uvt_universal_vuln_tracker.git
cd uvt_universal_vuln_tracker

# 2. Create .env from the template
cp .env.example .env
# Edit .env — at minimum, set real values for SECRET_KEY, JWT_SECRET, POSTGRES_PASSWORD

# 3. Build and start
docker compose up -d --build

# 4. Create the first admin: open the frontend and enter the setup code from
#    the backend log (or from this command). Scripted installs can use
#    `flask seed-admin` instead; see "First admin" below.
docker compose exec backend flask setup-code

# 5. Optional: demo data to look around with (remove it with --remove)
docker compose exec backend flask seed-demo --yes

# 6. Verify
curl http://localhost:5000/api/health   # {"ok": true}
open http://localhost:5173               # Frontend
open http://localhost:5000/api/docs      # Swagger UI
```

---

## Architecture Overview

```
                 ┌──────────────┐
  Browser ──────►│ nginx:5173   │
                 │  (frontend)  │
                 │  /api/* ─────┼──► backend:5000 (Gunicorn + Flask)
                 └──────────────┘          │              │
                                     ┌─────┘              └─────┐
                                     ▼                          ▼
                              postgres:5432               redis:6379
                              (primary DB)              (rate limiting)
```

| Service | Image | Purpose |
|---------|-------|---------|
| **backend** | `python:3.12-slim` + Gunicorn | Flask API, 4 sync workers |
| **frontend** | `nginx:alpine` | SPA static files + reverse proxy to `/api/` |
| **postgres** | `postgres:16-alpine` | Primary data store |
| **redis** | `redis:7-alpine` | Distributed rate limiting backend |

All services include health checks; `backend` and `frontend` use `restart: unless-stopped`.

---

## Environment Variables

### Secrets (required in production)

Outside `FLASK_ENV=development`/`testing`, the app **refuses to start** if either
secret is a dev default, still contains a template placeholder (`CHANGE-ME`…),
or is shorter than 32 characters.

| Variable | Description |
|----------|-------------|
| `SECRET_KEY` | Flask session signing key. Use `python -c "import secrets; print(secrets.token_urlsafe(64))"` to generate. |
| `JWT_SECRET` | JWT token signing key. Generate the same way, use a different value. |

### Database

| Variable | Default | Description |
|----------|---------|-------------|
| `DATABASE_URL` | `sqlite:///uvt.db` | SQLAlchemy connection string. **Use PostgreSQL in production:** `postgresql+psycopg://user:pass@host:5432/dbname` |
| `POSTGRES_USER` | `uvt_user` | Docker Compose only — passed to the postgres container |
| `POSTGRES_PASSWORD` | `uvt_pass` | Docker Compose only — **change this** |
| `POSTGRES_DB` | `uvt` | Docker Compose only — database name |
| `DB_POOL_SIZE` | `5` | Connection pool size (PostgreSQL only) |
| `DB_POOL_MAX_OVERFLOW` | `10` | Extra connections allowed beyond pool_size |
| `DB_POOL_RECYCLE` | `1800` | Recycle connections after N seconds (prevents stale TCP) |
| `DB_POOL_PRE_PING` | `true` | Test connections before use |

**Pool sizing guidance:** For most deployments, the defaults work well. With 4 Gunicorn workers, the max simultaneous connections are `workers * (pool_size + max_overflow)` = 60. Ensure your PostgreSQL `max_connections` accommodates this.

### Authentication

| Variable | Default | Description |
|----------|---------|-------------|
| `ALLOW_PUBLIC_REGISTRATION` | `false` | Set `true` only if you want open sign-ups. First registered user automatically becomes Admin. |
| `REQUIRE_EMAIL_VERIFICATION` | `false` | When `true`, publicly-registered users must click an emailed verification link before they can log in. Requires a working email provider (see [Email](#email)). The bootstrap Admin (first user) is exempt. |
| `REFRESH_TOKEN_LIFETIME_DAYS` | `30` | How long refresh tokens remain valid |
| `AUTH_COOKIE_SECURE` | `true` (prod) | Set `false` only if not using HTTPS (not recommended) |
| `AUTH_COOKIE_SAMESITE` | `Lax` | Cookie SameSite policy (`Lax`, `Strict`, or `None`) |
| `AUTH_COOKIE_DOMAIN` | unset | Override cookie domain for subdomain sharing |

### OIDC / SSO (optional)

| Variable | Default | Description |
|----------|---------|-------------|
| `OIDC_ENABLED` | `false` | Enable OIDC authentication |
| `OIDC_ISSUER` | — | Provider issuer URL (e.g., `https://idp.example.com/realms/uvt`) |
| `OIDC_CLIENT_ID` | — | OAuth2 client ID |
| `OIDC_CLIENT_SECRET` | — | OAuth2 client secret |
| `OIDC_REDIRECT_URL` | — | Callback URL: `https://your-domain.com/api/auth/oidc/callback` |
| `OIDC_SCOPES` | `openid profile email` | Space-separated scopes |
| `OIDC_GROUPS_CLAIM` | `groups` | JWT claim containing user groups |
| `OIDC_DEFAULT_ROLE` | `Viewer` | Role for users not matching any group mapping |
| `OIDC_TEAM_MAPPING` | — | Group → team slug, as JSON (`{"payments-eng": "payments"}`) or pairs (`payments-eng:payments`). Each SSO login syncs membership of the mapped teams only; other memberships are left alone. |
| `OIDC_ROLE_MAPPING` | — | Group → role, as JSON (`{"group-name": "Admin", "analysts": "Analyst"}`) or pairs (`group-name:Admin,analysts:Analyst`). When set, each SSO login re-syncs the user's role; when unset, existing users keep their role. |
| `OIDC_REQUIRE_EMAIL_VERIFIED` | `true` | An SSO login is linked to an existing local account by email only if the IdP asserts `email_verified`. SSO identities are otherwise matched on issuer + subject, never username. Disabled accounts stay disabled. |
| `FRONTEND_LOGIN_SUCCESS_URL` | `FRONTEND_URL/#/login` | Where the browser is sent after a successful SSO callback. |

### CORS

| Variable | Default | Description |
|----------|---------|-------------|
| `CORS_ALLOWED_ORIGINS` | `http://127.0.0.1:5173,...` | Comma-separated allowed origins. Set to your actual frontend domain in production. |

### Rate Limiting

| Variable | Default | Description |
|----------|---------|-------------|
| `RATE_LIMIT_ENABLED` | `true` | Master switch |
| `RATE_LIMIT_BACKEND` | `memory` | Use `redis` for multi-worker/multi-instance deployments |
| `RATE_LIMIT_TRUSTED_PROXIES` | `1` | Reverse proxies in front of the backend that append to `X-Forwarded-For`. Used for rate limiting, audit IPs and webhook logs. See [Client IPs behind proxies](#client-ips-behind-proxies) |
| `REDIS_URL` | `redis://localhost:6379/0` | Redis connection URL |
| `RATE_LIMIT_AUTH_LOGIN_LIMIT` | `5` | Login attempts per window |
| `RATE_LIMIT_AUTH_LOGIN_WINDOW_SECONDS` | `60` | Login window (seconds) |
| `RATE_LIMIT_SENSITIVE_LIMIT` | `10` | Sensitive ops (password reset, etc.) per window |
| `RATE_LIMIT_SENSITIVE_WINDOW_SECONDS` | `60` | Sensitive window |
| `RATE_LIMIT_WRITE_LIMIT` | `30` | Write operations per window |
| `RATE_LIMIT_WRITE_WINDOW_SECONDS` | `60` | Write window |
| `RATE_LIMIT_VULN_LIST_LIMIT` | `60` | Vulnerability list queries per window |
| `RATE_LIMIT_VULN_LIST_WINDOW_SECONDS` | `60` | Vulnerability list window |
| `RATE_LIMIT_VULN_EXPORT_LIMIT` | `20` | Report exports per window |
| `RATE_LIMIT_VULN_EXPORT_WINDOW_SECONDS` | `60` | Export window |
| `RATE_LIMIT_HEALTH_LIMIT` | `120` | Health check requests per window |
| `RATE_LIMIT_HEALTH_WINDOW_SECONDS` | `60` | Health window |

> **Important:** The `memory` backend tracks limits per-process. With multiple Gunicorn workers (or multiple instances), users can exceed limits by landing on different workers. Use `redis` for production.

### Background jobs (Celery)

| Variable | Default | Description |
|----------|---------|-------------|
| `CELERY_ENABLED` | `false` (`true` in docker-compose and Helm) | Run plugins, notification scans, scheduled reports, PDF exports and the nightly jobs on the Celery worker and beat. When `false`, exports render inside the request and scheduled work needs the `flask` CLI commands (cron). |
| `CELERY_BROKER_URL` | `redis://localhost:6379/1` | Broker the backend queues tasks on and the worker reads. |
| `CELERY_RESULT_BACKEND` | `redis://localhost:6379/2` | Where task results are kept. |
| `CELERY_WORKER_CONCURRENCY` | `4` | Tasks one worker runs at a time. |
| `CELERY_TASK_TIMEOUT` | `3600` | Hard limit (seconds): the task is killed. |
| `CELERY_TASK_SOFT_TIMEOUT` | `3300` | Soft limit (seconds): the task is asked to stop first. Keep it below the hard limit. |
| `CELERY_WORKER_MAX_TASKS_PER_CHILD` | `100` | Recycle a worker process after this many tasks; see [Celery Worker Memory](#celery-worker-memory-pdf-rendering). `0` never recycles. |

#### Product risk collection

After applying migration `0015`, restart the API, worker and Beat with the same code. Beat schedules `uvt.snapshot_risk` at 23:55 UTC every day. Without Beat, schedule `flask snapshot-risk` once per day against the same database. The first successful collection for a UTC date wins, so retries are safe. Running the CLI early also fixes that day's measurement early.

Check `GET /api/reports/risk-trends?bucket=day` after a UTC date change. The previous day's measurement should have `live: false` and the current reading `live: true`. A day without a collection has no historical point. The dashboard cannot reconstruct measurements taken before collection began. Include the snapshot tables in your normal database backup.

Migration `0015` preserves the last recorded occurrence of each open imported finding. Older observations do not record when each source withdrew its report. Refresh each source with a **partial** import first to establish current evidence across sources before using full rescans. Downgrading to `0014` discards active evidence and risk history, so back up before migrating.

### Caching

| Variable | Default | Description |
|----------|---------|-------------|
| `CACHE_ENABLED` | `false` | Cache dashboard and product-list responses in Redis (`REDIS_URL`). Without Redis it is skipped. |
| `CACHE_DASHBOARD_TTL` | `30` | Seconds a cached dashboard response lives. |
| `CACHE_PRODUCTS_TTL` | `60` | Seconds a cached product list lives. |

### Email

Used for password resets, email verification, invitations, emailed reports and
email notifications. `EMAIL_*` names win; the older `SMTP_*` names still work as
fallbacks (`SMTP_HOST`, `SMTP_PORT`, `SMTP_USERNAME`, `SMTP_PASSWORD`,
`SMTP_SENDER`, `SMTP_USE_TLS`, `SMTP_TIMEOUT_SECONDS`).

| Variable | Default | Description |
|----------|---------|-------------|
| `EMAIL_DELIVERY_PROVIDER` | `smtp` | `smtp`, or `api` for an HTTP mail service. |
| `EMAIL_SENDER` | — | From address, e.g. `uvt@example.com`. |
| `EMAIL_HOST` | — | SMTP server. |
| `EMAIL_PORT` | `587` | SMTP port. |
| `EMAIL_USE_TLS` | `true` | STARTTLS on the SMTP connection. |
| `EMAIL_USERNAME` / `EMAIL_PASSWORD` | — | SMTP login, if the server needs one. |
| `EMAIL_TIMEOUT_SECONDS` | `10` | Connection and request timeout. |
| `EMAIL_API_URL` | — | `api` provider: receives a JSON `POST` of `{"from", "to", "subject", "text"}`. |
| `EMAIL_API_TOKEN` | — | `api` provider: sent as `Authorization: Bearer <token>`. |

### Data retention

`flask purge-old-data` (and, with Celery, a nightly beat task) deletes rows
older than these. `0` keeps that kind of record forever. Each purge that
removes something leaves a `DATA_PURGED` audit entry with what it deleted.

| Variable | Default | Description |
|----------|---------|-------------|
| `RETENTION_AUDIT_LOG_DAYS` | `365` | Audit log. A year matches what most audits ask for (PCI DSS 10.5.1, typical SOC 2 practice); the backend warns at startup below 90 days. If your policy needs longer, raise it or ship the log elsewhere first. |
| `RETENTION_NOTIFICATION_LOG_DAYS` | `90` | Notification delivery log. |
| `RETENTION_PLUGIN_RUN_DAYS` | `90` | Plugin runs and their artifacts. |
| `RETENTION_REPORT_ARTIFACT_DAYS` | `180` | Generated report files (rows and files on disk). |

### Logging and metrics

| Variable | Default | Description |
|----------|---------|-------------|
| `LOG_LEVEL` | `INFO` | `DEBUG`, `INFO`, `WARNING`, `ERROR`, `CRITICAL` |
| `LOG_FORMAT` | `json` | `json` (structured, for aggregation) or `text` (human-readable) |
| `METRICS_TOKEN` | — | When set, `/metrics` needs `Authorization: Bearer <token>`. Unset, it is open to whoever reaches the backend port (compose does not publish it), since Prometheus scrapes it from inside the network. |

### Other

| Variable | Default | Description |
|----------|---------|-------------|
| `FLASK_ENV` | `production` | Set to `development` for dev mode. Controls secret validation and cookie defaults. `ENV` is read when `FLASK_ENV` is unset. |
| `MAX_CONTENT_LENGTH_MB` | `64` | Largest request body (scan imports, SBOMs, attachments). nginx's `client_max_body_size` must allow it too. |
| `PORT` | `5000` | Port for `python -m backend.uvt_app` only; Gunicorn takes `--bind`. |
| `FRONTEND_URL` | `http://127.0.0.1:5173` | Used in password reset emails. Set to your actual frontend URL. |
| `LIVE_EVENTS_BACKEND` | redis if Redis is in use, else `memory` | Live (SSE) event fan-out. `redis` delivers events across Gunicorn workers, replicas and Celery; `memory` only within one process. |
| `API_TOKEN_DEFAULT_DAYS` | `90` | Lifetime of an API token created without `expires_in_days`. |
| `API_TOKEN_MAX_DAYS` | `365` | Longest lifetime an API token may be created with. |
| `IMPERSONATION_TOKEN_MINUTES` | `15` | Lifetime of Admin impersonation tokens. Tokens carry `impersonation` / `impersonated_by` claims. |
| `OUTBOUND_ALLOW_PRIVATE_URLS` | `false` | Allow Slack/Jira/notification-webhook deliveries to loopback/private/link-local targets (SSRF guard opt-out for intranet deployments). |
| `PLUGIN_IMPORT_PATHS` | — | Comma-separated Python module paths for custom plugins |
| `AWS_*` (standard SDK variables) | — | Only for the `aws-security-findings` connector, and only if the container has no task role or instance profile. The connector uses the default AWS credential chain of the process running plugins (backend, or the Celery worker when plugins run there) and assumes the configured roles; see [AWS.md](AWS.md). |
| `PLUGIN_DATA_DIR` | — | When set, plugin `file_path` config values must resolve inside this directory. Empty keeps the legacy unrestricted behavior. |

### File storage

All runtime files live under one root so you mount and back up a single volume.
With Celery enabled, **the backend and the worker must share it**: async PDFs are
rendered by the worker and downloaded through the backend. docker-compose mounts
the named volume `uvt-data` at `/app/instance` on both.

| Variable | Default | Description |
|----------|---------|-------------|
| `DATA_DIR` | Flask instance folder (`/app/instance` in Docker) | Root for report artifacts, branding logos, and vulnerability attachments. |
| `REPORT_ARTIFACT_DIR` | `DATA_DIR/report_artifacts` | Override for generated exports. |
| `BRANDING_DIR` | `DATA_DIR/branding` | Override for uploaded PDF logos. |
| `ATTACHMENT_DIR` | `DATA_DIR/vuln_attachments` | Override for vulnerability evidence files. |

---

## Deployment Options

### Option 1: Docker Compose (recommended for small/medium)

The included `docker-compose.yml` runs all four services. Suitable for single-server deployments.

**Production checklist for Docker Compose:**

1. Copy `.env.example` to `.env` and set all secrets
2. Set `CORS_ALLOWED_ORIGINS` to your actual domain
3. Set `FRONTEND_URL` to your actual frontend URL
4. Set `RATE_LIMIT_BACKEND=redis`
5. Consider placing an external reverse proxy (Caddy, Traefik, or cloud LB) in front for TLS termination,
   and if you do, set `RATE_LIMIT_TRUSTED_PROXIES=2` (see below)
6. Use a named volume or external PostgreSQL for data durability

**TLS termination example with Caddy:**

```
# Caddyfile
your-domain.com {
    reverse_proxy localhost:5173
}
```

Then set `CORS_ALLOWED_ORIGINS=https://your-domain.com`, `AUTH_COOKIE_SECURE=true`
and `RATE_LIMIT_TRUSTED_PROXIES=2`.

#### Client IPs behind proxies

The backend takes the client address from `X-Forwarded-For`, trusting only the
rightmost `RATE_LIMIT_TRUSTED_PROXIES` entries: each proxy you run appends the
address it received the request from, and anything further left was written by
the client and can be forged. The number must match your topology exactly:

| Topology | Hops | Setting |
|---|---|---|
| Browser → bundled nginx → backend (plain `docker compose up`) | 1 | `1` (default) |
| Browser → Caddy / Traefik / cloud LB → bundled nginx → backend | 2 | `2` |
| Browser → gunicorn directly (no proxy) | 0 | `0` |

Too low, and every user appears to come from your proxy's address: they share
one login/rate-limit bucket and audit logs show the proxy. Too high, and a client
can pick its own address by sending `X-Forwarded-For`, dodging per-IP login
throttling. To check, sign in and look at the newest `LOGIN_SUCCESS` row under
**Admin → Audit log**: its IP should be your own public address.

### Option 2: Standalone (no Docker)

```bash
# Prerequisites: Python 3.11+, PostgreSQL 14+, Redis 7+

# Backend
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt -r requirements-postgres.txt
export DATABASE_URL="postgresql+psycopg://user:pass@localhost:5432/uvt"
export SECRET_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(64))')"
export JWT_SECRET="$(python -c 'import secrets; print(secrets.token_urlsafe(64))')"
export RATE_LIMIT_BACKEND=redis
export REDIS_URL=redis://localhost:6379/0
export FLASK_APP=backend.uvt_app:create_app

# Create tables, then the first admin (or open the frontend and use the
# setup code from `flask setup-code`)
flask db upgrade
flask seed-admin --username admin --email admin@example.com --password '<strong-password>'

# Run with Gunicorn
gunicorn --bind 0.0.0.0:5000 \
  --workers 4 \
  --timeout 120 \
  --max-requests 1000 \
  --max-requests-jitter 50 \
  --access-logfile - \
  "backend.uvt_app:create_app()"

# Frontend — serve with any static file server or CDN
# The frontend/ directory is a static SPA; no build step needed.
cd frontend && python -m http.server 5173
# Or use nginx, Caddy, S3+CloudFront, etc.
```

### Option 3: Kubernetes

A Helm chart lives in `deploy/helm/uvt` (v4.15.0). It runs the backend
(Gunicorn), the frontend (nginx), the Celery worker and one Celery beat;
PostgreSQL and Redis are yours to provide (managed services recommended).

**1. Build and push the images** (pinned tags; the chart refuses `latest`):

```bash
docker build --target backend  -t registry.example.com/uvt-backend:4.15.0 .
docker build --target frontend -t registry.example.com/uvt-frontend:4.15.0 .
docker push registry.example.com/uvt-backend:4.15.0
docker push registry.example.com/uvt-frontend:4.15.0
```

**2. Write a values file** (or keep the secrets in a Secret you manage and set
`existingSecret`):

```yaml
image:
  backend:  {repository: registry.example.com/uvt-backend,  tag: "4.15.0"}
  frontend: {repository: registry.example.com/uvt-frontend, tag: "4.15.0"}
secrets:
  SECRET_KEY: "<48 random bytes>"     # python -c "import secrets; print(secrets.token_urlsafe(48))"
  JWT_SECRET: "<48 random bytes>"
  DATABASE_URL: postgresql+psycopg://uvt:<password>@db.example.internal:5432/uvt
  REDIS_URL: redis://redis.example.internal:6379/0
  CELERY_BROKER_URL: redis://redis.example.internal:6379/1
  CELERY_RESULT_BACKEND: redis://redis.example.internal:6379/2
config:
  FRONTEND_URL: https://uvt.example.com
ingress:
  enabled: true
  className: nginx
  annotations:
    nginx.ingress.kubernetes.io/proxy-body-size: 64m   # scanner files and SBOMs
  hosts: [{host: uvt.example.com}]
  tls: [{secretName: uvt-tls, hosts: [uvt.example.com]}]
persistence:
  storageClass: efs-sc        # any ReadWriteMany class
```

**3. Install, then create the first admin:**

```bash
helm upgrade --install uvt deploy/helm/uvt -n uvt --create-namespace -f my-values.yaml
# Then open UVT and create the first admin with the setup code this prints
# (or use flask seed-admin; see "First admin" below):
kubectl -n uvt exec deploy/uvt-backend -c api -- flask setup-code
# Optional, for a trial: demo teams and data (remove them with --remove)
kubectl -n uvt exec deploy/uvt-backend -c api -- flask seed-demo --yes
```

How the pieces fit:

- **Migrations** run as an init container (`flask db upgrade`) in every
  backend, worker and beat pod. A PostgreSQL advisory lock in
  `migrations/env.py` makes them take turns: the first migrates, the rest
  wait and find the schema at head. The app's own startup migration of an
  empty database is off (`DB_AUTO_UPGRADE_FRESH=false`), so nothing else
  migrates. On an upgrade, new pods migrate before they start; old pods keep
  serving until the new ones are ready.
- **Beat** is one replica with the `Recreate` strategy: two would schedule
  every periodic job twice.
- **Shared files** (report exports, logos, attachments) are on one volume
  mounted by the backend and worker pods; the worker builds exports the
  backend serves, so the volume needs `ReadWriteMany` (or every pod on one
  node). The claim is kept when the release is uninstalled.
- **Probes:** the backend is ready only when `/api/health` passes (database,
  Redis, schema); liveness checks only that Gunicorn listens, so a database
  outage makes pods unready instead of restarting them. The worker is probed
  with `celery inspect ping`, beat with a broker connection.
- **Rolling updates:** backend and frontend containers sleep
  `shutdownDelaySeconds` (default 5) in a `preStop` hook before they get
  SIGTERM, so they are out of the Service's endpoints before they stop
  accepting connections; the backend's grace period covers that plus
  Gunicorn's 30-second drain. Without it, a rolling restart under load drops
  requests (connection refused, 502). Raise it if your ingress controller is
  slow to notice endpoint changes.
- **Proxies:** the ingress controller and the frontend's nginx are two hops,
  so `RATE_LIMIT_TRUSTED_PROXIES` defaults to `2` in the chart.
- The frontend's nginx reaches the backend Service by its full DNS name
  (`<release>-backend.<namespace>.svc.cluster.local`; set `clusterDomain` if
  yours differs), using the cluster resolver from the pod's
  `/etc/resolv.conf`. The same image under Compose uses Docker's DNS and the
  `backend` name, as before.
- Pods run as the image's non-root `app` user (uid 1000) with all
  capabilities dropped and a read-only root filesystem; they write only to
  `/tmp` and the data volume (`fsGroup: 1000` lets them), and the chart points
  matplotlib's and fontconfig's caches at `/tmp`. The frontend runs nginx as
  the image's `nginx` user (101), also read-only and without capabilities,
  with small emptyDir volumes for its rendered config, cache and pid file.
  Config and Secret changes roll the pods (checksum annotations).

---

## Gunicorn Tuning

The Dockerfile runs Gunicorn with 4 sync workers. For production, consider tuning:

```bash
gunicorn \
  --bind 0.0.0.0:5000 \
  --workers "${GUNICORN_WORKERS:-4}" \
  --timeout 120 \
  --max-requests 1000 \
  --max-requests-jitter 50 \
  --access-logfile - \
  "backend.uvt_app:create_app()"
```

| Setting | Recommendation |
|---------|---------------|
| `--workers` | `(2 * CPU_cores) + 1`. For a 2-core VM, use 5. |
| `--timeout` | `120` — prevents slow queries from killing workers silently |
| `--max-requests` | `1000` — restart workers periodically to prevent memory leaks |
| `--max-requests-jitter` | `50` — stagger restarts so not all workers recycle at once |

To customize the Docker image, override the CMD:

```yaml
# docker-compose.override.yml
services:
  backend:
    command: >
      gunicorn --bind 0.0.0.0:5000
      --workers 8 --timeout 120
      --max-requests 1000 --max-requests-jitter 50
      --access-logfile -
      "backend.uvt_app:create_app()"
```

---

## Database Operations

### Initial Setup

The schema is managed by Alembic migrations. On a completely empty database
the app applies them itself at boot; anything else is an explicit
`flask db upgrade` so it can be sequenced with a backup.

If the database is behind the migrations, the app **refuses to serve**: every
API route returns `503` and `/api/health` names the reason. That is deliberate.
UVT used to call `db.create_all()`, which creates missing *tables* but never
adds a column to an existing one — so any release that added a column left
upgraded deployments 500-ing on the first page a user opened, with a health
check that still said `ok`.

### First admin

A fresh deployment has no account to sign in with. Either:

- **In the browser.** While no active Admin exists, the login page opens
  "Set up UVT" instead, which creates the first Admin and signs them in. It
  asks for a setup code that the backend writes to its log at startup
  (`No Admin account exists yet. ... setup code XXXX-XXXX-XXXX-XXXX`), and
  that `flask setup-code` prints:

  ```bash
  docker compose exec backend flask setup-code                       # Compose
  kubectl -n uvt exec deploy/uvt-backend -c api -- flask setup-code  # Helm
  flask setup-code                                                   # standalone
  ```

  The code comes from `SECRET_KEY`, so every worker and pod agrees on it; a
  new `SECRET_KEY` gives a new code. It only works while no active Admin
  exists, and the form and endpoint close for good once one does (the last
  active Admin cannot be demoted or deactivated). Inactive accounts, such as
  the `flask seed-demo` people, do not count. Wrong codes are rate-limited
  and audited as `SETUP_CODE_REJECTED`; the new Admin as `FIRST_ADMIN_CREATED`.
- **From the command line**, for scripted installs and CI:

  ```bash
  docker compose exec backend flask seed-admin \
    --username admin --email admin@example.com --password '<strong-password>'
  ```

  `seed-admin` is idempotent — safe to run multiple times.

Either way the first Admin joins the Default team.

### Backup

Stop API, Beat and worker writes for the duration of the backup. From the repo root with the project environment activated, set `DATABASE_URL` and use the same `DATA_DIR` and directory overrides as the application. Relative SQLite URLs resolve under Flask's instance directory. The shell environment takes precedence over simple `KEY=value` entries in `.env` and then `backend/dev.env`. For PostgreSQL install matching client tools. For Compose, use a maintenance environment with the data volume mounted and access to the database on the Compose network.

```bash
python -m backend.recovery backup --backup-dir /mnt/uvt-backups
```

Each private directory holds a SQLite snapshot or PostgreSQL custom dump, report artifacts, logos, finding and legacy vulnerability attachments, and a SHA-256 manifest. Overrides include `REPORT_ARTIFACT_DIR`, `BRANDING_DIR`, `FINDING_ATTACHMENT_DIR` and `ATTACHMENT_DIR`. Keep a protected copy off-host. Save deployment settings and any external plugin inputs separately. A missing manifest means an incomplete backup.

### Restore

Use a trusted bundle and an unused destination. PostgreSQL also needs a newly provisioned, empty database and an explicit target URL. Never reuse a failed restore target.

```bash
python -m backend.recovery restore --bundle "$BUNDLE" --destination /srv/rehearsal
# For PostgreSQL append --restore-postgres-url "$EMPTY_DATABASE_URL"
```

The command checks the manifest, restores the database and files and rewrites the paths of attachments, logos and exports. Set `DATA_DIR=/srv/rehearsal`, clear directory overrides and point `DATABASE_URL` at `sqlite:////srv/rehearsal/uvt.db` or the restored database. Start the matching version in isolation with workers stopped. Check a finding, download its attachment and compare its digest, then check a report and the logo before switching traffic. The SQLite rehearsal in `backend/tests/test_recovery.py` takes the original file volume offline and verifies the downloaded bytes.

### Schema Upgrades

For an existing installation, quiesce writers as above. Both wrappers run the same backup and migration code. The default backup folder is `backups/`. A dry run reads revisions only. Backups and upgrade failures stop the process with a nonzero exit. Inspect the actual revision and rehearse recovery before deciding to restore.

```bash
./scripts/update-db.sh --dry-run
./scripts/update-db.sh --backup-dir /mnt/uvt-backups
```

```powershell
.\scripts\update-db.ps1 -DryRun
.\scripts\update-db.ps1 -BackupDir D:\uvt-backups
```

Under Docker the container entrypoint runs `flask db upgrade` once before
Gunicorn forks, so the workers never race to migrate. Only the `backend`
service migrates: `celery-worker` and `celery-beat` share its image but set
`RUN_MIGRATIONS=false` and start once the backend is healthy (which requires
the schema to be at head); before v4.1.1 all three migrated at once and could
collide on a new revision. Set `RUN_MIGRATIONS=false` on the backend too to
manage migrations out of band. On PostgreSQL, concurrent `flask db upgrade`
runs take turns on an advisory lock (v4.15.0), which is what lets the Helm
chart migrate from every pod's init container; on SQLite, still run them from
exactly one place.

**Adding a schema change:**

```bash
flask db revision --autogenerate -m "describe the change"
# Read the generated file. Autogenerate does not know about data, so a new
# NOT NULL column needs a server_default or a backfill step.
flask db upgrade
```

`backend/tests/test_migrations.py` fails the build if a model changes without a
matching revision, so drift cannot reach a release.

---

## Logging and Monitoring

### Structured Logging

UVT outputs JSON-structured logs by default. Each log line includes:

```json
{
  "timestamp": "2026-03-27 12:00:00,000",
  "level": "INFO",
  "name": "backend.uvt_app",
  "message": "POST /api/auth/login 200",
  "method": "POST",
  "path": "/api/auth/login",
  "status": 200,
  "duration_ms": 45.2,
  "user_id": 1,
  "remote_addr": "10.0.0.1",
  "request_id": "a1b2c3d4e5f6"
}
```

**Request ID correlation:** Every request gets a unique ID (or inherits from the `X-Request-ID` header). The ID is returned in the `X-Request-ID` response header for tracing.

**Log aggregation:** Pipe stdout to your preferred collector (Fluentd, Filebeat, CloudWatch agent, etc.). The JSON format is compatible with most log platforms out of the box.

### Health Check

```
GET /api/health → {"ok": true}
```

Use this endpoint for load balancer health checks, Kubernetes probes, and uptime monitoring.

### Key Events to Alert On

| Log Pattern | Meaning |
|-------------|---------|
| `"level": "ERROR"` | Application errors — investigate |
| `"status": 500` | Server errors — check stack traces |
| `"status": 401"` + high frequency | Possible brute-force attack |
| `"status": 429"` | Rate limit triggered |
| Health check failures | Backend is down or overloaded |

---

## Operational Runbook

### Seed or Reset an Admin User

```bash
docker compose exec backend flask seed-admin \
  --username admin --email admin@example.com --password '<new-password>'
```

Safe to re-run — updates the existing user if the username or email matches.

### Run Plugins Manually

```bash
# Run all enabled plugins that are due
docker compose exec backend flask run-plugins --only-due

# Run a specific plugin
docker compose exec backend flask run-plugins --plugin-id nvd-feed

# Run all plugins including disabled ones
docker compose exec backend flask run-plugins --include-disabled
```

### Run Notification Scan

```bash
# Dry run — show what would be sent
docker compose exec backend flask run-notification-scan --dry-run

# Actually send notifications
docker compose exec backend flask run-notification-scan
```

### View Logs

```bash
# All services
docker compose logs -f

# Backend only, last 100 lines
docker compose logs -f --tail 100 backend

# Filter for errors (with jq)
docker compose logs backend --no-log-prefix 2>&1 | jq 'select(.level == "ERROR")'
```

### Restart a Service

```bash
docker compose restart backend    # graceful restart
docker compose up -d --build backend   # rebuild and restart
```

### Scale Backend Workers

For Docker Compose, override the Gunicorn command (see [Gunicorn Tuning](#gunicorn-tuning)). For Kubernetes, increase replicas:

```bash
kubectl scale deployment uvt-backend --replicas=4
```

### Celery Worker Memory (PDF rendering)

Celery workers that render PDFs hold WeasyPrint and Matplotlib state across tasks; without recycling, RSS grows over time. UVT defaults to recycling each child after **100 tasks** (`CELERY_WORKER_MAX_TASKS_PER_CHILD=100`). For sites that produce large PDFs or run many exec-summary reports, drop this to 25–50 to keep peak memory predictable. Set to `0` to disable recycling.

```bash
# Tune via env var — applies to both the Compose worker and any standalone invocation.
CELERY_WORKER_MAX_TASKS_PER_CHILD=50

# Equivalent CLI override:
celery -A backend.celery_app:celery worker --max-tasks-per-child=50 --concurrency=4
```

### Check Database Connectivity

```bash
docker compose exec backend python -c "
from backend.uvt_app import create_app
app = create_app()
with app.app_context():
    from backend.database import db
    db.session.execute(db.text('SELECT 1'))
    print('Database OK')
"
```

---

## Security Checklist

- [ ] `SECRET_KEY` and `JWT_SECRET` set to unique, random values (not dev defaults)
- [ ] `POSTGRES_PASSWORD` set to a strong password
- [ ] `CORS_ALLOWED_ORIGINS` restricted to your actual frontend domain
- [ ] `ALLOW_PUBLIC_REGISTRATION=false` (unless you want open sign-ups)
- [ ] `AUTH_COOKIE_SECURE=true` (automatic when `FLASK_ENV != development`)
- [ ] TLS termination configured (reverse proxy, cloud LB, or Caddy)
- [ ] `RATE_LIMIT_BACKEND=redis` for multi-worker deployments
- [ ] Database backups scheduled and tested
- [ ] Log aggregation configured (JSON logs are production-ready)
- [ ] Health check monitoring active on `/api/health`
- [ ] First Admin created (first-run setup or `seed-admin`) with a strong password; setup then closes by itself
- [ ] `RATE_LIMIT_TRUSTED_PROXIES` matches your proxy hops (the audit log should show real client IPs)
- [ ] `RETENTION_AUDIT_LOG_DAYS` meets your audit policy (default 365), or the audit log is shipped elsewhere
- [ ] `METRICS_TOKEN` set if `/metrics` is reachable from outside the deployment network
- [ ] Default ports changed or firewalled (PostgreSQL 5432, Redis 6379 should not be public)
