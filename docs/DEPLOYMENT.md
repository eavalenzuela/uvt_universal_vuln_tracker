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

# 4. Seed the first admin user
docker compose exec backend flask seed-admin \
  --username admin --email admin@example.com --password '<strong-password>'

# 5. Verify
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
| `REQUIRE_EMAIL_VERIFICATION` | `false` | When `true`, publicly-registered users must click an emailed verification link before they can log in. Requires a working email provider (see Email section). The bootstrap Admin (first user) is exempt. |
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

### Logging

| Variable | Default | Description |
|----------|---------|-------------|
| `LOG_LEVEL` | `INFO` | `DEBUG`, `INFO`, `WARNING`, `ERROR`, `CRITICAL` |
| `LOG_FORMAT` | `json` | `json` (structured, for aggregation) or `text` (human-readable) |

### Other

| Variable | Default | Description |
|----------|---------|-------------|
| `FLASK_ENV` | `production` | Set to `development` for dev mode. Controls secret validation and cookie defaults. |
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

# Create tables and seed admin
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

A minimal Kubernetes deployment uses four resources: a Deployment for the backend, a Deployment for the frontend, and external PostgreSQL + Redis (managed services recommended).

<details>
<summary>Example Kubernetes manifests</summary>

**Secret:**

```yaml
apiVersion: v1
kind: Secret
metadata:
  name: uvt-secrets
type: Opaque
stringData:
  SECRET_KEY: "<generate-me>"
  JWT_SECRET: "<generate-me>"
  DATABASE_URL: "postgresql+psycopg://user:pass@postgres-host:5432/uvt"
  REDIS_URL: "redis://redis-host:6379/0"
```

**Backend Deployment + Service:**

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: uvt-backend
spec:
  replicas: 2
  selector:
    matchLabels:
      app: uvt-backend
  template:
    metadata:
      labels:
        app: uvt-backend
    spec:
      containers:
        - name: backend
          image: your-registry/uvt-backend:latest
          ports:
            - containerPort: 5000
          envFrom:
            - secretRef:
                name: uvt-secrets
          env:
            - name: FLASK_ENV
              value: production
            - name: RATE_LIMIT_BACKEND
              value: redis
            - name: CORS_ALLOWED_ORIGINS
              value: "https://your-domain.com"
            - name: FRONTEND_URL
              value: "https://your-domain.com"
          livenessProbe:
            httpGet:
              path: /api/health
              port: 5000
            initialDelaySeconds: 10
            periodSeconds: 30
          readinessProbe:
            httpGet:
              path: /api/health
              port: 5000
            initialDelaySeconds: 5
            periodSeconds: 10
          resources:
            requests:
              cpu: 250m
              memory: 256Mi
            limits:
              cpu: "1"
              memory: 512Mi
---
apiVersion: v1
kind: Service
metadata:
  name: uvt-backend
spec:
  selector:
    app: uvt-backend
  ports:
    - port: 5000
      targetPort: 5000
```

**Frontend Deployment + Service:**

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: uvt-frontend
spec:
  replicas: 2
  selector:
    matchLabels:
      app: uvt-frontend
  template:
    metadata:
      labels:
        app: uvt-frontend
    spec:
      containers:
        - name: frontend
          image: your-registry/uvt-frontend:latest
          ports:
            - containerPort: 5173
          livenessProbe:
            httpGet:
              path: /
              port: 5173
            periodSeconds: 30
          resources:
            requests:
              cpu: 50m
              memory: 32Mi
            limits:
              cpu: 200m
              memory: 64Mi
---
apiVersion: v1
kind: Service
metadata:
  name: uvt-frontend
spec:
  selector:
    app: uvt-frontend
  ports:
    - port: 5173
      targetPort: 5173
```

**Ingress:**

```yaml
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: uvt-ingress
  annotations:
    cert-manager.io/cluster-issuer: letsencrypt-prod
spec:
  tls:
    - hosts:
        - your-domain.com
      secretName: uvt-tls
  rules:
    - host: your-domain.com
      http:
        paths:
          - path: /api
            pathType: Prefix
            backend:
              service:
                name: uvt-backend
                port:
                  number: 5000
          - path: /
            pathType: Prefix
            backend:
              service:
                name: uvt-frontend
                port:
                  number: 5173
```

</details>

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

For a fresh deployment:

```bash
# Docker Compose
docker compose exec backend flask seed-admin \
  --username admin --email admin@example.com --password '<strong-password>'

# Standalone
flask seed-admin --username admin --email admin@example.com --password '<strong-password>'
```

The `seed-admin` command is idempotent — safe to run multiple times.

### Backup

**PostgreSQL (recommended):**

```bash
# From the Docker host
docker compose exec postgres pg_dump -U uvt_user -Fc uvt > uvt-$(date +%Y%m%d-%H%M%S).dump

# Standalone
pg_dump -Fc -d "$DATABASE_URL" -f uvt-$(date +%Y%m%d-%H%M%S).dump
```

**Automated backup with cron:**

```bash
# /etc/cron.d/uvt-backup — daily at 02:00
0 2 * * * root docker compose -f /path/to/docker-compose.yml exec -T postgres \
  pg_dump -U uvt_user -Fc uvt > /backups/uvt-$(date +\%Y\%m\%d).dump
```

**SQLite (development only):**

```bash
cp instance/uvt.db instance/uvt.db.$(date +%Y%m%d-%H%M%S).bak
```

### Restore

```bash
# PostgreSQL
pg_restore --clean --if-exists -d "$DATABASE_URL" uvt-20260327.dump

# Docker Compose
docker compose exec -T postgres pg_restore --clean --if-exists \
  -U uvt_user -d uvt < uvt-20260327.dump
```

### Schema Upgrades

```bash
# See what would be applied — changes nothing
./scripts/update-db.sh --dry-run

# Back up, then migrate
./scripts/update-db.sh
./scripts/update-db.sh --database-url "postgresql+psycopg://user:pass@host:5432/uvt"
```

The script backs up (pg_dump for PostgreSQL, file copy for SQLite), runs
`flask db upgrade`, and **stops on failure**, telling you where the backup is.
It does not restore automatically: restoring a backup over a live database
discards everything written since the dump, which is a decision for an
operator looking at the actual error.

Alembic runs each revision in a transaction, so a failed revision rolls itself
back and the database stays on its previous version.

Under Docker the container entrypoint runs `flask db upgrade` once before
Gunicorn forks, so the workers never race to migrate. Only the `backend`
service migrates: `celery-worker` and `celery-beat` share its image but set
`RUN_MIGRATIONS=false` and start once the backend is healthy (which requires
the schema to be at head); before v4.1.1 all three migrated at once and could
collide on a new revision. Set `RUN_MIGRATIONS=false` on the backend too to
manage migrations out of band. In other orchestrators (Kubernetes, Nomad),
run migrations from exactly one place, such as a job or init container.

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
- [ ] Admin user seeded with a strong password
- [ ] Default ports changed or firewalled (PostgreSQL 5432, Redis 6379 should not be public)
