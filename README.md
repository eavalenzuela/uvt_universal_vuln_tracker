# Universal Vulnerability Tracker (UVT)

[Release version](backend/VERSION) · [Changelog](docs/CHANGELOG.md)

A full-stack vulnerability management platform with a Python/Flask API backend and vanilla JavaScript frontend. Track products, software components, vulnerabilities, SLA compliance, and risk trends across your organization.

**Key capabilities:**
- Product catalog with SBOM ingestion (CycloneDX/SPDX) and dependency graphing
- A vulnerability catalog (CVE, CVSS, EPSS, KEV) and findings: each vulnerability on each system, with status, assignee, SLA, risk acceptance and AWS (ECR, Inspector, Security Hub, GuardDuty) imports
- Team isolation (Admins or SSO group mapping assign teams; CVEs are shared catalog data) layered on top of Admin / Analyst / Viewer roles, JWT + cookie auth, optional OIDC SSO and email verification on sign-up
- Multi-widget dashboard with risk trends, SLA deadlines, and per-user work queues
- Plugin framework for external feeds (NVD, ExploitDB, CISA KEV) and integrations (Slack, Jira)
- Inbound webhooks + bulk scanner imports (Nessus / Qualys / Trivy)
- Known-exploited (KEV) flagging, watched-vulnerability notifications, and remediation (MTTR) metrics
- Background job queue (Celery + Redis) with metrics, caching, and async PDF rendering
- Branded PDF reports (WeasyPrint + Matplotlib) with executive-summary layout, severity donut, and SLA bar
- Full-text search, notification rules, report scheduling, API versioning (`/api/v1/*`)
- User preferences, keyboard shortcuts, and light/dark theme

## Quick Start

### Prerequisites
- Python 3.11+
- Optional: PostgreSQL (default is local SQLite), Redis (for Celery, caching, rate limiting)

### Backend
```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

export FLASK_APP=backend.uvt_app
export FLASK_ENV=development   # production (the default) refuses the dev secrets
flask db upgrade
flask setup-code           # then create the first admin in the browser
                           # (or: flask seed-admin --username admin --email admin@example.com --password '...')
flask seed-demo --yes      # optional demo data; flask seed-demo --remove takes it away
flask run --debug          # http://127.0.0.1:5000
```

### Frontend
```bash
python -m scripts.serve_frontend   # from the repo root in a second terminal
```

Open [the development UI](http://127.0.0.1:5173) and enter the setup code. The development server points the browser to the Flask API on port 5000. Docker uses its same-origin proxy.

### Docker
```bash
cp .env.example .env
# Set SECRET_KEY, JWT_SECRET and POSTGRES_PASSWORD in .env:
#   python -c 'import secrets; print(secrets.token_urlsafe(48))'
# Plain-HTTP local use only: also set AUTH_COOKIE_SECURE=false
docker compose up --build    # http://localhost:5173
# Open the frontend: it asks for the setup code and creates the first admin.
docker compose exec backend flask setup-code
```

Services: backend (Gunicorn), frontend (Nginx), PostgreSQL, Redis, Celery worker + beat.

## Documentation

| Document | Description |
|----------|-------------|
| [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) | Production deployment — env vars, Docker, K8s, backups, runbook |
| [docs/BACKEND.md](docs/BACKEND.md) | Backend architecture — modules, models, services, auth, CLI |
| [docs/FRONTEND.md](docs/FRONTEND.md) | Frontend architecture — pages, routes, state, API adapters |
| [docs/TESTING_README.md](docs/TESTING_README.md) | Testing guide — pytest, smoke tests, repo hygiene |
| [docs/CHANGELOG.md](docs/CHANGELOG.md) | Version history |
| [docs/backend-architecture.md](docs/backend-architecture.md) | Model bounded context rules |
| [docs/AWS.md](docs/AWS.md) | AWS Security Hub / Inspector connector setup |
| [SECURITY.md](SECURITY.md) | Reporting a security vulnerability in UVT |
| [docs/plans/](docs/plans/) | Design plans; finished ones (roadmaps, the security audit, the v4 plan) in `done/` |
