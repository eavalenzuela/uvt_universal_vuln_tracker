# Testing Guide

This project includes a backend-heavy pytest suite plus lightweight frontend smoke tests.

## Setup

1. Create and activate a virtual environment.
2. Install Python dependencies:
   ```bash
   pip install --require-hashes -r requirements.lock
   ```
3. Ensure Node.js is available for frontend smoke tests (`node --version`).

## Backend unit/integration coverage

Run the full backend test suite with coverage:

```bash
pytest --cov=backend --cov-report=term-missing
```

What this covers:
- API contract and validation branches across auth, reporting, ingest, catalogs, and dashboards.
- Service-level behavior (batch upsert/rollback semantics, ingest edge handling).
- In-memory SQLite lifecycle per test via shared fixtures (`backend/tests/conftest.py`).

### Against PostgreSQL

Production runs PostgreSQL, and SQLite accepts things Postgres rejects (DISTINCT
over JSON, naive vs aware datetimes). CI runs the same suite against Postgres;
locally:

```bash
docker run -d --rm --name uvt-test-pg -e POSTGRES_USER=uvt -e POSTGRES_PASSWORD=uvt \
  -e POSTGRES_DB=uvt_test -p 127.0.0.1:55432:5432 postgres:16-alpine
UVT_TEST_DATABASE_URL=postgresql+psycopg://uvt:uvt@127.0.0.1:55432/uvt_test pytest -q
```

## Docker smoke test

`./scripts/ci-docker-smoke.sh` builds the shipped images, boots the full compose
stack on port 18080, and checks: API health, frontend, login, the background
worker heartbeat (beat → broker → worker), and an async PDF rendered by the worker
and downloaded through the backend. CI runs it on every push. It tears the stack
down afterwards and leaves an existing `.env` untouched.

## Frontend smoke tests

Run lightweight smoke checks for router guard behavior and API adapter contracts:

```bash
node --test "frontend/tests/**/*.test.js"   # quoted: Node expands the glob
```

Smoke tests focus on:
- Route guard behavior (`requireAuth` / `requireRole`) with minimal state wiring.
- API adapter behavior (query-string composition and auth header forwarding).

## Optional slow/perf tests

The repository does not currently ship dedicated perf benchmarks by default. If you add them, keep them optional and separate from fast CI checks (for example under `tests/perf/` or behind a marker) so core unit/integration and smoke runs stay fast.

## Repository hygiene

CI runs a script to prevent Python bytecode and build artifacts from being committed:

```bash
./scripts/check-no-artifacts.sh
```

This fails if any `.pyc` files or `__pycache__` directories are found in the repo.

## Notes

- Public registration is enabled during tests to bootstrap the initial admin user.
- JWT tokens in tests are generated using the same helper functions used by runtime code.
- Shared fixtures for representative users/products/vulnerabilities are preferred over repetitive inline setup.

## Browser journey and release checks

From the repository root with Python 3.12 and a virtual environment, run the same journey as CI.

```bash
python -m pip install --require-hashes -r requirements.lock -r requirements-browser.lock
python -m playwright install chromium
python -m scripts.browser_journey
```

The script runs the development frontend and Flask on temporary loopback ports with a fresh SQLite database. It creates the first Admin, imports two package occurrences, changes status, starts a campaign, reads the downloaded CSV, cancels and applies a clean rescan, checks campaign progress and import history, and retires and reactivates the imported system. It needs no live services. Linux runners can install browser libraries with `python -m playwright install --with-deps chromium`.

`backend/tests/api/test_openapi.py` compares generated operations with Flask's URL map, checks path parameters, responses and references, and verifies release metadata. Use `backend/VERSION` for the latest released version. OpenAPI reads it directly. When publishing, match Helm's `appVersion` and the changelog heading. Leave unfinished releases under **Unreleased**.
