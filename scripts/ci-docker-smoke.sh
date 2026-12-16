#!/usr/bin/env bash
# Build the real images, boot the full compose stack, and prove it works end
# to end: API healthy, frontend served, first-run setup and login work, and the background
# pipeline (beat -> broker -> worker) actually executes tasks.
#
# Unit tests run against source, so they could not catch the failures this
# exists for: a worker crash-looping on a dependency mismatch, or a container
# user unable to write its own data directory. Run locally with:
#   ./scripts/ci-docker-smoke.sh
set -euo pipefail

PROJECT=uvt-smoke
COMPOSE=(docker compose -p "$PROJECT" -f docker-compose.yml -f "$(dirname "$0")/ci-smoke.override.yml")
BASE=http://localhost:18080
ADMIN_PASS='Smoke-Test-Passphrase-2026!'
WORKDIR=$(mktemp -d)
CREATED_ENV=0

cleanup() {
  status=$?
  if [ $status -ne 0 ]; then
    echo "::group::container status"; "${COMPOSE[@]}" ps || true; echo "::endgroup::"
    echo "::group::logs"; "${COMPOSE[@]}" logs --tail=80 || true; echo "::endgroup::"
  fi
  "${COMPOSE[@]}" down -v --remove-orphans >/dev/null 2>&1 || true
  [ "$CREATED_ENV" = 1 ] && rm -f .env
  rm -rf "$WORKDIR"
  exit $status
}
trap cleanup EXIT

if [ ! -f .env ]; then
  CREATED_ENV=1
  secret() { python3 -c 'import secrets; print(secrets.token_urlsafe(48))'; }
  cat > .env <<ENV
FLASK_ENV=production
SECRET_KEY=$(secret)
JWT_SECRET=$(secret)
POSTGRES_PASSWORD=$(secret)
AUTH_COOKIE_SECURE=false
CORS_ALLOWED_ORIGINS=$BASE
ENV
fi

"${COMPOSE[@]}" up --build -d

wait_for() {  # wait_for <description> <timeout-seconds> <command...>
  local what=$1 timeout=$2; shift 2
  local deadline=$((SECONDS + timeout))
  until "$@" >/dev/null 2>&1; do
    if [ $SECONDS -ge $deadline ]; then echo "timed out waiting for $what" >&2; return 1; fi
    sleep 3
  done
  echo "ok: $what"
}

wait_for "API health" 180 curl -fsS "$BASE/api/health"
wait_for "frontend" 60 curl -fsS "$BASE/"

# First-run setup (v4.18.0): a fresh stack asks for its first Admin, with the
# code `flask setup-code` prints, and closes once one exists.
setup_needed() { curl -fsS "$BASE/api/auth/setup" | python3 -c 'import sys,json; sys.exit(0 if json.load(sys.stdin)["needed"] else 1)'; }
setup_needed || { echo "a fresh stack should need first-run setup" >&2; exit 1; }
SETUP_CODE=$("${COMPOSE[@]}" exec -T backend flask setup-code 2>/dev/null | sed -n 's/^Setup code: //p')
[ -n "$SETUP_CODE" ] || { echo "flask setup-code printed no code" >&2; exit 1; }
curl -fsS -H 'Content-Type: application/json' \
  -d "{\"username\":\"admin\",\"email\":\"admin@example.com\",\"password\":\"$ADMIN_PASS\",\"setup_code\":\"$SETUP_CODE\"}" \
  "$BASE/api/auth/setup" >/dev/null
if setup_needed; then echo "setup should close once an Admin exists" >&2; exit 1; fi
echo "ok: first-run setup"

# seed-admin still works on top (idempotent: updates the same account).
"${COMPOSE[@]}" exec -T backend flask seed-admin --username admin --email admin@example.com --password "$ADMIN_PASS"
curl -fsS -c "$WORKDIR/cj" -H 'Content-Type: application/json' \
  -d "{\"username\":\"admin\",\"password\":\"$ADMIN_PASS\"}" "$BASE/api/auth/login" >/dev/null
curl -fsS -b "$WORKDIR/cj" "$BASE/api/vulnerabilities" >/dev/null
echo "ok: login + authenticated API call"

worker_ok() { curl -fsS "$BASE/api/health" | python3 -c 'import sys,json; sys.exit(0 if json.load(sys.stdin)["checks"]["worker"].get("state") == "ok" else 1)'; }
# Beat's first interval tick is ~60s after start.
wait_for "background worker heartbeat" 180 worker_ok

# The worker renders async PDFs into the shared volume; the backend serves them.
ARTIFACT=$(curl -fsS -b "$WORKDIR/cj" "$BASE/api/reports/vulnerabilities/export?format=pdf" \
  | python3 -c 'import sys,json; print(json.load(sys.stdin)["artifact"]["id"])')
pdf_ready() { curl -fsS -b "$WORKDIR/cj" "$BASE/api/reports/artifacts/$ARTIFACT" | python3 -c 'import sys,json; a=json.load(sys.stdin)["artifact"]; sys.exit(0 if a["status"]=="ready" else 1)'; }
wait_for "async PDF render" 120 pdf_ready
URL=$(curl -fsS -b "$WORKDIR/cj" "$BASE/api/reports/artifacts/$ARTIFACT" | python3 -c 'import sys,json; print(json.load(sys.stdin)["artifact"]["download_url"])')
curl -fsS -b "$WORKDIR/cj" "$BASE$URL" -o "$WORKDIR/report.pdf"
head -c 5 "$WORKDIR/report.pdf" | grep -q '%PDF-'
echo "ok: async PDF rendered by worker and downloaded via backend"
echo "smoke test passed"
