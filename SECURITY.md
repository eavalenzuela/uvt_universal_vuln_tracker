# Security policy

UVT tracks other people's vulnerabilities, so its own matter. Thank you for
taking the time to report one.

## Reporting a vulnerability

Please report privately, not in a public issue, pull request or discussion:

- Open a private advisory: **Security** tab → **Report a vulnerability**
  ([direct link](https://github.com/eavalenzuela/uvt_universal_vuln_tracker/security/advisories/new)).

Helpful to include:

- the version (`docs/CHANGELOG.md`, or the Helm chart's `appVersion`) or commit,
- how UVT was deployed (Docker Compose, Helm, standalone) and anything
  non-default in its configuration,
- steps to reproduce, and what an attacker gains,
- a proof of concept, if you have one. Please test against your own instance
  only, never someone else's.

The discussion stays in the private advisory until a fix is released. Fixes
ship as a new release on `main` with a `docs/CHANGELOG.md` entry, and you are
credited in the advisory unless you would rather not be.

## Supported versions

Only the latest release on `main` gets security fixes. Please check that the
issue still exists there before reporting.

## Scope

In scope: the backend API, the frontend, the plugins and connectors that ship
in this repository, the Dockerfile, `docker-compose.yml` and the Helm chart.

Not a vulnerability on its own:

- anything that needs `FLASK_ENV=development` or `testing` (dev secrets, relaxed
  cookies), or a setting the docs tell you to change before production (see
  the security checklist in [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md#security-checklist)),
- `/metrics` being reachable without a token when `METRICS_TOKEN` is unset (it
  is documented as internal-only),
- what an Admin can do: Admins are trusted with the whole install,
- vulnerabilities in dependencies with no path to exploit them through UVT
  (CI's dependency audit and container scan already track those).
