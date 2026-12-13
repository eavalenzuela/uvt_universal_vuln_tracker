"""Regression tests for cross-team leaks found in the v2.25 readiness review.

Each endpoint here used an unscoped ``Vulnerability.query`` (or skipped the
product-version visibility check), so a user in team A could read or modify
team B's data. See uvt_fixup.md, Phase A5.
"""
from __future__ import annotations

import pytest

from backend.database import db
from backend.models import (
    Product,
    ProductVersion,
    Finding,
    ReportSchedule,
    System,
    SystemDeployment,
    Team,
    UserTeam,
    Vulnerability,
    VulnerabilityVersion,
)


@pytest.fixture()
def world(app, user_factory, admin_user):
    """Two teams, one Analyst in A, a product + vuln in each team."""
    with app.app_context():
        team_a = Team(name="Alpha", slug="alpha", is_default=False)
        team_b = Team(name="Bravo", slug="bravo", is_default=False)
        db.session.add_all([team_a, team_b])
        db.session.flush()

        ids = {"team_a": team_a.id, "team_b": team_b.id}
        for key, team in (("a", team_a), ("b", team_b)):
            product = Product(name=f"Product-{key.upper()}", team_id=team.id, created_by=admin_user.id)
            db.session.add(product)
            db.session.flush()
            version = ProductVersion(product_id=product.id, version="1.0")
            db.session.add(version)
            db.session.flush()
            vuln = Vulnerability(
                title=f"Remote code execution in parser {key}",
                cve_id=f"CVE-2099-000{1 if key == 'a' else 2}",
                severity="Critical",
                status="Open",
                team_id=team.id,
            )
            db.session.add(vuln)
            db.session.flush()
            db.session.add(VulnerabilityVersion(vulnerability_id=vuln.id, product_version_id=version.id))
            system = System(name=f"host-{key}", system_type="host", identifier=f"host-{key}", team_id=team.id)
            db.session.add(system)
            db.session.flush()
            db.session.add(SystemDeployment(system_id=system.id, product_version_id=version.id))
            db.session.add(Finding(vulnerability_id=vuln.id, system_id=system.id, team_id=team.id, status="Open"))
            ids[f"product_{key}"] = product.id
            ids[f"version_{key}"] = version.id
            ids[f"vuln_{key}"] = vuln.id
        db.session.commit()

    analyst = user_factory(role="Analyst")
    with app.app_context():
        UserTeam.query.filter_by(user_id=analyst.id).delete()
        db.session.add(UserTeam(user_id=analyst.id, team_id=ids["team_a"], is_default=True))
        db.session.commit()
    ids["analyst"] = analyst
    return ids


def test_bulk_update_cannot_touch_other_teams_vulns(app, client, auth_header, world):
    resp = client.patch(
        "/api/vulnerabilities/bulk",
        json={"vulnerability_ids": [world["vuln_a"], world["vuln_b"]], "status": "Closed"},
        headers=auth_header(world["analyst"]),
    )
    assert resp.status_code in (200, 207), resp.get_json()
    with app.app_context():
        assert db.session.get(Vulnerability, world["vuln_a"]).status == "Closed"
        assert db.session.get(Vulnerability, world["vuln_b"]).status == "Open"


def test_bulk_update_caps_request_size(client, auth_header, world):
    resp = client.patch(
        "/api/vulnerabilities/bulk",
        json={"vulnerability_ids": list(range(1, 502)), "status": "Closed"},
        headers=auth_header(world["analyst"]),
    )
    assert resp.status_code == 400


def test_dashboard_summary_is_team_scoped(client, auth_header, world):
    resp = client.get("/api/dashboard/summary", headers=auth_header(world["analyst"]))
    assert resp.status_code == 200
    assert resp.get_json()["total"] == 1


def test_risk_trends_hide_other_teams_products(client, auth_header, world):
    resp = client.get("/api/reports/risk-trends", headers=auth_header(world["analyst"]))
    assert resp.status_code == 200
    body = resp.get_data(as_text=True)
    assert "Product-A" in body
    assert "Product-B" not in body


def test_merge_candidates_exclude_other_teams(client, auth_header, world):
    resp = client.get(
        f"/api/vulnerabilities/{world['vuln_a']}/merge_candidates",
        headers=auth_header(world["analyst"]),
    )
    assert resp.status_code == 200
    candidate_ids = {row["candidate"]["id"] for row in resp.get_json()["items"]}
    assert world["vuln_b"] not in candidate_ids


def test_merge_candidates_visible_within_team_for_admin(client, auth_header, admin_user, world):
    """Sanity check: the near-identical title in team B *is* a candidate for an Admin."""
    resp = client.get(
        f"/api/vulnerabilities/{world['vuln_a']}/merge_candidates",
        headers=auth_header(admin_user),
    )
    candidate_ids = {row["candidate"]["id"] for row in resp.get_json()["items"]}
    assert world["vuln_b"] in candidate_ids


def test_component_compare_requires_visibility_of_both_versions(client, auth_header, world):
    resp = client.get(
        "/api/product_versions/compare/components",
        query_string={
            "from_product_version_id": world["version_a"],
            "to_product_version_id": world["version_b"],
        },
        headers=auth_header(world["analyst"]),
    )
    assert resp.status_code == 404


def test_report_schedule_run_is_scoped_to_creator(app, client, auth_header, world, monkeypatch):
    with app.app_context():
        schedule = ReportSchedule(
            name="weekly",
            report_type="vulnerabilities",
            recipient="me@example.com",
            recipients_json=["me@example.com"],
            created_by=world["analyst"].id,
            team_id=world["team_a"],
        )
        db.session.add(schedule)
        db.session.commit()
        schedule_id = schedule.id

    captured = {}

    def fake_deliver(schedule, content):
        captured["content"] = content
        return {"ok": True}

    monkeypatch.setattr("backend.api.report_schedules._deliver_report", fake_deliver)
    resp = client.post(f"/api/reports/schedules/{schedule_id}/run", headers=auth_header(world["analyst"]))
    assert resp.status_code == 200, resp.get_json()
    assert "CVE-2099-0001" in captured["content"]
    assert "CVE-2099-0002" not in captured["content"]


def test_analyst_cannot_override_plugin_config_on_run(client, auth_header, world):
    resp = client.post(
        "/api/plugins/vuln-feed-nvd/run",
        json={"config": {"feed_url": "file:///etc/passwd"}},
        headers=auth_header(world["analyst"]),
    )
    assert resp.status_code in (403, 404)


def test_feed_plugin_url_rejects_file_and_loopback(app):
    from backend.plugins.vuln_feed_plugins import _load_json_from_url
    from backend.services.url_guard import UnsafeOutboundUrlError

    with app.app_context():
        for url in ("file:///etc/passwd", "http://127.0.0.1:5000/metrics", "http://169.254.169.254/latest/"):
            with pytest.raises(UnsafeOutboundUrlError):
                _load_json_from_url(url, auth_token=None, timeout_seconds=1)


# ---------------------------------------------------------------------------
# Ingest matching: CVE findings never fall back to title; title-only matches
# stay within the importing team.
# ---------------------------------------------------------------------------

def test_ingest_new_cve_does_not_hijack_same_titled_record(app, world):
    from backend.services.vuln_ingest import NormalizedVuln, upsert_vulnerability

    with app.app_context():
        existing = db.session.get(Vulnerability, world["vuln_a"])
        created = upsert_vulnerability(
            NormalizedVuln(cve_id="CVE-2099-9999", title=existing.title),
            team_id=world["team_a"],
        )
        db.session.commit()
        assert created.id != world["vuln_a"]
        assert db.session.get(Vulnerability, world["vuln_a"]).cve_id == "CVE-2099-0001"


def test_ingest_title_match_is_team_local(app, world):
    from backend.services.vuln_ingest import NormalizedVuln, upsert_vulnerability

    with app.app_context():
        b_record = Vulnerability(title="SSL certificate expired", severity="Low", status="Open", team_id=world["team_b"])
        db.session.add(b_record)
        db.session.commit()

        from_a = upsert_vulnerability(
            NormalizedVuln(cve_id=None, title="SSL certificate expired", severity="High"),
            team_id=world["team_a"],
        )
        db.session.commit()
        assert from_a.id != b_record.id
        assert db.session.get(Vulnerability, b_record.id).severity == "Low"

        again_from_a = upsert_vulnerability(
            NormalizedVuln(cve_id=None, title="SSL certificate expired", severity="Medium"),
            team_id=world["team_a"],
        )
        db.session.commit()
        assert again_from_a.id == from_a.id


# ---------------------------------------------------------------------------
# List sorting: severity/status by rank, NULLs last, stable paging.
# ---------------------------------------------------------------------------

def test_severity_sort_is_by_rank_not_alphabet(app, client, auth_header, admin_user):
    with app.app_context():
        for i, sev in enumerate(["Low", "Critical", "Medium", "High"]):
            db.session.add(Vulnerability(title=f"sev-{i}", severity=sev, status="Open"))
        db.session.commit()
    resp = client.get(
        "/api/vulnerabilities",
        query_string={"sort": "severity", "order": "desc", "search": "sev-"},
        headers=auth_header(admin_user),
    )
    assert resp.status_code == 200
    assert [v["severity"] for v in resp.get_json()["items"]] == ["Critical", "High", "Medium", "Low"]


def test_paging_is_stable_when_sort_keys_tie(app, client, auth_header, admin_user):
    with app.app_context():
        for i in range(30):
            db.session.add(Vulnerability(title=f"tie-{i:02d}", severity="High", status="Open"))
        db.session.commit()
    seen = []
    for page in (1, 2, 3):
        resp = client.get(
            "/api/vulnerabilities",
            query_string={"sort": "severity", "search": "tie-", "page": page, "page_size": 10},
            headers=auth_header(admin_user),
        )
        seen.extend(v["id"] for v in resp.get_json()["items"])
    assert len(seen) == 30 and len(set(seen)) == 30


def test_cache_scope_key_separates_callers(app, world, admin_user):
    from flask import request

    from backend.cache import request_scope_key

    keys = set()
    for user in (world["analyst"], admin_user, None):
        with app.test_request_context("/api/products"):
            request.user = user
            keys.add(request_scope_key())
    assert len(keys) == 3
    with app.test_request_context("/api/products", headers={"X-UVT-Team-Id": "7"}):
        request.user = world["analyst"]
        assert request_scope_key().endswith("team:7")


# ---------------------------------------------------------------------------
# Report schedules run on their own (beat) — previously only via "Run now".
# ---------------------------------------------------------------------------

def test_due_report_schedules_are_delivered_once_per_period(app, world, monkeypatch):
    from datetime import datetime, timedelta, timezone

    from backend.api.report_schedules import run_due_report_schedules

    with app.app_context():
        schedule = ReportSchedule(
            name="daily", report_type="vulnerabilities", frequency="daily",
            recipient="me@example.com", recipients_json=["me@example.com"],
            created_by=world["analyst"].id, team_id=world["team_a"],
        )
        db.session.add(schedule)
        db.session.commit()

        deliveries = []
        monkeypatch.setattr(
            "backend.api.report_schedules._deliver_report",
            lambda schedule, content: deliveries.append(content) or {"ok": True},
        )
        now = datetime.now(timezone.utc)
        assert run_due_report_schedules(now)["sent"] == 1
        assert run_due_report_schedules(now + timedelta(hours=1))["sent"] == 0
        assert run_due_report_schedules(now + timedelta(days=1, minutes=1))["sent"] == 1
        assert len(deliveries) == 2
        assert "CVE-2099-0002" not in deliveries[0]


CYCLONEDX_MIN = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.5",
    "components": [{"type": "library", "name": "left-pad", "version": "1.3.0", "purl": "pkg:npm/left-pad@1.3.0"}],
}


def test_sbom_import_cannot_target_other_teams_version(app, client, auth_header, world):
    from backend.models import AuditLog, SoftwareComponent
    h = auth_header(world["analyst"])
    other = client.post(f"/api/product_versions/{world['version_b']}/sbom",
                        json={"format": "cyclonedx", "sbom": CYCLONEDX_MIN}, headers=h)
    assert other.status_code == 404
    own = client.post(f"/api/product_versions/{world['version_a']}/sbom",
                      json={"format": "cyclonedx", "sbom": CYCLONEDX_MIN}, headers=h)
    assert own.status_code == 200, own.get_json()
    with app.app_context():
        assert SoftwareComponent.query.filter_by(product_version_id=world["version_b"]).count() == 0
        assert SoftwareComponent.query.filter_by(product_version_id=world["version_a"]).count() == 1
        row = AuditLog.query.filter_by(action="sbom.import").one()
        assert row.record_id == world["version_a"]
