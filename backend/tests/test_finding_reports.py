"""v4 step 2: findings in the dashboard summary, exports, schedules and search."""

from __future__ import annotations

import csv
import io
import json
from datetime import UTC, datetime, timedelta

import pytest

from backend.database import db
from backend.models import Finding, ReportSchedule, System, Team, UserTeam, Vulnerability


def _now():
    return datetime.now(UTC)


@pytest.fixture()
def world(app, user_factory, admin_user):
    with app.app_context():
        team_a = Team(name="Alpha", slug="alpha", is_default=False)
        team_b = Team(name="Bravo", slug="bravo", is_default=False)
        db.session.add_all([team_a, team_b])
        db.session.flush()
        crit = Vulnerability(
            title="Heap overflow in libfoo", cve_id="CVE-2099-4001", severity="Critical", known_exploited=True
        )
        low = Vulnerability(title="Info leak in libbar", cve_id="CVE-2099-4002", severity="Low")
        db.session.add_all([crit, low])
        db.session.flush()
        web = System(
            name="web-alpha-01",
            system_type="host",
            identifier="web-alpha-01",
            team_id=team_a.id,
            environment="production",
        )
        img = System(name="api-alpha-image", system_type="image", identifier="registry/api:1", team_id=team_a.id)
        other = System(name="db-bravo-01", system_type="host", identifier="db-bravo-01", team_id=team_b.id)
        db.session.add_all([web, img, other])
        db.session.flush()
        db.session.add_all(
            [
                Finding(
                    vulnerability_id=crit.id,
                    system_id=web.id,
                    team_id=team_a.id,
                    status="Open",
                    sla_due_at=_now() - timedelta(days=2),
                    package_name="libfoo",
                    first_seen_at=_now() - timedelta(days=9),
                ),
                Finding(
                    vulnerability_id=low.id,
                    system_id=web.id,
                    team_id=team_a.id,
                    status="In Progress",
                    sla_due_at=_now() - timedelta(days=1),
                    risk_accepted=True,
                    risk_accepted_until=_now() + timedelta(days=20),
                    risk_acceptance_reason="internal only",
                ),
                Finding(
                    vulnerability_id=crit.id,
                    system_id=img.id,
                    team_id=team_a.id,
                    status="Resolved",
                    resolved_at=_now() - timedelta(days=1),
                ),
                Finding(
                    vulnerability_id=crit.id,
                    system_id=other.id,
                    team_id=team_b.id,
                    status="Open",
                    sla_due_at=_now() - timedelta(days=5),
                ),
            ]
        )
        db.session.commit()
        ids = {"team_a": team_a.id, "team_b": team_b.id, "web": web.id}
    analyst = user_factory(role="Analyst")
    with app.app_context():
        UserTeam.query.filter_by(user_id=analyst.id).delete()
        db.session.add(UserTeam(user_id=analyst.id, team_id=ids["team_a"], is_default=True))
        db.session.commit()
    ids.update(analyst=analyst, admin=admin_user)
    return ids


def test_summary_is_scoped_and_uses_effective_severity(client, auth_header, world):
    body = client.get("/api/findings/summary", headers=auth_header(world["analyst"])).get_json()
    assert body["total"] == 3 and body["open_total"] == 2
    assert body["by_status"] == {"Open": 1, "In Progress": 1, "Resolved": 1, "Closed": 0}
    assert body["open_by_severity"]["Critical"] == 1 and body["open_by_severity"]["Low"] == 1
    assert body["sla"] == {"breached": 1, "due_soon": 0, "on_track": 0, "accepted": 1}
    assert body["risk"] == {"awaiting_signoff": 1, "expiring_within_30_days": 1}
    assert body["known_exploited_open"] == 1
    assert body["unassigned_open"] == 2
    assert body["top_systems"] == [{"system_id": world["web"], "name": "web-alpha-01", "open": 2}]
    assert body["open_by_system_type"] == {"host": 2}
    assert body["resolved_last_7_days"] == 1

    # Filters apply.
    filtered = client.get("/api/findings/summary?severity=Critical", headers=auth_header(world["analyst"])).get_json()
    assert filtered["total"] == 2 and filtered["open_total"] == 1

    admin = client.get("/api/findings/summary", headers=auth_header(world["admin"])).get_json()
    assert admin["total"] == 4


def _download(client, headers, artifact):
    resp = client.get(artifact["download_url"], headers=headers)
    assert resp.status_code == 200
    return resp.data


def test_findings_export_csv_and_json_are_scoped(client, auth_header, world):
    h = auth_header(world["analyst"])
    resp = client.get("/api/reports/findings/export?format=csv&status=Open,In%20Progress", headers=h)
    assert resp.status_code == 200, resp.get_json()
    rows = list(csv.DictReader(io.StringIO(_download(client, h, resp.get_json()["artifact"]).decode())))
    assert {r["system"] for r in rows} == {"web-alpha-01"}
    assert {r["cve_id"] for r in rows} == {"CVE-2099-4001", "CVE-2099-4002"}
    overdue = next(r for r in rows if r["cve_id"] == "CVE-2099-4001")
    assert overdue["sla_state"] == "breached" and overdue["environment"] == "production"
    assert next(r for r in rows if r["cve_id"] == "CVE-2099-4002")["sla_state"] == "accepted"

    resp = client.get("/api/reports/findings/export?format=json", headers=h)
    data = json.loads(_download(client, h, resp.get_json()["artifact"]))
    assert len(data) == 3 and "db-bravo-01" not in {r["system"] for r in data}

    assert client.get("/api/reports/findings/export?format=xlsx", headers=h).status_code == 400
    assert client.get("/api/reports/findings/export?sla_state=late", headers=h).status_code == 400


def test_findings_export_pdf_renders(client, auth_header, world):
    h = auth_header(world["analyst"])
    resp = client.get("/api/reports/findings/export?format=pdf", headers=h)
    assert resp.status_code == 200, resp.get_json()
    assert _download(client, h, resp.get_json()["artifact"]).startswith(b"%PDF")


def test_dashboard_numbers_count_the_users_findings(client, auth_header, world):
    h = auth_header(world["analyst"])
    summary = client.get("/api/dashboard/summary", headers=h).get_json()
    assert summary["subject"] == "findings" and summary["total"] == 3
    assert summary["by_status"] == {"Open": 1, "In Progress": 1, "Resolved": 1}

    resp = client.get("/api/reports/dashboard/export?format=csv", headers=h)
    body = _download(client, h, resp.get_json()["artifact"]).decode()
    assert "total,all,3" in body and "severity,Critical,2" in body

    metrics = client.get("/api/reports/remediation-metrics?range=Last 30 days", headers=h).get_json()
    assert metrics["open"]["count"] == 2 and metrics["resolved"]["count"] == 1

    assert client.get("/api/dashboard/summary?status=Bogus", headers=h).status_code == 400


def test_executive_summary_counts_the_users_findings(app, world):
    from backend.models import User
    from backend.services.reporting_service import executive_summary

    with app.app_context():
        data = executive_summary({}, user=db.session.get(User, world["analyst"].id))
        assert data["kpi"]["total_open"] == 2 and data["kpi"]["critical_open"] == 1
        assert data["sla_status"] == {"on_track": 0, "at_risk": 0, "breached": 1}
        assert data["top_components"] == [{"name": "libfoo", "ecosystem": "host", "open_count": 1}]
        assert {f.system.name for f in data["findings"]} == {"web-alpha-01", "api-alpha-image"}


def test_catalog_export_carries_finding_numbers(client, auth_header, world):
    h = auth_header(world["analyst"])
    resp = client.get("/api/reports/vulnerabilities/export?format=csv", headers=h)
    rows = {
        r["cve_id"]: r for r in csv.DictReader(io.StringIO(_download(client, h, resp.get_json()["artifact"]).decode()))
    }
    # Team Bravo's open finding on CVE-2099-4001 is not counted for this analyst.
    assert rows["CVE-2099-4001"]["open_findings"] == "1"
    assert rows["CVE-2099-4001"]["affected_systems"] == "1"
    assert rows["CVE-2099-4001"]["known_exploited"] == "True"
    assert "status" not in rows["CVE-2099-4001"]

    # "On your systems": only CVEs with open findings for this analyst.
    resp = client.get("/api/reports/vulnerabilities/export?format=json&in_environment=true", headers=h)
    data = json.loads(_download(client, h, resp.get_json()["artifact"]))
    assert {r["cve_id"] for r in data} == {"CVE-2099-4001", "CVE-2099-4002"}
    with client.application.app_context():
        db.session.add(Vulnerability(title="Not deployed anywhere", cve_id="CVE-2099-4999", severity="High"))
        db.session.commit()
    resp = client.get("/api/reports/vulnerabilities/export?format=json&in_environment=true", headers=h)
    assert "CVE-2099-4999" not in {r["cve_id"] for r in json.loads(_download(client, h, resp.get_json()["artifact"]))}
    assert client.get("/api/reports/vulnerabilities/export?in_environment=maybe", headers=h).status_code == 400


def test_findings_schedule_is_scoped_to_its_creator(app, client, auth_header, world, monkeypatch):
    with app.app_context():
        schedule = ReportSchedule(
            name="weekly findings",
            report_type="findings",
            recipient="me@example.com",
            recipients_json=["me@example.com"],
            created_by=world["analyst"].id,
            team_id=world["team_a"],
        )
        db.session.add(schedule)
        db.session.commit()
        schedule_id = schedule.id
    captured = {}
    monkeypatch.setattr(
        "backend.api.report_schedules._deliver_report",
        lambda schedule, content: captured.update(content=content) or {"ok": True},
    )
    resp = client.post(f"/api/reports/schedules/{schedule_id}/run", headers=auth_header(world["analyst"]))
    assert resp.status_code == 200, resp.get_json()
    assert "web-alpha-01" in captured["content"] and "db-bravo-01" not in captured["content"]
    assert captured["content"].splitlines()[0].startswith("id,cve_id,title,severity")


def test_findings_template_defaults_to_finding_columns(client, auth_header, world):
    resp = client.post(
        "/api/reports/templates",
        json={"name": "Findings", "report_type": "findings", "recipient": "me@example.com"},
        headers=auth_header(world["analyst"]),
    )
    assert resp.status_code == 201, resp.get_json()
    assert "system" in resp.get_json()["fields"] and "sla_state" in resp.get_json()["fields"]


def test_search_finds_systems_and_findings_within_team(app, client, auth_header, world):
    h = auth_header(world["analyst"])
    body = client.get("/api/search?q=alpha", headers=h).get_json()
    assert {s["name"] for s in body["systems"]} == {"web-alpha-01", "api-alpha-image"}
    body = client.get("/api/search?q=CVE-2099-4001", headers=h).get_json()
    assert {f["system_name"] for f in body["findings"]} == {"web-alpha-01", "api-alpha-image"}
    assert client.get("/api/search?q=bravo", headers=h).get_json()["systems"] == []

    # Comments on a finding make it findable.
    with app.app_context():
        from backend.models import FindingComment

        fid = Finding.query.filter_by(system_id=world["web"], status="Open").first().id
        db.session.add(FindingComment(finding_id=fid, author_id=world["analyst"].id, body="vendor ticket ZX-4411"))
        db.session.commit()
    hits = client.get("/api/search?q=ZX-4411", headers=h).get_json()["findings"]
    assert [f["id"] for f in hits] == [fid]


def test_summary_drilldowns_match_findings(client, auth_header, world):
    headers = auth_header(world["analyst"])

    def get(path, **filters):
        result = client.get(path, query_string=filters, headers=headers)
        assert result.status_code == 200, result.get_json()
        return result.get_json()

    for filters in ({}, {"severity": "Critical"}, {"system_id": world["web"]}):
        unresolved = {**filters, "status": "Open,In Progress"}
        summary = get("/api/findings/summary", **filters)
        overview = get("/api/dashboard/summary", **unresolved)
        assert overview["total"] == summary["open_total"]
        checks = [
            ({}, summary["open_total"]),
            ({"assigned_to": "unassigned"}, summary["unassigned_open"]),
            ({"known_exploited": "true"}, summary["known_exploited_open"]),
            ({"risk_signed_off": "false"}, summary["risk"]["awaiting_signoff"]),
            *[({"sla_state": state}, count) for state, count in summary["sla"].items()],
            *[({"system_id": row["system_id"]}, row["open"]) for row in summary["top_systems"]],
            *[({"system_type": key}, val) for key, val in summary["open_by_system_type"].items()],
            *[({"severity": key}, val) for key, val in overview["by_severity"].items()],
            *[
                ({"sla_state": "breached", "severity": key}, val)
                for key, val in summary["breaches_by_severity"].items()
            ],
            *[
                ({"sla_state": "breached", "assigned_to": row["id"] or "unassigned"}, row["count"])
                for row in summary["breaches_by_owner"]
            ],
        ]
        for extra, expected in checks:
            assert get("/api/findings", **{**unresolved, **extra})["total"] == expected
