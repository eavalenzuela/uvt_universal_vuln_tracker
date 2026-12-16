"""Reports are no longer Admin-only in the UI; the API must hold the line on
ownership, and failure reasons must be readable."""

from datetime import UTC

from backend.database import db
from backend.models import ReportSchedule


def _create(client, headers, **overrides):
    body = {
        "name": "Weekly urgent",
        "report_type": "findings",
        "frequency": "weekly",
        "delivery_channel": "email",
        "recipients": ["secops@example.com"],
        "filters": {"status": "Open,In Progress", "sla_state": "breached,due_soon"},
        **overrides,
    }
    res = client.post("/api/reports/schedules", json=body, headers=headers)
    assert res.status_code == 201, res.get_json()
    return res.get_json()


def test_analyst_manages_own_schedules_only(app, client, user_factory, auth_header, admin_user):
    alice = user_factory(role="Analyst")
    bob = user_factory(role="Analyst")
    viewer = user_factory(role="Viewer")
    mine = _create(client, auth_header(alice))
    theirs = _create(client, auth_header(bob), name="Bob's")

    listed = client.get("/api/reports/schedules", headers=auth_header(alice)).get_json()["items"]
    assert [s["id"] for s in listed] == [mine["id"]]
    assert listed[0]["filters"]["sla_state"] == "breached,due_soon"

    assert client.patch(
        f"/api/reports/schedules/{theirs['id']}", json={"name": "x"}, headers=auth_header(alice)
    ).status_code in (403, 404)
    assert client.delete(f"/api/reports/schedules/{theirs['id']}", headers=auth_header(alice)).status_code in (403, 404)
    assert (
        client.patch(
            f"/api/reports/schedules/{mine['id']}", json={"frequency": "daily"}, headers=auth_header(alice)
        ).status_code
        == 200
    )

    # Viewers can download but not schedule.
    assert (
        client.post(
            "/api/reports/schedules", json={"name": "v", "recipients": ["v@example.com"]}, headers=auth_header(viewer)
        ).status_code
        == 403
    )
    assert client.get("/api/reports/vulnerabilities/export?format=csv", headers=auth_header(viewer)).status_code in (
        200,
        202,
    )

    # Admin sees both.
    ids = {s["id"] for s in client.get("/api/reports/schedules", headers=auth_header(admin_user)).get_json()["items"]}
    assert {mine["id"], theirs["id"]} <= ids


def test_catalog_schedule_refuses_finding_filters(client, user_factory, auth_header):
    h = auth_header(user_factory(role="Analyst"))
    body = {
        "name": "x",
        "report_type": "vulnerabilities",
        "frequency": "weekly",
        "delivery_channel": "email",
        "recipients": ["secops@example.com"],
        "filters": {"status": "Open", "severity": "High"},
    }
    refused = client.post("/api/reports/schedules", json=body, headers=h)
    assert refused.status_code == 400
    assert refused.get_json()["field"] == "filters"
    ok = _create(client, h, report_type="vulnerabilities", filters={"severity": "High", "in_environment": "true"})
    # Switching a findings schedule to the catalog with finding filters is refused too.
    findings = _create(client, h, name="f")
    switched = client.patch(
        f"/api/reports/schedules/{findings['id']}", json={"report_type": "vulnerabilities"}, headers=h
    )
    assert switched.status_code == 400
    assert ok["report_type"] == "vulnerabilities"


def test_failure_reason_is_the_message_not_json(app, client, user_factory, auth_header, monkeypatch):
    alice = user_factory(role="Analyst")
    schedule = _create(client, auth_header(alice))
    monkeypatch.setattr(
        "backend.api.report_schedules._deliver_report",
        lambda schedule, content: {
            "ok": False,
            "error": {"code": "smtp_unconfigured", "message": "SMTP is not configured", "metadata": {}},
        },
    )
    res = client.post(f"/api/reports/schedules/{schedule['id']}/run", headers=auth_header(alice))
    body = res.get_json()
    assert body["status"] == "failed"
    assert body["schedule"]["last_failure_reason"] == "SMTP is not configured"
    with app.app_context():
        assert db.session.get(ReportSchedule, schedule["id"]).last_run_status == "retrying"


def test_sla_policy_change_can_recompute_open_findings(
    app, client, admin_user, user_factory, auth_header, sample_findings
):
    from datetime import timedelta

    from backend.models import Finding

    def utc(d):
        return d if d.tzinfo else d.replace(tzinfo=UTC)

    with app.app_context():
        before = {f.id: (f.sla_due_at, f.updated_at) for f in Finding.query.all()}
    h = auth_header(admin_user)
    policy = {
        "global": {"Critical": 3, "High": 10, "Medium": 30, "Low": 60, "None": 90},
        "overrides": [],
        "due_soon_days": 5,
    }

    res = client.put("/api/sla_policy", json=policy, headers=h)
    assert res.status_code == 200 and "recomputed_count" not in res.get_json()

    res = client.put("/api/sla_policy", json={**policy, "recompute_open": True}, headers=h)
    body = res.get_json()
    assert body["recomputed_count"] == 2  # Open + In Progress; the Resolved one is left alone
    assert "recompute_open" not in body
    with app.app_context():
        crit = db.session.get(Finding, sample_findings[0])
        start = crit.first_seen_at or crit.created_at
        assert utc(crit.sla_due_at) - utc(start) == timedelta(days=3)
        assert utc(crit.updated_at) == utc(before[crit.id][1])  # not an edit
        resolved = db.session.get(Finding, sample_findings[2])
        assert resolved.sla_due_at == before[resolved.id][0]
    analyst = user_factory(role="Analyst")
    assert client.put("/api/sla_policy", json=policy, headers=auth_header(analyst)).status_code == 403
