"""v4 step 2: notifications, risk expiry and SLA recompute work on findings."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from backend.database import db
from backend.models import (
    AuditLog,
    Finding,
    FindingNotificationCheckpoint,
    Notification,
    NotificationDeliveryLog,
    NotificationRule,
    System,
    Team,
    UserTeam,
    Vulnerability,
)


def _now():
    return datetime.now(timezone.utc)


@pytest.fixture()
def world(app, user_factory, admin_user):
    with app.app_context():
        team_a = Team(name="Alpha", slug="alpha", is_default=False)
        team_b = Team(name="Bravo", slug="bravo", is_default=False)
        db.session.add_all([team_a, team_b])
        db.session.flush()
        vuln = Vulnerability(title="RCE in libfoo", cve_id="CVE-2099-3001", severity="High")
        db.session.add(vuln)
        db.session.flush()
        sys_a = System(name="app-a-01", system_type="host", identifier="app-a-01", team_id=team_a.id)
        sys_b = System(name="app-b-01", system_type="host", identifier="app-b-01", team_id=team_b.id)
        db.session.add_all([sys_a, sys_b])
        db.session.flush()
        rule_global = NotificationRule(
            name="global",
            delivery_adapter="slack",
            severity_threshold="High",
            created_by=admin_user.id,
            frequency_days=3,
        )
        rule_a = NotificationRule(
            name="alpha only",
            delivery_adapter="slack",
            severity_threshold="Low",
            created_by=admin_user.id,
            team_id=team_a.id,
            frequency_days=3,
        )
        db.session.add_all([rule_global, rule_a])
        db.session.commit()
        ids = {
            "team_a": team_a.id,
            "team_b": team_b.id,
            "vuln": vuln.id,
            "sys_a": sys_a.id,
            "sys_b": sys_b.id,
            "rule_global": rule_global.id,
            "rule_a": rule_a.id,
        }
    analyst = user_factory(role="Analyst")
    teammate = user_factory(role="Analyst")
    with app.app_context():
        for user in (analyst, teammate):
            UserTeam.query.filter_by(user_id=user.id).delete()
            db.session.add(UserTeam(user_id=user.id, team_id=ids["team_a"], is_default=True))
        db.session.commit()
    ids.update(analyst=analyst, teammate=teammate, admin=admin_user)
    return ids


def _finding(app, world, *, system="sys_a", **fields):
    with app.app_context():
        system_row = db.session.get(System, world[system])
        fields.setdefault("status", "Open")
        finding = Finding(vulnerability_id=world["vuln"], system_id=system_row.id, team_id=system_row.team_id, **fields)
        db.session.add(finding)
        db.session.commit()
        return finding.id


def _log_rules(app, finding_id, event_type=None):
    with app.app_context():
        q = NotificationDeliveryLog.query.filter_by(finding_id=finding_id)
        if event_type:
            q = q.filter_by(event_type=event_type)
        return sorted(log.rule_id for log in q.all())


def test_events_reach_only_rules_of_the_findings_team(app, client, auth_header, world):
    h = auth_header(world["analyst"])
    created = client.post("/api/findings", json={"system_id": world["sys_a"], "cve_id": "CVE-2099-3001"}, headers=h)
    assert created.status_code == 201
    fid = created.get_json()["id"]
    assert _log_rules(app, fid, "finding_created") == sorted([world["rule_global"], world["rule_a"]])

    # Team B's finding: the Alpha rule must not hear about it.
    fid_b = _finding(app, world, system="sys_b")
    with app.app_context():
        from backend.services.finding_notifications import trigger_finding_event

        trigger_finding_event(db.session.get(Finding, fid_b), "status_change", actor_id=None)
        db.session.commit()
    assert _log_rules(app, fid_b) == [world["rule_global"]]


def test_threshold_uses_effective_severity(app, client, auth_header, world):
    h = auth_header(world["analyst"])
    fid = _finding(app, world)
    client.patch(
        f"/api/findings/{fid}",
        json={"severity_override": "Low", "severity_override_reason": "internal only"},
        headers=h,
    )
    client.patch(f"/api/findings/{fid}", json={"status": "In Progress"}, headers=h)
    # Global rule needs High; the override made this Low.
    assert _log_rules(app, fid, "status_change") == [world["rule_a"]]


def test_assignment_notifies_the_assignee_with_a_finding_link(app, client, auth_header, world):
    fid = _finding(app, world)
    client.patch(
        f"/api/findings/{fid}", json={"assigned_to": world["teammate"].id}, headers=auth_header(world["analyst"])
    )
    items = client.get("/api/notifications", headers=auth_header(world["teammate"])).get_json()["data"]["items"]
    mine = [n for n in items if n.get("finding_id") == fid]
    assert len(mine) == 1
    assert mine[0]["vulnerability_id"] == world["vuln"]
    assert mine[0]["finding"]["system_name"] == "app-a-01"
    assert "assigned" in mine[0]["message"]
    # Assigning yourself sends nothing.
    client.patch(
        f"/api/findings/{fid}", json={"assigned_to": world["analyst"].id}, headers=auth_header(world["analyst"])
    )
    with app.app_context():
        assert Notification.query.filter_by(user_id=world["analyst"].id, finding_id=fid).count() == 0


def test_scheduled_scan_alerts_overdue_findings_once_per_window(app, world):
    from backend.services.notification_rules import run_scheduled_notification_scan

    overdue_low = _finding(
        app, world, severity_override="Low", severity_override_reason="x", sla_due_at=_now() - timedelta(days=2)
    )
    accepted_low = _finding(
        app,
        world,
        system="sys_b",
        severity_override="Low",
        severity_override_reason="x",
        sla_due_at=_now() - timedelta(days=2),
        risk_accepted=True,
        risk_accepted_until=_now() + timedelta(days=10),
    )
    with app.app_context():
        run_scheduled_notification_scan(dry_run=True)
        db.session.commit()
        # Low + overdue: only the Alpha rule (threshold Low) matches.
        assert _log_rules(app, overdue_low, "scheduled_scan") == [world["rule_a"]]
        # Accepted and Low: nothing to say.
        assert _log_rules(app, accepted_low, "scheduled_scan") == []
        assert FindingNotificationCheckpoint.query.filter_by(finding_id=overdue_low).count() == 1

        run_scheduled_notification_scan(dry_run=True)
        db.session.commit()
        assert _log_rules(app, overdue_low, "scheduled_scan") == [world["rule_a"]]

        # A day past the frequency window it goes again.
        run_scheduled_notification_scan(_now() + timedelta(days=4), dry_run=True)
        db.session.commit()
        assert _log_rules(app, overdue_low, "scheduled_scan") == [world["rule_a"], world["rule_a"]]


def test_failed_delivery_does_not_advance_checkpoint(app, world):
    from backend.services.notification_rules import run_scheduled_notification_scan

    fid = _finding(app, world, sla_due_at=_now() - timedelta(days=1))
    with app.app_context():
        logs = run_scheduled_notification_scan()  # slack has no webhook_url: fails
        db.session.commit()
        assert any(log.finding_id == fid and not log.success for log in logs)
        assert FindingNotificationCheckpoint.query.filter_by(finding_id=fid).count() == 0


def test_expired_finding_acceptance_lapses_with_its_signoff(app, world):
    from backend.services.risk_acceptance import expire_risk_acceptances

    past = _now() - timedelta(hours=1)
    fid = _finding(
        app,
        world,
        assigned_to=world["teammate"].id,
        risk_accepted=True,
        risk_accepted_at=past - timedelta(days=30),
        risk_accepted_until=past,
        risk_accepted_by=world["analyst"].id,
        risk_acceptance_reason="WAF in front",
        risk_signoff_by=world["admin"].id,
        risk_signoff_at=past - timedelta(days=29),
        risk_signoff_note="ok",
        sla_due_at=past - timedelta(days=1),
    )
    still = _finding(
        app,
        world,
        system="sys_b",
        risk_accepted=True,
        risk_accepted_until=_now() + timedelta(days=5),
        risk_acceptance_reason="later",
    )
    with app.app_context():
        result = expire_risk_acceptances()
        assert result == {"expired": 1, "notified": 2}
        f = db.session.get(Finding, fid)
        assert f.risk_accepted is False and f.risk_accepted_until is None
        assert f.risk_signoff_by is None and f.risk_signoff_at is None and f.risk_signoff_note is None
        assert db.session.get(Finding, still).risk_accepted is True
        audit = AuditLog.query.filter_by(action="finding.risk_acceptance_expired", record_id=fid).one()
        assert audit.old_values["signed_off_by"] == world["admin"].id
        assert {n.user_id for n in Notification.query.filter_by(finding_id=fid)} == {
            world["analyst"].id,
            world["teammate"].id,
        }


def test_sla_policy_recompute_redates_open_findings(app, client, auth_header, world):
    first_seen = _now() - timedelta(days=1)
    open_id = _finding(app, world, first_seen_at=first_seen, sla_due_at=first_seen + timedelta(days=14))
    closed_id = _finding(
        app,
        world,
        system="sys_b",
        status="Closed",
        first_seen_at=first_seen,
        sla_due_at=first_seen + timedelta(days=14),
    )
    with app.app_context():
        before_updated = db.session.get(Finding, open_id).updated_at
    resp = client.put(
        "/api/sla_policy", json={"global": {"High": 3}, "recompute_open": True}, headers=auth_header(world["admin"])
    )
    assert resp.status_code == 200, resp.get_json()
    assert resp.get_json()["recomputed_count"] == 1
    with app.app_context():
        f = db.session.get(Finding, open_id)
        due = f.sla_due_at if f.sla_due_at.tzinfo else f.sla_due_at.replace(tzinfo=timezone.utc)
        seen = f.first_seen_at if f.first_seen_at.tzinfo else f.first_seen_at.replace(tzinfo=timezone.utc)
        assert (due - seen).days == 3
        assert f.updated_at == before_updated
        closed = db.session.get(Finding, closed_id)
        closed_due = closed.sla_due_at if closed.sla_due_at.tzinfo else closed.sla_due_at.replace(tzinfo=timezone.utc)
        closed_seen = (
            closed.first_seen_at if closed.first_seen_at.tzinfo else closed.first_seen_at.replace(tzinfo=timezone.utc)
        )
        assert (closed_due - closed_seen).days == 14
