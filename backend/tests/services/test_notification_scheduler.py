"""The scheduled scan (findings since v4), rule test-sends and operator
retries of a failed delivery."""

from datetime import datetime, timedelta, timezone

from backend.auth import create_user
from backend.database import db
from backend.models import (
    Finding,
    FindingNotificationCheckpoint,
    NotificationDeliveryLog,
    NotificationRule,
    System,
    Vulnerability,
)
from backend.services.notification_rules import run_scheduled_notification_scan
from backend.services.team_scope import add_membership, ensure_default_team


def _seed_admin():
    admin = create_user("admin_sched", "admin_sched@example.com", "secret-pass-12", role="Admin")
    add_membership(admin.id, ensure_default_team().id)  # an Admin's assignment
    db.session.commit()
    db.session.flush()
    return admin


def _rule(admin_id: int, **overrides):
    data = {
        "name": "scheduled",
        "delivery_adapter": "email",
        "delivery_config": {},
        "severity_threshold": "Medium",
        "notify_on_status_change": True,
        "notify_on_assignment_change": True,
        "frequency_days": 3,
        "escalation_after_days": 5,
        "channels": ["base-channel"],
        "recipients": ["owner@example.com"],
        "created_by": admin_id,
        "is_enabled": True,
    }
    data.update(overrides)
    row = NotificationRule(**data)
    db.session.add(row)
    db.session.flush()
    return row


def _finding(name: str, *, severity="High", **fields):
    vuln = Vulnerability(title=f"{name} vuln", severity=severity)
    system = System(name=name, system_type="host", identifier=name, team_id=ensure_default_team().id)
    db.session.add_all([vuln, system])
    db.session.flush()
    fields.setdefault("status", "Open")
    finding = Finding(vulnerability_id=vuln.id, system_id=system.id, team_id=system.team_id, **fields)
    db.session.add(finding)
    db.session.flush()
    return finding


def test_scheduled_scan_only_overdue_or_high_risk_findings_trigger(app):
    with app.app_context():
        admin = _seed_admin()
        _rule(admin.id, severity_threshold="Low")
        now = datetime.now(timezone.utc)
        overdue_medium = _finding("overdue-medium", severity="Medium", sla_due_at=now - timedelta(days=1))
        high_not_overdue = _finding("high-not-overdue", severity="High", sla_due_at=now + timedelta(days=2))
        low_not_overdue = _finding("low-not-overdue", severity="Low", sla_due_at=now + timedelta(days=2))
        resolved_overdue = _finding(
            "resolved", severity="Critical", status="Resolved", sla_due_at=now - timedelta(days=4)
        )

        logs = run_scheduled_notification_scan(now=now, dry_run=True)
        db.session.commit()

        ids = {log.finding_id for log in logs}
        assert overdue_medium.id in ids
        assert high_not_overdue.id in ids
        assert low_not_overdue.id not in ids
        assert resolved_overdue.id not in ids


def test_scheduled_scan_escalation_updates_targets(app):
    with app.app_context():
        admin = _seed_admin()
        _rule(
            admin.id,
            escalation_after_days=2,
            delivery_config={
                "escalation": {"channels": ["exec-channel"], "recipients": ["execs@example.com"]},
            },
        )
        _finding("late", severity="Critical", sla_due_at=datetime.now(timezone.utc) - timedelta(days=5))

        logs = run_scheduled_notification_scan(now=datetime.now(timezone.utc), dry_run=True)
        db.session.commit()

        assert len(logs) == 1
        context = logs[0].response_payload["event_context"]
        assert context["channels"] == ["exec-channel"]
        assert context["recipients"] == ["execs@example.com"]
        checkpoint = FindingNotificationCheckpoint.query.one()
        assert checkpoint.last_escalation_step >= 1


def test_test_send_dry_runs_on_the_rules_teams_latest_finding(app, client, admin_user, auth_header):
    with app.app_context():
        rule = _rule(admin_user.id)
        rule_id = rule.id
        db.session.commit()
    empty = client.post(f"/api/notification-rules/{rule_id}/test-send", headers=auth_header(admin_user))
    assert empty.status_code == 400
    assert empty.get_json()["field"] == "finding_id"

    with app.app_context():
        finding_id = _finding("probe").id
        db.session.commit()
    resp = client.post(f"/api/notification-rules/{rule_id}/test-send", headers=auth_header(admin_user))
    assert resp.status_code == 200, resp.get_json()
    assert resp.get_json() == {"ok": True, "sent": 1}
    with app.app_context():
        log = NotificationDeliveryLog.query.filter_by(rule_id=rule_id, event_type="test_send").one()
        assert log.finding_id == finding_id
        assert log.response_payload.get("dry_run") is True


def test_retry_redelivers_a_finding_delivery_and_refuses_v3_rows(app, client, admin_user, auth_header, monkeypatch):
    from backend.services import finding_notifications

    with app.app_context():
        rule = _rule(admin_user.id)
        finding = _finding("retry-me")
        failed = NotificationDeliveryLog(
            rule_id=rule.id,
            vulnerability_id=finding.vulnerability_id,
            finding_id=finding.id,
            event_type="status_change",
            delivery_adapter="email",
            success=False,
            error_message="smtp down",
        )
        legacy = NotificationDeliveryLog(
            rule_id=rule.id,
            vulnerability_id=finding.vulnerability_id,
            event_type="status_change",
            delivery_adapter="email",
            success=False,
        )
        db.session.add_all([failed, legacy])
        db.session.commit()
        failed_id, legacy_id, finding_id = failed.id, legacy.id, finding.id

    sent = []

    def fake_deliver(rule, finding, event_type, context, dry_run=False):
        sent.append((rule.id, finding.id, event_type, dry_run))
        return True, {"delivered": True}, None

    monkeypatch.setattr(finding_notifications, "deliver", fake_deliver)

    resp = client.post(f"/api/notification-delivery-attempts/{failed_id}/retry", headers=auth_header(admin_user))
    assert resp.status_code == 200, resp.get_json()
    body = resp.get_json()
    assert body["attempts"] == 1 and body["delivered"] is True
    assert sent == [(sent[0][0], finding_id, "status_change", False)]  # for real, not a dry run
    with app.app_context():
        new_log = db.session.get(NotificationDeliveryLog, body["latest_attempt_id"])
        assert new_log.finding_id == finding_id and new_log.success is True

    old = client.post(f"/api/notification-delivery-attempts/{legacy_id}/retry", headers=auth_header(admin_user))
    assert old.status_code == 409
