import json
from datetime import datetime, timedelta, timezone

from backend.database import db
from backend.services.team_scope import ensure_default_team
from backend.live_notifications import hub
from backend.models import Finding, NotificationRule, System, Vulnerability, VulnerabilityWatcher
from backend.services.notification_rules import (
    NotificationEvent,
    notify_vulnerability_event,
    run_scheduled_notification_scan,
    trigger_mention_notifications,
)


def _next_event_of_type(queue, event_type):
    for _ in range(8):
        event = queue.get(timeout=1)
        if event.get("type") == event_type:
            return event
    raise AssertionError(f"Expected event type {event_type}")


def test_notification_stream_requires_auth(client):
    response = client.get("/api/notifications/stream")
    assert response.status_code == 401


def test_notification_stream_sends_sse_events(app, client, admin_user, auth_header, monkeypatch):
    def _single_event(_user_id):
        yield {"type": "rule_triggered", "payload": {"vulnerability_id": 9}}

    monkeypatch.setattr("backend.api.live_notifications.queue_generator", _single_event)

    response = client.get("/api/notifications/stream", headers=auth_header(admin_user))
    assert response.status_code == 200
    body = response.get_data(as_text=True)
    assert "event: connected" in body
    assert "event: rule_triggered" in body
    assert json.dumps({"payload": {"vulnerability_id": 9}, "type": "rule_triggered"}, sort_keys=True) in body


def test_triggers_publish_live_events(app, admin_user, user_factory):
    mentioned = user_factory(username="mentioned_user")

    with app.app_context():
        vuln = Vulnerability(cve_id="CVE-2026-9991", title="Queue publish", severity="High", created_by=admin_user.id)
        db.session.add(vuln)
        db.session.flush()
        db.session.add(VulnerabilityWatcher(vulnerability_id=vuln.id, user_id=mentioned.id))
        db.session.commit()

        queue = hub.subscribe(mentioned.id)
        try:
            trigger_mention_notifications(
                vulnerability_id=vuln.id,
                actor_id=admin_user.id,
                comment_id=42,
                comment_text="hello @mentioned_user",
                team_id=ensure_default_team().id,  # the mentioned user's team
            )
            notify_vulnerability_event(
                NotificationEvent(
                    event_type="updated",
                    vulnerability_id=vuln.id,
                    actor_id=admin_user.id,
                )
            )
            event_types = {queue.get(timeout=1)["type"], queue.get(timeout=1)["type"]}
            assert event_types == {"mention_notification_created", "watched_vulnerability_updated"}
        finally:
            hub.unsubscribe(mentioned.id, queue)


def test_finding_assignment_publishes_live_event(app, client, admin_user, user_factory, auth_header, sample_findings):
    assignee = user_factory(role="Analyst")
    queue = hub.subscribe(assignee.id)
    try:
        resp = client.patch(
            f"/api/findings/{sample_findings[1]}", json={"assigned_to": assignee.id}, headers=auth_header(admin_user)
        )
        assert resp.status_code == 200, resp.get_json()
        event = _next_event_of_type(queue, "finding_assigned")
        assert event["payload"]["notification"]["finding_id"] == sample_findings[1]
    finally:
        hub.unsubscribe(assignee.id, queue)


def test_scheduled_scan_escalation_publishes_event(app, admin_user):
    with app.app_context():
        vuln = Vulnerability(
            cve_id="CVE-2026-9992", title="Escalation publish", severity="Critical", created_by=admin_user.id
        )
        system = System(name="esc-01", system_type="host", identifier="esc-01", team_id=ensure_default_team().id)
        db.session.add_all([vuln, system])
        db.session.flush()
        finding = Finding(
            vulnerability_id=vuln.id,
            system_id=system.id,
            team_id=system.team_id,
            status="Open",
            assigned_to=admin_user.id,
            sla_due_at=datetime.now(timezone.utc) - timedelta(days=10),
        )
        rule = NotificationRule(
            name="Escalation rule",
            is_enabled=True,
            delivery_adapter="webhook",
            delivery_config={"webhook_url": "http://example.invalid/webhook"},
            severity_threshold="High",
            created_by=admin_user.id,
            escalation_after_days=1,
        )
        db.session.add_all([finding, rule])
        db.session.commit()

        queue = hub.subscribe(admin_user.id)
        try:
            run_scheduled_notification_scan(now=datetime.now(timezone.utc), dry_run=True)
            event = _next_event_of_type(queue, "scheduled_scan_escalation_logged")
            assert event["payload"]["finding_id"] == finding.id
            assert event["payload"]["vulnerability_id"] == vuln.id
        finally:
            hub.unsubscribe(admin_user.id, queue)


def test_notification_stream_rejects_token_in_query_string(client, admin_user, auth_header):
    """Credentials must not be accepted from the URL.

    Query strings are recorded in access logs, proxy logs, browser history and
    Referer headers, so a JWT there leaks by design rather than by accident.
    """
    token = auth_header(admin_user)["Authorization"].split(" ", 1)[1]
    response = client.get(f"/api/notifications/stream?token={token}")
    assert response.status_code == 401
