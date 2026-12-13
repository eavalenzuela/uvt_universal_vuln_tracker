"""Risk acceptance as a workflow: it pauses the SLA, lapses on its expiry
date (with a notification), and is filterable in the list."""
from datetime import datetime, timedelta, timezone

from backend.database import db
from backend.models import AuditLog, Notification, Vulnerability
from backend.services.risk_acceptance import expire_risk_acceptances
from backend.services.sla import compute_sla_state

NOW = datetime.now(timezone.utc)


def _accept(vuln_id, *, until, by):
    v = db.session.get(Vulnerability, vuln_id)
    v.risk_accepted = True
    v.risk_accepted_at = NOW - timedelta(days=1)
    v.risk_accepted_until = until
    v.risk_accepted_by = by
    v.risk_acceptance_reason = "Compensating control at the edge proxy."
    v.sla_due_at = NOW - timedelta(days=3)  # would be breached
    db.session.commit()
    return v


def test_active_acceptance_pauses_the_sla_and_a_lapsed_one_does_not(app, admin_user, sample_vulnerabilities):
    with app.app_context():
        v = _accept(sample_vulnerabilities[0].id, until=NOW + timedelta(days=10), by=admin_user.id)
        assert compute_sla_state(v) == "accepted"
        v.risk_accepted_until = NOW - timedelta(minutes=1)
        assert compute_sla_state(v) == "breached"


def test_executive_summary_does_not_count_accepted_risk_as_breached(app, admin_user, sample_findings):
    from backend.models import Finding, User
    from backend.services.reporting_service import executive_summary

    with app.app_context():
        user = db.session.get(User, admin_user.id)
        finding = db.session.get(Finding, sample_findings[0])
        finding.sla_due_at = NOW - timedelta(days=3)  # would be breached
        finding.risk_accepted = True
        finding.risk_accepted_at = NOW - timedelta(days=1)
        finding.risk_accepted_until = NOW + timedelta(days=10)
        db.session.commit()
        before = executive_summary({}, user=user)["sla_status"]["breached"]
        finding.risk_accepted_until = NOW - timedelta(minutes=1)  # lapsed
        db.session.commit()
        after = executive_summary({}, user=user)["sla_status"]["breached"]
        assert after == before + 1


def test_list_filter_by_risk_accepted_handles_null_expiry(app, client, admin_user, auth_header, sample_vulnerabilities):
    accepted_id, open_id, _ = (v.id for v in sample_vulnerabilities)
    with app.app_context():
        _accept(accepted_id, until=NOW + timedelta(days=10), by=admin_user.id)
        # A flag with no expiry (legacy rows) is not an active acceptance.
        legacy = db.session.get(Vulnerability, open_id)
        legacy.risk_accepted = True
        legacy.risk_accepted_until = None
        db.session.commit()

    def ids(qs):
        resp = client.get(f"/api/vulnerabilities?{qs}", headers=auth_header(admin_user))
        assert resp.status_code == 200, resp.get_json()
        body = resp.get_json()
        return {item["id"] for item in body.get("items", body)}

    assert ids("risk_accepted=true") == {accepted_id}
    assert accepted_id not in ids("risk_accepted=false")
    assert open_id in ids("risk_accepted=false")
    bad = client.get("/api/vulnerabilities?risk_accepted=maybe", headers=auth_header(admin_user))
    assert bad.status_code == 400


def test_expiry_job_returns_lapsed_acceptances_to_the_queue_and_notifies(app, admin_user, user_factory, sample_vulnerabilities):
    assignee = user_factory(role="Analyst")
    lapsed_id, running_id, _ = (v.id for v in sample_vulnerabilities)
    with app.app_context():
        v = _accept(lapsed_id, until=NOW - timedelta(hours=1), by=admin_user.id)
        v.assigned_to = assignee.id
        db.session.commit()
        _accept(running_id, until=NOW + timedelta(days=5), by=admin_user.id)

        result = expire_risk_acceptances()
        assert result == {"expired": 1, "notified": 2, "findings_expired": 0, "findings_notified": 0}

        lapsed = db.session.get(Vulnerability, lapsed_id)
        assert lapsed.risk_accepted is False and lapsed.risk_accepted_until is None
        assert db.session.get(Vulnerability, running_id).risk_accepted is True

        audit = AuditLog.query.filter_by(action="vulnerability.risk_acceptance_expired", record_id=lapsed_id).one()
        assert "Compensating control" in str(audit.old_values)
        recipients = {n.user_id for n in Notification.query.filter_by(vulnerability_id=lapsed_id)}
        assert recipients == {admin_user.id, assignee.id}

        # Idempotent: nothing left to expire.
        assert expire_risk_acceptances() == {"expired": 0, "notified": 0, "findings_expired": 0, "findings_notified": 0}
