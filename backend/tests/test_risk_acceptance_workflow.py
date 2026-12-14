"""Risk acceptance as a workflow on findings: it pauses the SLA, lapses on
its expiry date (with a notification), and the catalog points there."""
from datetime import datetime, timedelta, timezone

from backend.database import db
from backend.models import Finding
from backend.services.findings import finding_sla_state
from backend.services.risk_acceptance import expire_risk_acceptances

NOW = datetime.now(timezone.utc)


def _accept(finding_id, *, until, by):
    f = db.session.get(Finding, finding_id)
    f.risk_accepted = True
    f.risk_accepted_at = NOW - timedelta(days=1)
    f.risk_accepted_until = until
    f.risk_accepted_by = by
    f.risk_acceptance_reason = "Compensating control at the edge proxy."
    f.sla_due_at = NOW - timedelta(days=3)  # would be breached
    db.session.commit()
    return f


def test_active_acceptance_pauses_the_sla_and_a_lapsed_one_does_not(app, admin_user, sample_findings):
    with app.app_context():
        f = _accept(sample_findings[0], until=NOW + timedelta(days=10), by=admin_user.id)
        assert finding_sla_state(f) == "accepted"
        f.risk_accepted_until = NOW - timedelta(minutes=1)
        assert finding_sla_state(f) == "breached"


def test_executive_summary_does_not_count_accepted_risk_as_breached(app, admin_user, sample_findings):
    from backend.models import User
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


def test_findings_filter_by_risk_accepted_handles_null_expiry(app, client, admin_user, auth_header, sample_findings):
    accepted_id, legacy_id, _ = sample_findings
    with app.app_context():
        _accept(accepted_id, until=NOW + timedelta(days=10), by=admin_user.id)
        # A flag with no expiry is not an active acceptance.
        legacy = db.session.get(Finding, legacy_id)
        legacy.risk_accepted = True
        legacy.risk_accepted_until = None
        db.session.commit()

    def ids(qs):
        resp = client.get(f"/api/findings?{qs}", headers=auth_header(admin_user))
        assert resp.status_code == 200, resp.get_json()
        return {item["id"] for item in resp.get_json()["items"]}

    assert ids("risk_accepted=true") == {accepted_id}
    assert accepted_id not in ids("risk_accepted=false")
    assert legacy_id in ids("risk_accepted=false")


def test_catalog_points_risk_acceptance_at_findings(client, admin_user, auth_header, sample_vulnerabilities):
    vid = sample_vulnerabilities[0].id
    listed = client.get("/api/vulnerabilities?risk_accepted=true", headers=auth_header(admin_user))
    assert listed.status_code == 400
    assert "/api/findings" in listed.get_json()["error"]
    edited = client.put(f"/api/vulnerabilities/{vid}", json={"risk_accepted": True},
                        headers=auth_header(admin_user))
    assert edited.status_code == 400
    assert edited.get_json()["field"] == "risk_accepted"


def test_expiry_job_is_idempotent(app, admin_user, sample_findings):
    with app.app_context():
        _accept(sample_findings[0], until=NOW - timedelta(hours=1), by=admin_user.id)
        _accept(sample_findings[1], until=NOW + timedelta(days=5), by=admin_user.id)
        first = expire_risk_acceptances()
        assert first["expired"] == 1
        assert db.session.get(Finding, sample_findings[1]).risk_accepted is True
        assert expire_risk_acceptances() == {"expired": 0, "notified": 0}
