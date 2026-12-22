"""Product risk is a measurement, independent of later finding and inventory changes."""

from datetime import UTC, datetime, timedelta

from backend.database import db
from backend.models import Finding, ProductRisk, RiskSnapshot, System, SystemDeployment, Team, Vulnerability
from backend.services.reporting_service import risk_trends
from backend.services.risk_history import capture_risk_snapshot

MONDAY = datetime(2025, 12, 29, 23, 55, tzinfo=UTC)


def _deploy(sample_product_version):
    product, version = sample_product_version
    host = System(name="demo", system_type="host", team_id=product.team_id)
    finding = Finding(
        system=host,
        vulnerability=Vulnerability(title="Example", severity="High"),
        team_id=product.team_id,
        status="In Progress",
        severity_override="Critical",
        sla_due_at=MONDAY - timedelta(days=1),
        risk_accepted=True,
        risk_accepted_until=MONDAY + timedelta(hours=1),
    )
    db.session.add_all([finding, SystemDeployment(system=host, product_version_id=version.id)])
    db.session.commit()
    return finding


def _report(user, **filters):
    return risk_trends({"start_date": "2025-12-01", "end_date": "2026-01-04", "bucket": "day", **filters}, user=user)


def test_risk_history_is_immutable_and_uses_the_latest_reading(admin_user, sample_product_version):
    product, version = sample_product_version
    f = _deploy(sample_product_version)
    assert _report(admin_user)["items"] == []
    assert capture_risk_snapshot(now=MONDAY)
    db.session.commit()
    f.severity_override = None
    db.session.commit()
    assert not capture_risk_snapshot(now=MONDAY + timedelta(minutes=1))
    assert capture_risk_snapshot(now=MONDAY + timedelta(days=1))
    f.status = "Resolved"
    db.session.commit()
    assert capture_risk_snapshot(now=MONDAY + timedelta(days=3))
    db.session.commit()
    f.status = "Open"
    f.vulnerability.severity = "Low"
    db.session.get(type(product), product.id).name = "Renamed"
    db.session.commit()
    assert capture_risk_snapshot(now=MONDAY + timedelta(days=4))
    db.session.commit()
    rows = _report(admin_user)["items"]
    assert [r["weighted_risk_score"] for r in rows] == [1, 10, 6, 0]  # sorted by product name
    by_day = {r["bucket"]: r for r in rows}
    assert set(by_day) == {"2025-12-29", "2025-12-30", "2026-01-01", "2026-01-02"}
    assert by_day["2025-12-29"]["product_name"] == "Widget"
    assert by_day["2025-12-29"]["open_critical_count"] == 1
    assert by_day["2025-12-29"]["overdue_sla_count"] == 0
    assert by_day["2025-12-30"]["overdue_sla_count"] == 1
    assert by_day["2026-01-01"]["open_count"] == 0
    assert by_day["2026-01-02"]["open_count"] == 1
    weekly = _report(admin_user, bucket="week", product_version_ids=str(version.id))
    assert [(r["bucket"], r["weighted_risk_score"]) for r in weekly["items"]] == [("2026-W01", 1)]
    assert _report(admin_user, product_ids=str(product.id + 1))["items"] == []
    monthly = _report(admin_user, bucket="month", end_date="2026-01-01")
    assert [r["weighted_risk_score"] for r in monthly["items"]] == [6, 0]
    assert monthly["top_risk_products"] == []
    assert all(not row["live"] for row in rows)


def test_snapshot_atomicity_live_reading_and_removed_deployment(app, admin_user, sample_product_version):
    f = _deploy(sample_product_version)
    assert capture_risk_snapshot(now=MONDAY)
    db.session.rollback()
    assert RiskSnapshot.query.count() == ProductRisk.query.count() == 0
    assert capture_risk_snapshot(now=MONDAY)
    db.session.commit()
    SystemDeployment.query.delete()
    db.session.commit()
    assert _report(admin_user)["items"][0]["weighted_risk_score"] == 10
    live = risk_trends({"bucket": "day"}, user=admin_user)
    assert live["items"][0]["live"] and live["items"][0]["weighted_risk_score"] == 0
    assert live["top_risk_products"] == []
    assert f.status == "In Progress"
    runner = app.test_cli_runner()
    assert "recorded" in runner.invoke(args=["snapshot-risk"]).output
    assert "already exists" in runner.invoke(args=["snapshot-risk"]).output


def test_historical_and_live_product_and_finding_team_scope(sample_product_version, user_factory, admin_user):
    f = _deploy(sample_product_version)
    other = Team(name="Separate", slug="separate")
    db.session.add(other)
    db.session.flush()
    f.team_id = f.system.team_id = other.id
    db.session.commit()
    viewer = user_factory(role="Viewer")
    second_viewer = user_factory(role="Viewer", team=other.id)
    assert capture_risk_snapshot(now=MONDAY)
    db.session.commit()
    for user in [viewer, second_viewer]:
        assert _report(user)["items"] == []
        assert risk_trends({}, user=user)["items"] == []
    assert _report(admin_user)["items"][0]["open_count"] == 1
