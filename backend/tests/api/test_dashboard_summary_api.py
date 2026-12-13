from datetime import datetime, timedelta, timezone

from backend.auth import create_user, generate_token
from backend.database import db
from backend.models import Product, ProductVersion, Vulnerability


def _auth_header(user):
    token = generate_token(user.id, user.username, user.role, user.token_version, user.last_revoked_at)
    return {"Authorization": f"Bearer {token}"}


def _create_admin(app):
    with app.app_context():
        user = create_user("dash_admin", "dash_admin@example.com", "secret-pass-12", role="Admin")
        db.session.refresh(user)
        db.session.expunge(user)
        return user


def _seed_vulnerabilities(app, user_id):
    now = datetime.now(timezone.utc)
    with app.app_context():
        db.session.add_all([
            Vulnerability(
                title="Critical open",
                severity="Critical",
                status="Open",
                created_by=user_id,
                updated_at=now - timedelta(days=1),
            ),
            Vulnerability(
                title="High in progress",
                severity="High",
                status="In Progress",
                created_by=user_id,
                updated_at=now - timedelta(days=2),
            ),
            Vulnerability(
                title="Medium resolved",
                severity="Medium",
                status="Resolved",
                created_by=user_id,
                updated_at=now - timedelta(days=20),
            ),
        ])
        db.session.commit()


def _seed_findings(app, rows, *, version_id=None):
    """rows: (severity, status, updated_days_ago, sla_due_days) -> one finding
    each on a Default-team host (deployed to ``version_id`` when given)."""
    from backend.models import Finding, System, SystemDeployment
    from backend.services.team_scope import ensure_default_team

    now = datetime.now(timezone.utc)
    with app.app_context():
        team = ensure_default_team()
        system = System(name="host-1", system_type="host", identifier="host-1", team_id=team.id)
        db.session.add(system)
        db.session.flush()
        if version_id:
            db.session.add(SystemDeployment(system_id=system.id, product_version_id=version_id))
        for i, (severity, status, days_ago, sla_days) in enumerate(rows):
            vuln = Vulnerability(title=f"{severity} {status} {i}", cve_id=f"CVE-2099-{7000 + i}", severity=severity)
            db.session.add(vuln)
            db.session.flush()
            db.session.add(Finding(
                vulnerability_id=vuln.id, system_id=system.id, team_id=team.id, status=status,
                updated_at=now - timedelta(days=days_ago),
                sla_due_at=now + timedelta(days=sla_days) if sla_days is not None else None,
            ))
        db.session.commit()


def test_dashboard_summary_aggregates_and_trends(app, client):
    admin = _create_admin(app)
    _seed_findings(app, [("Critical", "Open", 1, None), ("High", "In Progress", 2, None), ("Medium", "Resolved", 20, None)])

    resp = client.get(
        "/api/dashboard/summary?status=Open,In Progress&group_by=Status&range=Last 7 days",
        headers=_auth_header(admin),
    )

    assert resp.status_code == 200
    payload = resp.get_json()
    assert payload["subject"] == "findings"
    assert payload["total"] == 2
    assert payload["by_severity"]["Critical"] == 1
    assert payload["by_severity"]["High"] == 1
    assert payload["group_by"] == "Status"
    assert payload["group_totals"]["Open"] == 1
    assert payload["group_totals"]["In Progress"] == 1
    assert len(payload["trend"]["buckets"]) >= 7
    assert sum(bucket["count"] for bucket in payload["trend"]["buckets"]) == 2


def test_dashboard_summary_uses_the_severity_override(app, client):
    from backend.models import Finding

    admin = _create_admin(app)
    _seed_findings(app, [("Low", "Open", 1, None)])
    with app.app_context():
        Finding.query.one().severity_override = "Critical"
        db.session.commit()
    payload = client.get("/api/dashboard/summary?severity=Critical", headers=_auth_header(admin)).get_json()
    assert payload["total"] == 1
    assert payload["by_severity"] == {"Critical": 1}


def test_list_vulnerabilities_supports_multi_value_filters(app, client):
    admin = _create_admin(app)
    _seed_vulnerabilities(app, admin.id)

    resp = client.get(
        "/api/vulnerabilities?status=Open,In Progress&severity=Critical,High&page_size=50",
        headers=_auth_header(admin),
    )

    assert resp.status_code == 200
    payload = resp.get_json()
    assert payload["total"] == 2
    returned = {(item["severity"], item["status"]) for item in payload["items"]}
    assert returned == {("Critical", "Open"), ("High", "In Progress")}




def test_list_vulnerabilities_supports_severity_in_alias(app, client):
    admin = _create_admin(app)
    _seed_vulnerabilities(app, admin.id)

    resp = client.get(
        "/api/vulnerabilities?status=Open,In Progress&severity_in=Critical,High&page_size=50",
        headers=_auth_header(admin),
    )

    assert resp.status_code == 200
    payload = resp.get_json()
    assert payload["total"] == 2
    returned = {(item["severity"], item["status"]) for item in payload["items"]}
    assert returned == {("Critical", "Open"), ("High", "In Progress")}


def test_list_vulnerabilities_multi_severity_pagination_has_consistent_items_and_total(app, client):
    admin = _create_admin(app)
    now = datetime.now(timezone.utc)

    with app.app_context():
        db.session.add_all(
            [
                Vulnerability(
                    title="Critical newest",
                    severity="Critical",
                    status="Open",
                    created_by=admin.id,
                    updated_at=now - timedelta(minutes=1),
                ),
                Vulnerability(
                    title="High newer",
                    severity="High",
                    status="Open",
                    created_by=admin.id,
                    updated_at=now - timedelta(minutes=2),
                ),
                Vulnerability(
                    title="Critical older",
                    severity="Critical",
                    status="Open",
                    created_by=admin.id,
                    updated_at=now - timedelta(minutes=3),
                ),
                Vulnerability(
                    title="High oldest",
                    severity="High",
                    status="Open",
                    created_by=admin.id,
                    updated_at=now - timedelta(minutes=4),
                ),
                Vulnerability(
                    title="Medium ignored",
                    severity="Medium",
                    status="Open",
                    created_by=admin.id,
                    updated_at=now - timedelta(minutes=5),
                ),
            ]
        )
        db.session.commit()

    page_1 = client.get(
        "/api/vulnerabilities?status=Open&severity_in=Critical,High&page=1&page_size=2&sort=updated_at&order=desc",
        headers=_auth_header(admin),
    )
    page_2 = client.get(
        "/api/vulnerabilities?status=Open&severity_in=Critical,High&page=2&page_size=2&sort=updated_at&order=desc",
        headers=_auth_header(admin),
    )

    assert page_1.status_code == 200
    assert page_2.status_code == 200

    payload_1 = page_1.get_json()
    payload_2 = page_2.get_json()

    assert payload_1["total"] == 4
    assert payload_2["total"] == 4
    assert [item["title"] for item in payload_1["items"]] == ["Critical newest", "High newer"]
    assert [item["title"] for item in payload_2["items"]] == ["Critical older", "High oldest"]

def test_risk_trends_groups_by_product_version_and_bucket(app, client):
    admin = _create_admin(app)

    with app.app_context():
        product = Product(name="Payments", created_by=admin.id)
        db.session.add(product)
        db.session.flush()
        pv = ProductVersion(product_id=product.id, version="1.0")
        db.session.add(pv)
        db.session.commit()
        product_id, pv_id = product.id, pv.id

    # Findings on a system that runs Payments 1.0.
    _seed_findings(app, [
        ("Critical", "Open", 1, -1),       # open, overdue: 10
        ("High", "In Progress", 1, None),  # open: 6
        ("Low", "Closed", 1, None),        # closed: 0
    ], version_id=pv_id)

    resp = client.get(
        f"/api/reports/risk-trends?bucket=day&range=Last 7 days&product_ids={product_id}",
        headers=_auth_header(admin),
    )

    assert resp.status_code == 200
    payload = resp.get_json()
    assert payload["bucket"] == "day"
    assert len(payload["items"]) == 1
    item = payload["items"][0]
    assert item["product_name"] == "Payments"
    assert item["product_version"] == "1.0"
    assert item["open_critical_count"] == 1
    assert item["overdue_sla_count"] == 1
    assert item["weighted_risk_score"] == 16
    assert payload["top_risk_products"][0]["weighted_risk_score"] == 16
