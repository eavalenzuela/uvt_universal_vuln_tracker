"""List filters added in v3.x: product, SLA state, EPSS, date ranges, and
literal (escaped) search; plus the per-product counts on the products list."""
from datetime import date, datetime, timedelta, timezone

from backend.database import db
from backend.models import (
    Product,
    ProductVersion,
    SoftwareComponent,
    Vulnerability,
    VulnerabilityVersion,
)
from backend.services.sla import compute_sla_state

NOW = datetime.now(timezone.utc)


def _ids(client, headers, qs):
    res = client.get(f"/api/vulnerabilities?{qs}", headers=headers)
    assert res.status_code == 200, res.get_json()
    return {item["cve_id"] for item in res.get_json()["items"]}


def _link(vuln_id, version_id):
    db.session.add(VulnerabilityVersion(vulnerability_id=vuln_id, product_version_id=version_id))


def test_product_filter_matches_any_version(app, client, admin_user, auth_header, sample_vulnerabilities, sample_product_version):
    product, version = sample_product_version
    with app.app_context():
        v2 = ProductVersion(product_id=product.id, version="2.0.0")
        other = Product(name="Other", created_by=admin_user.id)
        db.session.add_all([v2, other])
        db.session.flush()
        other_v = ProductVersion(product_id=other.id, version="1")
        db.session.add(other_v)
        db.session.flush()
        a, b, c = sample_vulnerabilities
        _link(a.id, version.id)
        _link(a.id, v2.id)  # linked twice: must still appear once
        _link(b.id, v2.id)
        _link(c.id, other_v.id)
        db.session.commit()
        other_id = other.id

    h = auth_header(admin_user)
    res = client.get(f"/api/vulnerabilities?product_id={product.id}", headers=h)
    body = res.get_json()
    assert body["total"] == 2
    assert {i["cve_id"] for i in body["items"]} == {"CVE-2026-3001", "CVE-2026-3002"}
    assert _ids(client, h, f"product_id={product.id},{other_id}") == {"CVE-2026-3001", "CVE-2026-3002", "CVE-2026-3003"}
    assert client.get("/api/vulnerabilities?product_id=abc", headers=h).status_code == 400


def test_sla_state_filter_agrees_with_compute_sla_state(app, client, admin_user, auth_header, sample_vulnerabilities):
    with app.app_context():
        a, b, c = (db.session.get(Vulnerability, v.id) for v in sample_vulnerabilities)
        a.sla_due_at = NOW - timedelta(days=1)  # breached
        b.sla_due_at = NOW + timedelta(days=2)  # due soon (default window 7d)
        c.sla_due_at = NOW - timedelta(days=5)  # resolved -> met
        d = Vulnerability(cve_id="CVE-2026-3004", title="Accepted", severity="High", status="Open",
                          created_by=admin_user.id, sla_due_at=NOW - timedelta(days=1),
                          risk_accepted=True, risk_accepted_until=NOW + timedelta(days=30))
        e = Vulnerability(cve_id="CVE-2026-3005", title="Far off", severity="Low", status="Open",
                          created_by=admin_user.id, sla_due_at=NOW + timedelta(days=60))
        f = Vulnerability(cve_id="CVE-2026-3006", title="No due date", severity="Low", status="Open",
                          created_by=admin_user.id)
        g = Vulnerability(cve_id="CVE-2026-3007", title="Lapsed acceptance", severity="High", status="Open",
                          created_by=admin_user.id, sla_due_at=NOW - timedelta(days=1),
                          risk_accepted=True, risk_accepted_until=NOW - timedelta(hours=1))
        db.session.add_all([d, e, f, g])
        db.session.commit()
        # f has no due date: the model may stamp one on insert; whatever it
        # holds, the SQL filter must agree with the Python state.
        expected = {}
        for v in Vulnerability.query.all():
            expected.setdefault(compute_sla_state(v), set()).add(v.cve_id)

    h = auth_header(admin_user)
    for state in ("breached", "due_soon", "on_track", "accepted", "met"):
        assert _ids(client, h, f"sla_state={state}") == expected.get(state, set()), state
    assert "CVE-2026-3007" in expected["breached"]
    assert "CVE-2026-3004" in expected["accepted"]
    assert _ids(client, h, "sla_state=breached,due_soon") == expected["breached"] | expected["due_soon"]
    assert client.get("/api/vulnerabilities?sla_state=late", headers=h).status_code == 400


def test_epss_and_date_filters(app, client, admin_user, auth_header, sample_vulnerabilities):
    with app.app_context():
        a, b, c = (db.session.get(Vulnerability, v.id) for v in sample_vulnerabilities)
        a.epss_score = 0.9
        b.epss_score = 0.05
        a.published_date = date(2025, 1, 10)
        b.published_date = date(2025, 6, 1)
        c.published_date = None
        a.created_at = datetime(2025, 3, 1, 23, 30, tzinfo=timezone.utc)
        b.created_at = datetime(2025, 3, 2, 0, 30, tzinfo=timezone.utc)
        c.created_at = datetime(2025, 4, 1, tzinfo=timezone.utc)
        db.session.commit()

    h = auth_header(admin_user)
    assert _ids(client, h, "epss_min=0.5") == {"CVE-2026-3001"}
    assert _ids(client, h, "epss_min=0") == {"CVE-2026-3001", "CVE-2026-3002"}
    assert client.get("/api/vulnerabilities?epss_min=2", headers=h).status_code == 400
    assert _ids(client, h, "published_from=2025-02-01") == {"CVE-2026-3002"}
    assert _ids(client, h, "published_to=2025-01-10") == {"CVE-2026-3001"}
    # Inclusive whole days.
    assert _ids(client, h, "created_from=2025-03-01&created_to=2025-03-01") == {"CVE-2026-3001"}
    assert _ids(client, h, "created_from=2025-03-02&created_to=2025-03-31") == {"CVE-2026-3002"}
    assert client.get("/api/vulnerabilities?created_from=yesterday", headers=h).status_code == 400


def test_search_treats_wildcards_literally(app, client, admin_user, auth_header, sample_vulnerabilities):
    with app.app_context():
        db.session.add(Vulnerability(cve_id="CVE-2026-3010", title="100% CPU in parser_core",
                                     severity="Low", status="Open", created_by=admin_user.id))
        db.session.commit()
    h = auth_header(admin_user)
    assert _ids(client, h, "search=_") == {"CVE-2026-3010"}
    assert _ids(client, h, "search=%25") == {"CVE-2026-3010"}
    assert _ids(client, h, "search=vulnerability") == {"CVE-2026-3001", "CVE-2026-3002", "CVE-2026-3003"}


def test_products_list_carries_component_and_open_counts(app, client, admin_user, auth_header, sample_vulnerabilities, sample_product_version):
    product, version = sample_product_version
    with app.app_context():
        db.session.add_all([
            SoftwareComponent(product_version_id=version.id, name="openssl", version="3.0.0", ecosystem="generic"),
            SoftwareComponent(product_version_id=version.id, name="zlib", version="1.3", ecosystem="generic"),
        ])
        v2 = ProductVersion(product_id=product.id, version="2.0.0")
        db.session.add(v2)
        db.session.flush()
        a, b, c = sample_vulnerabilities
        _link(a.id, version.id)
        _link(a.id, v2.id)  # one finding on two versions counts once
        _link(b.id, version.id)
        _link(c.id, version.id)
        # Mitigated on this version: no longer counted.
        VulnerabilityVersion.query.filter_by(vulnerability_id=c.id).one().mitigation_status = "Mitigated"
        db.session.commit()

    h = auth_header(admin_user)
    items = client.get("/api/products", headers=h).get_json()["items"]
    item = next(i for i in items if i["id"] == product.id)
    assert item["component_count"] == 2
    assert item["open_total"] == 2
    assert item["open_by_severity"]["Critical"] == 1
    assert item["open_by_severity"]["High"] == 1
    assert item["open_by_severity"]["Medium"] == 0

    # Counts are not cached with the list: mitigating shows at once.
    with app.app_context():
        for link in VulnerabilityVersion.query.filter_by(vulnerability_id=sample_vulnerabilities[0].id):
            link.mitigation_status = "Not Applicable"
        db.session.commit()
    item = next(i for i in client.get("/api/products", headers=h).get_json()["items"] if i["id"] == product.id)
    assert item["open_total"] == 1
    assert item["open_by_severity"]["Critical"] == 0
