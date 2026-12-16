"""Scanner and webhook imports produce findings with an SLA due date, and link
the vulnerability to the product version they came from (app-level tracking).
Before, the webhook's product version was stored but never applied, and
imported results never got a due date."""

import hashlib
import hmac
import io
import json
import time
from datetime import timedelta, timezone

from backend.models import Finding, Vulnerability, VulnerabilityVersion

TRIVY = {
    "ArtifactName": "app:1.0",  # the image: the system the findings belong to
    "Results": [
        {
            "Target": "app:1.0",
            "Vulnerabilities": [
                {"VulnerabilityID": "CVE-2026-7001", "Title": "Heap overflow in libfoo", "Severity": "CRITICAL"},
                {"VulnerabilityID": "CVE-2026-7002", "Title": "XSS in bar", "Severity": "LOW"},
            ],
        }
    ],
}


def _utc(d):
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def _finding(cve):
    v = Vulnerability.query.filter_by(cve_id=cve).one()
    return Finding.query.filter_by(vulnerability_id=v.id).one()


def _assert_finding(app, cve, version_id, days):
    with app.app_context():
        f = _finding(cve)
        if version_id is not None:
            assert (
                VulnerabilityVersion.query.filter_by(
                    vulnerability_id=f.vulnerability_id, product_version_id=version_id
                ).count()
                == 1
            )
        assert f.sla_due_at is not None
        assert abs(_utc(f.sla_due_at) - (_utc(f.first_seen_at) + timedelta(days=days))) < timedelta(seconds=5)


def test_scanner_import_links_findings_and_sets_sla(app, client, admin_user, auth_header, sample_product_version):
    _, version = sample_product_version
    res = client.post(
        "/api/imports/trivy",
        data={"file": (io.BytesIO(json.dumps(TRIVY).encode()), "trivy.json"), "product_version_id": str(version.id)},
        headers=auth_header(admin_user),
        content_type="multipart/form-data",
    )
    assert res.status_code == 202, res.get_json()
    assert res.get_json()["vulnerabilities_ingested"] == 2
    _assert_finding(app, "CVE-2026-7001", version.id, 7)  # Critical: 7 days
    _assert_finding(app, "CVE-2026-7002", version.id, 60)  # Low: 60 days

    # Re-importing the same scan neither duplicates links nor moves due dates.
    with app.app_context():
        before = _utc(_finding("CVE-2026-7001").sla_due_at)
    client.post(
        "/api/imports/trivy",
        data={"file": (io.BytesIO(json.dumps(TRIVY).encode()), "trivy.json"), "product_version_id": str(version.id)},
        headers=auth_header(admin_user),
        content_type="multipart/form-data",
    )
    _assert_finding(app, "CVE-2026-7001", version.id, 7)
    with app.app_context():
        assert _utc(_finding("CVE-2026-7001").sla_due_at) == before


def test_scanner_import_rejects_unknown_or_bad_version(app, client, admin_user, auth_header):
    upload = lambda: (io.BytesIO(json.dumps(TRIVY).encode()), "trivy.json")  # noqa: E731
    h = auth_header(admin_user)
    assert (
        client.post(
            "/api/imports/trivy",
            data={"file": upload(), "product_version_id": "99999"},
            headers=h,
            content_type="multipart/form-data",
        ).status_code
        == 404
    )
    assert (
        client.post(
            "/api/imports/trivy",
            data={"file": upload(), "product_version_id": "x"},
            headers=h,
            content_type="multipart/form-data",
        ).status_code
        == 400
    )
    # Without a version the import still works (unlinked findings, with SLA).
    res = client.post("/api/imports/trivy", data={"file": upload()}, headers=h, content_type="multipart/form-data")
    assert res.status_code == 202
    _assert_finding(app, "CVE-2026-7001", None, 7)


def test_webhook_applies_its_product_version(app, client, admin_user, auth_header, sample_product_version):
    _, version = sample_product_version
    h = auth_header(admin_user)
    assert (
        client.post(
            "/api/webhooks", json={"name": "bad", "source_type": "trivy", "product_version_id": 99999}, headers=h
        ).status_code
        == 400
    )
    created = client.post(
        "/api/webhooks", json={"name": "ci", "source_type": "trivy", "product_version_id": version.id}, headers=h
    ).get_json()
    body = json.dumps(TRIVY).encode()
    ts = str(int(time.time()))
    key = hashlib.sha256(created["secret"].encode()).hexdigest().encode()
    sig = hmac.new(key, ts.encode() + b"." + body, hashlib.sha256).hexdigest()
    res = client.post(
        f"/api/webhooks/ingest/{created['id']}",
        data=body,
        content_type="application/json",
        headers={"X-UVT-Timestamp": ts, "X-UVT-Signature": f"sha256={sig}"},
    )
    assert res.status_code == 202, res.get_json()
    _assert_finding(app, "CVE-2026-7001", version.id, 7)


def test_product_override_reaches_findings_on_systems_that_run_the_product(
    app, client, admin_user, auth_header, sample_product_version
):
    from backend.database import db
    from backend.models import SystemDeployment

    product, version = sample_product_version
    h = auth_header(admin_user)
    policy = {
        "global": {"Critical": 7, "High": 14, "Medium": 30, "Low": 60, "None": 90},
        "overrides": [{"product_id": product.id, "severity": "Low", "days": 10}],
        "due_soon_days": 7,
    }
    client.put("/api/sla_policy", json=policy, headers=h)
    client.post(
        "/api/imports/trivy",
        data={"file": (io.BytesIO(json.dumps(TRIVY).encode()), "t.json")},
        headers=h,
        content_type="multipart/form-data",
    )
    _assert_finding(app, "CVE-2026-7002", None, 60)  # the image runs no product yet

    with app.app_context():
        db.session.add(SystemDeployment(system_id=_finding("CVE-2026-7002").system_id, product_version_id=version.id))
        db.session.commit()
    resp = client.put("/api/sla_policy", json={**policy, "recompute_open": True}, headers=h)
    assert resp.status_code == 200, resp.get_json()
    _assert_finding(app, "CVE-2026-7002", None, 10)
