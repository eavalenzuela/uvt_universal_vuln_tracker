"""v4 step 7 (v4.9.0): a system running an affected app version gets the
finding; moving to a fixed version resolves it."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from backend.database import db
from backend.models import (
    AuditLog,
    Finding,
    FindingObservation,
    Product,
    ProductVersion,
    System,
    SystemDeployment,
    Team,
    Vulnerability,
    VulnerabilityVersion,
)
from backend.services.deployment_findings import sync_all_deployment_findings, sync_deployment_findings
from backend.services.team_scope import ensure_default_team


@pytest.fixture()
def estate(app, user_factory):
    """App 1.0 is affected by a Critical CVE; 1.1 is the fix. One system."""
    analyst = user_factory(role="Analyst")
    with app.app_context():
        team = ensure_default_team()
        app_ = Product(name="Portal", team_id=team.id)
        db.session.add(app_)
        db.session.flush()
        v10 = ProductVersion(product_id=app_.id, version="1.0")
        v11 = ProductVersion(product_id=app_.id, version="1.1")
        cve = Vulnerability(title="RCE in Portal", cve_id="CVE-2099-7001", severity="Critical")
        other = Vulnerability(title="XSS in Portal", cve_id="CVE-2099-7002", severity="Low")
        system = System(name="web-01", system_type="host", identifier="web-01", team_id=team.id)
        db.session.add_all([v10, v11, cve, other, system])
        db.session.flush()
        link = VulnerabilityVersion(
            vulnerability_id=cve.id, product_version_id=v10.id, affected=True, fixed_in_version="1.1"
        )
        db.session.add(link)
        db.session.commit()
        ids = {
            "team": team.id,
            "product": app_.id,
            "v10": v10.id,
            "v11": v11.id,
            "cve": cve.id,
            "other": other.id,
            "system": system.id,
            "link": link.id,
        }
    ids["analyst"] = analyst
    return ids


def _finding(app, ids, vuln="cve"):
    with app.app_context():
        f = Finding.query.filter_by(vulnerability_id=ids[vuln], system_id=ids["system"]).first()
        if f is not None:
            db.session.expunge(f)
        return f


def _deploy(client, h, ids, version):
    resp = client.post(
        f"/api/systems/{ids['system']}/deployments", json={"product_version_id": ids[version]}, headers=h
    )
    assert resp.status_code == 201, resp.get_json()
    return resp.get_json()


def test_running_an_affected_version_creates_the_finding(app, client, auth_header, estate):
    h = auth_header(estate["analyst"])
    body = _deploy(client, h, estate, "v10")
    assert body["findings_created"] == 1 and body["product_name"] == "Portal"
    f = _finding(app, estate)
    assert f.status == "Open" and f.source == "deployment:Portal 1.0"
    assert f.team_id == estate["team"] and f.sla_due_at is not None
    assert f.created_by == estate["analyst"].id
    with app.app_context():
        obs = FindingObservation.query.filter_by(finding_id=f.id).all()
        assert [o.source_ref for o in obs] == [f"product_version:{estate['v10']}"]
        assert AuditLog.query.filter_by(action="finding.create", record_id=f.id).count() == 1
        # Idempotent: syncing again changes nothing.
        again = sync_deployment_findings([estate["system"]])
        assert again.as_dict() == {"findings_created": 0, "findings_reopened": 0, "findings_resolved": 0}
    # The system page lists it like any other finding.
    listed = client.get(f"/api/findings?system_id={estate['system']}", headers=h).get_json()
    assert [row["id"] for row in listed["items"]] == [f.id]


def test_moving_to_the_fixed_version_resolves_it_and_back_reopens(app, client, auth_header, estate):
    h = auth_header(estate["analyst"])
    _deploy(client, h, estate, "v10")
    assert _deploy(client, h, estate, "v11")["findings_created"] == 0  # 1.1 is not affected
    with app.app_context():
        dep = SystemDeployment.query.filter_by(system_id=estate["system"], product_version_id=estate["v10"]).one()
        dep_id = dep.id
    resp = client.delete(f"/api/systems/{estate['system']}/deployments/{dep_id}", headers=h)
    assert resp.status_code == 200 and resp.get_json()["findings_resolved"] == 1
    f = _finding(app, estate)
    assert f.status == "Resolved" and f.resolved_at is not None
    with app.app_context():
        audit = AuditLog.query.filter_by(action="finding.auto_resolved", record_id=f.id).one()
        assert "no longer runs" in audit.new_values["reason"]

    # Rolled back to 1.0: the same finding reopens with a fresh clock.
    assert _deploy(client, h, estate, "v10")["findings_reopened"] == 1
    reopened = _finding(app, estate)
    assert reopened.id == f.id and reopened.status == "Open" and reopened.resolved_at is None


def test_two_affected_versions_keep_it_open_until_both_are_gone(app, client, auth_header, estate):
    with app.app_context():
        db.session.add(VulnerabilityVersion(vulnerability_id=estate["cve"], product_version_id=estate["v11"]))
        db.session.commit()
    h = auth_header(estate["analyst"])
    _deploy(client, h, estate, "v10")
    _deploy(client, h, estate, "v11")
    with app.app_context():
        deps = {d.product_version_id: d.id for d in SystemDeployment.query.filter_by(system_id=estate["system"])}
    client.delete(f"/api/systems/{estate['system']}/deployments/{deps[estate['v10']]}", headers=h)
    assert _finding(app, estate).status == "Open"
    client.delete(f"/api/systems/{estate['system']}/deployments/{deps[estate['v11']]}", headers=h)
    assert _finding(app, estate).status == "Resolved"


def test_changing_the_app_level_link_follows_through_to_systems(app, client, auth_header, admin_user, estate):
    h = auth_header(estate["analyst"])
    _deploy(client, h, estate, "v10")
    ha = auth_header(admin_user)
    url = f"/api/vulnerabilities/{estate['cve']}/versions/{estate['link']}"

    # Mitigated in the app's code: systems running it are no longer exposed.
    resp = client.patch(url, json={"mitigation_status": "Mitigated"}, headers=ha)
    assert resp.status_code == 200 and resp.get_json()["findings_resolved"] == 1
    assert _finding(app, estate).status == "Resolved"
    resp = client.patch(url, json={"mitigation_status": "In Progress"}, headers=ha)
    assert resp.get_json()["findings_reopened"] == 1
    assert client.patch(url, json={"affected": False}, headers=ha).get_json()["findings_resolved"] == 1
    assert client.patch(url, json={"affected": True}, headers=ha).get_json()["findings_reopened"] == 1
    # Removing the link resolves it too.
    resp = client.delete(url, headers=ha)
    assert resp.status_code == 200 and resp.get_json()["findings_resolved"] == 1

    # Linking another vulnerability to the running version reaches the system.
    resp = client.post(
        f"/api/vulnerabilities/{estate['other']}/versions", json={"product_version_ids": [estate["v10"]]}, headers=ha
    )
    assert resp.get_json()["added"] == 1 and resp.get_json()["findings_created"] == 1
    assert _finding(app, estate, "other").source == "deployment:Portal 1.0"


def test_findings_from_other_sources_and_closed_ones_are_left_alone(app, client, auth_header, estate):
    with app.app_context():
        db.session.add(
            Finding(
                vulnerability_id=estate["cve"],
                system_id=estate["system"],
                team_id=estate["team"],
                status="Open",
                source="scanner:nessus",
            )
        )
        db.session.add(VulnerabilityVersion(vulnerability_id=estate["other"], product_version_id=estate["v10"]))
        db.session.add(
            Finding(
                vulnerability_id=estate["other"],
                system_id=estate["system"],
                team_id=estate["team"],
                status="Closed",
                source="deployment:Portal 1.0",
            )
        )
        db.session.commit()
    h = auth_header(estate["analyst"])
    body = _deploy(client, h, estate, "v10")
    assert body["findings_created"] == 0 and body["findings_reopened"] == 0
    assert _finding(app, estate).source == "scanner:nessus"  # the scanner owns it
    assert _finding(app, estate, "other").status == "Closed"  # a person's decision
    with app.app_context():
        dep_id = SystemDeployment.query.filter_by(system_id=estate["system"]).one().id
    client.delete(f"/api/systems/{estate['system']}/deployments/{dep_id}", headers=h)
    assert _finding(app, estate).status == "Open"  # the scanner decides when it is gone


def test_a_teams_own_advisory_stays_in_that_team(app, estate):
    with app.app_context():
        other_team = Team(name="Other", slug="other", is_default=False)
        db.session.add(other_team)
        db.session.flush()
        advisory = Vulnerability(title="Scanner check 42", severity="High", team_id=other_team.id)
        db.session.add(advisory)
        db.session.flush()
        db.session.add(VulnerabilityVersion(vulnerability_id=advisory.id, product_version_id=estate["v10"]))
        db.session.add(SystemDeployment(system_id=estate["system"], product_version_id=estate["v10"]))
        db.session.commit()
        result = sync_deployment_findings([estate["system"]])
        assert result.created == 1  # the CVE only
        assert Finding.query.filter_by(vulnerability_id=advisory.id).count() == 0


def test_deleting_the_version_resolves_its_findings(app, client, auth_header, admin_user, estate):
    h = auth_header(estate["analyst"])
    _deploy(client, h, estate, "v10")
    resp = client.delete(f"/api/products/{estate['product']}/versions/{estate['v10']}", headers=auth_header(admin_user))
    assert resp.status_code in (200, 204), resp.get_json()
    assert _finding(app, estate).status == "Resolved"
    with app.app_context():
        assert SystemDeployment.query.filter_by(system_id=estate["system"]).count() == 0


def test_nightly_sync_and_cli_catch_links_made_by_any_path(app, estate):
    with app.app_context():
        db.session.add(SystemDeployment(system_id=estate["system"], product_version_id=estate["v10"]))
        db.session.commit()
    assert _finding(app, estate) is None
    runner = app.test_cli_runner()
    out = runner.invoke(args=["sync-deployment-findings"])
    assert out.exit_code == 0, out.output
    assert "1 created" in out.output
    assert _finding(app, estate).status == "Open"
    with app.app_context():
        # A deployment removed behind the API's back is caught too.
        SystemDeployment.query.delete()
        db.session.commit()
        assert sync_all_deployment_findings().resolved == 1
        db.session.commit()
    assert _finding(app, estate).status == "Resolved"


def test_a_scan_linked_to_a_version_reaches_systems_running_it(app, estate):
    from backend.services.finding_ingest import ingest_results
    from backend.services.vuln_ingest import NormalizedVuln

    with app.app_context():
        db.session.add(SystemDeployment(system_id=estate["system"], product_version_id=estate["v11"]))
        db.session.commit()
        result = ingest_results(
            [NormalizedVuln(cve_id="CVE-2099-7003", title="Found in the 1.1 image", severity="High")],
            source_label="image-scan.json",
            source="scanner:trivy",
            team_id=estate["team"],
            product_version_id=estate["v11"],
        )
        db.session.commit()
        assert result.findings_created == 1
        vuln = Vulnerability.query.filter_by(cve_id="CVE-2099-7003").one()
        f = Finding.query.filter_by(vulnerability_id=vuln.id, system_id=estate["system"]).one()
        assert f.source == "deployment:Portal 1.1" and f.first_seen_at <= datetime.now(timezone.utc)
