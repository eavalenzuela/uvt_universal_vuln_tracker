"""v4 step 4: the vulnerability catalog's finding numbers and products per
version. Every number is scoped to the caller's teams."""

from __future__ import annotations

from backend.database import db
from backend.models import System, Vulnerability
from backend.tests.test_finding_ingest import NESSUS, _import, teams  # noqa: F401  (fixture)


def _vuln_id(app, cve):
    with app.app_context():
        return Vulnerability.query.filter_by(cve_id=cve).one().id


def _by_cve(resp):
    assert resp.status_code == 200, resp.get_json()
    return {row["cve_id"]: row for row in resp.get_json()["items"]}


def _setup(app, client, auth_header, teams):  # noqa: F811
    ha, hb = auth_header(teams["analyst_a"]), auth_header(teams["analyst_b"])
    _import(client, ha, "nessus", NESSUS, "a.nessus")  # web-01: 0001, 0002; db-01: 0003
    _import(client, hb, "nessus", NESSUS, "b.nessus")  # team B's own copies
    # A second team-A system with CVE-2099-0001.
    sys2 = client.post("/api/systems", json={"name": "web-02", "system_type": "host", "hostname": "web-02"}, headers=ha)
    assert sys2.status_code == 201, sys2.get_json()
    f = client.post("/api/findings", json={"system_id": sys2.get_json()["id"], "cve_id": "CVE-2099-0001"}, headers=ha)
    assert f.status_code == 201, f.get_json()
    # A catalog entry nobody has.
    v = client.post(
        "/api/vulnerabilities", json={"title": "Not here", "cve_id": "CVE-2099-0999", "severity": "Low"}, headers=ha
    )
    assert v.status_code == 201, v.get_json()
    return ha, hb


def test_catalog_rows_carry_team_scoped_finding_counts(app, client, auth_header, teams):  # noqa: F811
    ha, hb = _setup(app, client, auth_header, teams)
    rows_a = _by_cve(client.get("/api/vulnerabilities?page_size=50", headers=ha))
    assert rows_a["CVE-2099-0001"]["findings"] == {"open_findings": 2, "total_findings": 2, "affected_systems": 2}
    assert rows_a["CVE-2099-0003"]["findings"]["affected_systems"] == 1
    assert rows_a["CVE-2099-0999"]["findings"]["open_findings"] == 0
    # Imported CVEs are shared catalog rows; team B can open the same one.
    with app.app_context():
        assert Vulnerability.query.filter_by(cve_id="CVE-2099-0001").one().team_id is None
    # Team B sees only its own system for the same CVE.
    rows_b = _by_cve(client.get("/api/vulnerabilities?page_size=50", headers=hb))
    assert rows_b["CVE-2099-0001"]["findings"]["affected_systems"] == 1


def test_catalog_filters_and_sorts_by_systems(app, client, auth_header, teams):  # noqa: F811
    ha, _ = _setup(app, client, auth_header, teams)
    mine = _by_cve(client.get("/api/vulnerabilities?in_environment=true&page_size=50", headers=ha))
    assert set(mine) == {"CVE-2099-0001", "CVE-2099-0002", "CVE-2099-0003"}
    ordered = client.get("/api/vulnerabilities?sort=affected_systems&order=desc&page_size=50", headers=ha).get_json()
    assert ordered["items"][0]["cve_id"] == "CVE-2099-0001"
    assert ordered["items"][-1]["cve_id"] == "CVE-2099-0999"
    assert ordered["total"] == 4
    # Resolved findings drop out of "in my environment".
    with app.app_context():
        web02 = System.query.filter_by(name="web-02").one().id
    fid = next(f["id"] for f in client.get(f"/api/findings?system_id={web02}", headers=ha).get_json()["items"])
    assert client.patch(f"/api/findings/{fid}", json={"status": "Resolved"}, headers=ha).status_code == 200
    rows = _by_cve(client.get("/api/vulnerabilities?page_size=50", headers=ha))
    assert rows["CVE-2099-0001"]["findings"] == {"open_findings": 1, "total_findings": 2, "affected_systems": 1}
    assert client.get("/api/vulnerabilities?in_environment=maybe", headers=ha).status_code == 400


def test_vulnerability_detail_includes_finding_counts(app, client, auth_header, teams):  # noqa: F811
    ha, hb = _setup(app, client, auth_header, teams)
    vid = _vuln_id(app, "CVE-2099-0001")
    assert client.get(f"/api/vulnerabilities/{vid}", headers=ha).get_json()["findings"]["affected_systems"] == 2
    assert client.get(f"/api/vulnerabilities/{vid}", headers=hb).get_json()["findings"]["affected_systems"] == 1


def test_product_vulnerabilities_per_version(app, client, auth_header, teams):  # noqa: F811
    ha, hb = _setup(app, client, auth_header, teams)
    product = client.post("/api/products", json={"name": "Payments", "team_id": teams["a"]}, headers=ha).get_json()
    v1 = client.post(f"/api/products/{product['id']}/versions", json={"version": "1.0"}, headers=ha).get_json()
    v2 = client.post(f"/api/products/{product['id']}/versions", json={"version": "1.1"}, headers=ha).get_json()
    vid = _vuln_id(app, "CVE-2099-0003")
    assert client.post(
        f"/api/vulnerabilities/{vid}/versions", json={"product_version_ids": [v1["id"]]}, headers=ha
    ).status_code in (200, 201)
    with app.app_context():
        db01 = System.query.filter_by(name="db-01", team_id=teams["a"]).one().id
    assert (
        client.post(f"/api/systems/{db01}/deployments", json={"product_version_id": v1["id"]}, headers=ha).status_code
        == 201
    )

    body = client.get(f"/api/products/{product['id']}/vulnerabilities", headers=ha).get_json()
    versions = {e["version"]: e for e in body["versions"]}
    assert versions["1.0"]["affected_count"] == 1 and versions["1.0"]["deployed_systems"] == 1
    assert versions["1.0"]["items"][0]["vulnerability"]["cve_id"] == "CVE-2099-0003"
    assert versions["1.0"]["items"][0]["owner"] is None and versions["1.0"]["items"][0]["sla_due_at"] is None
    assert versions["1.1"]["affected_count"] == 0 and versions["1.1"]["items"] == []
    assert v2["id"] == versions["1.1"]["product_version_id"]
    # Another team cannot see the product, and its catalog count ignores it.
    assert client.get(f"/api/products/{product['id']}/vulnerabilities", headers=hb).status_code == 404
    assert (
        _by_cve(client.get("/api/vulnerabilities?page_size=50", headers=ha))["CVE-2099-0003"]["affected_versions_count"]
        == 1
    )
    assert (
        _by_cve(client.get("/api/vulnerabilities?page_size=50", headers=hb))["CVE-2099-0003"]["affected_versions_count"]
        == 0
    )


def test_cvss_vector_and_cwe_are_editable(app, client, auth_header, teams, admin_user):  # noqa: F811
    # A shared CVE: an Admin edits it (v4.7.1); the Analyst who added it cannot.
    vid = client.post(
        "/api/vulnerabilities",
        json={"title": "Edit me", "cve_id": "CVE-2099-0777"},
        headers=auth_header(teams["analyst_a"]),
    ).get_json()["id"]
    h = auth_header(admin_user)
    ok = client.put(
        f"/api/vulnerabilities/{vid}",
        json={"cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "cwe_id": "cwe-79"},
        headers=h,
    )
    assert ok.status_code == 200, ok.get_json()
    body = client.get(f"/api/vulnerabilities/{vid}", headers=h).get_json()
    assert body["cwe_id"] == "CWE-79" and body["cvss_vector"].startswith("CVSS:3.1/")
    assert client.put(f"/api/vulnerabilities/{vid}", json={"cwe_id": "XSS"}, headers=h).status_code == 400
    assert client.put(f"/api/vulnerabilities/{vid}", json={"cwe_id": ""}, headers=h).status_code == 200


def test_shared_cve_does_not_reveal_other_teams_app_versions(app, client, auth_header, teams):  # noqa: F811
    ha, hb = _setup(app, client, auth_header, teams)
    product = client.post("/api/products", json={"name": "Secret App", "team_id": teams["a"]}, headers=ha).get_json()
    pv = client.post(f"/api/products/{product['id']}/versions", json={"version": "9.9"}, headers=ha).get_json()
    vid = _vuln_id(app, "CVE-2099-0001")
    client.post(f"/api/vulnerabilities/{vid}/versions", json={"product_version_ids": [pv["id"]]}, headers=ha)
    av = client.post("/api/attack_vectors", json={"name": "Network"}, headers=ha)
    av_id = (
        av.get_json()["id"]
        if av.status_code == 201
        else client.get("/api/attack_vectors", headers=ha).get_json()[0]["id"]
    )
    assert client.post(
        f"/api/vulnerabilities/{vid}/attack_vectors",
        json={"mappings": [{"attack_vector_id": av_id, "product_version_id": pv["id"]}]},
        headers=ha,
    ).status_code in (200, 201)

    mine = client.get(f"/api/vulnerabilities/{vid}", headers=ha).get_json()
    assert [m["version"] for m in mine["affected_versions"]] == ["9.9"]
    assert len(mine["attack_vectors"]) == 1
    theirs = client.get(f"/api/vulnerabilities/{vid}", headers=hb)
    assert theirs.status_code == 200  # the CVE itself is shared
    assert theirs.get_json()["affected_versions"] == [] and theirs.get_json()["attack_vectors"] == []
    assert client.get(f"/api/vulnerabilities/{vid}/attack_vectors", headers=hb).get_json() == []
    mapping_id = mine["affected_versions"][0]["id"]
    av_mapping_id = mine["attack_vectors"][0]["id"]
    # Team B can neither change nor delete team A's links, nor link to A's version.
    assert (
        client.patch(
            f"/api/vulnerabilities/{vid}/versions/{mapping_id}", json={"affected": False}, headers=hb
        ).status_code
        == 404
    )
    assert client.delete(f"/api/vulnerabilities/{vid}/versions/{mapping_id}", headers=hb).status_code == 404
    assert client.delete(f"/api/vulnerabilities/{vid}/attack_vectors/{av_mapping_id}", headers=hb).status_code == 404
    assert (
        client.post(
            f"/api/vulnerabilities/{vid}/attack_vectors",
            json={"mappings": [{"attack_vector_id": av_id, "product_version_id": pv["id"]}]},
            headers=hb,
        ).status_code
        == 400
    )
    added = client.post(
        f"/api/vulnerabilities/{vid}/versions", json={"product_version_ids": [pv["id"]]}, headers=hb
    ).get_json()
    assert added["added"] == 0
    assert client.get(f"/api/vulnerabilities/{vid}", headers=ha).get_json()["affected_versions"][0]["affected"] is True


def test_product_filter_ignores_other_teams_products(app, client, auth_header, teams):  # noqa: F811
    ha, hb = _setup(app, client, auth_header, teams)
    product = client.post("/api/products", json={"name": "A only", "team_id": teams["a"]}, headers=ha).get_json()
    pv = client.post(f"/api/products/{product['id']}/versions", json={"version": "1"}, headers=ha).get_json()
    client.post(
        f"/api/vulnerabilities/{_vuln_id(app, 'CVE-2099-0001')}/versions",
        json={"product_version_ids": [pv["id"]]},
        headers=ha,
    )
    assert client.get(f"/api/vulnerabilities?product_id={product['id']}", headers=ha).get_json()["total"] == 1
    assert client.get(f"/api/vulnerabilities?product_id={product['id']}", headers=hb).get_json()["total"] == 0
