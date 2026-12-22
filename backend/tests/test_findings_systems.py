"""v4 step 1: systems and findings.

A vulnerability is the CVE; a finding is that CVE in a specific system and
carries the workflow. Teams are isolated. Risk acceptance takes effect without
Admin approval; the Admin sign-off is a separate audit record.
"""

from __future__ import annotations

import io
from datetime import UTC, datetime, timedelta

import pytest

from backend.database import db
from backend.models import AuditLog, Finding, Product, ProductVersion, System, Team, UserTeam, Vulnerability


def _in_days(n):
    return (datetime.now(UTC) + timedelta(days=n)).isoformat()


@pytest.fixture()
def world(app, user_factory, admin_user):
    with app.app_context():
        team_a = Team(name="Alpha", slug="alpha", is_default=False)
        team_b = Team(name="Bravo", slug="bravo", is_default=False)
        db.session.add_all([team_a, team_b])
        db.session.flush()
        crit = Vulnerability(title="Heap overflow in libfoo", cve_id="CVE-2099-1001", severity="Critical")
        low = Vulnerability(title="Info leak in libbar", cve_id="CVE-2099-1002", severity="Low")
        db.session.add_all([crit, low])
        db.session.flush()
        sys_b = System(name="db-b-01", system_type="host", identifier="db-b-01", team_id=team_b.id)
        db.session.add(sys_b)
        db.session.flush()
        finding_b = Finding(vulnerability_id=crit.id, system_id=sys_b.id, team_id=team_b.id, status="Open")
        db.session.add(finding_b)
        db.session.commit()
        ids = {
            "team_a": team_a.id,
            "team_b": team_b.id,
            "crit": crit.id,
            "low": low.id,
            "sys_b": sys_b.id,
            "finding_b": finding_b.id,
        }

    analyst = user_factory(role="Analyst")
    analyst_b = user_factory(role="Analyst")
    viewer = user_factory(role="Viewer")
    with app.app_context():
        for user, team in ((analyst, ids["team_a"]), (analyst_b, ids["team_b"]), (viewer, ids["team_a"])):
            UserTeam.query.filter_by(user_id=user.id).delete()
            db.session.add(UserTeam(user_id=user.id, team_id=team, is_default=True))
        db.session.commit()
    ids.update(analyst=analyst, analyst_b=analyst_b, viewer=viewer, admin=admin_user)
    return ids


def _make_system(client, headers, **extra):
    body = {"name": "web-01", "system_type": "host", "hostname": "Web-01.corp.example", "environment": "production"}
    body.update(extra)
    resp = client.post("/api/systems", json=body, headers=headers)
    assert resp.status_code == 201, resp.get_json()
    return resp.get_json()


def _make_finding(client, headers, system_id, **extra):
    body = {"system_id": system_id, "cve_id": "CVE-2099-1001", "package_name": "libfoo", "installed_version": "1.2"}
    body.update(extra)
    resp = client.post("/api/findings", json=body, headers=headers)
    assert resp.status_code == 201, resp.get_json()
    return resp.get_json()


# --- systems ---------------------------------------------------------------


def test_system_create_defaults_to_callers_team_and_normalises_identifier(client, auth_header, world):
    h = auth_header(world["analyst"])
    system = _make_system(client, h)
    assert system["team_id"] == world["team_a"]
    assert system["identifier"] == "web-01.corp.example"

    dup = client.post("/api/systems", json={"name": "again", "hostname": "WEB-01.corp.example"}, headers=h)
    assert dup.status_code == 409

    # Another team may have a system with the same identifier.
    other = client.post(
        "/api/systems", json={"name": "web", "hostname": "web-01.corp.example"}, headers=auth_header(world["analyst_b"])
    )
    assert other.status_code == 201


def test_systems_are_isolated_by_team(client, auth_header, world):
    h = auth_header(world["analyst"])
    _make_system(client, h)
    names = [s["name"] for s in client.get("/api/systems", headers=h).get_json()["items"]]
    assert names == ["web-01"]
    assert client.get(f"/api/systems/{world['sys_b']}", headers=h).status_code == 404
    assert client.patch(f"/api/systems/{world['sys_b']}", json={"name": "x"}, headers=h).status_code == 404
    assert client.delete(f"/api/systems/{world['sys_b']}", headers=h).status_code == 404
    # Cannot create into a team you are not in.
    resp = client.post("/api/systems", json={"name": "sneaky", "team_id": world["team_b"]}, headers=h)
    assert resp.status_code == 403
    # Admin sees both.
    admin_names = {
        s["name"] for s in client.get("/api/systems", headers=auth_header(world["admin"])).get_json()["items"]
    }
    assert {"web-01", "db-b-01"} <= admin_names


def test_viewer_cannot_write_systems_or_findings(client, auth_header, world):
    h = auth_header(world["viewer"])
    assert client.get("/api/systems", headers=h).status_code == 200
    assert client.post("/api/systems", json={"name": "x"}, headers=h).status_code == 403
    assert client.post("/api/findings", json={"system_id": 1, "cve_id": "CVE-2099-1001"}, headers=h).status_code == 403


def test_moving_a_system_moves_its_findings(app, client, auth_header, world):
    admin = auth_header(world["admin"])
    resp = client.patch(f"/api/systems/{world['sys_b']}", json={"team_id": world["team_a"]}, headers=admin)
    assert resp.status_code == 200, resp.get_json()
    with app.app_context():
        assert db.session.get(Finding, world["finding_b"]).team_id == world["team_a"]
    visible = client.get("/api/findings", headers=auth_header(world["analyst"])).get_json()
    assert [f["id"] for f in visible["items"]] == [world["finding_b"]]


def test_deployments_require_a_visible_product_version(app, client, auth_header, world, admin_user):
    with app.app_context():
        pa = Product(name="App A", team_id=world["team_a"], created_by=admin_user.id)
        pb = Product(name="App B", team_id=world["team_b"], created_by=admin_user.id)
        db.session.add_all([pa, pb])
        db.session.flush()
        va, vb = ProductVersion(product_id=pa.id, version="2.0"), ProductVersion(product_id=pb.id, version="9.9")
        db.session.add_all([va, vb])
        db.session.commit()
        va_id, vb_id = va.id, vb.id
    h = auth_header(world["analyst"])
    system = _make_system(client, h)
    ok = client.post(f"/api/systems/{system['id']}/deployments", json={"product_version_id": va_id}, headers=h)
    assert ok.status_code == 201 and ok.get_json()["product_name"] == "App A"
    assert (
        client.post(
            f"/api/systems/{system['id']}/deployments", json={"product_version_id": va_id}, headers=h
        ).status_code
        == 409
    )
    assert (
        client.post(
            f"/api/systems/{system['id']}/deployments", json={"product_version_id": vb_id}, headers=h
        ).status_code
        == 404
    )
    detail = client.get(f"/api/systems/{system['id']}", headers=h).get_json()
    assert [d["version"] for d in detail["deployments"]] == ["2.0"]


# --- findings --------------------------------------------------------------


def test_finding_create_inherits_severity_and_sla(client, auth_header, world):
    h = auth_header(world["analyst"])
    system = _make_system(client, h)
    finding = _make_finding(client, h, system["id"])
    assert finding["team_id"] == world["team_a"]
    assert finding["severity"] == "Critical" and finding["severity_override"] is None
    assert finding["vulnerability"]["cve_id"] == "CVE-2099-1001"
    due = datetime.fromisoformat(finding["sla_due_at"])
    first = datetime.fromisoformat(finding["first_seen_at"])
    assert (due - first).days == 7  # default Critical SLA
    assert finding["sla_state"] == "due_soon"  # 7 days is inside the 7-day warning window

    again = client.post("/api/findings", json={"system_id": system["id"], "cve_id": "CVE-2099-1001"}, headers=h)
    assert again.status_code == 409
    assert again.get_json()["details"]["finding_id"] == finding["id"]


def test_finding_needs_known_vulnerability_and_visible_system(client, auth_header, world):
    h = auth_header(world["analyst"])
    system = _make_system(client, h)
    missing = client.post("/api/findings", json={"system_id": system["id"], "cve_id": "CVE-2099-9999"}, headers=h)
    assert missing.status_code == 404
    other = client.post("/api/findings", json={"system_id": world["sys_b"], "cve_id": "CVE-2099-1002"}, headers=h)
    assert other.status_code == 404


def test_findings_are_isolated_by_team(client, auth_header, world):
    h = auth_header(world["analyst"])
    fid = world["finding_b"]
    assert client.get("/api/findings", headers=h).get_json()["total"] == 0
    assert client.get(f"/api/findings/{fid}", headers=h).status_code == 404
    assert client.patch(f"/api/findings/{fid}", json={"status": "Closed"}, headers=h).status_code == 404
    assert client.get(f"/api/findings/{fid}/comments", headers=h).status_code == 404
    assert (
        client.post(
            f"/api/findings/{fid}/risk-acceptance",
            json={"reason": "compensating control in place", "until": _in_days(30)},
            headers=h,
        ).status_code
        == 404
    )
    bulk = client.post("/api/findings/bulk", json={"ids": [fid], "status": "Closed"}, headers=h).get_json()
    assert bulk == {"updated": 0, "not_found": [fid], "errors": []}
    assert client.get(f"/api/findings/{fid}", headers=auth_header(world["analyst_b"])).status_code == 200


def test_severity_override_needs_reason_and_reslas(client, auth_header, world):
    h = auth_header(world["analyst"])
    system = _make_system(client, h)
    finding = _make_finding(client, h, system["id"])
    url = f"/api/findings/{finding['id']}"

    no_reason = client.patch(url, json={"severity_override": "Low"}, headers=h)
    assert no_reason.status_code == 400 and no_reason.get_json()["field"] == "severity_override_reason"

    resp = client.patch(
        url, json={"severity_override": "Low", "severity_override_reason": "Not internet-facing"}, headers=h
    )
    body = resp.get_json()
    assert body["severity"] == "Low" and body["vulnerability_severity"] == "Critical"
    assert body["severity_override_by"]["id"] == world["analyst"].id
    first = datetime.fromisoformat(body["first_seen_at"])
    assert (datetime.fromisoformat(body["sla_due_at"]) - first).days == 60

    # Filters use the effective severity.
    assert client.get("/api/findings?severity=Low", headers=h).get_json()["total"] == 1
    assert client.get("/api/findings?severity=Critical", headers=h).get_json()["total"] == 0

    cleared = client.patch(url, json={"severity_override": None}, headers=h).get_json()
    assert cleared["severity"] == "Critical" and cleared["severity_override_reason"] is None


def test_status_changes_set_resolved_at_and_sla_state(client, auth_header, world):
    h = auth_header(world["analyst"])
    finding = _make_finding(client, h, _make_system(client, h)["id"])
    resolved = client.patch(f"/api/findings/{finding['id']}", json={"status": "Resolved"}, headers=h).get_json()
    assert resolved["resolved_at"] and resolved["sla_state"] == "met"
    reopened = client.patch(f"/api/findings/{finding['id']}", json={"status": "Open"}, headers=h).get_json()
    assert reopened["resolved_at"] is None
    bad = client.patch(f"/api/findings/{finding['id']}", json={"status": "Accepted Risk"}, headers=h)
    assert bad.status_code == 400


def test_assignee_must_be_in_the_findings_team(client, auth_header, world):
    h = auth_header(world["analyst"])
    finding = _make_finding(client, h, _make_system(client, h)["id"])
    url = f"/api/findings/{finding['id']}"
    assert client.patch(url, json={"assigned_to": world["analyst_b"].id}, headers=h).status_code == 400
    assert client.patch(url, json={"assigned_to": world["viewer"].id}, headers=h).status_code == 400
    ok = client.patch(url, json={"assigned_to": world["analyst"].id}, headers=h).get_json()
    assert ok["assignee"]["username"] == world["analyst"].username
    mine = client.get("/api/findings?assigned_to=me", headers=h).get_json()
    assert mine["total"] == 1


def test_list_filters_and_search(client, auth_header, world):
    h = auth_header(world["analyst"])
    web = _make_system(client, h)
    img = _make_system(
        client,
        h,
        name="api image",
        system_type="image",
        image_ref="registry/api:1.4",
        hostname=None,
        environment="staging",
    )
    _make_finding(client, h, web["id"])
    _make_finding(client, h, img["id"], cve_id="CVE-2099-1002", package_name="libbar")

    def total(qs):
        resp = client.get(f"/api/findings?{qs}", headers=h)
        assert resp.status_code == 200, resp.get_json()
        return resp.get_json()["total"]

    assert total("") == 2
    assert total("system_type=image") == 1
    assert total("environment=production") == 1
    assert total("search=libbar") == 1
    assert total("search=api%20image") == 1
    assert total("search=CVE-2099-1001") == 1
    assert total(f"system_id={web['id']}") == 1
    assert total("status=Open,In%20Progress") == 2
    assert total("sla_state=due_soon") == 1  # Critical: 7 days
    assert total("sla_state=on_track") == 1  # Low: 60 days
    assert total("sla_state=breached") == 0
    sev = [f["severity"] for f in client.get("/api/findings?sort=severity&order=desc", headers=h).get_json()["items"]]
    assert sev == ["Critical", "Low"]
    assert client.get("/api/findings?sla_state=late", headers=h).status_code == 400
    assert client.get("/api/findings?sort=nope", headers=h).status_code == 400

    counts = {s["name"]: s["open_by_severity"] for s in client.get("/api/systems", headers=h).get_json()["items"]}
    assert counts["web-01"]["Critical"] == 1 and counts["api image"]["Low"] == 1


def test_bulk_update(client, auth_header, world):
    h = auth_header(world["analyst"])
    web = _make_system(client, h)
    f1 = _make_finding(client, h, web["id"])
    f2 = _make_finding(client, h, web["id"], cve_id="CVE-2099-1002")
    resp = client.post("/api/findings/bulk", json={"ids": [f1["id"], f2["id"]], "status": "In Progress"}, headers=h)
    assert resp.get_json() == {"updated": 2, "not_found": [], "errors": []}
    assert client.get("/api/findings?status=In%20Progress", headers=h).get_json()["total"] == 2
    errs = client.post("/api/findings/bulk", json={"ids": [f1["id"]], "assigned_to": world["analyst_b"].id}, headers=h)
    assert errs.get_json()["errors"][0]["id"] == f1["id"]


# --- risk acceptance and sign-off -----------------------------------------


def test_risk_acceptance_works_without_signoff_and_signoff_is_audited(app, client, auth_header, world):
    h = auth_header(world["analyst"])
    finding = _make_finding(client, h, _make_system(client, h)["id"])
    url = f"/api/findings/{finding['id']}"

    short = client.post(f"{url}/risk-acceptance", json={"reason": "meh", "until": _in_days(30)}, headers=h)
    assert short.status_code == 400
    too_long = client.post(
        f"{url}/risk-acceptance", json={"reason": "compensating WAF rule", "until": _in_days(400)}, headers=h
    )
    assert too_long.status_code == 400

    accepted = client.post(
        f"{url}/risk-acceptance",
        json={"reason": "compensating WAF rule blocks the path", "until": _in_days(30)},
        headers=h,
    )
    body = accepted.get_json()
    # In effect immediately: the SLA is paused without any Admin action.
    assert body["risk_accepted"] is True and body["sla_state"] == "accepted"
    assert body["risk_signed_off"] is False
    assert client.get("/api/findings?risk_signed_off=false", headers=h).get_json()["total"] == 1

    # Only Admins sign off.
    assert client.post(f"{url}/risk-signoff", json={"note": "ok"}, headers=h).status_code == 403
    signed = client.post(
        f"{url}/risk-signoff", json={"note": "Reviewed with app owner"}, headers=auth_header(world["admin"])
    ).get_json()
    assert signed["risk_signed_off"] is True
    assert signed["risk_signoff_by"]["id"] == world["admin"].id
    assert signed["risk_signoff_note"] == "Reviewed with app owner"
    assert client.get("/api/findings?risk_signed_off=true", headers=h).get_json()["total"] == 1

    # Re-accepting replaces the acceptance and clears the old sign-off.
    renewed = client.post(
        f"{url}/risk-acceptance",
        json={"reason": "WAF rule still in place, vendor patch Q3", "until": _in_days(60)},
        headers=h,
    )
    assert renewed.get_json()["risk_signed_off"] is False

    # Revoking clears both and restarts the clock.
    client.post(f"{url}/risk-signoff", json={}, headers=auth_header(world["admin"]))
    revoked = client.delete(f"{url}/risk-acceptance", headers=h).get_json()
    assert revoked["risk_accepted"] is False and revoked["risk_signoff_at"] is None
    assert revoked["sla_state"] == "due_soon"

    with app.app_context():
        actions = [
            a.action
            for a in AuditLog.query.filter_by(table_name="findings", record_id=finding["id"]).order_by(AuditLog.id)
        ]
    assert actions == [
        "finding.create",
        "finding.risk_accepted",
        "finding.risk_signed_off",
        "finding.risk_accepted",
        "finding.risk_signed_off",
        "finding.risk_revoked",
    ]


def test_signoff_requires_an_active_acceptance(client, auth_header, world):
    admin = auth_header(world["admin"])
    resp = client.post(f"/api/findings/{world['finding_b']}/risk-signoff", json={}, headers=admin)
    assert resp.status_code == 409


def test_withdrawing_signoff_keeps_the_acceptance(client, auth_header, world):
    h = auth_header(world["analyst"])
    admin = auth_header(world["admin"])
    finding = _make_finding(client, h, _make_system(client, h)["id"])
    url = f"/api/findings/{finding['id']}"
    client.post(f"{url}/risk-acceptance", json={"reason": "isolated network segment", "until": _in_days(10)}, headers=h)
    client.post(f"{url}/risk-signoff", json={}, headers=admin)
    body = client.delete(f"{url}/risk-signoff", headers=admin).get_json()
    assert body["risk_accepted"] is True and body["risk_signed_off"] is False


# --- comments and attachments ----------------------------------------------


def test_comments_and_attachments(client, auth_header, world):
    h = auth_header(world["analyst"])
    finding = _make_finding(client, h, _make_system(client, h)["id"])
    url = f"/api/findings/{finding['id']}"

    c = client.post(f"{url}/comments", json={"body": "Patched in staging"}, headers=h)
    assert c.status_code == 201
    assert [x["body"] for x in client.get(f"{url}/comments", headers=h).get_json()["items"]] == ["Patched in staging"]
    # Viewers read but cannot write.
    v = auth_header(world["viewer"])
    assert client.get(f"{url}/comments", headers=v).status_code == 200
    assert client.post(f"{url}/comments", json={"body": "x"}, headers=v).status_code == 403

    bad = client.post(
        f"{url}/attachments",
        data={"file": (io.BytesIO(b"<svg/>"), "x.svg")},
        headers=h,
        content_type="multipart/form-data",
    )
    assert bad.status_code == 400
    up = client.post(
        f"{url}/attachments",
        data={"file": (io.BytesIO(b"scan output"), "scan.txt")},
        headers=h,
        content_type="multipart/form-data",
    )
    assert up.status_code == 201, up.get_json()
    att = up.get_json()
    dl = client.get(att["download_url"], headers=h)
    assert dl.status_code == 200 and dl.data == b"scan output"
    assert dl.headers["Content-Type"] == "application/octet-stream"
    assert client.get(att["download_url"], headers=auth_header(world["analyst_b"])).status_code == 404
    assert client.delete(f"{url}/attachments/{att['id']}", headers=h).status_code == 204

    detail = client.get(url, headers=h).get_json()
    assert detail["comment_count"] == 1 and detail["attachment_count"] == 0
    assert client.delete(url, headers=h).status_code == 204
    assert client.get(url, headers=h).status_code == 404


def test_inventory_quality_retirement_and_merge_conflicts(client, auth_header, world):
    h = auth_header(world["analyst"])
    first = _make_system(client, h)["id"]
    second = _make_system(client, h, name="two", hostname="two", owner_id=world["analyst"].id)["id"]
    for sid in (first, second):
        _make_finding(client, h, sid)
    db.session.get(System, first).last_seen_at = datetime.now(UTC) - timedelta(days=31)
    db.session.commit()

    def ids(quality):
        return [
            row["id"]
            for row in client.get(
                "/api/systems", query_string={"quality": quality, "is_active": "true"}, headers=h
            ).get_json()["items"]
        ]

    assert ids("stale") == ids("unowned") == [first]
    assert ids("never") == [second]
    assert set(ids("gaps")) == {first, second}
    url = f"/api/systems/{first}"
    assert client.post(url + "/merge", json={"target_id": second}, headers=h).status_code == 409
    assert (
        client.post(url + "/merge", json={"target_id": world["sys_b"]}, headers=auth_header(world["admin"])).status_code
        == 409
    )
    for active in (False, True):
        assert client.patch(url, json={"is_active": active}, headers=h).status_code == 200
        assert (first in ids("gaps")) == active
        assert client.get(url, headers=h).get_json()["open_total"] == 1


def test_campaign_progress_and_team_scope(client, auth_header, world):
    a, b, v, admin = [auth_header(world[k]) for k in ("analyst", "analyst_b", "viewer", "admin")]
    system = _make_system(client, a)
    f = _make_finding(client, a, system["id"])
    second = _make_finding(client, a, system["id"], cve_id="CVE-2099-1002")
    url = "/api/findings/campaigns"
    payload = {
        "name": "Patch rollout",
        "owner_id": world["analyst"].id,
        "deadline": "2000-01-01",
        "finding_ids": [f["id"]],
    }
    assert client.post(url, json=payload, headers=v).status_code == 403
    assert client.post(url, json=payload, headers=b).status_code == 404
    assert client.post(url, json={**payload, "owner_id": world["analyst_b"].id}, headers=a).status_code == 400
    assert (
        client.post(url, json={**payload, "finding_ids": [f["id"], world["finding_b"]]}, headers=admin).status_code
        == 400
    )
    res = client.post(url, json=payload, headers=a)
    assert res.status_code == 201, res.get_json()
    campaign = res.get_json()
    cid = campaign["id"]
    assert campaign["overdue"] and campaign["total"] == 1 and campaign["completed"] == 0
    assert not client.get(url, headers=b).get_json()["items"]
    assert client.patch(f"{url}/{cid}", headers=b, json={"name": "test"}).status_code == 404
    update = client.patch(
        f"{url}/{cid}", headers=a, json={"finding_ids": [second["id"], f["id"]], "deadline": "2099-01-01"}
    ).get_json()
    assert update["total"] == 2 and not update["overdue"]
    query = f"/api/findings?campaign_id={cid}"
    assert client.get(query, headers=v).get_json()["total"] == 2
    assert client.get(query, headers=b).get_json()["total"] == 0
    for status, count in [("Resolved", 1), ("In Progress", 0)]:
        assert client.patch(f"/api/findings/{f['id']}", headers=a, json={"status": status}).status_code == 200
        assert client.get(url, headers=v).get_json()["items"][0]["completed"] == count
    assert (
        client.patch(f"/api/systems/{system['id']}", headers=admin, json={"team_id": world["team_b"]}).status_code
        == 200
    )
    assert client.get(url, headers=v).get_json()["items"][0]["total"] == 0


def test_independent_approval_required(app, client, auth_header, world, user_factory):
    from backend.services.risk_acceptance import expire_risk_acceptances

    app.config["RISK_APPROVAL_SEVERITIES"] = {"Critical"}
    a = auth_header(world["admin"])
    other = auth_header(user_factory(role="Admin"))
    url = f"/api/findings/{world['finding_b']}"
    request = {"reason": "Compensating control", "until": _in_days(7)}
    body = client.post(url + "/risk-acceptance", headers=a, json=request).get_json()
    assert body["risk_approval_pending"] and not body["risk_accepted"] and body["sla_state"] != "accepted"
    assert client.get("/api/findings/summary", headers=a).get_json()["risk"]["awaiting_signoff"] == 1
    assert client.get("/api/findings?risk_signed_off=false", headers=a).get_json()["total"] == 1
    assert client.post(url + "/risk-signoff", headers=a, json={}).status_code == 403
    app.config["RISK_APPROVAL_SEVERITIES"] = set()
    approved = client.post(url + "/risk-signoff", headers=other, json={}).get_json()
    assert approved["risk_signed_off"] and approved["sla_state"] == "accepted"
    assert client.get("/api/findings?risk_signed_off=false", headers=a).get_json()["total"] == 0
    withdrawn = client.delete(url + "/risk-signoff", headers=other).get_json()
    assert not withdrawn["risk_accepted"] and withdrawn["risk_approval_pending"]
    assert expire_risk_acceptances(datetime.now(UTC) + timedelta(days=8))["expired"] == 1
    assert client.post(url + "/risk-signoff", headers=other, json={}).status_code == 409
