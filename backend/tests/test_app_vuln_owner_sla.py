"""v4.0.1: optional owner and SLA due date on vulnerability ↔ product-version
links (app level). Blank by default and never set automatically."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from backend.database import db
from backend.models import AuditLog, Product, ProductVersion, Team, UserTeam, Vulnerability, VulnerabilityVersion


def _in_days(n):
    return (datetime.now(timezone.utc) + timedelta(days=n)).isoformat()


@pytest.fixture()
def link(app, user_factory, admin_user):
    with app.app_context():
        team_a = Team(name="Alpha", slug="alpha", is_default=False)
        team_b = Team(name="Bravo", slug="bravo", is_default=False)
        db.session.add_all([team_a, team_b])
        db.session.flush()
        product = Product(name="Portal", team_id=team_a.id, created_by=admin_user.id)
        db.session.add(product)
        db.session.flush()
        version = ProductVersion(product_id=product.id, version="3.1")
        vuln = Vulnerability(
            title="Deserialization in widget lib", cve_id="CVE-2099-2001", severity="High", team_id=team_a.id
        )
        db.session.add_all([version, vuln])
        db.session.flush()
        mapping = VulnerabilityVersion(vulnerability_id=vuln.id, product_version_id=version.id)
        db.session.add(mapping)
        db.session.commit()
        ids = {"vuln": vuln.id, "mapping": mapping.id, "team_a": team_a.id, "team_b": team_b.id}

    analyst = user_factory(role="Analyst")
    outsider = user_factory(role="Analyst")
    viewer = user_factory(role="Viewer")
    with app.app_context():
        for user, team in ((analyst, ids["team_a"]), (outsider, ids["team_b"]), (viewer, ids["team_a"])):
            UserTeam.query.filter_by(user_id=user.id).delete()
            db.session.add(UserTeam(user_id=user.id, team_id=team, is_default=True))
        db.session.commit()
    ids.update(analyst=analyst, outsider=outsider, viewer=viewer)
    return ids


def _url(link):
    return f"/api/vulnerabilities/{link['vuln']}/versions/{link['mapping']}"


def _detail_row(client, headers, link):
    detail = client.get(f"/api/vulnerabilities/{link['vuln']}", headers=headers).get_json()
    return detail["affected_versions"][0]


def test_owner_and_sla_are_blank_by_default(client, auth_header, link):
    row = _detail_row(client, auth_header(link["analyst"]), link)
    assert row["owner_id"] is None and row["owner"] is None
    assert row["sla_due_at"] is None and row["sla_state"] is None


def test_set_and_clear_owner_and_sla(app, client, auth_header, link):
    h = auth_header(link["analyst"])
    resp = client.patch(_url(link), json={"owner_id": link["analyst"].id, "sla_due_at": _in_days(30)}, headers=h)
    assert resp.status_code == 200, resp.get_json()
    body = resp.get_json()
    assert body["owner"]["username"] == link["analyst"].username
    assert body["sla_state"] == "on_track"

    row = _detail_row(client, h, link)
    assert row["owner_id"] == link["analyst"].id and row["sla_due_at"]

    # Other fields do not touch them.
    client.patch(_url(link), json={"notes": "tracked in sprint 12"}, headers=h)
    assert _detail_row(client, h, link)["owner_id"] == link["analyst"].id

    cleared = client.patch(_url(link), json={"owner_id": None, "sla_due_at": None}, headers=h).get_json()
    assert cleared["owner"] is None and cleared["sla_due_at"] is None and cleared["sla_state"] is None

    with app.app_context():
        audit = next(
            a
            for a in AuditLog.query.filter_by(table_name="vulnerability_versions", action="UPDATE").order_by(
                AuditLog.id
            )
            if (a.new_values or {}).get("mapping_id") == link["mapping"]
        )
        assert audit.new_values["owner_id"] == link["analyst"].id


def test_sla_state_tracks_due_date_and_mitigation(client, auth_header, link):
    h = auth_header(link["analyst"])
    assert client.patch(_url(link), json={"sla_due_at": _in_days(-1)}, headers=h).get_json()["sla_state"] == "breached"
    assert client.patch(_url(link), json={"sla_due_at": _in_days(3)}, headers=h).get_json()["sla_state"] == "due_soon"
    done = client.patch(_url(link), json={"mitigation_status": "Mitigated"}, headers=h).get_json()
    assert done["sla_state"] == "met"


def test_owner_must_be_active_non_viewer_in_products_team(client, auth_header, link, admin_user):
    h = auth_header(link["analyst"])
    for owner, field in ((link["outsider"].id, "owner_id"), (link["viewer"].id, "owner_id"), (999999, "owner_id")):
        resp = client.patch(_url(link), json={"owner_id": owner}, headers=h)
        assert resp.status_code == 400 and resp.get_json()["field"] == field
    assert client.patch(_url(link), json={"owner_id": "me"}, headers=h).status_code == 400
    assert client.patch(_url(link), json={"sla_due_at": "next week"}, headers=h).status_code == 400
    # Admins may own anything.
    assert client.patch(_url(link), json={"owner_id": admin_user.id}, headers=h).status_code == 200


def test_viewer_cannot_set_owner_or_sla(client, auth_header, link):
    resp = client.patch(_url(link), json={"sla_due_at": _in_days(5)}, headers=auth_header(link["viewer"]))
    assert resp.status_code == 403
