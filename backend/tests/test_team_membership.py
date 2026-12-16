"""v4.7.0 team membership: nobody joins a team automatically, a user's first
team is their default and they can change it, records always have a team, a
CVE never has one, and OIDC groups can drive membership of mapped teams."""

from __future__ import annotations

import pytest

from backend.database import db
from backend.models import AuditLog, Product, ProductVersion, System, Team, User, UserTeam, Vulnerability
from backend.services.team_scope import ensure_default_team


def _team(app, slug):
    with app.app_context():
        team = Team(name=slug.title(), slug=slug)
        db.session.add(team)
        db.session.commit()
        return team.id


def _memberships(app, user_id):
    with app.app_context():
        return {m.team_id: m.is_default for m in UserTeam.query.filter_by(user_id=user_id).all()}


# -- nobody is enrolled automatically -----------------------------------------


def test_registered_and_admin_created_users_join_no_team(app, client, admin_user, auth_header):
    reg = client.post(
        "/api/auth/register",
        json={
            "username": "newbie",
            "email": "newbie@example.com",
            "password": "A-long-enough-pass-1",
        },
    )
    assert reg.status_code in (200, 201), reg.get_json()
    created = client.post(
        "/api/users",
        json={
            "username": "plain",
            "email": "plain@example.com",
            "password": "A-long-enough-pass-1",
        },
        headers=auth_header(admin_user),
    )
    assert created.status_code == 201, created.get_json()
    with app.app_context():
        for name in ("newbie", "plain"):
            user = User.query.filter_by(username=name).one()
            assert UserTeam.query.filter_by(user_id=user.id).count() == 0, name


def test_admin_can_place_a_new_user_in_teams(app, client, admin_user, auth_header):
    alpha, bravo = _team(app, "alpha"), _team(app, "bravo")
    h = auth_header(admin_user)
    bad = client.post(
        "/api/users",
        json={"username": "x1", "email": "x1@example.com", "password": "A-long-enough-pass-1", "team_ids": [99999]},
        headers=h,
    )
    assert bad.status_code == 400 and bad.get_json()["field"] == "team_ids"
    resp = client.post(
        "/api/users",
        json={
            "username": "x2",
            "email": "x2@example.com",
            "password": "A-long-enough-pass-1",
            "team_ids": [bravo, alpha],
        },
        headers=h,
    )
    assert resp.status_code == 201, resp.get_json()
    assert _memberships(app, resp.get_json()["id"]) == {bravo: True, alpha: False}


def test_boot_does_not_enroll_teamless_users(app, user_factory):
    loner = user_factory(team=None)
    with app.app_context():
        ensure_default_team()
    assert _memberships(app, loner.id) == {}


# -- a user in no team sees the CVE catalog only --------------------------------


def test_teamless_user_sees_cves_but_no_team_records_and_cannot_create(
    app, client, auth_header, user_factory, sample_findings
):
    loner = user_factory(role="Analyst", team=None)
    h = auth_header(loner)
    with app.app_context():
        db.session.add(Vulnerability(title="Shared", cve_id="CVE-2026-4242", severity="High"))
        db.session.commit()

    cves = client.get("/api/vulnerabilities?page_size=100", headers=h).get_json()
    assert "CVE-2026-4242" in {v["cve_id"] for v in cves["items"]}
    assert all(v["findings"]["open_findings"] == 0 for v in cves["items"])
    assert client.get("/api/products", headers=h).get_json()["items"] == []
    assert client.get("/api/findings", headers=h).get_json()["items"] == []
    assert client.get("/api/systems", headers=h).get_json()["items"] == []

    for path, body in (
        ("/api/products", {"name": "Mine"}),
        ("/api/systems", {"name": "host-x", "system_type": "host"}),
        ("/api/vulnerabilities", {"title": "Internal check"}),
    ):
        resp = client.post(path, json=body, headers=h)
        assert resp.status_code == 400, (path, resp.get_json())
        assert "not in any team" in resp.get_json()["error"], path


def test_admin_in_no_team_creates_in_the_default_team(app, client, auth_header, user_factory):
    boss = user_factory(role="Admin", team=None)
    resp = client.post("/api/products", json={"name": "Ops tooling"}, headers=auth_header(boss))
    assert resp.status_code == 201, resp.get_json()
    with app.app_context():
        assert resp.get_json()["team_id"] == ensure_default_team().id


# -- default team ---------------------------------------------------------------


def test_first_team_is_default_and_user_can_switch(app, client, admin_user, auth_header, user_factory):
    alpha, bravo = _team(app, "alpha"), _team(app, "bravo")
    member = user_factory(team=None)
    h_admin = auth_header(admin_user)
    first = client.post(f"/api/teams/{alpha}/members", json={"user_id": member.id}, headers=h_admin)
    assert first.status_code == 201 and first.get_json()["is_default"] is True
    second = client.post(f"/api/teams/{bravo}/members", json={"user_id": member.id}, headers=h_admin)
    assert second.get_json()["is_default"] is False

    h = auth_header(member)
    switched = client.put("/api/me/teams/default", json={"team_id": bravo}, headers=h)
    assert switched.status_code == 200, switched.get_json()
    assert switched.get_json()["current_team_id"] == bravo
    assert _memberships(app, member.id) == {alpha: False, bravo: True}
    # New records go to the default team when none is picked.
    made = client.post("/api/products", json={"name": "B app"}, headers=h).get_json()
    assert made["team_id"] == bravo

    with app.app_context():
        default_id = ensure_default_team().id
    assert client.put("/api/me/teams/default", json={"team_id": default_id}, headers=h).status_code == 403
    assert client.put("/api/me/teams/default", json={"team_id": "1"}, headers=h).status_code == 400


def test_removing_the_default_membership_promotes_another(app, client, admin_user, auth_header, user_factory):
    alpha = _team(app, "alpha")
    member = user_factory()  # Default team, default
    with app.app_context():
        default_id = ensure_default_team().id
    h = auth_header(admin_user)
    client.post(f"/api/teams/{alpha}/members", json={"user_id": member.id}, headers=h)
    # Members can leave the Default team like any other (nobody is pinned to it).
    resp = client.delete(f"/api/teams/{default_id}/members/{member.id}", headers=h)
    assert resp.status_code == 204
    assert _memberships(app, member.id) == {alpha: True}


def test_a_team_that_owns_records_cannot_be_deleted(app, client, admin_user, auth_header):
    alpha = _team(app, "alpha")
    with app.app_context():
        db.session.add(Vulnerability(title="Alpha-only check", team_id=alpha))
        db.session.commit()
    h = auth_header(admin_user)
    refused = client.delete(f"/api/teams/{alpha}", headers=h)
    assert refused.status_code == 409
    assert refused.get_json()["details"]["advisories"] == 1
    with app.app_context():
        Vulnerability.query.filter_by(team_id=alpha).delete()
        db.session.commit()
    assert client.delete(f"/api/teams/{alpha}", headers=h).status_code == 204


# -- CVEs are shared; advisories belong to a team ----------------------------------


def test_manual_cve_is_shared_and_advisory_is_the_creators(app, client, auth_header, user_factory):
    alpha, bravo = _team(app, "alpha"), _team(app, "bravo")
    a_user, b_user = user_factory(team=alpha), user_factory(team=bravo)
    ha, hb = auth_header(a_user), auth_header(b_user)

    cve = client.post("/api/vulnerabilities", json={"title": "Lib bug", "cve_id": "CVE-2026-5151"}, headers=ha)
    adv = client.post("/api/vulnerabilities", json={"title": "Our weak TLS config"}, headers=ha)
    assert cve.status_code == 201 and adv.status_code == 201
    assert client.get(f"/api/vulnerabilities/{cve.get_json()['id']}", headers=hb).status_code == 200
    assert client.get(f"/api/vulnerabilities/{adv.get_json()['id']}", headers=hb).status_code == 404
    with app.app_context():
        assert db.session.get(Vulnerability, cve.get_json()["id"]).team_id is None
        assert db.session.get(Vulnerability, adv.get_json()["id"]).team_id == alpha

    # Giving the advisory a CVE id makes it shared catalog data.
    client.put(f"/api/vulnerabilities/{adv.get_json()['id']}", json={"cve_id": "CVE-2026-5152"}, headers=ha)
    assert client.get(f"/api/vulnerabilities/{adv.get_json()['id']}", headers=hb).status_code == 200


def test_manual_create_cannot_link_another_teams_app_version(app, client, auth_header, user_factory):
    alpha, bravo = _team(app, "alpha"), _team(app, "bravo")
    a_user = user_factory(team=alpha)
    with app.app_context():
        product = Product(name="Bravo app", team_id=bravo)
        db.session.add(product)
        db.session.flush()
        pv = ProductVersion(product_id=product.id, version="1")
        db.session.add(pv)
        db.session.commit()
        pv_id = pv.id
    resp = client.post(
        "/api/vulnerabilities",
        json={"title": "x", "cve_id": "CVE-2026-5153", "affected_versions": [pv_id]},
        headers=auth_header(a_user),
    )
    assert resp.status_code == 400 and resp.get_json()["field"] == "affected_versions"


def test_ingest_makes_a_team_stamped_cve_shared(app):
    from backend.services.vuln_ingest import NormalizedVuln, upsert_vulnerability

    alpha = _team(app, "alpha")
    with app.app_context():
        db.session.add(Vulnerability(title="Old manual row", cve_id="CVE-2026-5154", team_id=alpha))
        db.session.commit()
        upsert_vulnerability(NormalizedVuln(title="Lib bug", cve_id="CVE-2026-5154"), source="nvd", team_id=alpha)
        assert Vulnerability.query.filter_by(cve_id="CVE-2026-5154").one().team_id is None


# -- OIDC groups drive membership of mapped teams ------------------------------------


def test_oidc_group_mapping_syncs_mapped_teams_only(app, user_factory):
    from backend.services.oidc import sync_oidc_teams

    alpha, bravo, charlie = _team(app, "alpha"), _team(app, "bravo"), _team(app, "charlie")
    user = user_factory(team=charlie)  # set by an Admin; charlie is not in the mapping
    config = {
        "OIDC_GROUPS_CLAIM": "groups",
        "OIDC_TEAM_MAPPING": '{"eng-alpha": "alpha", "eng-bravo": "bravo", "eng-ghost": "ghost"}',
    }
    with app.app_context():
        u = db.session.get(User, user.id)
        result = sync_oidc_teams(u, {"groups": ["eng-alpha", "eng-ghost", "unrelated"]}, config)
        db.session.commit()
        assert result == {"added": [alpha], "removed": []}
    assert _memberships(app, user.id) == {charlie: True, alpha: False}

    with app.app_context():
        u = db.session.get(User, user.id)
        result = sync_oidc_teams(u, {"groups": ["eng-bravo"]}, config)
        db.session.commit()
        assert result == {"added": [bravo], "removed": [alpha]}
        assert AuditLog.query.filter_by(action="team.oidc_sync", record_id=user.id).count() == 2
    assert _memberships(app, user.id) == {charlie: True, bravo: False}

    # No mapping configured: memberships are left alone.
    with app.app_context():
        u = db.session.get(User, user.id)
        assert sync_oidc_teams(u, {"groups": []}, {"OIDC_TEAM_MAPPING": ""}) == {"added": [], "removed": []}


def test_oidc_team_mapping_accepts_group_slug_pairs():
    from backend.services.oidc_mapping import load_team_mapping, map_claims_to_team_slugs

    config = {"OIDC_TEAM_MAPPING": "eng-alpha:Alpha, ops:platform", "OIDC_GROUPS_CLAIM": "roles"}
    assert load_team_mapping(config) == {"eng-alpha": "alpha", "ops": "platform"}
    assert map_claims_to_team_slugs({"roles": "ops"}, config) == {"platform"}
    assert load_team_mapping({"OIDC_TEAM_MAPPING": "{not json"}) == {}


@pytest.mark.parametrize("role", ["Analyst", "Viewer"])
def test_non_admins_cannot_manage_membership(client, auth_header, user_factory, role):
    h = auth_header(user_factory(role=role))
    assert client.post("/api/teams/1/members", json={"user_id": 1}, headers=h).status_code == 403


def test_systems_stay_out_of_teamless_scope(app, client, auth_header, user_factory):
    """A system created for one team is not visible to a user in no team."""
    alpha = _team(app, "alpha")
    with app.app_context():
        db.session.add(System(name="a-host", system_type="host", identifier="a-host", team_id=alpha))
        db.session.commit()
    loner = user_factory(team=None)
    assert client.get("/api/systems", headers=auth_header(loner)).get_json()["items"] == []


def test_default_team_survives_a_boot_race(app, monkeypatch):
    """Processes booting together on a fresh database all see no Default team
    and all insert it; the losers must use the winner's row, not crash."""
    from backend.services import team_scope

    with app.app_context():
        winner = ensure_default_team()  # another process got there first
        real_lookup = team_scope._default_team
        calls = []

        def lookup_missing_the_winner_once():
            calls.append(1)
            return None if len(calls) == 1 else real_lookup()

        monkeypatch.setattr(team_scope, "_default_team", lookup_missing_the_winner_once)
        team = ensure_default_team()
        assert team.id == winner.id
        assert len(calls) == 2
        assert Team.query.filter_by(slug=team_scope.DEFAULT_TEAM_SLUG).count() == 1
