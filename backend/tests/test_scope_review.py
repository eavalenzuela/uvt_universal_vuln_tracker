"""v4.7.1 scope review: what crosses the team boundary and what does not.

1. The isolation matrix: every API route that takes the id of a team-owned
   record (vulnerability, system, finding, product, product version) is
   called by an Analyst and a Viewer of another team, with every method. Each
   must answer 404, which neither reveals nor changes the record. The routes
   are read from the URL map, so a new endpoint is covered automatically.
2. Shared CVE rows: only Admins change or delete them (and their
   catalog-level attack vectors and impacts); Analysts still refresh them
   from the feeds, link their own app versions and write notes.
3. Notes, watchers, mentions, activity and history on a shared CVE show each
   team its own.
"""

from __future__ import annotations

import re

import pytest

from backend.database import db
from backend.models import (
    AttackVector,
    AuditLog,
    Finding,
    FindingAttachment,
    FindingComment,
    Notification,
    Product,
    ProductVersion,
    System,
    SystemDeployment,
    Team,
    TerminalImpact,
    Vulnerability,
    VulnerabilityAttackVector,
    VulnerabilityComment,
    VulnerabilityTerminalImpact,
    VulnerabilityVersion,
)
from backend.services.team_scope import add_membership


@pytest.fixture()
def world(app, user_factory, admin_user):
    """Teams Alpha and Bravo, each with people, an app, a system with a
    finding, and its own advisory; one shared CVE linked to both apps."""
    with app.app_context():
        alpha = Team(name="Alpha", slug="alpha", is_default=False)
        bravo = Team(name="Bravo", slug="bravo", is_default=False)
        db.session.add_all([alpha, bravo])
        db.session.commit()
        w = {"alpha": alpha.id, "bravo": bravo.id}

    w["analyst_a"] = user_factory(role="Analyst", username="ana_alpha", team=w["alpha"])
    w["analyst_a2"] = user_factory(role="Analyst", username="ana_alpha2", team=w["alpha"])
    w["viewer_a"] = user_factory(role="Viewer", username="view_alpha", team=w["alpha"])
    w["analyst_b"] = user_factory(role="Analyst", username="ana_bravo", team=w["bravo"])
    w["admin"] = admin_user

    with app.app_context():
        shared = Vulnerability(title="Shared parser bug", cve_id="CVE-2099-7100", severity="High")
        av = AttackVector(name="Network")
        ti = TerminalImpact(name="Data loss")
        db.session.add_all([shared, av, ti])
        db.session.flush()
        w["shared"], w["av"], w["ti"] = shared.id, av.id, ti.id
        for key, team_id in (("a", w["alpha"]), ("b", w["bravo"])):
            product = Product(name=f"App-{key}", team_id=team_id, created_by=admin_user.id)
            db.session.add(product)
            db.session.flush()
            version = ProductVersion(product_id=product.id, version="1.0")
            advisory = Vulnerability(title=f"Our check {key}", cve_id=None, severity="Medium", team_id=team_id)
            system = System(name=f"host-{key}", system_type="host", identifier=f"host-{key}", team_id=team_id)
            db.session.add_all([version, advisory, system])
            db.session.flush()
            deployment = SystemDeployment(system_id=system.id, product_version_id=version.id)
            finding = Finding(vulnerability_id=advisory.id, system_id=system.id, team_id=team_id, status="Open")
            link = VulnerabilityVersion(vulnerability_id=advisory.id, product_version_id=version.id)
            shared_link = VulnerabilityVersion(vulnerability_id=shared.id, product_version_id=version.id)
            av_map = VulnerabilityAttackVector(
                vulnerability_id=advisory.id, attack_vector_id=av.id, product_version_id=version.id
            )
            ti_map = VulnerabilityTerminalImpact(vulnerability_id=advisory.id, terminal_impact_id=ti.id)
            note = VulnerabilityComment(
                vulnerability_id=advisory.id, author_id=admin_user.id, team_id=team_id, body=f"note {key}"
            )
            db.session.add_all([deployment, finding, link, shared_link, av_map, ti_map, note])
            db.session.flush()
            f_comment = FindingComment(finding_id=finding.id, author_id=admin_user.id, body="finding note")
            f_attach = FindingAttachment(
                finding_id=finding.id,
                filename="x.txt",
                content_type="text/plain",
                size_bytes=1,
                sha256="0" * 64,
                storage_path="nowhere/x.txt",
            )
            db.session.add_all([f_comment, f_attach])
            db.session.flush()
            w[key] = {
                "product_id": product.id,
                "product_version_id": version.id,
                "version_id": version.id,
                "system_id": system.id,
                "deployment_id": deployment.id,
                "finding_id": finding.id,
                "vuln_id": advisory.id,
                "advisory_link": link.id,
                "shared_link": shared_link.id,
                "av_mapping": av_map.id,
                "ti_mapping": ti_map.id,
                "note": note.id,
                "finding_comment": f_comment.id,
                "attachment_id": f_attach.id,
            }
        db.session.commit()
    return w


# ---------------------------------------------------------------------------
# 1. The matrix
# ---------------------------------------------------------------------------

TEAM_OWNED = {"vuln_id", "system_id", "finding_id", "product_id", "product_version_id"}


def _routes(app):
    for rule in app.url_map.iter_rules():
        if not rule.rule.startswith("/api/") or rule.rule.startswith("/api/v1/"):
            continue
        if not (set(rule.arguments) & TEAM_OWNED):
            continue
        for method in sorted(rule.methods - {"HEAD", "OPTIONS"}):
            yield rule, method


def _url_for_bravo(rule, w) -> str:
    b = w["b"]
    child = {"comment_id": b["note"] if "/vulnerabilities/" in rule.rule else b["finding_comment"]}
    if "/attack_vectors/" in rule.rule:
        child["mapping_id"] = b["av_mapping"]
    elif "/terminal_impacts/" in rule.rule:
        child["mapping_id"] = b["ti_mapping"]
    else:
        child["mapping_id"] = b["advisory_link"]
    values = {**b, **child, "user_id": w["analyst_b"].id}

    def fill(match):
        return str(values[match.group(1)])

    return re.sub(r"<(?:\w+:)?(\w+)>", fill, rule.rule)


_BODIES = {
    "POST": {
        "body": "x",
        "product_version_ids": [],
        "mappings": [],
        "terminal_impact_ids": [],
        "version": "9.9",
        "reason": "x",
        "until": "2099-01-01",
        "note": "x",
        "user_id": None,
    },
    "PUT": {"title": "hijack", "body": "x"},
    "PATCH": {"status": "Closed", "name": "hijack", "notes": "x"},
}


@pytest.mark.parametrize("who", ["analyst_a", "viewer_a"])
def test_isolation_matrix_other_teams_records_are_404_everywhere(app, client, auth_header, world, who):
    caller = world[who]
    h = auth_header(caller)
    checked, wrong = 0, []
    for rule, method in _routes(app):
        url = _url_for_bravo(rule, world)
        body = dict(_BODIES.get(method, {}))
        if "user_id" in body:
            body["user_id"] = caller.id
        resp = client.open(url, method=method, json=body if method in _BODIES else None, headers=h)
        checked += 1
        # A refusal by role or scope (a Viewer writing, an Analyst on an
        # Admin-only route) comes before any lookup and reveals nothing;
        # everything else must look exactly like "absent".
        error = str((resp.get_json() or {}).get("error", ""))
        by_role = resp.status_code == 403 and (error == "Forbidden" or error.startswith("Requires role"))
        if resp.status_code != 404 and not by_role:
            wrong.append(f"{method} {rule.rule} -> {resp.status_code}")
    assert checked > 50, "the matrix shrank: did the route names change?"
    assert not wrong, "cross-team access not refused as 404:\n" + "\n".join(wrong)

    # And nothing of Bravo's changed.
    with app.app_context():
        b = world["b"]
        assert db.session.get(Vulnerability, b["vuln_id"]).title == "Our check b"
        assert db.session.get(Finding, b["finding_id"]).status == "Open"
        assert db.session.get(Product, b["product_id"]).name == "App-b"
        assert db.session.get(System, b["system_id"]) is not None
        assert db.session.get(VulnerabilityComment, b["note"]).body == "note b"


def test_isolation_matrix_own_team_is_reachable(app, client, auth_header, world):
    """The control: the same reads on Alpha's own records succeed, so the
    404s above are about teams, not broken URLs."""
    h = auth_header(world["analyst_a"])
    a = world["a"]
    for url in (
        f"/api/vulnerabilities/{a['vuln_id']}",
        f"/api/vulnerabilities/{a['vuln_id']}/comments",
        f"/api/vulnerabilities/{a['vuln_id']}/attack_vectors",
        f"/api/systems/{a['system_id']}",
        f"/api/findings/{a['finding_id']}",
        f"/api/products/{a['product_id']}",
        f"/api/product_versions/{a['product_version_id']}/components",
    ):
        assert client.get(url, headers=h).status_code == 200, url


# ---------------------------------------------------------------------------
# 2. Shared CVE rows: Admins edit, Analysts annotate for their team
# ---------------------------------------------------------------------------


def test_only_admins_edit_or_delete_a_shared_cve(client, auth_header, world):
    sid = world["shared"]
    ha, hadmin = auth_header(world["analyst_a"]), auth_header(world["admin"])

    put = client.put(f"/api/vulnerabilities/{sid}", json={"severity": "Low"}, headers=ha)
    assert put.status_code == 403 and "override it on that finding" in put.get_json()["error"]
    assert client.delete(f"/api/vulnerabilities/{sid}", headers=ha).status_code == 403
    assert client.get(f"/api/vulnerabilities/{sid}", headers=ha).get_json()["can_edit"] is False

    assert client.get(f"/api/vulnerabilities/{sid}", headers=hadmin).get_json()["can_edit"] is True
    assert client.put(f"/api/vulnerabilities/{sid}", json={"severity": "Critical"}, headers=hadmin).status_code == 200


def test_analysts_edit_their_own_teams_advisory(client, auth_header, world):
    ha = auth_header(world["analyst_a"])
    vid = world["a"]["vuln_id"]
    assert client.get(f"/api/vulnerabilities/{vid}", headers=ha).get_json()["can_edit"] is True
    assert client.put(f"/api/vulnerabilities/{vid}", json={"severity": "High"}, headers=ha).status_code == 200
    # A Viewer of the team still cannot.
    hv = auth_header(world["viewer_a"])
    assert client.get(f"/api/vulnerabilities/{vid}", headers=hv).get_json()["can_edit"] is False


def test_shared_cve_catalog_annotations_are_admin_only(client, auth_header, world):
    sid, a = world["shared"], world["a"]
    ha, hadmin = auth_header(world["analyst_a"]), auth_header(world["admin"])

    # Impacts describe the CVE itself.
    assert (
        client.post(
            f"/api/vulnerabilities/{sid}/terminal_impacts", json={"terminal_impact_ids": [world["ti"]]}, headers=ha
        ).status_code
        == 403
    )
    assert client.post(
        f"/api/vulnerabilities/{sid}/terminal_impacts", json={"terminal_impact_ids": [world["ti"]]}, headers=hadmin
    ).status_code in (200, 201)

    # An attack vector for the CVE as a whole: Admin only; tied to our own app version: fine.
    catalog = client.post(
        f"/api/vulnerabilities/{sid}/attack_vectors", json={"mappings": [{"attack_vector_id": world["av"]}]}, headers=ha
    )
    assert catalog.status_code == 403, catalog.get_json()
    ours = client.post(
        f"/api/vulnerabilities/{sid}/attack_vectors",
        json={"mappings": [{"attack_vector_id": world["av"], "product_version_id": a["product_version_id"]}]},
        headers=ha,
    )
    assert ours.status_code == 200 and ours.get_json()["added"] == 1
    mapping_id = client.get(f"/api/vulnerabilities/{sid}/attack_vectors", headers=ha).get_json()[0]["id"]
    # ...and it cannot be turned into a catalog-level one.
    assert (
        client.patch(
            f"/api/vulnerabilities/{sid}/attack_vectors/{mapping_id}", json={"product_version_id": None}, headers=ha
        ).status_code
        == 403
    )
    assert (
        client.post(
            f"/api/vulnerabilities/{sid}/attack_vectors",
            json={"mappings": [{"attack_vector_id": world["av"]}]},
            headers=hadmin,
        ).status_code
        == 200
    )

    # Their own app-version links stay theirs to manage.
    resp = client.patch(
        f"/api/vulnerabilities/{sid}/versions/{a['shared_link']}", json={"notes": "patched in 1.1"}, headers=ha
    )
    assert resp.status_code == 200


def test_attack_vectors_of_another_teams_advisory_are_hidden(client, auth_header, world):
    """Regression: the mapping service looked the vulnerability up unscoped."""
    hb = auth_header(world["analyst_b"])
    vid = world["a"]["vuln_id"]
    assert client.get(f"/api/vulnerabilities/{vid}/attack_vectors", headers=hb).status_code == 404
    assert (
        client.post(
            f"/api/vulnerabilities/{vid}/attack_vectors",
            json={"mappings": [{"attack_vector_id": world["av"]}]},
            headers=hb,
        ).status_code
        == 404
    )


# ---------------------------------------------------------------------------
# 3. Notes, mentions, watchers, activity, history
# ---------------------------------------------------------------------------


def _note(client, h, vid, body, **extra):
    return client.post(f"/api/vulnerabilities/{vid}/comments", json={"body": body, **extra}, headers=h)


def test_notes_on_a_shared_cve_are_per_team(app, client, auth_header, world):
    sid = world["shared"]
    ha, hb, hadmin = (auth_header(world[k]) for k in ("analyst_a", "analyst_b", "admin"))

    made = _note(client, ha, sid, "alpha thinks this is exploitable")
    assert made.status_code == 201
    note = made.get_json()
    assert note["team_id"] == world["alpha"] and note["team_name"] == "Alpha"
    _note(client, hb, sid, "bravo is not affected")

    bodies = lambda h: [c["body"] for c in client.get(f"/api/vulnerabilities/{sid}/comments", headers=h).get_json()]  # noqa: E731
    assert bodies(ha) == ["alpha thinks this is exploitable"]
    assert bodies(hb) == ["bravo is not affected"]
    assert sorted(bodies(hadmin)) == ["alpha thinks this is exploitable", "bravo is not affected"]
    assert bodies(auth_header(world["viewer_a"])) == ["alpha thinks this is exploitable"]

    # Another team cannot edit or delete it, nor tell that it exists.
    assert (
        client.put(f"/api/vulnerabilities/{sid}/comments/{note['id']}", json={"body": "x"}, headers=hb).status_code
        == 404
    )
    assert client.delete(f"/api/vulnerabilities/{sid}/comments/{note['id']}", headers=hb).status_code == 404

    # Search follows the same rule.
    assert client.get("/api/search?q=exploitable", headers=hb).get_json()["comments"] == []
    assert len(client.get("/api/search?q=exploitable", headers=ha).get_json()["comments"]) == 1


def test_a_note_can_go_to_another_of_my_teams_but_not_someone_elses(app, client, auth_header, world):
    with app.app_context():
        add_membership(world["analyst_a"].id, world["bravo"])
        db.session.commit()
    sid = world["shared"]
    ha = auth_header(world["analyst_a"])
    assert _note(client, ha, sid, "for bravo", team_id=world["bravo"]).get_json()["team_id"] == world["bravo"]
    assert _note(client, auth_header(world["analyst_a2"]), sid, "x", team_id=world["bravo"]).status_code == 403
    # On a team advisory the note is the advisory's team's, whatever is asked.
    own = _note(client, ha, world["a"]["vuln_id"], "about our check", team_id=world["bravo"]).get_json()
    assert own["team_id"] == world["alpha"]


def test_teamless_analyst_cannot_write_notes(client, auth_header, user_factory, world):
    loner = user_factory(role="Analyst", team=None)
    assert _note(client, auth_header(loner), world["shared"], "hello").status_code == 400
    assert client.get(f"/api/vulnerabilities/{world['shared']}/comments", headers=auth_header(loner)).get_json() == []


def test_mentions_reach_only_people_who_can_read_the_note(app, client, auth_header, world):
    sid = world["shared"]
    resp = _note(client, auth_header(world["analyst_a"]), sid, "@ana_alpha2 @ana_bravo @admin have a look")
    assert resp.status_code == 201
    with app.app_context():
        told = {n.user_id for n in Notification.query.filter_by(vulnerability_id=sid).all()}
    assert told == {world["analyst_a2"].id, world["admin"].id}


def test_watchers_list_shows_teammates_only(app, client, auth_header, world):
    sid = world["shared"]
    for key in ("analyst_a", "analyst_a2", "analyst_b"):
        assert client.post(f"/api/vulnerabilities/{sid}/watch", headers=auth_header(world[key])).status_code == 201

    names = lambda key: {
        w["username"]
        for w in client.get(
            f"/api/vulnerabilities/{sid}/watchers",  # noqa: E731
            headers=auth_header(world[key]),
        ).get_json()
    }
    assert names("analyst_a") == {"ana_alpha", "ana_alpha2"}
    assert names("analyst_b") == {"ana_bravo"}
    assert names("admin") == {"ana_alpha", "ana_alpha2", "ana_bravo"}


def test_admin_cannot_make_someone_watch_an_advisory_they_cannot_see(client, auth_header, world):
    resp = client.post(
        f"/api/vulnerabilities/{world['a']['vuln_id']}/watch",
        json={"user_id": world["analyst_b"].id},
        headers=auth_header(world["admin"]),
    )
    assert resp.status_code == 400


def test_watcher_who_left_the_team_is_not_notified(app, client, auth_header, world):
    from backend.models import UserTeam

    vid = world["a"]["vuln_id"]
    assert client.post(f"/api/vulnerabilities/{vid}/watch", headers=auth_header(world["analyst_a2"])).status_code == 201
    with app.app_context():
        UserTeam.query.filter_by(user_id=world["analyst_a2"].id).delete()
        db.session.commit()
    assert (
        client.put(
            f"/api/vulnerabilities/{vid}", json={"severity": "Critical"}, headers=auth_header(world["analyst_a"])
        ).status_code
        == 200
    )
    with app.app_context():
        assert Notification.query.filter_by(user_id=world["analyst_a2"].id).count() == 0


def test_activity_shows_only_my_teams_app_links(app, client, auth_header, world):
    sid, a, b = world["shared"], world["a"], world["b"]
    ha, hb, hadmin = (auth_header(world[k]) for k in ("analyst_a", "analyst_b", "admin"))
    with app.app_context():
        pv_a2 = ProductVersion(product_id=a["product_id"], version="2.0")
        pv_b2 = ProductVersion(product_id=b["product_id"], version="2.0")
        db.session.add_all([pv_a2, pv_b2])
        db.session.commit()
        pv_a2, pv_b2 = pv_a2.id, pv_b2.id

    # Each team links and edits its own versions; an Admin links both at once.
    assert (
        client.post(
            f"/api/vulnerabilities/{sid}/versions", json={"product_version_ids": [pv_a2]}, headers=ha
        ).status_code
        == 200
    )
    assert (
        client.post(
            f"/api/vulnerabilities/{sid}/versions", json={"product_version_ids": [pv_b2]}, headers=hb
        ).status_code
        == 200
    )
    client.patch(f"/api/vulnerabilities/{sid}/versions/{b['shared_link']}", json={"notes": "bravo private"}, headers=hb)
    client.patch(f"/api/vulnerabilities/{sid}/versions/{a['shared_link']}", json={"notes": "alpha private"}, headers=ha)
    client.delete(f"/api/vulnerabilities/{sid}/versions/{b['shared_link']}", headers=hb)
    with app.app_context():
        pv_a3 = ProductVersion(product_id=a["product_id"], version="3.0")
        pv_b3 = ProductVersion(product_id=b["product_id"], version="3.0")
        db.session.add_all([pv_a3, pv_b3])
        db.session.commit()
        pv_a3, pv_b3 = pv_a3.id, pv_b3.id
    client.post(f"/api/vulnerabilities/{sid}/versions", json={"product_version_ids": [pv_a3, pv_b3]}, headers=hadmin)

    def link_entries(h):
        return [
            e
            for e in client.get(f"/api/vulnerabilities/{sid}/activity", headers=h).get_json()
            if e["table_name"] == "vulnerability_versions"
        ]

    alpha_seen = link_entries(ha)
    assert "bravo private" not in str(alpha_seen) and "alpha private" in str(alpha_seen)
    seen_versions = set()
    for e in alpha_seen:
        for values in (e["old_values"] or {}, e["new_values"] or {}):
            seen_versions |= set(values.get("product_version_ids") or [])
            if values.get("product_version_id") is not None:
                seen_versions.add(values["product_version_id"])
    assert seen_versions.isdisjoint({pv_b2, pv_b3, b["product_version_id"]})
    attach_ids = [e["new_values"]["product_version_ids"] for e in alpha_seen if e["action"] == "ATTACH"]
    assert [pv_a3] in attach_ids and [pv_a2] in attach_ids  # the Admin's attach is cut to Alpha's version
    assert all(e["action"] != "DELETE" for e in alpha_seen)  # Bravo's removal

    bravo_actions = sorted(e["action"] for e in link_entries(hb))
    assert bravo_actions == ["ATTACH", "ATTACH", "DELETE", "UPDATE"]
    assert len(link_entries(hadmin)) == 6


def test_people_outside_my_teams_are_not_named_in_history(app, client, auth_header, world):
    sid = world["shared"]
    with app.app_context():
        # An enrichment run by a Bravo Analyst, and an Admin's edit.
        db.session.add(
            AuditLog(
                user_id=world["analyst_b"].id,
                action="ENRICH",
                table_name="vulnerabilities",
                record_id=sid,
                old_values={"cvss_score": None},
                new_values={"cvss_score": 9.8},
            )
        )
        db.session.add(
            AuditLog(
                user_id=world["admin"].id,
                action="UPDATE",
                table_name="vulnerabilities",
                record_id=sid,
                old_values={"severity": "High"},
                new_values={"severity": "Critical"},
            )
        )
        db.session.commit()

    ha, hb = auth_header(world["analyst_a"]), auth_header(world["analyst_b"])
    history = client.get(f"/api/vulnerabilities/{sid}/history", headers=ha).get_json()
    actors = {h["action"]: h["actor"] for h in history}
    assert actors["ENRICH"]["username"] == "someone in another team" and actors["ENRICH"]["id"] is None
    assert actors["UPDATE"]["username"] == "admin"
    activity = client.get(f"/api/vulnerabilities/{sid}/activity", headers=ha).get_json()
    assert "ana_bravo" not in str(activity)
    assert "ana_bravo" in str(client.get(f"/api/vulnerabilities/{sid}/activity", headers=hb).get_json())


def test_deleting_a_team_takes_its_notes(app, client, auth_header, world, user_factory):
    with app.app_context():
        team = Team(name="Charlie", slug="charlie", is_default=False)
        db.session.add(team)
        db.session.commit()
        charlie = team.id
    member = user_factory(role="Analyst", team=charlie)
    assert _note(client, auth_header(member), world["shared"], "charlie note").status_code == 201
    assert client.delete(f"/api/teams/{charlie}", headers=auth_header(world["admin"])).status_code == 204
    with app.app_context():
        assert VulnerabilityComment.query.filter_by(body="charlie note").count() == 0
