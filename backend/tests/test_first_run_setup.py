"""First-run setup (v4.18.0): the first Admin is created from the browser with
the setup code from the backend log, and only while no active Admin exists."""

import logging

import pytest

from backend.database import db
from backend.models import AuditLog, User, UserTeam
from backend.services import first_run_setup
from backend.services.first_run_setup import setup_code
from backend.services.team_scope import ensure_default_team
from backend.uvt_app import setup_code_cli

STRONG = "correct-horse-battery-staple"


def _code(app):
    return setup_code(app.config["SECRET_KEY"])


def _body(app, **overrides):
    body = {"username": "owner", "email": "owner@example.com", "password": STRONG, "setup_code": _code(app)}
    body.update(overrides)
    return body


def test_a_fresh_install_needs_setup_and_the_code_never_leaves_the_server(app, client):
    res = client.get("/api/auth/setup")
    assert res.status_code == 200
    assert res.get_json() == {"needed": True}
    assert _code(app) not in res.get_data(as_text=True)
    assert _code(app).replace("-", "") not in res.get_data(as_text=True)


def test_the_first_admin_is_created_signed_in_and_in_the_default_team(app, client):
    res = client.post("/api/auth/setup", json=_body(app))
    assert res.status_code == 201, res.get_json()
    payload = res.get_json()
    assert payload["user"]["role"] == "Admin"
    assert payload["token"] and payload["refresh_token"]
    cookies = res.headers.getlist("Set-Cookie")
    assert any(c.startswith("uvt_auth_token=") for c in cookies)

    user = User.query.filter_by(username="owner").one()
    assert user.role == "Admin" and user.is_active and user.email_verified
    membership = UserTeam.query.filter_by(user_id=user.id).one()
    assert membership.team_id == ensure_default_team().id and membership.is_default
    assert AuditLog.query.filter_by(action="FIRST_ADMIN_CREATED", record_id=user.id).count() == 1

    me = client.get("/api/auth/me", headers={"Authorization": f"Bearer {payload['token']}"})
    assert me.status_code == 200 and me.get_json()["username"] == "owner"

    # Setup closes behind them, even for someone else holding the code.
    stranger = app.test_client()
    assert stranger.get("/api/auth/setup").get_json() == {"needed": False}
    again = stranger.post("/api/auth/setup", json=_body(app, username="second", email="second@example.com"))
    assert again.status_code == 409
    assert User.query.filter_by(role="Admin").count() == 1


def test_the_code_is_forgiving_about_case_spaces_and_dashes(app, client):
    typed = _code(app).replace("-", " ").lower()
    res = client.post("/api/auth/setup", json=_body(app, setup_code=typed))
    assert res.status_code == 201


@pytest.mark.parametrize("code", ["", "AAAA-BBBB-CCCC-DDDD", "not-the-code"])
def test_a_wrong_code_creates_nothing_and_is_audited(app, client, code):
    res = client.post("/api/auth/setup", json=_body(app, setup_code=code))
    assert res.status_code in (400, 403)
    assert User.query.count() == 0
    if code:
        assert res.get_json()["field"] == "setup_code"
        assert AuditLog.query.filter_by(action="SETUP_CODE_REJECTED").count() == 1


def test_the_code_depends_on_the_secret_key():
    a, b = setup_code("one-secret"), setup_code("another-secret")
    assert a != b and a == setup_code("one-secret")
    assert len(a) == 19 and a.count("-") == 3


def test_a_weak_password_is_refused(app, client):
    res = client.post("/api/auth/setup", json=_body(app, password="short"))
    assert res.status_code == 400
    assert res.get_json()["field"] == "password"
    assert User.query.count() == 0


def test_an_existing_admin_closes_setup(app, client, admin_user):
    assert client.get("/api/auth/setup").get_json() == {"needed": False}
    assert client.post("/api/auth/setup", json=_body(app)).status_code == 409


def test_accounts_that_cannot_sign_in_as_admin_do_not_close_setup(app, client, user_factory):
    # flask seed-demo people are inactive; an Analyst cannot administer.
    user_factory(role="Admin", is_active=False, username="demo.morgan")
    user_factory(role="Analyst")
    assert client.get("/api/auth/setup").get_json() == {"needed": True}

    clash = client.post("/api/auth/setup", json=_body(app, username="demo.morgan"))
    assert clash.status_code == 409 and clash.get_json()["field"] == "username"
    assert client.post("/api/auth/setup", json=_body(app)).status_code == 201


def test_the_setup_code_command(app):
    runner = app.test_cli_runner()
    out = runner.invoke(setup_code_cli).output
    assert _code(app) in out

    client = app.test_client()
    assert client.post("/api/auth/setup", json=_body(app)).status_code == 201
    out = runner.invoke(setup_code_cli).output
    assert _code(app) not in out and "Setup is complete" in out


def test_the_code_is_logged_once_while_setup_is_needed(app, client, monkeypatch, caplog):
    monkeypatch.setattr(first_run_setup, "_logged", False)
    with caplog.at_level(logging.WARNING, logger="backend.services.first_run_setup"):
        client.get("/api/auth/setup")
        client.get("/api/auth/setup")
    lines = [r.getMessage() for r in caplog.records if _code(app) in r.getMessage()]
    assert len(lines) == 1


def test_nothing_is_logged_once_an_admin_exists(app, client, admin_user, monkeypatch, caplog):
    monkeypatch.setattr(first_run_setup, "_logged", False)
    with caplog.at_level(logging.WARNING, logger="backend.services.first_run_setup"):
        client.get("/api/auth/setup")
    assert not [r for r in caplog.records if _code(app) in r.getMessage()]
    assert db.session.query(User).count() == 1
