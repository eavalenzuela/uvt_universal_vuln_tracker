"""Logins are audited (success, failure) with client IP and user agent, and
the password never lands in the audit trail."""

from backend.models import AuditLog


def test_login_success_and_failure_are_audited(app, client, user_factory):
    user = user_factory(username="audited", password="Correct-Horse-Battery-9")

    bad = client.post(
        "/api/auth/login",
        json={"username": "audited", "password": "wrong-password"},
        headers={"User-Agent": "pytest-agent"},
    )
    assert bad.status_code == 401
    good = client.post("/api/auth/login", json={"username": "audited", "password": "Correct-Horse-Battery-9"})
    assert good.status_code == 200

    with app.app_context():
        failed = AuditLog.query.filter_by(action="LOGIN_FAILED").one()
        success = AuditLog.query.filter_by(action="LOGIN_SUCCESS").one()
        assert failed.user_id is None
        assert success.user_id == user.id
        assert "audited" in str(failed.new_values) and failed.user_agent == "pytest-agent"
        assert failed.ip_address and success.ip_address
        for row in (failed, success):
            assert "wrong-password" not in str(row.new_values)
            assert "Correct-Horse" not in str(row.new_values)


def test_api_tokens_expire_by_default_and_are_capped(app, client, user_factory, auth_header):
    user = user_factory(role="Analyst")
    resp = client.post(
        "/api/users/me/api-tokens", json={"name": "ci", "scopes": ["vulnerabilities:read"]}, headers=auth_header(user)
    )
    assert resp.status_code == 201, resp.get_json()
    assert resp.get_json()["api_token"]["expires_at"] is not None

    too_long = client.post(
        "/api/users/me/api-tokens",
        json={"name": "forever", "scopes": ["vulnerabilities:read"], "expires_in_days": 3650},
        headers=auth_header(user),
    )
    assert too_long.status_code == 400
