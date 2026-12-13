"""The refresh token survives a page reload via an HttpOnly cookie.

It used to exist only in the page's memory: after any reload the session died
silently when the 12h access token expired.
"""


def _cookie(client, name):
    return client.get_cookie(name, path="/api/auth") or client.get_cookie(name)


def _login(client, user_factory):
    user_factory(username="reloader", password="Correct-Horse-Battery-9")
    resp = client.post("/api/auth/login", json={"username": "reloader", "password": "Correct-Horse-Battery-9"})
    assert resp.status_code == 200
    return resp


def test_login_sets_httponly_refresh_cookie_scoped_to_auth(client, user_factory):
    resp = _login(client, user_factory)
    header = next(h for h in resp.headers.getlist("Set-Cookie") if h.startswith("uvt_refresh_token="))
    assert "HttpOnly" in header
    assert "Path=/api/auth" in header
    assert _cookie(client, "uvt_refresh_token").value == resp.get_json()["refresh_token"]


def test_refresh_works_from_cookie_alone_and_rotates(client, user_factory):
    _login(client, user_factory)
    first = _cookie(client, "uvt_refresh_token").value

    resp = client.post("/api/auth/refresh", json={})
    assert resp.status_code == 200, resp.get_json()
    rotated = _cookie(client, "uvt_refresh_token").value
    assert rotated and rotated != first

    # The old token is spent.
    replay = client.post("/api/auth/refresh", json={"refresh_token": first})
    assert replay.status_code == 401


def test_cookie_refresh_requires_json_content_type(client, user_factory):
    # A cross-site form post can't set application/json without a preflight.
    _login(client, user_factory)
    resp = client.post("/api/auth/refresh", data="x", content_type="text/plain")
    assert resp.status_code == 400


def test_logout_revokes_cookie_token_and_clears_it(client, user_factory):
    _login(client, user_factory)
    token = _cookie(client, "uvt_refresh_token").value
    csrf = client.get_cookie("uvt_csrf_token").value  # cookie sessions need it
    assert client.post("/api/auth/logout", json={}, headers={"X-CSRF-Token": csrf}).status_code == 200
    assert _cookie(client, "uvt_refresh_token") is None
    assert client.post("/api/auth/refresh", json={"refresh_token": token}).status_code == 401
