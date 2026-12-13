import datetime
import hashlib

import jwt
import pytest

from backend.models import User
from urllib.parse import parse_qs, urlsplit

from backend.services.oidc import (
    OIDCLoginRefused,
    _exchange_code_for_tokens,
    build_login_redirect,
    complete_oidc_login,
    upsert_user_from_claims,
    validate_id_token,
)
from backend.services.oidc_mapping import map_claims_to_role


def test_map_claims_to_role_uses_mapping_and_default(app):
    with app.app_context():
        app.config["OIDC_ROLE_MAPPING"] = '{"uvt-admins": "Admin", "uvt-analysts": "Analyst"}'
        app.config["OIDC_DEFAULT_ROLE"] = "Viewer"

        assert map_claims_to_role({"groups": ["uvt-analysts"]}, app.config) == "Analyst"
        assert map_claims_to_role({"groups": ["unknown"]}, app.config) == "Viewer"


ISS = "https://issuer.example"


def _claims(**overrides):
    base = {
        "iss": ISS,
        "sub": "subject-1",
        "email": "sso@example.com",
        "email_verified": True,
        "preferred_username": "sso-user",
        "groups": [],
    }
    base.update(overrides)
    return base


def test_upsert_user_from_claims_provisions_and_updates(app):
    with app.app_context():
        app.config["OIDC_ROLE_MAPPING"] = '{"uvt-admins": "Admin"}'
        app.config["OIDC_DEFAULT_ROLE"] = "Viewer"

        created = upsert_user_from_claims(_claims(groups=["uvt-admins"]), app.config)
        assert created.id is not None
        assert created.role == "Admin"
        assert (created.oidc_issuer, created.oidc_subject) == (ISS, "subject-1")

        # Same (iss, sub): same account, even if the IdP display name changed.
        updated = upsert_user_from_claims(_claims(preferred_username="renamed"), app.config)
        assert updated.id == created.id
        assert updated.username == "sso-user"
        # A mapping is configured, so the role re-syncs from groups.
        assert updated.role == "Viewer"
        assert User.query.count() == 1


def test_upsert_never_links_by_username(app, user_factory):
    """preferred_username is IdP-user-controlled; matching on it was a takeover path."""
    victim = user_factory(role="Admin", username="alice", email="alice@corp.example")
    with app.app_context():
        user = upsert_user_from_claims(
            _claims(sub="attacker", email="attacker@evil.example", preferred_username="alice"),
            app.config,
        )
        assert user.id != victim.id
        assert user.username != "alice"
        assert user.role == "Viewer"


def test_upsert_refuses_unverified_email_link(app, user_factory):
    user_factory(role="Admin", username="bob", email="bob@corp.example")
    with app.app_context():
        with pytest.raises(OIDCLoginRefused, match="email_verified"):
            upsert_user_from_claims(
                _claims(sub="someone", email="bob@corp.example", email_verified=False),
                app.config,
            )


def test_upsert_links_verified_email_and_binds_subject(app, user_factory):
    existing = user_factory(role="Admin", username="carol", email="carol@corp.example")
    with app.app_context():
        user = upsert_user_from_claims(_claims(sub="carol-sub", email="Carol@corp.example"), app.config)
        assert user.id == existing.id
        assert user.oidc_subject == "carol-sub"
        # No mapping configured: the locally granted role is kept.
        assert user.role == "Admin"

        # A different IdP subject can no longer claim the same email.
        with pytest.raises(OIDCLoginRefused, match="different SSO identity"):
            upsert_user_from_claims(_claims(sub="other-sub", email="carol@corp.example"), app.config)


def test_upsert_does_not_reactivate_disabled_user(app, user_factory):
    user_factory(username="dave", email="dave@corp.example", is_active=False)
    with app.app_context():
        with pytest.raises(OIDCLoginRefused, match="disabled"):
            upsert_user_from_claims(_claims(sub="dave-sub", email="dave@corp.example"), app.config)
        assert User.query.filter_by(username="dave").one().is_active is False


def test_build_login_redirect_sends_nonce_and_binds_browser(app, monkeypatch):
    with app.app_context():
        app.config.update(
            JWT_SECRET="secret",
            OIDC_CLIENT_ID="uvt-client",
            OIDC_REDIRECT_URL="https://uvt.example/api/auth/oidc/callback",
        )
        monkeypatch.setattr(
            "backend.services.oidc.discover_oidc_config",
            lambda config: {"authorization_endpoint": "https://issuer.example/authorize"},
        )
        url, binding = build_login_redirect(app.config, "/")
        params = parse_qs(urlsplit(url).query)
        state = jwt.decode(params["state"][0], "secret", algorithms=["HS256"])
        assert params["nonce"][0] == state["nonce"]
        assert binding and state["bind"] != binding


def test_token_exchange_is_form_encoded(app, monkeypatch):
    captured = {}

    class FakeResponse:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def read(self):
            return b'{"id_token": "x"}'

    def fake_urlopen(req, data=None, timeout=None):
        captured["content_type"] = req.get_header("Content-type")
        captured["body"] = data
        return FakeResponse()

    with app.app_context():
        app.config.update(OIDC_REDIRECT_URL="https://uvt/cb", OIDC_CLIENT_ID="c", OIDC_CLIENT_SECRET="s")
        monkeypatch.setattr(
            "backend.services.oidc.discover_oidc_config",
            lambda config: {"token_endpoint": "https://issuer.example/token"},
        )
        monkeypatch.setattr("backend.services.oidc.urlopen", fake_urlopen)
        _exchange_code_for_tokens(app.config, "the-code")

    assert captured["content_type"] == "application/x-www-form-urlencoded"
    assert parse_qs(captured["body"].decode())["code"] == ["the-code"]


def test_validate_id_token_uses_expected_audience_and_issuer(app, monkeypatch):
    with app.app_context():
        app.config["OIDC_CLIENT_ID"] = "uvt-client"
        app.config["OIDC_ISSUER"] = "https://issuer.example"

        class DummySigningKey:
            key = "public-key"

        class DummyJwksClient:
            def __init__(self, uri):
                assert uri == "https://issuer.example/jwks"

            def get_signing_key_from_jwt(self, token):
                assert token == "id-token"
                return DummySigningKey()

        captured = {}

        def fake_decode(token, key, algorithms, audience, issuer):
            captured.update(
                token=token,
                key=key,
                algorithms=algorithms,
                audience=audience,
                issuer=issuer,
            )
            return {"sub": "abc"}

        monkeypatch.setattr("backend.services.oidc.PyJWKClient", DummyJwksClient)
        monkeypatch.setattr("backend.services.oidc.jwt.decode", fake_decode)

        claims = validate_id_token(app.config, "id-token", {"jwks_uri": "https://issuer.example/jwks"})
        assert claims == {"sub": "abc"}
        assert captured["audience"] == "uvt-client"
        assert captured["issuer"] == "https://issuer.example"


def test_complete_oidc_login_rejects_invalid_state(app):
    with app.app_context():
        app.config["JWT_SECRET"] = "secret"
        with pytest.raises(Exception):
            complete_oidc_login(app.config, "code", "invalid-state")


def test_oidc_callback_redirect_sets_secure_cookie_without_token_in_url(app, client, monkeypatch, user_factory):
    sso_user = user_factory(username="oidc-user")
    with app.app_context():
        app.config["OIDC_ENABLED"] = True
        app.config["JWT_SECRET"] = "secret"
        app.config["AUTH_COOKIE_SECURE"] = True
        app.config["FRONTEND_LOGIN_SUCCESS_URL"] = "http://127.0.0.1:5173/#/login"

    seen = {}

    def fake_complete(config, code, state, binding):
        seen["binding"] = binding
        return {
            "token": "jwt-token-value",
            "user": {"id": sso_user.id, "username": "oidc-user", "email": "oidc@example.com", "role": "Analyst"},
            "state": {"next": "/dashboard"},
        }

    monkeypatch.setattr("backend.api.auth_routes.complete_oidc_login", fake_complete)
    client.set_cookie("uvt_oidc_binding", "browser-binding", path="/api/auth/oidc")

    response = client.get("/api/auth/oidc/callback?code=abc&state=valid-state")

    assert response.status_code == 302
    assert response.headers["Location"] == "http://127.0.0.1:5173/#/login"
    assert "token=" not in response.headers["Location"]
    assert seen["binding"] == "browser-binding"

    cookies = response.headers.getlist("Set-Cookie")
    auth_cookie = next(c for c in cookies if c.startswith("uvt_auth_token="))
    assert "uvt_auth_token=jwt-token-value" in auth_cookie
    assert "HttpOnly" in auth_cookie
    assert "Secure" in auth_cookie
    assert "SameSite=Lax" in auth_cookie
    # SSO sessions need a CSRF cookie too, or every write is rejected.
    assert any(c.startswith("uvt_csrf_token=") for c in cookies)


def test_complete_oidc_login_rejects_unbound_browser(app):
    with app.app_context():
        app.config["JWT_SECRET"] = "secret"
        state = jwt.encode(
            {
                "next": "/",
                "nonce": "n",
                "bind": "0" * 64,
                "exp": datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(minutes=10),
            },
            "secret",
            algorithm="HS256",
        )
        with pytest.raises(OIDCLoginRefused, match="bound"):
            complete_oidc_login(app.config, "code", state, "some-other-browser")
        with pytest.raises(OIDCLoginRefused, match="bound"):
            complete_oidc_login(app.config, "code", state, None)


def test_oidc_callback_missing_params_returns_400(app, client):
    with app.app_context():
        app.config["OIDC_ENABLED"] = True

    response = client.get("/api/auth/oidc/callback")

    assert response.status_code == 400
    assert response.get_json()["error"] == "Missing OIDC callback parameters"


def test_complete_oidc_login_rejects_expired_state(app):
    with app.app_context():
        app.config["JWT_SECRET"] = "secret"
        expired_state = jwt.encode(
            {
                "next": "/",
                "nonce": "nonce-1",
                "exp": datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=1),
            },
            app.config["JWT_SECRET"],
            algorithm="HS256",
        )

        with pytest.raises(jwt.ExpiredSignatureError):
            complete_oidc_login(app.config, "code", expired_state)


def test_complete_oidc_login_rejects_nonce_mismatch(app, monkeypatch):
    with app.app_context():
        app.config["JWT_SECRET"] = "secret"

        state = jwt.encode(
            {
                "next": "/",
                "nonce": "expected-nonce",
                "bind": hashlib.sha256(b"browser").hexdigest(),
                "exp": datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(minutes=10),
            },
            app.config["JWT_SECRET"],
            algorithm="HS256",
        )

        monkeypatch.setattr(
            "backend.services.oidc._exchange_code_for_tokens",
            lambda config, code: ({"id_token": "token"}, {"jwks_uri": "https://issuer/jwks"}),
        )
        for claimed in ("different-nonce", None):
            monkeypatch.setattr(
                "backend.services.oidc.validate_id_token",
                lambda config, token, metadata, claimed=claimed: {
                    "sub": "s",
                    "email": "sso@example.com",
                    "nonce": claimed,
                },
            )
            with pytest.raises(ValueError, match="nonce"):
                complete_oidc_login(app.config, "code", state, "browser")


def test_oidc_callback_ignores_external_next_redirect(app, client, monkeypatch, user_factory):
    sso_user = user_factory(username="oidc-user-2")
    with app.app_context():
        app.config["OIDC_ENABLED"] = True
        app.config["FRONTEND_LOGIN_SUCCESS_URL"] = "http://127.0.0.1:5173/#/login"

    monkeypatch.setattr(
        "backend.api.auth_routes.complete_oidc_login",
        lambda config, code, state, binding: {
            "token": "jwt-token-value",
            "user": {"id": sso_user.id, "username": "oidc-user-2", "email": "o@example.com", "role": "Analyst"},
            "state": {"next": "https://evil.example/phish"},
        },
    )

    response = client.get("/api/auth/oidc/callback?code=abc&state=valid-state")

    assert response.status_code == 302
    assert response.headers["Location"] == "http://127.0.0.1:5173/#/login"
