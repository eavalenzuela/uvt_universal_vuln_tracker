"""Production must refuse weak signing secrets.

The old check rejected only the literal dev defaults, so the .env.example
placeholder passed and a straight copy of the template signed every JWT with
a publicly known key.
"""

import pytest

from backend.config import load_config

STRONG = "k3Jx9vQ2mPz7wL4tR8nB1cY6hF0sD5gA-strong-secret-value"


@pytest.fixture()
def prod_env(monkeypatch):
    monkeypatch.setenv("FLASK_ENV", "production")
    monkeypatch.setenv("SECRET_KEY", STRONG)
    monkeypatch.setenv("JWT_SECRET", STRONG + "-jwt")
    return monkeypatch


def test_strong_secrets_boot(prod_env):
    cfg = load_config()
    assert cfg.is_production


@pytest.mark.parametrize(
    "value, reason",
    [
        ("dev-secret", "development default"),
        ("CHANGE-ME-to-a-random-string", "placeholder"),
        ("changeme-changeme-changeme-changeme", "placeholder"),
        ("too-short-but-random-ish", "shorter than 32"),
    ],
)
def test_weak_secret_key_refused(prod_env, value, reason):
    prod_env.setenv("SECRET_KEY", value)
    with pytest.raises(RuntimeError, match=reason):
        load_config()


def test_weak_jwt_secret_refused(prod_env):
    prod_env.setenv("JWT_SECRET", "CHANGE-ME-to-a-random-string")
    with pytest.raises(RuntimeError, match="JWT_SECRET"):
        load_config()


def test_dev_env_skips_secret_check(monkeypatch):
    monkeypatch.setenv("FLASK_ENV", "development")
    monkeypatch.setenv("SECRET_KEY", "dev-secret")
    monkeypatch.setenv("JWT_SECRET", "dev-jwt-secret")
    assert load_config().is_dev


def test_storage_and_sso_redirect_config_loaded(prod_env):
    prod_env.setenv("DATA_DIR", "/srv/uvt")
    prod_env.setenv("FRONTEND_URL", "https://uvt.example")
    cfg = load_config()
    assert cfg.data_dir == "/srv/uvt"
    assert cfg.frontend_login_success_url == ""

    from backend.config import apply_config

    class FakeApp:
        config = {}

    apply_config(FakeApp, cfg)
    assert FakeApp.config["DATA_DIR"] == "/srv/uvt"
    assert FakeApp.config["FRONTEND_LOGIN_SUCCESS_URL"] == "https://uvt.example/#/login"
