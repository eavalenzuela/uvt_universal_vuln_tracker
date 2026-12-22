"""Centralized configuration with validation.

All environment variables are read here and exposed as typed fields on
``AppConfig``.  Call ``load_config()`` at boot to get a validated instance,
then push values into ``app.config`` via ``apply_config(app, cfg)``.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from urllib.parse import urlparse

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


def _int(name: str, default: int) -> int:
    return int(os.getenv(name, str(default)))


def _str(name: str, default: str = "") -> str:
    return os.getenv(name, default)


def _cookie_samesite(default: str = "Lax") -> str:
    raw = os.getenv("AUTH_COOKIE_SAMESITE", default).strip().lower()
    allowed = {"lax": "Lax", "strict": "Strict", "none": "None"}
    return allowed.get(raw, default)


def _parse_cors_origins() -> list[str]:
    default_origins = [
        "http://127.0.0.1:5173",
        "http://localhost:5173",
        "http://127.0.0.1:5000",
        "http://localhost:5000",
    ]
    raw = os.getenv("CORS_ALLOWED_ORIGINS")
    if raw is None:
        return default_origins

    parsed_origins: list[str] = []
    invalid_origins: list[str] = []

    for item in raw.split(","):
        origin = item.strip()
        if not origin:
            continue
        p = urlparse(origin)
        if (
            p.scheme not in ("http", "https")
            or not p.netloc
            or p.path not in ("", "/")
            or p.params
            or p.query
            or p.fragment
        ):
            invalid_origins.append(origin)
            continue
        parsed_origins.append(f"{p.scheme}://{p.netloc}")

    if invalid_origins:
        raise ValueError(
            "Invalid CORS_ALLOWED_ORIGINS value(s): "
            f"{', '.join(invalid_origins)}. "
            "Expected a comma-separated list of origin URLs like http://localhost:5173"
        )

    if not parsed_origins:
        import logging

        logging.warning("CORS_ALLOWED_ORIGINS is set but empty; falling back to local development defaults.")
        return default_origins

    return parsed_origins


def _parse_plugin_paths() -> list[str]:
    return [p.strip() for p in os.getenv("PLUGIN_IMPORT_PATHS", "").split(",") if p.strip()]


# ---------------------------------------------------------------------------
# Config dataclass
# ---------------------------------------------------------------------------


@dataclass
class AppConfig:
    """Typed, validated application configuration."""

    # Runtime environment
    runtime_env: str = ""

    # Logging
    log_level: str = "INFO"
    log_format: str = "json"

    # Secrets
    secret_key: str = "dev-secret"
    jwt_secret: str = "dev-jwt-secret"

    # Auth
    refresh_token_lifetime_days: int = 30
    allow_public_registration: bool = False
    require_email_verification: bool = False
    auth_cookie_secure: bool = False
    auth_cookie_samesite: str = "Lax"
    auth_cookie_domain: str | None = None
    # Lifetime of Admin impersonation tokens (minutes). Impersonation tokens
    # are deliberately short-lived and carry impersonation claims.
    impersonation_token_minutes: int = 15

    # OIDC / SSO
    oidc_enabled: bool = False
    oidc_issuer: str = ""
    oidc_client_id: str = ""
    oidc_client_secret: str = ""
    oidc_redirect_url: str = ""
    oidc_scopes: str = "openid profile email"
    oidc_groups_claim: str = "groups"
    oidc_default_role: str = "Viewer"
    oidc_role_mapping: str = ""
    oidc_team_mapping: str = ""

    # CORS
    cors_origins: list[str] = field(default_factory=list)

    # Database
    database_url: str = "sqlite:///uvt.db"
    db_pool_size: int = 5
    db_pool_max_overflow: int = 10
    db_pool_recycle: int = 1800
    db_pool_pre_ping: bool = True
    # Apply migrations automatically when the database is completely empty.
    # Safe (there is nothing to lose) and keeps first-run frictionless. A
    # populated database is never migrated implicitly — that is an explicit
    # 'flask db upgrade', so it can be sequenced with a backup.
    db_auto_upgrade_fresh: bool = True

    # Largest accepted request body. Scanner exports (.nessus, Qualys CSV,
    # Trivy JSON) and SBOMs are routinely tens of megabytes, so this has to be
    # generous — but unbounded meant any caller could exhaust worker memory.
    # Keep docker/nginx.conf's client_max_body_size in step with this.
    max_content_length_mb: int = 64

    # Rate limiting
    rate_limit_enabled: bool = True
    rate_limit_backend: str = "memory"
    # Number of trusted reverse-proxy hops in front of the app. The client IP for
    # rate limiting is read from the right of X-Forwarded-For by this many hops,
    # so client-supplied (leftmost) values can't spoof per-IP throttles. Set to 0
    # when the app is exposed directly (no proxy) to ignore the header entirely.
    rate_limit_trusted_proxies: int = 1
    redis_url: str = "redis://localhost:6379/0"
    rate_limit_auth_login_limit: int = 5
    rate_limit_auth_login_window_seconds: int = 60
    rate_limit_vuln_list_limit: int = 60
    rate_limit_vuln_list_window_seconds: int = 60
    rate_limit_vuln_export_limit: int = 20
    rate_limit_vuln_export_window_seconds: int = 60
    rate_limit_write_limit: int = 30
    rate_limit_write_window_seconds: int = 60
    rate_limit_sensitive_limit: int = 10
    rate_limit_sensitive_window_seconds: int = 60
    rate_limit_health_limit: int = 120
    rate_limit_health_window_seconds: int = 60

    # Caching
    cache_enabled: bool = False
    cache_dashboard_ttl: int = 30
    cache_products_ttl: int = 60

    # Data retention (days, 0 = keep forever)
    retention_audit_log_days: int = 365
    retention_notification_log_days: int = 90
    retention_plugin_run_days: int = 90
    retention_report_artifact_days: int = 180

    # Celery / background tasks
    celery_broker_url: str = "redis://localhost:6379/1"
    celery_result_backend: str = "redis://localhost:6379/2"
    celery_enabled: bool = False
    celery_worker_concurrency: int = 4
    celery_task_timeout: int = 3600
    celery_task_soft_timeout: int = 3300
    # Recycle worker after N tasks to release WeasyPrint/Matplotlib memory
    # held across PDF renders. 100 keeps RSS under ~500 MB on typical loads.
    celery_worker_max_tasks_per_child: int = 100

    # Optional bearer token for GET /metrics. Unset (the default) leaves the
    # endpoint open, which is fine when Prometheus scrapes it from inside the
    # deployment network. Set it when the port is reachable more widely.
    metrics_token: str = ""

    # Live (SSE) event fan-out: "memory" (single process only) or "redis"
    # (across Gunicorn workers, replicas and Celery). Empty = redis when Redis
    # is already in use (RATE_LIMIT_BACKEND=redis or CELERY_ENABLED), else memory.
    live_events_backend: str = ""

    # API tokens: lifetime when the creator doesn't specify one, and the cap.
    api_token_default_days: int = 90
    api_token_max_days: int = 365

    # Frontend
    frontend_url: str = "http://127.0.0.1:5173"
    # Where the OIDC callback sends the browser once the session cookie is set.
    # Empty = FRONTEND_URL + "/#/login" (the login view sees the session and
    # forwards to the dashboard).
    frontend_login_success_url: str = ""

    # File storage. DATA_DIR is the root for every runtime file the app writes
    # (report artifacts, branding logos, vulnerability attachments); empty =
    # Flask's instance folder. In multi-container deployments it must be a
    # volume shared by the backend AND the Celery worker, because async PDFs
    # are written by the worker and downloaded through the backend. Each
    # subdirectory can be overridden individually.
    data_dir: str = ""
    report_artifact_dir: str = ""
    branding_dir: str = ""
    attachment_dir: str = ""
    finding_attachment_dir: str = ""
    risk_approval_severities: str = ""

    # OIDC account linking. When true (default) an IdP login may only be
    # linked to an existing local account by email if the IdP asserts
    # email_verified — otherwise anyone able to set an arbitrary email at the
    # IdP could take over the matching local account.
    oidc_require_email_verified: bool = True

    # Outbound deliveries (Slack / Jira / notification webhooks). When false
    # (default), delivery URLs pointing at loopback/private/link-local targets
    # are rejected to prevent SSRF via admin-editable delivery config. Set to
    # true for deployments that deliver to intranet services.
    outbound_allow_private_urls: bool = False

    # Plugins
    plugin_import_paths: list[str] = field(default_factory=list)
    # When set, plugin `file_path` config values must resolve inside this
    # directory. Empty (default) keeps the legacy unrestricted behavior so
    # existing installs are unaffected until an operator opts in.
    plugin_data_dir: str = ""

    @property
    def is_production(self) -> bool:
        return self.runtime_env in ("prod", "production")

    @property
    def is_dev(self) -> bool:
        return self.runtime_env in ("development", "dev", "testing", "test")


# ---------------------------------------------------------------------------
# Loader
# ---------------------------------------------------------------------------

MIN_SECRET_LENGTH = 32
_DEV_SECRET_DEFAULTS = {"dev-secret", "dev-jwt-secret"}
_PLACEHOLDER_MARKERS = ("change-me", "changeme", "change_me", "replace-me")


def _weak_secret_reason(value: str) -> str | None:
    """Return why a signing secret is unacceptable in production, or None."""
    if value in _DEV_SECRET_DEFAULTS:
        return "is still set to its development default"
    lowered = value.lower()
    if any(marker in lowered for marker in _PLACEHOLDER_MARKERS):
        return "is still a template placeholder"
    if len(value) < MIN_SECRET_LENGTH:
        return f"is shorter than {MIN_SECRET_LENGTH} characters"
    return None


def load_config() -> AppConfig:
    """Read all env vars, validate, and return a frozen config object."""
    runtime_env = os.getenv("FLASK_ENV", os.getenv("ENV", "production")).strip().lower()
    auth_cookie_secure_default = runtime_env in ("prod", "production")

    cfg = AppConfig(
        runtime_env=runtime_env,
        secret_key=_str("SECRET_KEY", "dev-secret"),
        jwt_secret=_str("JWT_SECRET", "dev-jwt-secret"),
        refresh_token_lifetime_days=_int("REFRESH_TOKEN_LIFETIME_DAYS", 30),
        allow_public_registration=_bool("ALLOW_PUBLIC_REGISTRATION", False),
        require_email_verification=_bool("REQUIRE_EMAIL_VERIFICATION", False),
        auth_cookie_secure=_bool("AUTH_COOKIE_SECURE", auth_cookie_secure_default),
        auth_cookie_samesite=_cookie_samesite(),
        auth_cookie_domain=os.getenv("AUTH_COOKIE_DOMAIN") or None,
        impersonation_token_minutes=_int("IMPERSONATION_TOKEN_MINUTES", 15),
        oidc_enabled=_bool("OIDC_ENABLED", False),
        oidc_issuer=_str("OIDC_ISSUER"),
        oidc_client_id=_str("OIDC_CLIENT_ID"),
        oidc_client_secret=_str("OIDC_CLIENT_SECRET"),
        oidc_redirect_url=_str("OIDC_REDIRECT_URL"),
        oidc_scopes=_str("OIDC_SCOPES", "openid profile email"),
        oidc_groups_claim=_str("OIDC_GROUPS_CLAIM", "groups"),
        oidc_default_role=_str("OIDC_DEFAULT_ROLE", "Viewer"),
        oidc_role_mapping=_str("OIDC_ROLE_MAPPING"),
        oidc_team_mapping=_str("OIDC_TEAM_MAPPING"),
        cors_origins=_parse_cors_origins(),
        database_url=_str("DATABASE_URL", "sqlite:///uvt.db"),
        db_pool_size=_int("DB_POOL_SIZE", 5),
        db_pool_max_overflow=_int("DB_POOL_MAX_OVERFLOW", 10),
        db_pool_recycle=_int("DB_POOL_RECYCLE", 1800),
        db_pool_pre_ping=_bool("DB_POOL_PRE_PING", True),
        db_auto_upgrade_fresh=_bool("DB_AUTO_UPGRADE_FRESH", True),
        max_content_length_mb=_int("MAX_CONTENT_LENGTH_MB", 64),
        rate_limit_enabled=_bool("RATE_LIMIT_ENABLED", True),
        rate_limit_backend=_str("RATE_LIMIT_BACKEND", "memory"),
        rate_limit_trusted_proxies=_int("RATE_LIMIT_TRUSTED_PROXIES", 1),
        redis_url=_str("REDIS_URL", "redis://localhost:6379/0"),
        rate_limit_auth_login_limit=_int("RATE_LIMIT_AUTH_LOGIN_LIMIT", 5),
        rate_limit_auth_login_window_seconds=_int("RATE_LIMIT_AUTH_LOGIN_WINDOW_SECONDS", 60),
        rate_limit_vuln_list_limit=_int("RATE_LIMIT_VULN_LIST_LIMIT", 60),
        rate_limit_vuln_list_window_seconds=_int("RATE_LIMIT_VULN_LIST_WINDOW_SECONDS", 60),
        rate_limit_vuln_export_limit=_int("RATE_LIMIT_VULN_EXPORT_LIMIT", 20),
        rate_limit_vuln_export_window_seconds=_int("RATE_LIMIT_VULN_EXPORT_WINDOW_SECONDS", 60),
        rate_limit_write_limit=_int("RATE_LIMIT_WRITE_LIMIT", 30),
        rate_limit_write_window_seconds=_int("RATE_LIMIT_WRITE_WINDOW_SECONDS", 60),
        rate_limit_sensitive_limit=_int("RATE_LIMIT_SENSITIVE_LIMIT", 10),
        rate_limit_sensitive_window_seconds=_int("RATE_LIMIT_SENSITIVE_WINDOW_SECONDS", 60),
        rate_limit_health_limit=_int("RATE_LIMIT_HEALTH_LIMIT", 120),
        rate_limit_health_window_seconds=_int("RATE_LIMIT_HEALTH_WINDOW_SECONDS", 60),
        retention_audit_log_days=_int("RETENTION_AUDIT_LOG_DAYS", 365),
        retention_notification_log_days=_int("RETENTION_NOTIFICATION_LOG_DAYS", 90),
        retention_plugin_run_days=_int("RETENTION_PLUGIN_RUN_DAYS", 90),
        retention_report_artifact_days=_int("RETENTION_REPORT_ARTIFACT_DAYS", 180),
        cache_enabled=_bool("CACHE_ENABLED", False),
        cache_dashboard_ttl=_int("CACHE_DASHBOARD_TTL", 30),
        cache_products_ttl=_int("CACHE_PRODUCTS_TTL", 60),
        celery_broker_url=_str("CELERY_BROKER_URL", "redis://localhost:6379/1"),
        celery_result_backend=_str("CELERY_RESULT_BACKEND", "redis://localhost:6379/2"),
        celery_enabled=_bool("CELERY_ENABLED", False),
        celery_worker_concurrency=_int("CELERY_WORKER_CONCURRENCY", 4),
        celery_task_timeout=_int("CELERY_TASK_TIMEOUT", 3600),
        celery_task_soft_timeout=_int("CELERY_TASK_SOFT_TIMEOUT", 3300),
        celery_worker_max_tasks_per_child=_int("CELERY_WORKER_MAX_TASKS_PER_CHILD", 100),
        metrics_token=_str("METRICS_TOKEN", ""),
        frontend_url=_str("FRONTEND_URL", "http://127.0.0.1:5173"),
        frontend_login_success_url=_str("FRONTEND_LOGIN_SUCCESS_URL", ""),
        live_events_backend=_str("LIVE_EVENTS_BACKEND", "").lower(),
        api_token_default_days=_int("API_TOKEN_DEFAULT_DAYS", 90),
        api_token_max_days=_int("API_TOKEN_MAX_DAYS", 365),
        data_dir=_str("DATA_DIR", ""),
        report_artifact_dir=_str("REPORT_ARTIFACT_DIR", ""),
        branding_dir=_str("BRANDING_DIR", ""),
        attachment_dir=_str("ATTACHMENT_DIR", ""),
        risk_approval_severities=_str("RISK_APPROVAL_SEVERITIES", ""),
        finding_attachment_dir=_str("FINDING_ATTACHMENT_DIR", ""),
        oidc_require_email_verified=_bool("OIDC_REQUIRE_EMAIL_VERIFIED", True),
        outbound_allow_private_urls=_bool("OUTBOUND_ALLOW_PRIVATE_URLS", False),
        plugin_import_paths=_parse_plugin_paths(),
        plugin_data_dir=_str("PLUGIN_DATA_DIR", ""),
    )

    # Fail fast: outside dev/test, refuse weak signing secrets. Checking only
    # for the literal dev defaults let the .env.example placeholder
    # ("CHANGE-ME-to-a-random-string") through, so a straight copy of the
    # template signed every JWT with a publicly known key.
    if not cfg.is_dev:
        for attr in ("secret_key", "jwt_secret"):
            problem = _weak_secret_reason(getattr(cfg, attr))
            if problem:
                env_key = attr.upper()
                raise RuntimeError(
                    f"{env_key} {problem}. Generate one with "
                    f"`python -c 'import secrets; print(secrets.token_urlsafe(48))'` "
                    f"and set it in the environment before running in production."
                )

        # Not fatal — a deployment may terminate TLS somewhere this process
        # cannot see — but it must never pass unnoticed, because it also
        # disables HSTS.
        if not cfg.auth_cookie_secure:
            import logging

            logging.getLogger(__name__).warning(
                "AUTH_COOKIE_SECURE is false in a production environment: session "
                "cookies will be sent over plaintext HTTP and HSTS is disabled. "
                "Set AUTH_COOKIE_SECURE=true once TLS is in front of the app."
            )

        # The audit trail is what an investigation reads after the fact; common
        # frameworks (PCI DSS 10.5.1, most SOC 2 auditors) expect a year. Not
        # fatal: a deployment may ship its audit rows elsewhere first.
        if 0 < cfg.retention_audit_log_days < 90:
            import logging

            logging.getLogger(__name__).warning(
                "RETENTION_AUDIT_LOG_DAYS is %d: audit history older than that is deleted. "
                "Most audits expect at least a year (365, the default); 0 keeps it forever.",
                cfg.retention_audit_log_days,
            )

    return cfg


# ---------------------------------------------------------------------------
# Flask integration
# ---------------------------------------------------------------------------


def apply_config(app, cfg: AppConfig) -> None:
    """Push config values into Flask's ``app.config`` dict."""
    from .models.findings import SEVERITIES

    required = {v.strip().title() for v in cfg.risk_approval_severities.split(",") if v.strip()}
    if required - set(SEVERITIES):
        raise ValueError(f"RISK_APPROVAL_SEVERITIES must use {SEVERITIES}")
    app.config["RISK_APPROVAL_SEVERITIES"] = required
    app.config["SECRET_KEY"] = cfg.secret_key
    app.config["JWT_SECRET"] = cfg.jwt_secret
    app.config["REFRESH_TOKEN_LIFETIME_DAYS"] = cfg.refresh_token_lifetime_days
    app.config["ALLOW_PUBLIC_REGISTRATION"] = cfg.allow_public_registration
    app.config["REQUIRE_EMAIL_VERIFICATION"] = cfg.require_email_verification

    app.config["OIDC_ENABLED"] = cfg.oidc_enabled
    app.config["OIDC_ISSUER"] = cfg.oidc_issuer
    app.config["OIDC_CLIENT_ID"] = cfg.oidc_client_id
    app.config["OIDC_CLIENT_SECRET"] = cfg.oidc_client_secret
    app.config["OIDC_REDIRECT_URL"] = cfg.oidc_redirect_url
    app.config["OIDC_SCOPES"] = cfg.oidc_scopes
    app.config["OIDC_GROUPS_CLAIM"] = cfg.oidc_groups_claim
    app.config["OIDC_DEFAULT_ROLE"] = cfg.oidc_default_role
    app.config["OIDC_ROLE_MAPPING"] = cfg.oidc_role_mapping
    app.config["OIDC_TEAM_MAPPING"] = cfg.oidc_team_mapping

    app.config["AUTH_COOKIE_SECURE"] = cfg.auth_cookie_secure
    app.config["AUTH_COOKIE_SAMESITE"] = cfg.auth_cookie_samesite
    app.config["AUTH_COOKIE_DOMAIN"] = cfg.auth_cookie_domain
    app.config["IMPERSONATION_TOKEN_MINUTES"] = cfg.impersonation_token_minutes

    app.config["RATE_LIMIT_ENABLED"] = cfg.rate_limit_enabled
    app.config["RATE_LIMIT_BACKEND"] = cfg.rate_limit_backend
    app.config["RATE_LIMIT_TRUSTED_PROXIES"] = cfg.rate_limit_trusted_proxies
    app.config["REDIS_URL"] = cfg.redis_url
    app.config["RATE_LIMIT_AUTH_LOGIN_LIMIT"] = cfg.rate_limit_auth_login_limit
    app.config["RATE_LIMIT_AUTH_LOGIN_WINDOW_SECONDS"] = cfg.rate_limit_auth_login_window_seconds
    app.config["RATE_LIMIT_VULN_LIST_LIMIT"] = cfg.rate_limit_vuln_list_limit
    app.config["RATE_LIMIT_VULN_LIST_WINDOW_SECONDS"] = cfg.rate_limit_vuln_list_window_seconds
    app.config["RATE_LIMIT_VULN_EXPORT_LIMIT"] = cfg.rate_limit_vuln_export_limit
    app.config["RATE_LIMIT_VULN_EXPORT_WINDOW_SECONDS"] = cfg.rate_limit_vuln_export_window_seconds
    app.config["RATE_LIMIT_WRITE_LIMIT"] = cfg.rate_limit_write_limit
    app.config["RATE_LIMIT_WRITE_WINDOW_SECONDS"] = cfg.rate_limit_write_window_seconds
    app.config["RATE_LIMIT_SENSITIVE_LIMIT"] = cfg.rate_limit_sensitive_limit
    app.config["RATE_LIMIT_SENSITIVE_WINDOW_SECONDS"] = cfg.rate_limit_sensitive_window_seconds
    app.config["RATE_LIMIT_HEALTH_LIMIT"] = cfg.rate_limit_health_limit
    app.config["RATE_LIMIT_HEALTH_WINDOW_SECONDS"] = cfg.rate_limit_health_window_seconds

    app.config["RETENTION_AUDIT_LOG_DAYS"] = cfg.retention_audit_log_days
    app.config["RETENTION_NOTIFICATION_LOG_DAYS"] = cfg.retention_notification_log_days
    app.config["RETENTION_PLUGIN_RUN_DAYS"] = cfg.retention_plugin_run_days
    app.config["RETENTION_REPORT_ARTIFACT_DAYS"] = cfg.retention_report_artifact_days

    app.config["CACHE_ENABLED"] = cfg.cache_enabled
    app.config["CACHE_DASHBOARD_TTL"] = cfg.cache_dashboard_ttl
    app.config["CACHE_PRODUCTS_TTL"] = cfg.cache_products_ttl

    app.config["CELERY_BROKER_URL"] = cfg.celery_broker_url
    app.config["CELERY_RESULT_BACKEND"] = cfg.celery_result_backend
    app.config["CELERY_ENABLED"] = cfg.celery_enabled
    app.config["CELERY_WORKER_CONCURRENCY"] = cfg.celery_worker_concurrency
    app.config["CELERY_TASK_TIMEOUT"] = cfg.celery_task_timeout
    app.config["CELERY_TASK_SOFT_TIMEOUT"] = cfg.celery_task_soft_timeout
    app.config["CELERY_WORKER_MAX_TASKS_PER_CHILD"] = cfg.celery_worker_max_tasks_per_child

    app.config["METRICS_TOKEN"] = cfg.metrics_token
    app.config["FRONTEND_URL"] = cfg.frontend_url
    app.config["FRONTEND_LOGIN_SUCCESS_URL"] = (
        cfg.frontend_login_success_url or f"{cfg.frontend_url.rstrip('/')}/#/login"
    )
    app.config["LIVE_EVENTS_BACKEND"] = cfg.live_events_backend or (
        "redis" if (cfg.rate_limit_backend == "redis" or cfg.celery_enabled) else "memory"
    )
    app.config["API_TOKEN_DEFAULT_DAYS"] = cfg.api_token_default_days
    app.config["API_TOKEN_MAX_DAYS"] = cfg.api_token_max_days
    app.config["DATA_DIR"] = cfg.data_dir
    app.config["REPORT_ARTIFACT_DIR"] = cfg.report_artifact_dir
    app.config["BRANDING_DIR"] = cfg.branding_dir
    app.config["ATTACHMENT_DIR"] = cfg.attachment_dir
    app.config["FINDING_ATTACHMENT_DIR"] = cfg.finding_attachment_dir
    app.config["OIDC_REQUIRE_EMAIL_VERIFIED"] = cfg.oidc_require_email_verified
    app.config["OUTBOUND_ALLOW_PRIVATE_URLS"] = cfg.outbound_allow_private_urls

    app.config["SQLALCHEMY_DATABASE_URI"] = cfg.database_url
    app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
    app.config["DB_AUTO_UPGRADE_FRESH"] = cfg.db_auto_upgrade_fresh
    app.config["MAX_CONTENT_LENGTH"] = cfg.max_content_length_mb * 1024 * 1024

    # Connection pool tuning (applies to PostgreSQL; SQLite ignores pool settings)
    if not cfg.database_url.startswith("sqlite"):
        app.config["SQLALCHEMY_ENGINE_OPTIONS"] = {
            "pool_size": cfg.db_pool_size,
            "max_overflow": cfg.db_pool_max_overflow,
            "pool_recycle": cfg.db_pool_recycle,
            "pool_pre_ping": cfg.db_pool_pre_ping,
        }
    app.config["PLUGIN_IMPORT_PATHS"] = cfg.plugin_import_paths
    app.config["PLUGIN_DATA_DIR"] = cfg.plugin_data_dir
