from datetime import UTC, datetime

from ..database import TZDateTime, db


class User(db.Model):
    __tablename__ = "users"
    __table_args__ = (db.UniqueConstraint("oidc_issuer", "oidc_subject", name="uq_users_oidc_identity"),)

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(100), unique=True, nullable=False, index=True)
    email = db.Column(db.String(255), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(255), nullable=False)

    first_name = db.Column(db.String(100))
    last_name = db.Column(db.String(100))

    role = db.Column(db.String(20), default="Analyst", nullable=False)  # Admin/Analyst/Viewer
    is_active = db.Column(db.Boolean, default=True, nullable=False)
    email_verified = db.Column(db.Boolean, default=True, nullable=False)

    created_at = db.Column(TZDateTime, default=lambda: datetime.now(UTC), nullable=False)
    updated_at = db.Column(
        TZDateTime,
        default=lambda: datetime.now(UTC),
        onupdate=lambda: datetime.now(UTC),
        nullable=False,
    )

    token_version = db.Column(db.Integer, default=1, nullable=False)
    last_revoked_at = db.Column(TZDateTime)

    # Per-account brute-force protection. The IP-keyed rate limit alone left
    # accounts open to a distributed attack while letting one user's typos
    # throttle everyone behind the same NAT gateway.
    failed_login_count = db.Column(db.Integer, default=0, nullable=False)
    locked_until = db.Column(TZDateTime)
    last_failed_login_at = db.Column(TZDateTime)

    # TOTP multi-factor authentication. The secret is only meaningful once
    # mfa_enabled is true — enrolment stores it first, then flips the flag when
    # the user proves they can generate a valid code.
    mfa_enabled = db.Column(db.Boolean, default=False, nullable=False)
    mfa_secret = db.Column(db.String(64))
    mfa_recovery_codes = db.Column(db.JSON, default=list, nullable=False)
    mfa_enrolled_at = db.Column(TZDateTime)

    # Stable OIDC identity (issuer + subject). SSO logins are matched on this
    # pair, never on username, and an email match only binds it when the IdP
    # asserts email_verified — see services/oidc.py.
    oidc_issuer = db.Column(db.String(255))
    oidc_subject = db.Column(db.String(255))

    refresh_tokens = db.relationship("RefreshToken", back_populates="user", cascade="all, delete-orphan")
    api_tokens = db.relationship("ApiToken", back_populates="owner", cascade="all, delete-orphan")


class ApiToken(db.Model):
    __tablename__ = "api_tokens"

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(120), nullable=False)
    secret_hash = db.Column(db.String(128), unique=True, nullable=False, index=True)
    scopes = db.Column(db.JSON, default=list, nullable=False)
    expires_at = db.Column(TZDateTime, index=True)
    last_used_at = db.Column(TZDateTime)
    revoked_at = db.Column(TZDateTime)

    owner_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    owner = db.relationship("User", back_populates="api_tokens")

    created_at = db.Column(TZDateTime, default=lambda: datetime.now(UTC), nullable=False)
    updated_at = db.Column(
        TZDateTime,
        default=lambda: datetime.now(UTC),
        onupdate=lambda: datetime.now(UTC),
        nullable=False,
    )


class RefreshToken(db.Model):
    __tablename__ = "refresh_tokens"

    id = db.Column(db.Integer, primary_key=True)
    token_hash = db.Column(db.String(128), unique=True, nullable=False, index=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    expires_at = db.Column(TZDateTime, nullable=False, index=True)
    revoked = db.Column(db.Boolean, default=False, nullable=False, index=True)
    revoked_at = db.Column(TZDateTime)

    created_at = db.Column(TZDateTime, default=lambda: datetime.now(UTC), nullable=False)
    updated_at = db.Column(
        TZDateTime,
        default=lambda: datetime.now(UTC),
        onupdate=lambda: datetime.now(UTC),
        nullable=False,
    )

    user = db.relationship("User", back_populates="refresh_tokens")


class AuditLog(db.Model):
    __tablename__ = "audit_logs"
    __table_args__ = (
        # A record's history (finding and vulnerability activity) and the
        # list's newest-first order / the retention purge's cutoff.
        db.Index("ix_audit_logs_table_record", "table_name", "record_id"),
        db.Index("ix_audit_logs_created_at", "created_at"),
    )

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), index=True)
    action = db.Column(db.String(100))
    table_name = db.Column(db.String(100))
    record_id = db.Column(db.Integer)
    # F15: team context at time of mutation. NULL for cross-cutting actions
    # (login, user-admin) or records outside any team.
    team_id = db.Column(db.Integer, db.ForeignKey("teams.id", ondelete="SET NULL"), index=True)

    old_values = db.Column(db.JSON)
    new_values = db.Column(db.JSON)

    # v4.19.0: where the request came from, on every row made during a request
    # (NULL for background jobs and CLI commands). IPv6 fits in 45 characters.
    ip_address = db.Column(db.String(45), index=True)
    user_agent = db.Column(db.String(300))

    created_at = db.Column(TZDateTime, default=lambda: datetime.now(UTC), nullable=False)

    user = db.relationship("User")
