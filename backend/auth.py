import datetime
import hashlib
import logging
import secrets
from functools import wraps

import jwt
from flask import current_app, request, jsonify

logger = logging.getLogger(__name__)
from sqlalchemy import or_
from werkzeug.security import generate_password_hash, check_password_hash

from .database import db
from .models import ApiToken, RefreshToken, User
from .permissions import role_has_scope, scope_for_request, token_has_scope


def revoke_tokens(user: User):
    user.token_version = int(user.token_version or 0) + 1
    user.last_revoked_at = datetime.datetime.now(datetime.timezone.utc)
    db.session.add(user)


MIN_PASSWORD_LENGTH = 12

# Worst offenders long enough to clear the length check (compared lowercased).
_COMMON_PASSWORDS = frozenset(
    {
        "password1234",
        "password12345",
        "password123456",
        "administrator",
        "changemeplease",
        "letmeinplease",
        "qwertyuiop12",
        "1234567890ab",
        "123456789012",
        "iloveyou1234",
        "welcome12345",
        "adminadmin12",
        "passw0rd1234",
        "qwerty123456",
    }
)


class PasswordTooWeakError(ValueError):
    pass


def validate_password(password: str, *, username: str | None = None, email: str | None = None) -> None:
    if not password or len(password) < MIN_PASSWORD_LENGTH:
        raise PasswordTooWeakError(f"Password must be at least {MIN_PASSWORD_LENGTH} characters")

    lowered = password.lower()
    if lowered in _COMMON_PASSWORDS:
        raise PasswordTooWeakError("Password is too common; choose something less guessable")

    if username and len(username) >= 4 and username.lower() in lowered:
        raise PasswordTooWeakError("Password must not contain your username")

    if email:
        local_part = email.split("@", 1)[0]
        if len(local_part) >= 4 and local_part.lower() in lowered:
            raise PasswordTooWeakError("Password must not contain your email address")


def hash_password(password: str) -> str:
    return generate_password_hash(password)


def verify_password(password: str, hashed_password: str) -> bool:
    return check_password_hash(hashed_password, password)


def generate_token(
    user_id: int,
    username: str,
    role: str,
    token_version: int = 1,
    last_revoked_at=None,
    *,
    expires_in: datetime.timedelta | None = None,
    extra_claims: dict | None = None,
) -> str:
    """Mint an access JWT.

    ``expires_in`` overrides the default 12-hour lifetime (used for
    short-lived impersonation tokens); ``extra_claims`` are merged into the
    payload for traceability (e.g. ``impersonated_by``).
    """
    now = datetime.datetime.now(datetime.timezone.utc)
    payload = {
        "sub": str(user_id),
        "username": username,
        "role": role,
        "token_version": int(token_version or 1),
        "last_revoked_at": int(last_revoked_at.timestamp()) if last_revoked_at else None,
        "iat": now,
        "exp": now + (expires_in if expires_in is not None else datetime.timedelta(hours=12)),
    }
    if extra_claims:
        payload.update(extra_claims)
    return jwt.encode(payload, current_app.config["JWT_SECRET"], algorithm="HS256")


def verify_token(token: str):
    return jwt.decode(token, current_app.config["JWT_SECRET"], algorithms=["HS256"])


def _refresh_token_lifetime_days() -> int:
    return int(current_app.config.get("REFRESH_TOKEN_LIFETIME_DAYS", 30))


def _refresh_token_hash(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def _api_token_hash(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def _generate_api_token_secret() -> str:
    return f"uvt_{secrets.token_urlsafe(48)}"


def create_api_token(owner: User, name: str, scopes: list[str], expires_at=None):
    plaintext = _generate_api_token_secret()
    token_record = ApiToken(
        name=name,
        secret_hash=_api_token_hash(plaintext),
        owner_id=owner.id,
        scopes=sorted(set(scopes)),
        expires_at=expires_at,
    )
    db.session.add(token_record)
    return plaintext, token_record


def authenticate_api_token(raw_token: str):
    token_record = ApiToken.query.filter_by(secret_hash=_api_token_hash(raw_token)).first()
    if not token_record or token_record.revoked_at is not None:
        return None, (jsonify({"error": "Invalid token"}), 401)

    if token_record.expires_at and token_record.expires_at <= datetime.datetime.now(datetime.timezone.utc):
        return None, (jsonify({"error": "Token expired"}), 401)

    user = db.session.get(User, token_record.owner_id)
    if not user or not user.is_active:
        return None, (jsonify({"error": "User inactive or not found"}), 401)

    # Persist last_used_at in its own commit. It used to ride along with
    # whatever the handler committed, so read-only calls — most API-token use
    # — never recorded it on PostgreSQL (SQLite's shared test connection hid
    # this). Throttled to one write a minute per token. Nothing else is
    # pending this early in the request, so the commit is self-contained.
    now = datetime.datetime.now(datetime.timezone.utc)
    if token_record.last_used_at is None or now - token_record.last_used_at > datetime.timedelta(seconds=60):
        token_record.last_used_at = now
        db.session.add(token_record)
        db.session.commit()
    request.user = user
    request.jwt_claims = None
    request.api_token = token_record
    return user, None


def create_refresh_token(user: User):
    raw_token = secrets.token_urlsafe(48)
    expires_at = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=_refresh_token_lifetime_days())
    token_record = RefreshToken(
        token_hash=_refresh_token_hash(raw_token),
        user_id=user.id,
        expires_at=expires_at,
        revoked=False,
    )
    db.session.add(token_record)
    return raw_token, token_record


def find_refresh_token(raw_token: str):
    if not raw_token:
        return None
    return RefreshToken.query.filter_by(token_hash=_refresh_token_hash(raw_token)).first()


def revoke_refresh_token(raw_token: str):
    token_record = find_refresh_token(raw_token)
    if not token_record or token_record.revoked:
        return False
    token_record.revoked = True
    token_record.revoked_at = datetime.datetime.now(datetime.timezone.utc)
    db.session.add(token_record)
    return True


def revoke_all_refresh_tokens(user: User):
    now = datetime.datetime.now(datetime.timezone.utc)
    RefreshToken.query.filter(
        RefreshToken.user_id == user.id,
        RefreshToken.revoked.is_(False),
    ).update(
        {
            RefreshToken.revoked: True,
            RefreshToken.revoked_at: now,
        },
        synchronize_session=False,
    )


def rotate_refresh_token(raw_token: str):
    token_record = find_refresh_token(raw_token)
    if not token_record:
        return None, "invalid"
    if token_record.revoked:
        return None, "revoked"
    if token_record.expires_at <= datetime.datetime.now(datetime.timezone.utc):
        return None, "expired"

    user = db.session.get(User, token_record.user_id)
    if not user or not user.is_active:
        return None, "inactive"

    token_record.revoked = True
    token_record.revoked_at = datetime.datetime.now(datetime.timezone.utc)
    db.session.add(token_record)

    raw_new_refresh, _ = create_refresh_token(user)
    access_token = generate_token(user.id, user.username, user.role, user.token_version, user.last_revoked_at)
    return {
        "access_token": access_token,
        "refresh_token": raw_new_refresh,
        "user": user,
    }, None


def _get_bearer_token():
    auth = request.headers.get("Authorization", "")
    if auth.lower().startswith("bearer "):
        return auth.split(" ", 1)[1].strip()

    cookie_token = request.cookies.get("uvt_auth_token")
    if cookie_token:
        return cookie_token

    return None


def _is_cookie_authenticated_request() -> bool:
    if not request.cookies.get("uvt_auth_token"):
        return False
    auth_header = request.headers.get("Authorization", "").strip()
    return not auth_header.lower().startswith("bearer ")


# Endpoints reachable *before* a session exists, so no CSRF cookie can have
# been issued yet. Everything else under /api/auth — logout, logout_all, MFA
# enrolment — is CSRF-protected like any other state-changing route. The
# previous blanket "/api/auth/" exemption covered those too.
_CSRF_EXEMPT_PATHS = frozenset(
    {
        "/api/auth/login",
        "/api/auth/register",
        "/api/auth/refresh",  # authenticated by the refresh token in the body
        "/api/auth/forgot-password",
        "/api/auth/reset-password",
        "/api/auth/verify-email",
        "/api/auth/resend-verification",
        "/api/auth/mfa/verify",  # completes login; pre-session by definition
    }
)


def _is_csrf_protected_request() -> bool:
    if request.path in _CSRF_EXEMPT_PATHS:
        return False
    return request.method not in {"GET", "HEAD", "OPTIONS", "TRACE"}


def _validate_csrf() -> tuple[bool, tuple | None]:
    if not _is_cookie_authenticated_request() or not _is_csrf_protected_request():
        return True, None
    csrf_cookie = request.cookies.get("uvt_csrf_token")
    csrf_header = request.headers.get("X-CSRF-Token")
    if not csrf_cookie or not csrf_header or csrf_cookie != csrf_header:
        logger.warning(
            "CSRF validation failed: method=%s path=%s remote=%s cookie_present=%s header_present=%s",
            request.method,
            request.path,
            request.remote_addr,
            bool(csrf_cookie),
            bool(csrf_header),
        )
        return False, (jsonify({"error": "CSRF validation failed"}), 403)
    return True, None


def authenticate_request():
    token = _get_bearer_token()
    if not token:
        return None, None, (jsonify({"error": "Missing Bearer token"}), 401)
    try:
        claims = verify_token(token)
    except jwt.ExpiredSignatureError:
        user, error = authenticate_api_token(token)
        if error:
            return None, None, (jsonify({"error": "Token expired"}), 401)
        return user, None, None
    except jwt.InvalidTokenError:
        user, error = authenticate_api_token(token)
        if error:
            return None, None, (jsonify({"error": "Invalid token"}), 401)
        return user, None, None

    user = db.session.get(User, int(claims["sub"]))
    if not user or not user.is_active:
        return None, None, (jsonify({"error": "User inactive or not found"}), 401)

    token_version = int(claims.get("token_version", 0))
    if token_version != int(user.token_version or 0):
        return None, None, (jsonify({"error": "Token revoked"}), 401)

    issued_at = claims.get("iat")
    last_revoked_at = user.last_revoked_at
    if issued_at and last_revoked_at:
        try:
            issued_dt = (
                datetime.datetime.fromtimestamp(issued_at, tz=datetime.timezone.utc)
                if isinstance(issued_at, (int, float))
                else issued_at
            )
            if issued_dt <= last_revoked_at:
                return None, None, (jsonify({"error": "Token revoked"}), 401)
        except (TypeError, ValueError, OSError):
            return None, None, (jsonify({"error": "Invalid token"}), 401)

    request.user = user
    request.jwt_claims = claims
    request.api_token = None
    return user, claims, None


def login_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if getattr(request, "user", None) is None:
            _, _, error = authenticate_request()
            if error:
                return error
        return f(*args, **kwargs)

    return wrapper


def admin_required(f):
    @wraps(f)
    @login_required
    def wrapper(*args, **kwargs):
        if getattr(request, "user", None) is None or request.user.role != "Admin":
            return jsonify({"error": "Admin required"}), 403
        return f(*args, **kwargs)

    return wrapper


def role_required(*allowed_roles: str):
    """
    Usage:
      @role_required("Admin", "Analyst")
    """
    allowed = set(allowed_roles)

    def decorator(f):
        @wraps(f)
        @login_required
        def wrapper(*args, **kwargs):
            user = getattr(request, "user", None)
            if user is None:
                return jsonify({"error": "Unauthorized"}), 401
            if user.role not in allowed:
                return jsonify({"error": f"Requires role(s): {', '.join(sorted(allowed))}"}), 403
            return f(*args, **kwargs)

        return wrapper

    return decorator


def enforce_scopes(app):
    @app.before_request
    def _enforce_scopes():
        if request.method == "OPTIONS":
            return None
        csrf_ok, csrf_error = _validate_csrf()
        if not csrf_ok:
            return csrf_error
        scope = scope_for_request(request.path, request.method)
        if scope is None:
            # Only intentionally-unauthenticated endpoints reach here (health,
            # OpenAPI, HMAC-signed webhook ingest). Everything else resolves to
            # a real scope or to SCOPE_UNMAPPED, which denies.
            return None
        if getattr(request, "user", None) is None:
            _, _, error = authenticate_request()
            if error:
                return error
        user = getattr(request, "user", None)
        if user is None:
            return jsonify({"error": "Unauthorized"}), 401
        if not role_has_scope(user.role, scope):
            return jsonify({"error": "Forbidden"}), 403
        # An API token never exceeds its declared scopes, even where its owner
        # would be allowed. This check used to be skipped entirely for any path
        # the prefix list didn't cover.
        api_token = getattr(request, "api_token", None)
        if api_token is not None and not token_has_scope(api_token.scopes, scope):
            return jsonify({"error": "Forbidden", "required_scope": scope}), 403
        _populate_current_team()
        return None


def _populate_current_team():
    """Resolve the active team for the current request (F15).

    Reads the ``X-UVT-Team-Id`` header if present; otherwise falls back to the
    user's default membership. Non-admins requesting a team they don't belong to
    silently fall back (no 403 — the filter will still deny them any data).
    Always sets ``request.current_team_id`` so downstream code can read it.
    """
    from .services.team_scope import resolve_current_team_id

    user = getattr(request, "user", None)
    try:
        request.current_team_id = resolve_current_team_id(user) if user is not None else None
    except Exception:
        request.current_team_id = None


def get_user_by_id(user_id: int):
    return db.session.get(User, user_id)


def get_user_by_username(username: str):
    return User.query.filter_by(username=username).first()


def get_user_by_identity(identity: str):
    return User.query.filter(
        or_(
            User.username == identity,
            User.email == identity,
        )
    ).first()


def create_user(username, email, password, role="Analyst"):
    if get_user_by_username(username):
        raise ValueError("Username already exists")
    if User.query.filter_by(email=email).first():
        raise ValueError("Email already exists")
    validate_password(password, username=username, email=email)

    user = User(username=username, email=email, password_hash=hash_password(password), role=role)
    db.session.add(user)
    db.session.commit()
    return user


_DUMMY_HASH = generate_password_hash("timing-attack-dummy")

# Per-account lockout. Deliberately more permissive than the per-IP throttle:
# the IP limit stops fast automated guessing, while this stops slow,
# distributed guessing that rotates source addresses.
MAX_FAILED_LOGINS = 10
LOCKOUT_MINUTES = 15


class AccountLockedError(Exception):
    """Raised when an account is temporarily locked after repeated failures."""

    def __init__(self, retry_after_seconds: int):
        super().__init__("Account temporarily locked")
        self.retry_after_seconds = retry_after_seconds


def _is_locked(user: User) -> int:
    """Return remaining lock seconds, or 0 when the account is not locked."""
    if not user.locked_until:
        return 0
    remaining = (user.locked_until - datetime.datetime.now(datetime.timezone.utc)).total_seconds()
    return int(remaining) if remaining > 0 else 0


def _record_failed_login(user: User) -> None:
    now = datetime.datetime.now(datetime.timezone.utc)
    # A gap longer than the lockout window means the previous failures are
    # stale; start counting again rather than accumulating forever.
    if user.last_failed_login_at:
        idle = (now - user.last_failed_login_at).total_seconds()
        if idle > LOCKOUT_MINUTES * 60:
            user.failed_login_count = 0

    user.failed_login_count = int(user.failed_login_count or 0) + 1
    user.last_failed_login_at = now
    if user.failed_login_count >= MAX_FAILED_LOGINS:
        user.locked_until = now + datetime.timedelta(minutes=LOCKOUT_MINUTES)
        logger.warning("Account locked after %d failed logins: user_id=%s", user.failed_login_count, user.id)
    db.session.add(user)
    db.session.commit()


def _clear_failed_logins(user: User) -> None:
    if user.failed_login_count or user.locked_until:
        user.failed_login_count = 0
        user.locked_until = None
        user.last_failed_login_at = None
        db.session.add(user)
        db.session.commit()


def authenticate_user(username, password):
    """Verify credentials, maintaining the per-account failure counter.

    Raises :class:`AccountLockedError` when the account is locked. The caller
    is responsible for returning the same generic message it uses for bad
    credentials, so lockout state stays non-enumerable.
    """
    user = get_user_by_identity(username)
    if not user or not user.is_active:
        verify_password(password, _DUMMY_HASH)
        return None

    locked_for = _is_locked(user)
    if locked_for:
        # Still burn a hash comparison so a locked account is not detectable
        # by response time.
        verify_password(password, _DUMMY_HASH)
        raise AccountLockedError(locked_for)

    if not verify_password(password, user.password_hash):
        _record_failed_login(user)
        return None

    _clear_failed_logins(user)
    return user
