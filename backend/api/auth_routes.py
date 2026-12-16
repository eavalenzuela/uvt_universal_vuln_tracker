import secrets

from flask import Blueprint, current_app, jsonify, redirect, request

from ..auth import (
    AccountLockedError,
    PasswordTooWeakError,
    authenticate_user,
    create_refresh_token,
    create_user,
    generate_token,
    hash_password,
    login_required,
    revoke_all_refresh_tokens,
    revoke_refresh_token,
    revoke_tokens,
    rotate_refresh_token,
    validate_password,
)
from ..database import db
from ..models import User
from ..rate_limiter import get_client_ip, rate_limit
from ..services.audit import log_audit_event, record_audit
from ..services.email_verification import (
    consume_verification_token,
    create_verification_token,
    send_verification_email,
    validate_verification_token,
)
from ..services.first_run_setup import SetupError, create_first_admin, log_setup_code_once, setup_needed
from ..services.mfa import (
    MfaError,
    begin_enrollment,
    confirm_enrollment,
    consume_recovery_code,
    disable_mfa,
    issue_mfa_challenge,
    resolve_mfa_challenge,
    verify_totp,
)
from ..services.oidc import OIDCLoginRefused, build_login_redirect, complete_oidc_login, oidc_enabled
from ..services.password_reset import (
    consume_reset_token,
    create_reset_token,
    send_reset_email,
    validate_reset_token,
)
from .validation import ValidationError, error_response, required_string

bp = Blueprint("auth_api", __name__, url_prefix="/api/auth")


def _auth_response(user, access_token, refresh_token=None):
    payload = {
        "token": access_token,
        "user": {"id": user.id, "username": user.username, "email": user.email, "role": user.role},
    }
    if refresh_token:
        payload["refresh_token"] = refresh_token
    return payload


def _audit_login(action: str, *, user=None, username: str | None = None, method: str = "password") -> None:
    """Record a login attempt. Successful and failed logins were not audited at
    all, which left no trail for credential-stuffing or account-sharing
    investigations. Never records the password."""
    db.session.add(
        log_audit_event(
            actor_id=user.id if user is not None else None,
            action=action,
            resource="users",
            record_id=user.id if user is not None else None,
            new_values={
                "username": user.username if user is not None else (username or "")[:150],
                "method": method,
                "ip": get_client_ip(),
                "user_agent": (request.headers.get("User-Agent") or "")[:300],
            },
        )
    )


OIDC_BINDING_COOKIE = "uvt_oidc_binding"


def _generate_csrf_token():
    return secrets.token_urlsafe(32)


def _set_csrf_cookie(response, csrf_token):
    response.set_cookie(
        "uvt_csrf_token",
        csrf_token,
        httponly=False,
        secure=current_app.config.get("AUTH_COOKIE_SECURE", True),
        samesite=current_app.config.get("AUTH_COOKIE_SAMESITE", "Lax"),
        domain=current_app.config.get("AUTH_COOKIE_DOMAIN"),
        max_age=12 * 60 * 60,
        path="/",
    )
    return response


def _clear_auth_cookie(response):
    response.set_cookie(
        "uvt_csrf_token",
        "",
        httponly=False,
        secure=current_app.config.get("AUTH_COOKIE_SECURE", True),
        samesite=current_app.config.get("AUTH_COOKIE_SAMESITE", "Lax"),
        domain=current_app.config.get("AUTH_COOKIE_DOMAIN"),
        max_age=0,
        path="/",
    )
    response.set_cookie(
        "uvt_auth_token",
        "",
        httponly=True,
        secure=current_app.config.get("AUTH_COOKIE_SECURE", True),
        samesite=current_app.config.get("AUTH_COOKIE_SAMESITE", "Lax"),
        domain=current_app.config.get("AUTH_COOKIE_DOMAIN"),
        max_age=0,
        path="/",
    )
    response.set_cookie(
        REFRESH_COOKIE,
        "",
        httponly=True,
        secure=current_app.config.get("AUTH_COOKIE_SECURE", True),
        samesite=current_app.config.get("AUTH_COOKIE_SAMESITE", "Lax"),
        domain=current_app.config.get("AUTH_COOKIE_DOMAIN"),
        max_age=0,
        path=REFRESH_COOKIE_PATH,
    )
    return response


def _set_auth_cookie(response, token):
    response.set_cookie(
        "uvt_auth_token",
        token,
        httponly=True,
        secure=current_app.config.get("AUTH_COOKIE_SECURE", True),
        samesite=current_app.config.get("AUTH_COOKIE_SAMESITE", "Lax"),
        domain=current_app.config.get("AUTH_COOKIE_DOMAIN"),
        max_age=12 * 60 * 60,
        path="/",
    )
    return response


REFRESH_COOKIE = "uvt_refresh_token"
# Sent only to the auth endpoints that use it (refresh, logout).
REFRESH_COOKIE_PATH = "/api/auth"


def _set_refresh_cookie(response, raw_token):
    """Keep the refresh token in an HttpOnly cookie.

    It used to live only in the page's memory, so after any reload the
    browser had no way to refresh: the session silently died when the 12h
    access token expired, and SSO logins never got a refresh token at all.
    HttpOnly keeps it out of reach of page scripts, unlike localStorage.
    """
    response.set_cookie(
        REFRESH_COOKIE,
        raw_token,
        httponly=True,
        secure=current_app.config.get("AUTH_COOKIE_SECURE", True),
        samesite=current_app.config.get("AUTH_COOKIE_SAMESITE", "Lax"),
        domain=current_app.config.get("AUTH_COOKIE_DOMAIN"),
        max_age=int(current_app.config.get("REFRESH_TOKEN_LIFETIME_DAYS", 30)) * 24 * 60 * 60,
        path=REFRESH_COOKIE_PATH,
    )
    return response


def _request_refresh_token():
    """The refresh token from the JSON body (API clients) or the cookie (browser)."""
    data = request.get_json(silent=True) or {}
    raw = data.get("refresh_token")
    if isinstance(raw, str) and raw.strip():
        return raw.strip()
    # Cookie-borne tokens only with a JSON content type: a cross-site form or
    # no-cors fetch cannot send one without a CORS preflight, which only the
    # allowed origins pass. The CSRF cookie can't be required here because it
    # expires with the access token, which is exactly when refresh is needed.
    if request.mimetype != "application/json":
        return None
    cookie = request.cookies.get(REFRESH_COOKIE)
    return cookie.strip() if cookie and cookie.strip() else None


def _issue_csrf_token(payload=None):
    csrf_token = _generate_csrf_token()
    if payload is not None:
        payload["csrf_token"] = csrf_token
    return csrf_token


def _login_rate_key() -> str:
    """Throttle key for login attempts: source IP *and* the account tried.

    Keying on IP alone meant everyone behind one NAT gateway or VPN egress
    shared a single five-per-minute budget, so one colleague mistyping their
    password locked out the whole office. Including the username gives each
    (source, account) pair its own budget; the per-account lockout in
    ``backend.auth`` covers the distributed case where the IP changes.
    """
    data = request.get_json(silent=True) or {}
    identity = data.get("username")
    identity = identity.strip().lower()[:120] if isinstance(identity, str) else "unknown"
    return f"auth_login:{get_client_ip() or 'unknown'}:{identity}"


@bp.post("/login")
@rate_limit(
    "RATE_LIMIT_AUTH_LOGIN_LIMIT",
    "RATE_LIMIT_AUTH_LOGIN_WINDOW_SECONDS",
    key_func=_login_rate_key,
    identifier="auth_login",
)
def login():
    """Authenticate a user with username and password.
    ---
    post:
      summary: Log in with username and password
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              required: [username, password]
              properties:
                username:
                  type: string
                password:
                  type: string
      responses:
        200:
          description: Authentication successful
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/AuthResponse'
        401:
          description: Invalid credentials
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Error'
        422:
          description: Validation error
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Error'
    """
    data = request.get_json(silent=True) or {}
    try:
        username = required_string(data, "username")
        password = required_string(data, "password")
    except ValidationError as exc:
        return error_response(exc.error, field=exc.field, details=exc.details)

    try:
        user = authenticate_user(username, password)
    except AccountLockedError as exc:
        # Same message and status as a wrong password so lockout state cannot
        # be used to enumerate valid accounts; Retry-After tells a legitimate
        # user when to come back.
        _audit_login("LOGIN_LOCKED", username=username)
        db.session.commit()
        response = jsonify({"error": "Invalid credentials"})
        response.status_code = 401
        response.headers["Retry-After"] = str(exc.retry_after_seconds)
        return response

    if not user:
        _audit_login("LOGIN_FAILED", username=username)
        db.session.commit()
        return error_response("Invalid credentials", status_code=401)

    if current_app.config.get("REQUIRE_EMAIL_VERIFICATION", False) and not user.email_verified:
        return error_response(
            "Email not verified. Check your inbox for the verification link.",
            status_code=403,
        )

    # MFA: password alone is not a session. Hand back a short-lived challenge
    # that /api/auth/mfa/verify exchanges for real tokens.
    if user.mfa_enabled:
        return jsonify(
            {
                "mfa_required": True,
                "mfa_token": issue_mfa_challenge(user),
            }
        ), 200

    token = generate_token(user.id, user.username, user.role, user.token_version, user.last_revoked_at)
    refresh_token, _ = create_refresh_token(user)
    _audit_login("LOGIN_SUCCESS", user=user)
    db.session.commit()
    payload = _auth_response(user, token, refresh_token)
    csrf_token = _issue_csrf_token(payload)
    response = jsonify(payload)
    response = _set_auth_cookie(response, token)
    _set_refresh_cookie(response, refresh_token)
    return _set_csrf_cookie(response, csrf_token)


@bp.post("/refresh")
def refresh():
    """Rotate a refresh token and issue new access and refresh tokens.
    ---
    post:
      summary: Refresh access token using a refresh token
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              required: [refresh_token]
              properties:
                refresh_token:
                  type: string
      responses:
        200:
          description: Token refreshed successfully
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/AuthResponse'
        400:
          description: Missing refresh token
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Error'
        401:
          description: Invalid refresh token
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Error'
    """
    refresh_token = _request_refresh_token()
    if not refresh_token:
        return error_response("Missing refresh token", field="refresh_token", status_code=400)

    result, reason = rotate_refresh_token(refresh_token)
    if reason:
        # Drop a dead cookie so the browser stops presenting it.
        body, status = error_response("Invalid refresh token", status_code=401)
        return _clear_auth_cookie(body), status

    db.session.commit()
    payload = _auth_response(result["user"], result["access_token"], result["refresh_token"])
    csrf_token = _issue_csrf_token(payload)
    response = jsonify(payload)
    response = _set_auth_cookie(response, result["access_token"])
    _set_refresh_cookie(response, result["refresh_token"])
    return _set_csrf_cookie(response, csrf_token)


@bp.post("/logout")
def logout():
    """Log out the current session and optionally revoke a refresh token.
    ---
    post:
      summary: Log out and optionally revoke a refresh token
      requestBody:
        required: false
        content:
          application/json:
            schema:
              type: object
              properties:
                refresh_token:
                  type: string
      responses:
        200:
          description: Logged out successfully
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Ok'
    """
    refresh_token = _request_refresh_token()
    if refresh_token:
        revoke_refresh_token(refresh_token)
        db.session.commit()
    return _clear_auth_cookie(jsonify({"ok": True}))


@bp.post("/logout_all")
@login_required
def logout_all():
    """Revoke all access and refresh tokens for the current user.
    ---
    post:
      summary: Log out all sessions for the current user
      security:
        - BearerAuth: []
      responses:
        200:
          description: All sessions revoked
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Ok'
        401:
          description: Unauthorized
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Error'
    """
    revoke_tokens(request.user)
    revoke_all_refresh_tokens(request.user)
    db.session.commit()
    return _clear_auth_cookie(jsonify({"ok": True}))


@bp.get("/providers")
def providers():
    """Return available authentication providers and their status.
    ---
    get:
      summary: List available authentication providers
      responses:
        200:
          description: Authentication providers info
          content:
            application/json:
              schema:
                type: object
                properties:
                  oidc:
                    type: object
                    properties:
                      enabled:
                        type: boolean
                      login_url:
                        type: string
    """
    return jsonify(
        {
            "oidc": {
                "enabled": oidc_enabled(current_app.config),
                "login_url": "/api/auth/oidc/login",
            }
        }
    )


@bp.get("/setup")
def setup_status():
    """Whether the install still needs its first Admin.
    ---
    get:
      summary: First-run setup status
      description: >
        `needed` is true while no active Admin exists. The setup code is then
        written to the backend log (and shown by `flask setup-code`), never
        returned here.
      responses:
        200:
          description: Setup status
          content:
            application/json:
              schema:
                type: object
                properties:
                  needed:
                    type: boolean
    """
    needed = setup_needed()
    if needed:
        log_setup_code_once(current_app.config["SECRET_KEY"])
    return jsonify({"needed": needed})


@bp.post("/setup")
@rate_limit("RATE_LIMIT_SENSITIVE_LIMIT", "RATE_LIMIT_SENSITIVE_WINDOW_SECONDS", identifier="first_admin_setup")
def setup_first_admin():
    """Create the first Admin and sign them in.
    ---
    post:
      summary: Create the first Admin (first-run setup)
      description: >
        Works only while no active Admin exists, and only with the setup code
        from the backend log or `flask setup-code`. The new Admin joins the
        Default team and is signed in.
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              required: [username, email, password, setup_code]
              properties:
                username:
                  type: string
                email:
                  type: string
                password:
                  type: string
                setup_code:
                  type: string
      responses:
        201:
          description: Admin created and signed in
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/AuthResponse'
        400:
          description: Invalid input or weak password
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Error'
        403:
          description: Wrong setup code
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Error'
        409:
          description: Setup is already complete, or the username or email is taken
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Error'
    """
    data = request.get_json(silent=True) or {}
    try:
        username = required_string(data, "username")
        email = required_string(data, "email")
        password = required_string(data, "password")
        code = required_string(data, "setup_code")
    except ValidationError as exc:
        return error_response(exc.error, field=exc.field, details=exc.details)

    try:
        user = create_first_admin(
            username=username,
            email=email,
            password=password,
            code=code,
            secret_key=current_app.config["SECRET_KEY"],
        )
    except SetupError as exc:
        db.session.rollback()
        if exc.status_code == 403:
            db.session.add(
                log_audit_event(
                    actor_id=None,
                    action="SETUP_CODE_REJECTED",
                    resource="users",
                    record_id=None,
                    new_values={"username": username[:150], "ip": get_client_ip()},
                )
            )
            db.session.commit()
        return error_response(str(exc), field=exc.field, status_code=exc.status_code)
    except PasswordTooWeakError as exc:
        db.session.rollback()
        return error_response(str(exc), field="password", status_code=400)

    db.session.add(
        log_audit_event(
            actor_id=user.id,
            action="FIRST_ADMIN_CREATED",
            resource="users",
            record_id=user.id,
            new_values={"username": user.username, "email": user.email, "role": "Admin", "ip": get_client_ip()},
        )
    )
    token = generate_token(user.id, user.username, user.role, user.token_version, user.last_revoked_at)
    refresh_token, _ = create_refresh_token(user)
    db.session.commit()
    payload = _auth_response(user, token, refresh_token)
    csrf_token = _issue_csrf_token(payload)
    response = jsonify(payload)
    response.status_code = 201
    response = _set_auth_cookie(response, token)
    _set_refresh_cookie(response, refresh_token)
    return _set_csrf_cookie(response, csrf_token)


@bp.get("/oidc/login")
def oidc_login():
    """Initiate OIDC login by redirecting to the identity provider.
    ---
    get:
      summary: Redirect to OIDC identity provider for login
      parameters:
        - in: query
          name: next
          schema:
            type: string
          required: false
          description: Path to redirect to after successful login
      responses:
        302:
          description: Redirect to OIDC provider
        404:
          description: OIDC is disabled
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Error'
    """
    if not oidc_enabled(current_app.config):
        return error_response("OIDC disabled", status_code=404)

    next_path = request.args.get("next", "/")
    authorize_url, binding = build_login_redirect(current_app.config, next_path)
    response = redirect(authorize_url, code=302)
    # Ties the state to this browser (login-CSRF defence); checked and cleared
    # by the callback. SameSite=Lax still sends it on the IdP's top-level
    # redirect back to us.
    response.set_cookie(
        OIDC_BINDING_COOKIE,
        binding,
        httponly=True,
        secure=current_app.config.get("AUTH_COOKIE_SECURE", True),
        samesite="Lax",
        max_age=10 * 60,
        path="/api/auth/oidc",
    )
    return response


@bp.get("/oidc/callback")
def oidc_callback():
    """Handle the OIDC provider callback after authentication.
    ---
    get:
      summary: OIDC callback endpoint
      parameters:
        - in: query
          name: code
          schema:
            type: string
          required: true
          description: Authorization code from OIDC provider
        - in: query
          name: state
          schema:
            type: string
          required: true
          description: State parameter for CSRF protection
      responses:
        302:
          description: Redirect to frontend with auth cookie set
        400:
          description: Missing callback parameters
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Error'
        401:
          description: OIDC authentication failed
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Error'
        404:
          description: OIDC is disabled
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Error'
    """
    if not oidc_enabled(current_app.config):
        return error_response("OIDC disabled", status_code=404)

    code = request.args.get("code")
    state = request.args.get("state")
    if not code or not state:
        return error_response("Missing OIDC callback parameters", status_code=400)

    try:
        result = complete_oidc_login(current_app.config, code, state, request.cookies.get(OIDC_BINDING_COOKIE))
    except OIDCLoginRefused as exc:
        current_app.logger.warning("OIDC login refused: %s", exc)
        return error_response("OIDC authentication failed", status_code=401)
    except Exception:
        current_app.logger.exception("OIDC callback failed")
        return error_response("OIDC authentication failed", status_code=401)

    sso_user = db.session.get(User, result["user"]["id"])
    _audit_login("LOGIN_SUCCESS", user=sso_user, method="oidc")
    sso_refresh_token, _ = create_refresh_token(sso_user)
    db.session.commit()

    # The frontend uses hash routing, so the stored next path can't simply be
    # appended to the URL; the login view sees the session and moves on.
    frontend_redirect = current_app.config.get("FRONTEND_LOGIN_SUCCESS_URL") or (
        f"{current_app.config.get('FRONTEND_URL', '').rstrip('/')}/#/login"
    )
    response = redirect(frontend_redirect, code=302)
    response.delete_cookie(OIDC_BINDING_COOKIE, path="/api/auth/oidc")
    _set_auth_cookie(response, result["token"])
    _set_refresh_cookie(response, sso_refresh_token)
    # Without a CSRF cookie every write from an SSO session was rejected.
    return _set_csrf_cookie(response, _issue_csrf_token())


@bp.post("/register")
@rate_limit("RATE_LIMIT_AUTH_LOGIN_LIMIT", "RATE_LIMIT_AUTH_LOGIN_WINDOW_SECONDS", identifier="auth_register")
def register():
    """Register a new user account. Simple bootstrap rule: if there are no
    users yet, the first registered user becomes Admin; otherwise the default
    role is Analyst.
    ---
    post:
      summary: Register a new user account
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              required: [username, email, password]
              properties:
                username:
                  type: string
                email:
                  type: string
                  format: email
                password:
                  type: string
      responses:
        201:
          description: User registered successfully
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/AuthResponse'
        400:
          description: Invalid input or user creation error
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Error'
        403:
          description: Registration is disabled
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Error'
        422:
          description: Validation error
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Error'
    """
    if not current_app.config.get("ALLOW_PUBLIC_REGISTRATION", False):
        return error_response("Registration disabled", status_code=403)

    data = request.get_json(silent=True) or {}
    try:
        username = required_string(data, "username")
        email = required_string(data, "email")
        password = required_string(data, "password")
    except ValidationError as exc:
        return error_response(exc.error, field=exc.field, details=exc.details)

    is_first_user = User.query.count() == 0
    role = "Admin" if is_first_user else "Analyst"

    try:
        user = create_user(username=username, email=email, password=password, role=role)
    except ValueError as e:
        return error_response(str(e), status_code=400)

    # The very first user (bootstrap Admin) is always trusted and skips
    # verification so an operator can never lock themselves out of a fresh
    # install that has no working mail server yet.
    if current_app.config.get("REQUIRE_EMAIL_VERIFICATION", False) and not is_first_user:
        user.email_verified = False
        db.session.add(user)
        raw_token = create_verification_token(user)
        db.session.commit()
        send_verification_email(user, raw_token)
        return jsonify(
            {
                "ok": True,
                "email_verification_required": True,
                "message": "Account created. Check your email to verify your address before logging in.",
            }
        ), 201

    token = generate_token(user.id, user.username, user.role, user.token_version, user.last_revoked_at)
    refresh_token, _ = create_refresh_token(user)
    db.session.commit()
    return jsonify(_auth_response(user, token, refresh_token)), 201


@bp.post("/forgot-password")
@rate_limit("RATE_LIMIT_SENSITIVE_LIMIT", "RATE_LIMIT_SENSITIVE_WINDOW_SECONDS", identifier="forgot_password")
def forgot_password():
    """Request a password reset email. Always returns 200 to prevent email enumeration.
    ---
    post:
      summary: Request a password reset link via email
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              required: [email]
              properties:
                email:
                  type: string
                  format: email
      responses:
        200:
          description: Reset email sent if account exists
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/OkMessage'
        400:
          description: Email is required
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Error'
    """
    data = request.get_json(silent=True) or {}
    email = (data.get("email") or "").strip().lower()
    if not email:
        return error_response("Email is required", field="email", status_code=400)

    # Always return 200 to prevent email enumeration
    user = User.query.filter(db.func.lower(User.email) == email).first()
    if user and user.is_active:
        raw_token = create_reset_token(user)
        db.session.commit()
        send_reset_email(user, raw_token)

    return jsonify({"ok": True, "message": "If an account with that email exists, a reset link has been sent."})


@bp.post("/reset-password")
@rate_limit("RATE_LIMIT_SENSITIVE_LIMIT", "RATE_LIMIT_SENSITIVE_WINDOW_SECONDS", identifier="reset_password")
def reset_password():
    """Reset a user password using a valid reset token.
    ---
    post:
      summary: Reset password with a reset token
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              required: [token, password]
              properties:
                token:
                  type: string
                password:
                  type: string
      responses:
        200:
          description: Password reset successfully
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/OkMessage'
        400:
          description: Invalid input, weak password, or invalid/expired token
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Error'
    """
    data = request.get_json(silent=True) or {}
    token = (data.get("token") or "").strip()
    password = data.get("password") or ""

    if not token:
        return error_response("Reset token is required", field="token", status_code=400)
    if not password:
        return error_response("Password is required", field="password", status_code=400)

    record = validate_reset_token(token)
    if not record:
        return error_response("Invalid or expired reset token", status_code=400)

    user = db.session.get(User, record.user_id)
    if not user or not user.is_active:
        return error_response("Invalid or expired reset token", status_code=400)

    try:
        validate_password(password, username=user.username, email=user.email)
    except PasswordTooWeakError as exc:
        return error_response(str(exc), field="password", status_code=400)

    user.password_hash = hash_password(password)
    revoke_tokens(user)
    consume_reset_token(record)
    record_audit("RESET_PASSWORD", "users", user.id, old_values={"self_service": True})
    db.session.commit()

    return jsonify({"ok": True, "message": "Password has been reset. You can now log in."})


@bp.post("/verify-email")
@rate_limit("RATE_LIMIT_SENSITIVE_LIMIT", "RATE_LIMIT_SENSITIVE_WINDOW_SECONDS", identifier="verify_email")
def verify_email():
    """Confirm a user's email address using a verification token.
    ---
    post:
      summary: Verify an email address with a verification token
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              required: [token]
              properties:
                token:
                  type: string
      responses:
        200:
          description: Email verified successfully
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/OkMessage'
        400:
          description: Invalid or expired verification token
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Error'
    """
    data = request.get_json(silent=True) or {}
    token = (data.get("token") or "").strip()
    if not token:
        return error_response("Verification token is required", field="token", status_code=400)

    record = validate_verification_token(token)
    if not record:
        return error_response("Invalid or expired verification token", status_code=400)

    user = db.session.get(User, record.user_id)
    if not user or not user.is_active:
        return error_response("Invalid or expired verification token", status_code=400)

    user.email_verified = True
    consume_verification_token(record)
    record_audit("VERIFY_EMAIL", "users", user.id, old_values={"self_service": True})
    db.session.commit()

    return jsonify({"ok": True, "message": "Email verified. You can now log in."})


@bp.post("/resend-verification")
@rate_limit("RATE_LIMIT_SENSITIVE_LIMIT", "RATE_LIMIT_SENSITIVE_WINDOW_SECONDS", identifier="resend_verification")
def resend_verification():
    """Request a fresh email-verification link. Always returns 200 to prevent email enumeration.
    ---
    post:
      summary: Resend the email-verification link
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              required: [email]
              properties:
                email:
                  type: string
                  format: email
      responses:
        200:
          description: Verification email sent if an unverified account exists
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/OkMessage'
        400:
          description: Email is required
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Error'
    """
    data = request.get_json(silent=True) or {}
    email = (data.get("email") or "").strip().lower()
    if not email:
        return error_response("Email is required", field="email", status_code=400)

    # Always return 200 to prevent email enumeration
    user = User.query.filter(db.func.lower(User.email) == email).first()
    if user and user.is_active and not user.email_verified:
        raw_token = create_verification_token(user)
        db.session.commit()
        send_verification_email(user, raw_token)

    return jsonify(
        {"ok": True, "message": "If an unverified account with that email exists, a verification link has been sent."}
    )


@bp.get("/csrf")
def csrf_token():
    """Return or generate a CSRF token for cookie-based auth.
    ---
    get:
      summary: Get a CSRF token
      responses:
        200:
          description: CSRF token returned
          content:
            application/json:
              schema:
                type: object
                properties:
                  csrf_token:
                    type: string
    """
    existing = request.cookies.get("uvt_csrf_token")
    csrf_token = existing or _issue_csrf_token()
    response = jsonify({"csrf_token": csrf_token})
    if not existing:
        response = _set_csrf_cookie(response, csrf_token)
    return response


@bp.get("/me")
@login_required
def me():
    """Return the current authenticated user's profile information.
    ---
    get:
      summary: Get current user profile
      security:
        - BearerAuth: []
      responses:
        200:
          description: Current user info
          content:
            application/json:
              schema:
                type: object
                properties:
                  id:
                    type: integer
                  username:
                    type: string
                  email:
                    type: string
                  role:
                    type: string
        401:
          description: Unauthorized
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Error'
    """
    u = request.user
    from ..models import Team, UserTeam
    from ..services.team_scope import resolve_current_team_id

    memberships = UserTeam.query.filter_by(user_id=u.id).all()
    my_default = {m.team_id: m.is_default for m in memberships}
    team_ids = list(my_default)
    teams = Team.query.filter(Team.id.in_(team_ids)).all() if team_ids else []
    # is_default: the Default team; is_my_default: where this user's new
    # records go when no team is picked.
    teams_payload = [
        {
            "id": t.id,
            "slug": t.slug,
            "name": t.name,
            "is_default": t.is_default,
            "is_my_default": my_default.get(t.id, False),
        }
        for t in teams
    ]
    return jsonify(
        {
            "id": u.id,
            "username": u.username,
            "email": u.email,
            "role": u.role,
            "teams": teams_payload,
            "current_team_id": resolve_current_team_id(u),
        }
    )


# ---------------------------------------------------------------------------
# Multi-factor authentication (TOTP)
# ---------------------------------------------------------------------------


def _mfa_rate_key() -> str:
    return f"mfa:{get_client_ip() or 'unknown'}"


@bp.post("/mfa/verify")
@rate_limit(
    "RATE_LIMIT_SENSITIVE_LIMIT",
    "RATE_LIMIT_SENSITIVE_WINDOW_SECONDS",
    key_func=_mfa_rate_key,
    identifier="mfa_verify",
)
def mfa_verify():
    """Exchange an MFA challenge plus a code for a real session.
    ---
    post:
      summary: Complete multi-factor sign-in
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              required: [mfa_token]
              properties:
                mfa_token:
                  type: string
                  description: Challenge token returned by /api/auth/login
                code:
                  type: string
                  description: Six-digit TOTP code
                recovery_code:
                  type: string
                  description: One-time recovery code, used instead of a TOTP code
      responses:
        200:
          description: Authentication successful
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/AuthResponse'
        401:
          description: Invalid or expired challenge, or wrong code
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Error'
    """
    data = request.get_json(silent=True) or {}
    try:
        user = resolve_mfa_challenge(str(data.get("mfa_token") or ""))
    except MfaError as exc:
        return error_response(str(exc), status_code=401)

    code = data.get("code")
    recovery = data.get("recovery_code")

    if code and verify_totp(user, str(code)):
        pass
    elif recovery and consume_recovery_code(user, str(recovery)):
        # No request.user yet — the session is only issued below — so record
        # the subject explicitly rather than relying on the actor lookup.
        record_audit(
            "MFA_RECOVERY_CODE_USED",
            "users",
            user.id,
            new_values={"username": user.username},
        )
        db.session.commit()
    else:
        _audit_login("LOGIN_FAILED", user=user, method="mfa")
        db.session.commit()
        return error_response("Invalid verification code", status_code=401)

    token = generate_token(user.id, user.username, user.role, user.token_version, user.last_revoked_at)
    refresh_token, _ = create_refresh_token(user)
    _audit_login("LOGIN_SUCCESS", user=user, method="mfa")
    db.session.commit()
    payload = _auth_response(user, token, refresh_token)
    csrf_token = _issue_csrf_token(payload)
    response = jsonify(payload)
    response = _set_auth_cookie(response, token)
    _set_refresh_cookie(response, refresh_token)
    return _set_csrf_cookie(response, csrf_token)


@bp.post("/mfa/enroll")
@login_required
def mfa_enroll():
    """Start TOTP enrolment: returns a secret and otpauth:// URI.
    ---
    post:
      summary: Begin MFA enrolment
      security:
        - BearerAuth: []
      responses:
        200:
          description: Enrolment started; confirm with a code to activate
          content:
            application/json:
              schema:
                type: object
                properties:
                  secret:
                    type: string
                  otpauth_uri:
                    type: string
        409:
          description: MFA is already enabled
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Error'
    """
    try:
        return jsonify(begin_enrollment(request.user))
    except MfaError as exc:
        return error_response(str(exc), status_code=409)


@bp.post("/mfa/confirm")
@login_required
def mfa_confirm():
    """Confirm enrolment with a code; returns one-time recovery codes.
    ---
    post:
      summary: Confirm MFA enrolment
      security:
        - BearerAuth: []
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              required: [code]
              properties:
                code:
                  type: string
      responses:
        200:
          description: MFA enabled; recovery codes are shown once and never again
          content:
            application/json:
              schema:
                type: object
                properties:
                  enabled:
                    type: boolean
                  recovery_codes:
                    type: array
                    items:
                      type: string
        400:
          description: Invalid code or enrolment not started
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Error'
    """
    data = request.get_json(silent=True) or {}
    try:
        codes = confirm_enrollment(request.user, str(data.get("code") or ""))
    except MfaError as exc:
        return error_response(str(exc), field="code", status_code=400)

    record_audit("MFA_ENABLED", "users", request.user.id)
    db.session.commit()
    return jsonify({"enabled": True, "recovery_codes": codes})


@bp.post("/mfa/disable")
@login_required
def mfa_disable():
    """Turn off MFA. Requires the current password.
    ---
    post:
      summary: Disable MFA
      security:
        - BearerAuth: []
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              required: [password]
              properties:
                password:
                  type: string
      responses:
        200:
          description: MFA disabled
          content:
            application/json:
              schema:
                type: object
                properties:
                  enabled:
                    type: boolean
        403:
          description: Password incorrect
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Error'
    """
    from ..auth import verify_password

    data = request.get_json(silent=True) or {}
    # Removing a second factor is a downgrade of the account's security, so it
    # is gated on the first factor rather than on session possession alone.
    if not verify_password(str(data.get("password") or ""), request.user.password_hash):
        return error_response("Password is incorrect", field="password", status_code=403)

    disable_mfa(request.user)
    record_audit("MFA_DISABLED", "users", request.user.id)
    db.session.commit()
    return jsonify({"enabled": False})


@bp.get("/mfa/status")
@login_required
def mfa_status():
    """Report whether MFA is active for the current user.
    ---
    get:
      summary: Get MFA status
      security:
        - BearerAuth: []
      responses:
        200:
          description: MFA status
          content:
            application/json:
              schema:
                type: object
                properties:
                  enabled:
                    type: boolean
                  enrolled_at:
                    type: string
                    nullable: true
                  recovery_codes_remaining:
                    type: integer
    """
    u = request.user
    return jsonify(
        {
            "enabled": bool(u.mfa_enabled),
            "enrolled_at": u.mfa_enrolled_at.isoformat() if u.mfa_enrolled_at else None,
            "recovery_codes_remaining": len(u.mfa_recovery_codes or []),
        }
    )
