import datetime
import hashlib
import hmac
import json
import logging
import secrets
from urllib.parse import urlencode, urlsplit
from urllib.request import Request, urlopen

import jwt
from jwt import PyJWKClient

from sqlalchemy import func

from ..auth import create_user, generate_token
from ..database import db
from ..models import User
from .oidc_mapping import load_role_mapping, load_team_mapping, map_claims_to_role, map_claims_to_team_slugs

logger = logging.getLogger(__name__)


def _json_request(url: str, method="GET", data=None, headers=None, form=False):
    req = Request(url=url, method=method)
    req.add_header("Accept", "application/json")
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    payload = None
    if data is not None:
        if form:
            # RFC 6749 §4.1.3: the token request MUST be
            # application/x-www-form-urlencoded. Okta, Entra ID, Keycloak and
            # Google all reject a JSON body, so SSO could never complete.
            payload = urlencode(data).encode("utf-8")
            req.add_header("Content-Type", "application/x-www-form-urlencoded")
        else:
            payload = json.dumps(data).encode("utf-8")
            req.add_header("Content-Type", "application/json")
    with urlopen(req, data=payload, timeout=10) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _binding_digest(binding: str) -> str:
    return hashlib.sha256(binding.encode("utf-8")).hexdigest()


def oidc_enabled(config) -> bool:
    return bool(config.get("OIDC_ENABLED"))


def discover_oidc_config(config):
    issuer = (config.get("OIDC_ISSUER") or "").rstrip("/")
    if not issuer:
        raise ValueError("OIDC issuer not configured")
    return _json_request(f"{issuer}/.well-known/openid-configuration")


def build_login_redirect(config, next_path="/"):
    """Return ``(authorize_url, browser_binding)``.

    The caller must store ``browser_binding`` in a short-lived HttpOnly cookie
    and pass it back to :func:`complete_oidc_login`. Its hash is sealed into
    the state, so a callback URL started in one browser cannot be completed in
    another (login CSRF: an attacker logging the victim into the attacker's
    account).
    """
    oidc = discover_oidc_config(config)
    safe_next_path = validate_next_path(next_path)
    nonce = secrets.token_urlsafe(16)
    binding = secrets.token_urlsafe(24)
    state_payload = {
        "next": safe_next_path,
        "nonce": nonce,
        "bind": _binding_digest(binding),
        "exp": datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(minutes=10),
    }
    state = jwt.encode(state_payload, config["JWT_SECRET"], algorithm="HS256")

    query = urlencode(
        {
            "client_id": config["OIDC_CLIENT_ID"],
            "response_type": "code",
            "scope": config.get("OIDC_SCOPES", "openid profile email"),
            "redirect_uri": config["OIDC_REDIRECT_URL"],
            "state": state,
            # The IdP echoes this into the ID token; without sending it, the
            # nonce check in complete_oidc_login failed every real login.
            "nonce": nonce,
        }
    )
    return f"{oidc['authorization_endpoint']}?{query}", binding


def _exchange_code_for_tokens(config, code: str):
    oidc = discover_oidc_config(config)
    token_resp = _json_request(
        oidc["token_endpoint"],
        method="POST",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": config["OIDC_REDIRECT_URL"],
            "client_id": config["OIDC_CLIENT_ID"],
            "client_secret": config["OIDC_CLIENT_SECRET"],
        },
        form=True,
    )
    return token_resp, oidc


def validate_id_token(config, id_token: str, oidc_metadata: dict):
    jwks_client = PyJWKClient(oidc_metadata["jwks_uri"])
    signing_key = jwks_client.get_signing_key_from_jwt(id_token)
    return jwt.decode(
        id_token,
        signing_key.key,
        algorithms=["RS256", "ES256"],
        audience=config["OIDC_CLIENT_ID"],
        issuer=config["OIDC_ISSUER"],
    )


class OIDCLoginRefused(ValueError):
    """The IdP authenticated the user, but UVT must not let them in."""


def _unique_username(preferred: str, email: str) -> str:
    for candidate in (preferred, email):
        if candidate and not User.query.filter_by(username=candidate).first():
            return candidate
    base = (preferred or email.split("@")[0])[:90]
    while True:
        candidate = f"{base}-{secrets.token_hex(3)}"
        if not User.query.filter_by(username=candidate).first():
            return candidate


def upsert_user_from_claims(claims: dict, config) -> User:
    """Find or create the local account for an authenticated IdP identity.

    Matching rules (the old code matched by email *or* by the IdP's
    preferred_username/name, with no email_verified check, so anyone who could
    set a display name or unverified email at the IdP could take over the
    matching local account — including an Admin):

    1. ``(iss, sub)`` — the only stable, IdP-guaranteed identifier.
    2. Otherwise email, and only when the IdP asserts ``email_verified``
       (unless OIDC_REQUIRE_EMAIL_VERIFIED is false). The match then binds
       ``(iss, sub)`` so later logins use rule 1. Never by username.
    3. Otherwise create a new account.

    A disabled account stays disabled: SSO no longer re-activates users an
    admin switched off. The role is re-synced from groups only when an
    OIDC_ROLE_MAPPING is configured, so a mapping-less deployment no longer
    demotes every locally promoted Admin to the default role on next login.
    """
    issuer = claims.get("iss") or config.get("OIDC_ISSUER")
    subject = claims.get("sub")
    email = (claims.get("email") or "").strip()
    if not subject:
        raise ValueError("OIDC claims missing sub")
    if not email:
        raise ValueError("OIDC claims missing email")

    email_verified = claims.get("email_verified")
    if isinstance(email_verified, str):
        email_verified = email_verified.strip().lower() == "true"
    require_verified = config.get("OIDC_REQUIRE_EMAIL_VERIFIED", True)

    role_mapping_configured = bool(load_role_mapping(config))
    role = map_claims_to_role(claims, config)

    user = User.query.filter_by(oidc_issuer=issuer, oidc_subject=subject).first()
    if user is None:
        by_email = User.query.filter(func.lower(User.email) == email.lower()).first()
        if by_email is not None:
            if by_email.oidc_subject and (by_email.oidc_issuer, by_email.oidc_subject) != (issuer, subject):
                raise OIDCLoginRefused("email is already linked to a different SSO identity")
            if require_verified and email_verified is not True:
                raise OIDCLoginRefused("IdP did not assert email_verified; refusing to link to an existing account")
            user = by_email
            user.oidc_issuer = issuer
            user.oidc_subject = subject

    if user is None:
        if require_verified and email_verified is not True:
            raise OIDCLoginRefused("IdP did not assert email_verified")
        preferred = (claims.get("preferred_username") or "").strip()
        user = create_user(
            username=_unique_username(preferred, email),
            email=email,
            password=secrets.token_urlsafe(32),
            role=role,
        )
        user.oidc_issuer = issuer
        user.oidc_subject = subject
        db.session.add(user)
        db.session.flush()
        sync_oidc_teams(user, claims, config)
        db.session.commit()
        return user

    if not user.is_active:
        db.session.rollback()
        raise OIDCLoginRefused("account is disabled")

    if (
        email.lower() != (user.email or "").lower()
        and not User.query.filter(func.lower(User.email) == email.lower(), User.id != user.id).first()
    ):
        user.email = email
    if role_mapping_configured:
        user.role = role
    db.session.add(user)
    sync_oidc_teams(user, claims, config)
    db.session.commit()
    return user


def sync_oidc_teams(user, claims: dict, config) -> dict:
    """Make the user's memberships of *mapped* teams follow their IdP groups
    (OIDC_TEAM_MAPPING): join the teams their groups map to, leave mapped
    teams whose group they lost. Memberships of teams the mapping does not
    name are an Admin's business and are left alone. A slug with no team is
    logged and skipped. The caller commits."""
    from ..models import Team, UserTeam
    from .audit import log_audit_event
    from .team_scope import add_membership, remove_membership

    mapping = load_team_mapping(config)
    if not mapping:
        return {"added": [], "removed": []}
    slugs = set(mapping.values())
    teams = {t.slug: t for t in Team.query.filter(Team.slug.in_(slugs)).all()}
    for slug in sorted(slugs - set(teams)):
        logger.warning("OIDC_TEAM_MAPPING names team %r, which does not exist; skipping it", slug)
    wanted = {teams[s].id for s in map_claims_to_team_slugs(claims, config) if s in teams}
    managed = {t.id for t in teams.values()}
    current = {m.team_id: m for m in UserTeam.query.filter_by(user_id=user.id).all()}

    added = sorted(wanted - set(current))
    removed = sorted((managed & set(current)) - wanted)
    for team_id in added:
        add_membership(user.id, team_id)
    for team_id in removed:
        remove_membership(current[team_id])
    if added or removed:
        db.session.add(
            log_audit_event(
                actor_id=user.id,
                action="team.oidc_sync",
                resource="user_teams",
                record_id=user.id,
                new_values={"added_team_ids": added, "removed_team_ids": removed},
            )
        )
    return {"added": added, "removed": removed}


def validate_next_path(next_path: str | None, fallback: str = "/") -> str:
    if not isinstance(next_path, str):
        return fallback

    candidate = next_path.strip()
    if not candidate:
        return fallback

    parsed = urlsplit(candidate)
    if parsed.scheme or parsed.netloc:
        return fallback
    if not candidate.startswith("/") or candidate.startswith("//"):
        return fallback

    return candidate


def complete_oidc_login(config, code: str, state: str, browser_binding: str | None = None):
    state_data = jwt.decode(state, config["JWT_SECRET"], algorithms=["HS256"])
    expected_bind = state_data.get("bind")
    if (
        not expected_bind
        or not browser_binding
        or not hmac.compare_digest(expected_bind, _binding_digest(browser_binding))
    ):
        raise OIDCLoginRefused("OIDC state is not bound to this browser")
    token_response, oidc_metadata = _exchange_code_for_tokens(config, code)
    id_token = token_response.get("id_token")
    if not id_token:
        raise ValueError("Missing id_token from provider")

    claims = validate_id_token(config, id_token, oidc_metadata)
    state_nonce = state_data.get("nonce")
    claim_nonce = claims.get("nonce")
    if not state_nonce or not claim_nonce or not hmac.compare_digest(str(claim_nonce), str(state_nonce)):
        raise ValueError("OIDC nonce validation failed")

    user = upsert_user_from_claims(claims, config)

    app_token = generate_token(user.id, user.username, user.role, user.token_version, user.last_revoked_at)
    return {
        "token": app_token,
        "user": {"id": user.id, "username": user.username, "email": user.email, "role": user.role},
        "state": {
            "next": validate_next_path(state_data.get("next"), "/"),
            "nonce": state_nonce,
            "exp": state_data.get("exp"),
        },
    }
