"""First-run setup: create the first Admin from the browser (v4.18.0).

A fresh install has nobody who can sign in. ``flask seed-admin`` still works
(scripts, CI, Helm), but the login page can also offer a "create the first
Admin" form while no active Admin exists.

Whoever reaches a fresh server first must not be able to claim it, so the form
also asks for a setup code. The code is derived from SECRET_KEY, which makes it
the same in every Gunicorn worker and every pod without any shared state, and
it is shown only to people who can already read the backend's log or run
``flask setup-code``. It stops working the moment an active Admin exists.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import logging
import re

from sqlalchemy import text

from ..auth import hash_password, validate_password
from ..database import db
from ..models import User

logger = logging.getLogger(__name__)

# Bump the suffix to change every install's code without touching SECRET_KEY.
_CODE_CONTEXT = b"uvt:first-admin-setup:v1"
# Any fixed 64-bit number; pg_advisory_xact_lock serialises two submissions.
_SETUP_LOCK_ID = 0x5576745365747570  # "UvtSetup"


class SetupError(Exception):
    """A refused setup request, with the HTTP status it maps to."""

    def __init__(self, message: str, status_code: int = 400, field: str | None = None):
        super().__init__(message)
        self.status_code = status_code
        self.field = field


def setup_needed() -> bool:
    """True while nobody can administer the install: no active Admin exists.

    Inactive accounts (``flask seed-demo`` people, a deactivated Admin) do not
    count: none of them can sign in. The last active Admin cannot be demoted
    or deactivated, so once set up an install never reopens this.
    """
    query = db.session.query(User.id).filter(User.role == "Admin", User.is_active.is_(True))
    return query.first() is None


def setup_code(secret_key: str) -> str:
    """The install's setup code, e.g. ``ABCD-EFGH-JKLM-NPQR`` (80 bits)."""
    digest = hmac.new(str(secret_key).encode(), _CODE_CONTEXT, hashlib.sha256).digest()
    raw = base64.b32encode(digest[:10]).decode()
    return "-".join(raw[i : i + 4] for i in range(0, len(raw), 4))


def _normalise(code: str) -> str:
    return re.sub(r"[\s-]", "", str(code or "")).upper()


def code_matches(supplied: str, secret_key: str) -> bool:
    return hmac.compare_digest(_normalise(supplied), _normalise(setup_code(secret_key)))


_logged = False


def log_setup_code_once(secret_key: str) -> None:
    """Write the setup code to the log, once per process, while it is needed."""
    global _logged
    if _logged:
        return
    _logged = True
    logger.warning(
        "No Admin account exists yet. Open UVT in a browser to create one with setup code %s "
        "(also shown by `flask setup-code`). The code stops working once an Admin exists.",
        setup_code(secret_key),
    )


def _lock() -> None:
    # Two submissions with the right code at the same moment must not both
    # create an Admin. SQLite runs one writer at a time; Postgres needs a lock.
    if db.session.get_bind().dialect.name == "postgresql":
        db.session.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": _SETUP_LOCK_ID})


def create_first_admin(*, username: str, email: str, password: str, code: str, secret_key: str) -> User:
    """Create the first Admin, in the Default team. Commits nothing."""
    _lock()
    if not setup_needed():
        raise SetupError("Setup is already complete. Sign in instead.", status_code=409)
    if not code_matches(code, secret_key):
        raise SetupError("That setup code is not right.", status_code=403, field="setup_code")

    # validate_password raises PasswordTooWeakError; the route maps it.
    validate_password(password, username=username, email=email)
    clash = User.query.filter((User.username == username) | (User.email == email)).first()
    if clash is not None:
        field = "username" if clash.username == username else "email"
        raise SetupError(f"An account with that {field} already exists.", status_code=409, field=field)

    from .team_scope import add_membership, ensure_default_team

    user = User(
        username=username,
        email=email,
        password_hash=hash_password(password),
        role="Admin",
        is_active=True,
        email_verified=True,
    )
    db.session.add(user)
    db.session.flush()
    add_membership(user.id, ensure_default_team().id)
    return user
