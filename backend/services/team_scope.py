"""Team scoping and membership.

Teams are isolated (v4): products, systems and findings belong to exactly one
team, and users see only their teams' records (Admins see all). CVEs are
shared catalog rows (``team_id`` NULL). Since v4.7.0 nobody is enrolled
anywhere automatically: an Admin adds people to teams (or an OIDC group
mapping does, at sign-in). A user in no team sees the CVE catalog only.
"""

from __future__ import annotations

from flask import request
from sqlalchemy import or_
from sqlalchemy.exc import IntegrityError

from backend.database import db
from backend.models import Team, User, UserTeam

DEFAULT_TEAM_SLUG = "default"
DEFAULT_TEAM_NAME = "Default"


def ensure_default_team() -> Team:
    """Return the Default team, creating it if absent. Idempotent; runs on
    every boot. (Until v4.7.0 it also enrolled every team-less user in it.)"""
    team = _default_team()
    if team is not None:
        return team
    team = Team(
        slug=DEFAULT_TEAM_SLUG,
        name=DEFAULT_TEAM_NAME,
        description="The first team. Admins add people to teams; nobody joins one automatically.",
        is_default=True,
    )
    db.session.add(team)
    try:
        db.session.commit()
    except IntegrityError:
        # Every process runs this as it boots, and on a fresh database they all
        # find no team at the same moment (several pods, each with Gunicorn
        # workers, plus Celery). One insert wins; the rest use its row rather
        # than failing to boot.
        db.session.rollback()
        team = _default_team()
        if team is None:
            raise
    return team


def _default_team() -> Team | None:
    return Team.query.filter_by(slug=DEFAULT_TEAM_SLUG).first()


def add_membership(user_id: int, team_id: int) -> tuple[UserTeam, bool]:
    """Add ``user_id`` to ``team_id``; returns (membership, created). A
    user's first team becomes their default. The caller commits."""
    existing = UserTeam.query.filter_by(user_id=user_id, team_id=team_id).first()
    if existing is not None:
        return existing, False
    has_default = UserTeam.query.filter_by(user_id=user_id, is_default=True).first() is not None
    membership = UserTeam(user_id=user_id, team_id=team_id, is_default=not has_default)
    db.session.add(membership)
    db.session.flush()
    return membership, True


def remove_membership(membership: UserTeam) -> None:
    """Remove a membership; if it was the user's default, another of their
    teams (if any) becomes the default. The caller commits."""
    user_id, was_default = membership.user_id, membership.is_default
    db.session.delete(membership)
    db.session.flush()
    if was_default:
        nxt = UserTeam.query.filter_by(user_id=user_id).order_by(UserTeam.joined_at, UserTeam.id).first()
        if nxt is not None:
            nxt.is_default = True


def set_default_membership(user_id: int, team_id: int) -> bool:
    """Make ``team_id`` the user's default team. False if not a member."""
    rows = UserTeam.query.filter_by(user_id=user_id).all()
    if team_id not in {r.team_id for r in rows}:
        return False
    for row in rows:
        row.is_default = row.team_id == team_id
    return True


def team_ids_for_user(user: User | None) -> set[int]:
    if user is None:
        return set()
    rows = UserTeam.query.filter_by(user_id=user.id).all()
    return {row.team_id for row in rows}


def default_team_id_for_user(user: User | None) -> int | None:
    """The user's preferred team to use when none is explicit on the request."""
    if user is None:
        return None
    row = (
        UserTeam.query.filter_by(user_id=user.id, is_default=True).first()
        or UserTeam.query.filter_by(user_id=user.id).first()
    )
    return row.team_id if row else None


def current_team_id() -> int | None:
    """Read (or compute) the active team id for the current request.

    Prefers ``request.current_team_id`` if the before_request hook already set
    it (scoped paths); otherwise resolves lazily from the header/defaults.
    Callable from any view regardless of whether the path is scope-checked.
    """
    if not request:
        return None
    stamped = getattr(request, "current_team_id", None)
    if stamped is not None:
        return stamped
    user = getattr(request, "user", None)
    if user is None:
        return None
    resolved = resolve_current_team_id(user)
    try:
        request.current_team_id = resolved
    except Exception:
        pass
    return resolved


def resolve_current_team_id(user: User | None) -> int | None:
    """The team for the current request.

    Order of precedence: explicit ``X-UVT-Team-Id`` header → user's default
    membership. Admins may pass any team_id; non-admins must be a member of
    the team they request, otherwise the header is ignored (defaults applied).
    """
    if user is None:
        return None

    header = request.headers.get("X-UVT-Team-Id") if request else None
    if header:
        try:
            requested = int(header)
        except (TypeError, ValueError):
            requested = None
        if requested is not None:
            if user.role == "Admin" or requested in team_ids_for_user(user):
                return requested
    return default_team_id_for_user(user)


def is_admin(user: User | None) -> bool:
    return bool(user and getattr(user, "role", None) == "Admin")


def team_scope(query, model, user: User | None, *, allow_null_team: bool = False):
    """Restrict ``query`` to rows whose ``team_id`` is visible to ``user``.

    - Admins bypass entirely — the query is returned unchanged.
    - Non-admins see rows where ``team_id`` is in their memberships.
    - If ``allow_null_team=True``, rows with ``team_id IS NULL`` are included
      (shared-pool vulnerabilities, etc.).
    """
    if is_admin(user):
        return query

    ids = team_ids_for_user(user)
    column = getattr(model, "team_id", None)
    if column is None:
        return query  # model has no team column — nothing to scope
    if not ids:
        # User is in no team at all; fall back to NULL-only (or nothing).
        return query.filter(column.is_(None)) if allow_null_team else query.filter(False)
    if allow_null_team:
        return query.filter(or_(column.in_(ids), column.is_(None)))
    return query.filter(column.in_(ids))


def get_vulnerability_or_404(vuln_id: int):
    """Fetch a vulnerability visible to the current user, else abort 404.

    Shared across all vuln-child endpoints (comments, versions, bulk,
    attack-vector mappings, terminal-impact mappings) so the scoping contract
    stays in one place.
    """
    from flask import abort

    from backend.models import Vulnerability

    user = getattr(request, "user", None) if request else None
    scoped = team_scope(
        Vulnerability.query,
        Vulnerability,
        user,
        allow_null_team=True,
    ).filter(Vulnerability.id == vuln_id)
    vuln = scoped.first()
    if vuln is None:
        abort(404)
    return vuln


def team_for_new_record(requested, user: User | None = None) -> int:
    """The team a new record (product, system, team advisory) belongs to: the
    one asked for, else the caller's active team. Non-admins must be members.
    An Admin in no team falls back to the Default team. A record without a
    team is not allowed (teams are isolated)."""
    from backend.api.validation import ValidationError

    if user is None:
        user = getattr(request, "user", None) if request else None
    if requested not in (None, ""):
        try:
            team_id = int(requested)
        except (TypeError, ValueError):
            raise ValidationError("team_id must be an integer", field="team_id") from None
    else:
        team_id = resolve_current_team_id(user)
        if team_id is None and is_admin(user):
            team_id = ensure_default_team().id
    if team_id is None:
        raise ValidationError(
            "You are not in any team yet; ask an Admin to add you to one.",
            field="team_id",
            status_code=400,
        )
    if not is_admin(user) and team_id not in team_ids_for_user(user):
        raise ValidationError("you are not a member of this team", field="team_id", status_code=403)
    if db.session.get(Team, team_id) is None:
        raise ValidationError("team not found", field="team_id", status_code=404)
    return team_id


def user_can_access_team(user: User | None, team_id: int | None) -> bool:
    """Admins always; others must be a member."""
    if is_admin(user):
        return True
    if team_id is None:
        return True  # shared pool is visible to everyone authenticated
    return team_id in team_ids_for_user(user)


def product_version_visible(product_version_id: int | None, user: User | None = None) -> bool:
    """Whether the caller may see a link to this product version.

    Catalog rows (CVEs) are shared across teams, but which of *our* app
    versions a vulnerability affects is the owning team's business: a link to
    another team's version is treated as absent. ``None`` (a mapping not tied
    to a version) is visible.
    """
    if product_version_id is None:
        return True
    from backend.models import Product, ProductVersion

    if user is None:
        user = getattr(request, "user", None)
    pv = db.session.get(ProductVersion, product_version_id)
    product = db.session.get(Product, pv.product_id) if pv is not None else None
    if product is None:
        return False
    # Same rule as the product pages (team_scope without the shared pool):
    # a product with no team is visible to admins only.
    return is_admin(user) or (product.team_id is not None and product.team_id in team_ids_for_user(user))


# ---------------------------------------------------------------------------
# v4.7.1 scope review: shared CVE rows, notes, watchers, people
# ---------------------------------------------------------------------------


def can_edit_vulnerability(user: User | None, vuln) -> bool:
    """Who may change a vulnerability's facts or delete it.

    A CVE (``team_id`` NULL) is shared by every team, so only Admins edit or
    delete it; an Analyst who disagrees for one system overrides the
    severity on that finding. A team's own advisory is editable by Analysts
    of that team (the caller already passed the visibility check).
    Refreshing facts from the feeds (enrich) stays open to Analysts.
    """
    if is_admin(user):
        return True
    if user is None or getattr(user, "role", None) != "Analyst":
        return False
    return vuln.team_id is not None and vuln.team_id in team_ids_for_user(user)


def can_see_vulnerability(user: User | None, vuln) -> bool:
    """Admins, anyone for a shared CVE, members for a team advisory."""
    if user is None:
        return False
    return is_admin(user) or vuln.team_id is None or vuln.team_id in team_ids_for_user(user)


def teammate_ids(user: User | None) -> set[int]:
    """Ids of the users who share at least one team with ``user`` (themself
    included)."""
    if user is None:
        return set()
    ids = team_ids_for_user(user)
    found = {user.id}
    if ids:
        found |= {uid for (uid,) in db.session.query(UserTeam.user_id).filter(UserTeam.team_id.in_(ids)).distinct()}
    return found


def person_visible(viewer: User | None, person_id: int | None, *, teammates: set[int] | None = None) -> bool:
    """Whether ``viewer`` may see who ``person_id`` is. Admins see everyone;
    others see themselves, their teammates and Admins. Someone in only
    other teams appears as "a user in another team"."""
    if person_id is None or viewer is None:
        return person_id is None
    if is_admin(viewer) or person_id == viewer.id:
        return True
    if teammates is None:
        teammates = teammate_ids(viewer)
    if person_id in teammates:
        return True
    person = db.session.get(User, person_id)
    return is_admin(person)


def note_visible(user: User | None, note) -> bool:
    """A note on a vulnerability: its team's members and Admins."""
    if is_admin(user):
        return True
    return note.team_id is not None and note.team_id in team_ids_for_user(user)


def scope_notes(query, user: User | None):
    """Restrict a VulnerabilityComment query to the notes ``user`` may read."""
    from backend.models import VulnerabilityComment

    if is_admin(user):
        return query
    ids = team_ids_for_user(user)
    if not ids:
        return query.filter(False)
    return query.filter(VulnerabilityComment.team_id.in_(ids))
