"""What a vulnerability's activity and history show a given user (v4.7.1).

A CVE row is shared by every team, but what teams do around it is not:
- links to app versions are the owning team's business, so a link entry is
  shown only for versions the caller can see (an attach that touched several
  teams' versions is cut down to the caller's);
- people outside the caller's teams appear as "someone in another team"
  (Admins see everyone; everyone sees Admins).

Version-link audit entries carry ``vulnerability_id`` since v4.7.1 and are
recorded against the vulnerability. Edits and removals of links from before
v4.7.1 were recorded against the link's own id without saying which
vulnerability they belonged to; they are left out.
"""

from __future__ import annotations

from backend.models import AuditLog, User

from .team_scope import is_admin, person_visible, product_version_visible, teammate_ids

MAX_ITEMS = 250
_SCAN_LIMIT = 1000
OTHER_TEAM_LABEL = "someone in another team"


class _Viewer:
    """Caches the visibility checks for one request."""

    def __init__(self, user: User | None):
        self.user = user
        self.admin = is_admin(user)
        self._teammates: set[int] | None = None
        self._people: dict[int, bool] = {}
        self._versions: dict[int, bool] = {}

    def sees_person(self, person_id: int | None) -> bool:
        if self.admin or person_id is None:
            return True
        if person_id not in self._people:
            if self._teammates is None:
                self._teammates = teammate_ids(self.user)
            self._people[person_id] = person_visible(self.user, person_id, teammates=self._teammates)
        return self._people[person_id]

    def sees_version(self, product_version_id) -> bool:
        if self.admin:
            return True
        try:
            pv_id = int(product_version_id)
        except (TypeError, ValueError):
            return False
        if pv_id not in self._versions:
            self._versions[pv_id] = product_version_visible(pv_id, self.user)
        return self._versions[pv_id]

    def actor(self, log: AuditLog) -> dict | None:
        if log.user is None:
            return None
        if self.sees_person(log.user_id):
            return {"id": log.user.id, "username": log.user.username, "email": log.user.email}
        return {"id": None, "username": OTHER_TEAM_LABEL, "email": None, "other_team": True}


def _version_link_entry(log: AuditLog, vuln_id: int, viewer: _Viewer) -> tuple[dict | None, dict | None] | None:
    """The (old, new) values of a version-link entry as the viewer may see
    them, or None to leave the entry out."""
    old, new = log.old_values or {}, log.new_values or {}
    stamped = new.get("vulnerability_id", old.get("vulnerability_id"))
    if log.action == "ATTACH":
        if stamped is not None and stamped != vuln_id:
            return None
        ids = list(new.get("product_version_ids") or [])
        visible = [pv for pv in ids if viewer.sees_version(pv)]
        if not visible:
            return None
        if len(visible) != len(ids):
            new = {**new, "product_version_ids": visible, "added": len(visible)}
        return (log.old_values, new)
    # UPDATE / DELETE: only entries that say which vulnerability they are on.
    if stamped != vuln_id:
        return None
    pv_id = new.get("product_version_id", old.get("product_version_id"))
    if pv_id is None or not viewer.sees_version(pv_id):
        return None
    return (log.old_values, log.new_values)


def vulnerability_activity(vuln_id: int, user: User | None) -> list[dict]:
    viewer = _Viewer(user)
    logs = (
        AuditLog.query.filter(
            AuditLog.table_name.in_(["vulnerabilities", "vulnerability_versions"]),
            AuditLog.record_id == vuln_id,
        )
        .order_by(AuditLog.created_at.desc(), AuditLog.id.desc())
        .limit(_SCAN_LIMIT)
        .all()
    )
    items: list[dict] = []
    for log in logs:
        old_values, new_values = log.old_values, log.new_values
        if log.table_name == "vulnerability_versions":
            shown = _version_link_entry(log, vuln_id, viewer)
            if shown is None:
                continue
            old_values, new_values = shown
        items.append(
            {
                "id": log.id,
                "action": log.action,
                "table_name": log.table_name,
                "record_id": log.record_id,
                "old_values": old_values,
                "new_values": new_values,
                "created_at": log.created_at.isoformat() if log.created_at else None,
                "user": viewer.actor(log),
            }
        )
        if len(items) >= MAX_ITEMS:
            break
    return items


def vulnerability_history(vuln_id: int, user: User | None) -> list[dict]:
    from backend.serializers.vulnerability_serializers import serialize_vulnerability_history_item

    viewer = _Viewer(user)
    logs = (
        AuditLog.query.filter(AuditLog.table_name == "vulnerabilities", AuditLog.record_id == vuln_id)
        .order_by(AuditLog.created_at.desc(), AuditLog.id.desc())
        .limit(MAX_ITEMS)
        .all()
    )
    items = []
    for log in logs:
        item = serialize_vulnerability_history_item(log)
        item["actor"] = viewer.actor(log)
        items.append(item)
    return items
