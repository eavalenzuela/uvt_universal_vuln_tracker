"""Findings for reports and the dashboard: export rows and summary numbers.

Everything is scoped to a user's teams (the caller's, or a schedule/artifact
owner's) and filtered with the same parameters as GET /api/findings.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from sqlalchemy import and_, func
from sqlalchemy.orm import selectinload

from ..database import db
from ..models import Finding, System, User, Vulnerability
from ..models.findings import FINDING_STATUSES, OPEN_FINDING_STATUSES, SEVERITIES
from ..models.systems import SYSTEM_TYPES
from .findings import (
    _sla_state_expr,
    awaiting_signoff_expr,
    build_finding_query,
    effective_severity_expr,
    finding_sla_state,
)
from .sla import _aware, get_sla_policy
from .team_scope import team_scope

FINDING_EXPORT_FIELDS = [
    "id",
    "cve_id",
    "title",
    "severity",
    "vulnerability_severity",
    "severity_override_reason",
    "cvss_score",
    "epss_score",
    "known_exploited",
    "status",
    "sla_due_at",
    "sla_state",
    "system",
    "system_type",
    "environment",
    "team",
    "package_name",
    "installed_version",
    "fixed_version",
    "assignee",
    "risk_accepted_until",
    "risk_signed_off_by",
    "first_seen_at",
    "last_seen_at",
    "resolved_at",
]

MAX_EXPORT_ROWS = 50_000


def _iso(value):
    value = _aware(value)
    return value.isoformat() if value else ""


def finding_row(f: Finding, policy: dict | None = None) -> dict:
    v, s = f.vulnerability, f.system
    return {
        "id": f.id,
        "cve_id": (v.cve_id if v else "") or "",
        "title": v.title if v else "",
        "severity": f.effective_severity,
        "vulnerability_severity": (v.severity if v else "") or "",
        "severity_override_reason": f.severity_override_reason or "",
        "cvss_score": float(v.cvss_score) if v and v.cvss_score is not None else "",
        "epss_score": float(v.epss_score) if v and v.epss_score is not None else "",
        "known_exploited": bool(v.known_exploited) if v else False,
        "status": f.status,
        "sla_due_at": _iso(f.sla_due_at),
        "sla_state": finding_sla_state(f, policy),
        "system": s.name if s else "",
        "system_type": s.system_type if s else "",
        "environment": (s.environment if s else "") or "",
        "team": f.team.name if f.team else "",
        "package_name": f.package_name or "",
        "installed_version": f.installed_version or "",
        "fixed_version": f.fixed_version or "",
        "assignee": f.assignee.username if f.assignee else "",
        "risk_accepted_until": _iso(f.risk_accepted_until) if f.risk_accepted else "",
        "risk_signed_off_by": f.risk_signer.username if f.risk_signer else "",
        "first_seen_at": _iso(f.first_seen_at),
        "last_seen_at": _iso(f.last_seen_at),
        "resolved_at": _iso(f.resolved_at),
    }


def scoped_findings(user):
    return team_scope(Finding.query, Finding, user)


def iter_finding_rows(filters, user, *, batch: int = 2000):
    """Export rows, in the export's order, loaded ``batch`` findings at a
    time so a 50,000-row export never holds every Finding at once (v4.14.0).
    Bad filters raise when this is called; rows are read as they are used."""
    params = {k: v for k, v in (filters or {}).items() if k not in ("page", "page_size")}
    q, _ = build_finding_query(params, base=scoped_findings(user))
    ids_query = q.with_entities(Finding.id).limit(MAX_EXPORT_ROWS)
    policy = get_sla_policy()

    def rows():
        ids = [row[0] for row in ids_query.all()]
        for i in range(0, len(ids), batch):
            chunk = ids[i : i + batch]
            loaded = {
                f.id: f
                for f in Finding.query.filter(Finding.id.in_(chunk)).options(
                    selectinload(Finding.vulnerability),
                    selectinload(Finding.system),
                    selectinload(Finding.assignee),
                    selectinload(Finding.team),
                    selectinload(Finding.risk_signer),
                )
            }
            for fid in chunk:
                if fid in loaded:
                    yield finding_row(loaded[fid], policy)

    return rows()


def finding_rows(filters, user) -> list[dict]:
    return list(iter_finding_rows(filters, user))


def findings_summary(filters, user) -> dict:
    """Headline numbers for the findings dashboard. Counts follow the filters;
    the SLA and risk figures are over open findings within them."""
    params = {k: v for k, v in (filters or {}).items() if k not in ("page", "page_size", "sort", "order")}
    q, _ = build_finding_query(params, base=scoped_findings(user))
    ids = q.with_entities(Finding.id).order_by(None).subquery()
    base = (
        db.session.query(Finding)
        .join(Vulnerability, Vulnerability.id == Finding.vulnerability_id)
        .join(System, System.id == Finding.system_id)
        .filter(Finding.id.in_(db.session.query(ids.c.id)))
    )
    sev = effective_severity_expr()
    open_q = base.filter(Finding.status.in_(OPEN_FINDING_STATUSES))
    now = datetime.now(UTC)
    due_soon_days = int(get_sla_policy().get("due_soon_days", 7))

    by_status = {s: 0 for s in FINDING_STATUSES}
    for status, count in base.with_entities(Finding.status, func.count(Finding.id)).group_by(Finding.status):
        by_status[status] = int(count)

    open_by_severity = {s: 0 for s in SEVERITIES}
    for severity, count in open_q.with_entities(sev, func.count(Finding.id)).group_by(sev):
        open_by_severity[severity if severity in open_by_severity else "Medium"] += int(count)

    sla = {
        state: open_q.filter(_sla_state_expr(state, now, due_soon_days)).count()
        for state in ("breached", "due_soon", "on_track", "accepted")
    }

    breached = open_q.filter(_sla_state_expr("breached", now, due_soon_days))
    breaches_by_severity = dict(breached.with_entities(sev, func.count(Finding.id)).group_by(sev).all())
    breaches_by_owner = [
        {"id": uid, "name": name or "Unassigned", "count": count}
        for uid, name, count in breached.outerjoin(User, User.id == Finding.assigned_to)
        .with_entities(User.id, User.username, func.count(Finding.id))
        .group_by(User.id, User.username)
        .order_by(func.count(Finding.id).desc(), User.id)
        .limit(5)
    ]

    open_by_system_type = {t: 0 for t in SYSTEM_TYPES}
    for system_type, count in open_q.with_entities(System.system_type, func.count(Finding.id)).group_by(
        System.system_type
    ):
        open_by_system_type[system_type] = int(count)

    top_systems = [
        {"system_id": sid, "name": name, "open": int(count)}
        for sid, name, count in open_q.with_entities(System.id, System.name, func.count(Finding.id))
        .group_by(System.id, System.name)
        .order_by(func.count(Finding.id).desc(), System.name)
        .limit(10)
    ]

    accepted = and_(Finding.risk_accepted.is_(True), Finding.risk_accepted_until > now)
    awaiting_signoff = open_q.filter(awaiting_signoff_expr(now)).count()
    expiring_soon = open_q.filter(accepted, Finding.risk_accepted_until <= now + timedelta(days=30)).count()
    kev_open = open_q.filter(Vulnerability.known_exploited.is_(True)).count()
    unassigned_open = open_q.filter(Finding.assigned_to.is_(None)).count()
    new_last_7_days = base.filter(Finding.first_seen_at >= now - timedelta(days=7)).count()
    resolved_last_7_days = base.filter(
        Finding.resolved_at.isnot(None), Finding.resolved_at >= now - timedelta(days=7)
    ).count()

    return {
        "total": sum(by_status.values()),
        "open_total": sum(open_by_severity.values()),
        "by_status": by_status,
        "open_by_severity": open_by_severity,
        "sla": sla,
        "breaches_by_severity": breaches_by_severity,
        "breaches_by_owner": breaches_by_owner,
        "open_by_system_type": {k: v for k, v in open_by_system_type.items() if v},
        "top_systems": top_systems,
        "risk": {"awaiting_signoff": awaiting_signoff, "expiring_within_30_days": expiring_soon},
        "known_exploited_open": kev_open,
        "unassigned_open": unassigned_open,
        "new_last_7_days": new_last_7_days,
        "resolved_last_7_days": resolved_last_7_days,
    }
