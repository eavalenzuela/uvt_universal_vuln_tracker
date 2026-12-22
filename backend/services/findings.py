"""Systems and findings: team resolution, serialization, SLA and queries.

A finding is a vulnerability (CVE) in a specific system and carries the
workflow. Teams are isolated: systems and findings always have a team, and
non-admins only ever see their own teams' rows (no NULL "shared pool").
See docs/plans/done/v4-vulnerabilities-findings-systems.md.
"""

from __future__ import annotations

import math
from collections.abc import Mapping
from datetime import UTC, date, datetime, time, timedelta

from flask import abort, current_app, request
from sqlalchemy import and_, asc, case, desc, func, not_, or_

from ..api.validation import ValidationError, escape_like
from ..database import db
from ..models import Finding, FindingEvidence, ProductVersion, System, SystemDeployment, Vulnerability
from ..models.findings import FINDING_STATUSES, OPEN_FINDING_STATUSES, SEVERITIES, Campaign, CampaignFinding
from ..models.systems import CRITICALITIES, ENVIRONMENTS, SYSTEM_TYPES
from .sla import DEFAULT_SLA_POLICY, get_sla_policy, normalize_sla_policy, risk_acceptance_active, system_sla_factor
from .team_scope import team_scope

INVENTORY_STALE_DAYS = 30
SLA_STATES = ("breached", "due_soon", "on_track", "accepted", "met")
_SEVERITY_RANK = {"None": 0, "Low": 1, "Medium": 2, "High": 3, "Critical": 4}
_STATUS_RANK = {"Closed": 0, "Resolved": 1, "In Progress": 2, "Open": 3}


def _user():
    return getattr(request, "user", None) if request else None


def _iso(value):
    if value is None:
        return None
    if isinstance(value, datetime) and value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.isoformat()


def _user_brief(user):
    if user is None:
        return None
    full = " ".join(filter(None, [getattr(user, "first_name", None), getattr(user, "last_name", None)])).strip()
    return {"id": user.id, "username": user.username, "full_name": full or user.username}


# ---------------------------------------------------------------------------
# Teams
# ---------------------------------------------------------------------------


def team_for_new_record(requested) -> int:
    """See ``team_scope.team_for_new_record`` (kept here for callers)."""
    from .team_scope import team_for_new_record as _team_for_new_record

    return _team_for_new_record(requested, _user())


def get_system_or_404(system_id: int) -> System:
    row = team_scope(System.query, System, _user()).filter(System.id == system_id).first()
    if row is None:
        abort(404)
    return row


def get_finding_or_404(finding_id: int, *, lock=False) -> Finding:
    query = team_scope(Finding.query, Finding, _user()).filter(Finding.id == finding_id)
    row = (query.with_for_update() if lock else query).first()
    if row is None:
        abort(404)
    return row


def visible_product_version(product_version_id: int):
    from ..models import Product

    q = ProductVersion.query.join(Product, ProductVersion.product_id == Product.id).filter(
        ProductVersion.id == product_version_id
    )
    return team_scope(q, Product, _user()).first()


# ---------------------------------------------------------------------------
# Systems
# ---------------------------------------------------------------------------


def system_identifier(system_type: str, *, hostname=None, fqdn=None, image_ref=None, identifier=None):
    """Normalised key imports use to find an existing system."""
    if identifier:
        return str(identifier).strip().lower()[:500] or None
    if system_type in ("image", "container") and image_ref:
        return str(image_ref).strip().lower()[:500]
    name = fqdn or hostname
    return str(name).strip().lower()[:500] if name else None


def validate_system_fields(data: Mapping, *, partial: bool) -> dict:
    out = {}
    if not partial or "name" in data:
        name = data.get("name")
        if not isinstance(name, str) or not name.strip():
            raise ValidationError("name is required", field="name")
        out["name"] = name.strip()[:255]
    if not partial or "system_type" in data:
        st = data.get("system_type") or "host"
        if st not in SYSTEM_TYPES:
            raise ValidationError(f"system_type must be one of {list(SYSTEM_TYPES)}", field="system_type")
        out["system_type"] = st
    for key, limit in (
        ("hostname", 255),
        ("fqdn", 255),
        ("image_ref", 500),
        ("description", 10000),
        ("cloud_provider", 32),
        ("cloud_account_id", 64),
        ("cloud_region", 32),
        ("cloud_resource_type", 120),
        ("cloud_resource_id", 1024),
    ):
        if key in data:
            v = data.get(key)
            if v is not None and not isinstance(v, str):
                raise ValidationError(f"{key} must be a string", field=key)
            out[key] = (v.strip()[:limit] or None) if isinstance(v, str) else None
    for key, options in (("environment", ENVIRONMENTS), ("criticality", CRITICALITIES)):
        if key in data:
            v = data.get(key) or None
            if v is not None and v not in options:
                raise ValidationError(f"{key} must be one of {list(options)}", field=key)
            out[key] = v
    for key in ("ip_addresses", "tags"):
        if key in data:
            v = data.get(key) or []
            if not isinstance(v, list) or not all(isinstance(i, str) for i in v):
                raise ValidationError(f"{key} must be a list of strings", field=key)
            out[key] = [i.strip() for i in v if i.strip()][:100]
    if "is_active" in data:
        if not isinstance(data["is_active"], bool):
            raise ValidationError("is_active must be a boolean", field="is_active")
        out["is_active"] = data["is_active"]
    if "owner_id" in data:
        v = data.get("owner_id")
        if v is not None and not isinstance(v, int):
            raise ValidationError("owner_id must be an integer or null", field="owner_id")
        out["owner_id"] = v
    return out


def system_open_counts(system_ids: list[int]) -> dict[int, dict]:
    stats = {sid: {"open_total": 0, "open_by_severity": {s: 0 for s in SEVERITIES}} for sid in system_ids}
    if not system_ids:
        return stats
    sev = effective_severity_expr()
    rows = (
        db.session.query(Finding.system_id, sev, func.count(Finding.id))
        .join(Vulnerability, Vulnerability.id == Finding.vulnerability_id)
        .filter(Finding.system_id.in_(system_ids), Finding.status.in_(OPEN_FINDING_STATUSES))
        .group_by(Finding.system_id, sev)
        .all()
    )
    for sid, severity, count in rows:
        bucket = stats[sid]["open_by_severity"]
        bucket[severity if severity in bucket else "Medium"] += int(count)
        stats[sid]["open_total"] += int(count)
    return stats


def system_json(s: System, *, detail: bool = False) -> dict:
    data = {
        "id": s.id,
        "name": s.name,
        "system_type": s.system_type,
        "identifier": s.identifier,
        "hostname": s.hostname,
        "fqdn": s.fqdn,
        "ip_addresses": s.ip_addresses or [],
        "image_ref": s.image_ref,
        "cloud_provider": s.cloud_provider,
        "cloud_account_id": s.cloud_account_id,
        "cloud_region": s.cloud_region,
        "cloud_resource_type": s.cloud_resource_type,
        "cloud_resource_id": s.cloud_resource_id,
        "environment": s.environment,
        "criticality": s.criticality,
        "tags": s.tags or [],
        "is_active": s.is_active,
        "team_id": s.team_id,
        "team_name": s.team.name if s.team else None,
        "owner": _user_brief(s.owner),
        "last_seen_at": _iso(s.last_seen_at),
        "coverage": "never"
        if s.last_seen_at is None
        else "stale"
        if s.last_seen_at < datetime.now(UTC) - timedelta(days=INVENTORY_STALE_DAYS)
        else "recent",
        "created_at": _iso(s.created_at),
        "updated_at": _iso(s.updated_at),
    }
    if detail:
        data["description"] = s.description
        data["deployments"] = [deployment_json(d) for d in s.deployments]
    return data


def deployment_json(d: SystemDeployment) -> dict:
    pv = d.product_version
    return {
        "id": d.id,
        "system_id": d.system_id,
        "product_version_id": d.product_version_id,
        "product_id": pv.product_id if pv else None,
        "product_name": pv.product.name if pv and pv.product else None,
        "version": pv.version if pv else None,
        "notes": d.notes,
        "created_at": _iso(d.created_at),
    }


def set_system_team(system: System, team_id: int) -> None:
    """Move a system (and its findings) to another team."""
    if team_id != system.team_id:
        members = db.session.query(Finding.id).filter(Finding.system_id == system.id)
        CampaignFinding.query.filter(CampaignFinding.finding_id.in_(members)).delete(synchronize_session=False)
    system.team_id = team_id
    Finding.query.filter(Finding.system_id == system.id).update(
        {Finding.team_id: team_id},
        synchronize_session=False,
    )


# ---------------------------------------------------------------------------
# SLA
# ---------------------------------------------------------------------------


def effective_severity_expr():
    return func.coalesce(Finding.severity_override, Vulnerability.severity)


def system_product_ids(system_id: int | None) -> set[int]:
    """The products whose versions a system runs (per-product SLA overrides)."""
    if not system_id:
        return set()
    rows = (
        db.session.query(ProductVersion.product_id)
        .join(SystemDeployment, SystemDeployment.product_version_id == ProductVersion.id)
        .filter(SystemDeployment.system_id == system_id)
        .all()
    )
    return {r[0] for r in rows}


def resolve_finding_sla_days(
    finding: Finding, policy: dict | None = None, *, product_ids: set[int] | None = None
) -> int:
    """``policy`` and ``product_ids`` may be passed in by bulk callers that
    already have them (an import resolves thousands of findings)."""
    policy = normalize_sla_policy(policy) if policy is not None else get_sla_policy()
    severity = finding.effective_severity
    days = int(policy["global"].get(severity, DEFAULT_SLA_POLICY["global"]["Medium"]))
    # Per-product overrides reach a system through the app versions it runs.
    if product_ids is None:
        product_ids = system_product_ids(finding.system_id or (finding.system.id if finding.system else None))
    for override in policy.get("overrides", []):
        if override.get("severity") == severity and override.get("product_id") in product_ids:
            days = min(days, int(override.get("days", days)))
    # Then the system's environment and criticality scale it (v4.10.0);
    # rounded up, never below a day.
    system = (
        finding.system
        if finding.system is not None
        else (db.session.get(System, finding.system_id) if finding.system_id else None)
    )
    if system is not None:
        factor = system_sla_factor(policy, system.environment, system.criticality)
        if factor != 1.0:
            days = max(1, math.ceil(round(days * factor, 6)))
    return days


def recompute_system_finding_slas(system_id: int) -> int:
    """Re-date a system's open findings after its environment or criticality
    changed. The caller commits."""
    policy = get_sla_policy()
    findings = Finding.query.filter(
        Finding.system_id == system_id,
        Finding.status.in_(OPEN_FINDING_STATUSES),
    ).all()
    for finding in findings:
        recompute_finding_sla(finding, policy)
    return len(findings)


def recompute_finding_sla(finding: Finding, policy: dict | None = None) -> None:
    start = finding.first_seen_at or finding.created_at or datetime.now(UTC)
    if start.tzinfo is None:
        start = start.replace(tzinfo=UTC)
    finding.sla_due_at = start + timedelta(days=resolve_finding_sla_days(finding, policy))


def recompute_open_finding_slas(vulnerability_id: int) -> int:
    """Re-derive SLA due dates of a vulnerability's open findings, after its
    severity changed. Findings with a severity override keep their basis but
    are recomputed too (cheap, and the policy may have moved). The caller
    commits. Returns how many were updated."""
    policy = get_sla_policy()
    findings = Finding.query.filter(
        Finding.vulnerability_id == vulnerability_id,
        Finding.status.in_(OPEN_FINDING_STATUSES),
    ).all()
    for finding in findings:
        recompute_finding_sla(finding, policy)
    return len(findings)


def finding_sla_state(finding: Finding, policy: dict | None = None) -> str:
    if finding.status in ("Resolved", "Closed"):
        return "met"
    if risk_acceptance_active(finding):
        return "accepted"
    due = finding.sla_due_at
    if not due:
        return "on_track"
    if due.tzinfo is None:
        due = due.replace(tzinfo=UTC)
    policy = normalize_sla_policy(policy) if policy is not None else get_sla_policy()
    now = datetime.now(UTC)
    if due < now:
        return "breached"
    if due <= now + timedelta(days=int(policy.get("due_soon_days", 7))):
        return "due_soon"
    return "on_track"


def apply_status(finding: Finding, status: str) -> None:
    if status not in FINDING_STATUSES:
        raise ValidationError(f"status must be one of {list(FINDING_STATUSES)}", field="status")
    was_open = finding.status in OPEN_FINDING_STATUSES
    finding.status = status
    now = datetime.now(UTC)
    if status in ("Resolved", "Closed") and (was_open or finding.resolved_at is None):
        finding.resolved_at = now
    elif status in OPEN_FINDING_STATUSES:
        finding.resolved_at = None


def clear_risk_acceptance(finding: Finding) -> None:
    """Revoke/lapse: the acceptance and the sign-off on it both go."""
    finding.risk_approval_required = False
    finding.risk_accepted = False
    finding.risk_accepted_at = None
    finding.risk_accepted_until = None
    finding.risk_accepted_by = None
    finding.risk_acceptance_reason = None
    clear_risk_signoff(finding)


def clear_risk_signoff(finding: Finding) -> None:
    finding.risk_signoff_by = None
    finding.risk_signoff_at = None
    finding.risk_signoff_note = None


# ---------------------------------------------------------------------------
# Serialization
# ---------------------------------------------------------------------------


def finding_json(f: Finding, *, detail: bool = False, policy: dict | None = None) -> dict:
    v = f.vulnerability
    s = f.system
    data = {
        "id": f.id,
        "vulnerability_id": f.vulnerability_id,
        "system_id": f.system_id,
        "team_id": f.team_id,
        "status": f.status,
        "severity": f.effective_severity,
        "severity_override": f.severity_override,
        "vulnerability_severity": v.severity if v else None,
        "sla_due_at": _iso(f.sla_due_at),
        "sla_state": finding_sla_state(f, policy),
        "resolved_at": _iso(f.resolved_at),
        "package_name": f.package_name,
        "installed_version": f.installed_version,
        "fixed_version": f.fixed_version,
        "location": f.location,
        "source": f.source,
        "first_seen_at": _iso(f.first_seen_at),
        "last_seen_at": _iso(f.last_seen_at),
        "assigned_to": f.assigned_to,
        "assignee": _user_brief(f.assignee),
        "risk_accepted": bool(f.risk_accepted),
        "risk_approval_required": bool(f.risk_approval_required),
        "risk_approval_pending": bool(
            f.risk_approval_required
            and not f.risk_accepted
            and f.risk_accepted_until
            and f.risk_accepted_until > datetime.now(UTC)
        ),
        "requires_approval_on_request": f.effective_severity in current_app.config["RISK_APPROVAL_SEVERITIES"],
        "risk_accepted_until": _iso(f.risk_accepted_until),
        "risk_signed_off": f.risk_signoff_at is not None,
        "created_at": _iso(f.created_at),
        "updated_at": _iso(f.updated_at),
        "vulnerability": {
            "id": v.id,
            "cve_id": v.cve_id,
            "title": v.title,
            "severity": v.severity,
            "cvss_score": float(v.cvss_score) if v.cvss_score is not None else None,
            "epss_score": float(v.epss_score) if v.epss_score is not None else None,
            "known_exploited": bool(v.known_exploited),
        }
        if v
        else None,
        "system": {
            "id": s.id,
            "name": s.name,
            "system_type": s.system_type,
            "environment": s.environment,
            "criticality": s.criticality,
        }
        if s
        else None,
    }
    if detail:
        data.update(
            {
                "details": f.details,
                "severity_override_reason": f.severity_override_reason,
                "severity_override_by": _user_brief(f.severity_overrider),
                "severity_override_at": _iso(f.severity_override_at),
                "risk_accepted_at": _iso(f.risk_accepted_at),
                "risk_accepted_by": _user_brief(f.risk_accepter),
                "risk_acceptance_reason": f.risk_acceptance_reason,
                "risk_signoff_by": _user_brief(f.risk_signer),
                "risk_signoff_at": _iso(f.risk_signoff_at),
                "risk_signoff_note": f.risk_signoff_note,
                "created_by": _user_brief(f.creator),
                "comment_count": len(f.comments),
                "attachment_count": len(f.attachments),
                # Latest sightings: which scan or webhook delivery saw it, when.
                "active_evidence": [
                    {
                        "source": e.source,
                        "source_ref": e.source_ref,
                        "package_name": e.package_name,
                        "installed_version": e.installed_version,
                        "fixed_version": e.fixed_version,
                        "location": e.location,
                        "last_seen_at": _iso(e.last_seen_at),
                    }
                    for e in sorted(
                        f.evidence, key=lambda e: (e.source, e.package_name or "", e.location or "", e.occurrence)
                    )
                ],
                "observations": [
                    {"source": o.source, "source_ref": o.source_ref, "observed_at": _iso(o.observed_at)}
                    for o in sorted(
                        f.observations,
                        key=lambda o: (o.observed_at or datetime.min.replace(tzinfo=UTC), o.id),
                        reverse=True,
                    )[:20]
                ],
                "observation_count": len(f.observations),
                # Issues in external trackers (v4.12.0).
                "tickets": [
                    {
                        "tracker": t.tracker,
                        "issue_key": t.issue_key,
                        "url": t.url,
                        "state": t.state,
                        "last_error": t.last_error,
                    }
                    for t in sorted(f.tickets, key=lambda t: t.id)
                ],
            }
        )
        if v:
            data["vulnerability"].update(
                {
                    "description": v.description,
                    "cvss_vector": v.cvss_vector,
                    "cwe_id": v.cwe_id,
                    "references": v.references_json or [],
                    "published_date": v.published_date.isoformat() if v.published_date else None,
                    "epss_percentile": float(v.epss_percentile) if v.epss_percentile is not None else None,
                }
            )
    return data


# ---------------------------------------------------------------------------
# List query
# ---------------------------------------------------------------------------

FINDING_SORT_FIELDS = {
    "updated_at",
    "created_at",
    "first_seen_at",
    "last_seen_at",
    "sla_due_at",
    "severity",
    "status",
    "cvss_score",
    "epss_score",
    "system",
    "cve_id",
}


def _multi(params, key):
    raw = params.getlist(key) if hasattr(params, "getlist") else [params.get(key)]
    out = []
    for item in raw:
        if item in (None, ""):
            continue
        out.extend(p.strip() for p in str(item).split(",") if p.strip())
    return out


def _bool(params, key):
    raw = params.get(key)
    if raw in (None, ""):
        return None
    lowered = str(raw).strip().lower()
    if lowered in {"true", "1", "yes"}:
        return True
    if lowered in {"false", "0", "no"}:
        return False
    raise ValidationError(f"{key} must be true or false", field=key)


def _int(params, key, *, minimum=1):
    raw = params.get(key)
    if raw in (None, ""):
        return None
    try:
        value = int(raw)
    except (TypeError, ValueError):
        raise ValidationError(f"{key} must be an integer", field=key) from None
    if value < minimum:
        raise ValidationError(f"{key} must be >= {minimum}", field=key)
    return value


def _date(params, key):
    raw = params.get(key)
    if raw in (None, ""):
        return None
    try:
        return date.fromisoformat(str(raw)[:10])
    except ValueError:
        raise ValidationError(f"{key} must be a date (YYYY-MM-DD)", field=key) from None


def awaiting_signoff_expr(now):
    return and_(
        Finding.status.in_(OPEN_FINDING_STATUSES),
        or_(Finding.risk_accepted.is_(True), Finding.risk_approval_required.is_(True)),
        Finding.risk_accepted_until > now,
        Finding.risk_signoff_at.is_(None),
    )


def _sla_state_expr(state, now, due_soon_days):
    closed = Finding.status.in_(("Resolved", "Closed"))
    if state == "met":
        return closed
    accepted = and_(Finding.risk_accepted.is_(True), Finding.risk_accepted_until > now)
    if state == "accepted":
        return and_(not_(closed), accepted)
    not_accepted = or_(
        Finding.risk_accepted.is_(False),
        Finding.risk_accepted_until.is_(None),
        Finding.risk_accepted_until <= now,
    )
    due = Finding.sla_due_at
    soon = now + timedelta(days=due_soon_days)
    if state == "breached":
        clock = and_(due.isnot(None), due < now)
    elif state == "due_soon":
        clock = and_(due.isnot(None), due >= now, due <= soon)
    else:
        clock = or_(due.is_(None), due > soon)
    return and_(not_(closed), not_accepted, clock)


def build_finding_query(params: Mapping, *, base=None, max_page_size: int = 200):
    """Scoped, filtered, sorted query plus paging metadata."""
    q = base if base is not None else team_scope(Finding.query, Finding, _user())
    q = q.join(Vulnerability, Vulnerability.id == Finding.vulnerability_id).join(System, System.id == Finding.system_id)
    sev = effective_severity_expr()

    campaign_id = _int(params, "campaign_id")
    if campaign_id:
        members = (
            db.session.query(CampaignFinding.finding_id)
            .join(Campaign, Campaign.id == CampaignFinding.campaign_id)
            .filter(Campaign.id == campaign_id, Campaign.team_id == Finding.team_id)
            .correlate(Finding)
        )
        q = q.filter(Finding.id.in_(members))
    statuses = _multi(params, "status")
    bad = [s for s in statuses if s not in FINDING_STATUSES]
    if bad:
        raise ValidationError(f"status must be among {list(FINDING_STATUSES)}", field="status")
    if statuses:
        q = q.filter(Finding.status.in_(statuses))

    severities = _multi(params, "severity")
    bad = [s for s in severities if s not in SEVERITIES]
    if bad:
        raise ValidationError(f"severity must be among {list(SEVERITIES)}", field="severity")
    if severities:
        q = q.filter(sev.in_(severities))

    for key, column in (
        ("system_id", Finding.system_id),
        ("vulnerability_id", Finding.vulnerability_id),
        ("team_id", Finding.team_id),
    ):
        ids = _multi(params, key)
        if ids:
            try:
                q = q.filter(column.in_([int(i) for i in ids]))
            except ValueError:
                raise ValidationError(f"{key} must be integers", field=key) from None

    for key, column, options in (
        ("system_type", System.system_type, SYSTEM_TYPES),
        ("environment", System.environment, ENVIRONMENTS),
    ):
        values = _multi(params, key)
        if any(v not in options for v in values):
            raise ValidationError(f"{key} must be among {list(options)}", field=key)
        if values:
            q = q.filter(column.in_(values))

    assigned = params.get("assigned_to")
    if assigned not in (None, ""):
        if str(assigned).lower() == "unassigned":
            q = q.filter(Finding.assigned_to.is_(None))
        elif str(assigned).lower() == "me":
            user = _user()
            q = q.filter(Finding.assigned_to == (user.id if user else -1))
        else:
            q = q.filter(Finding.assigned_to == _int(params, "assigned_to"))

    now = datetime.now(UTC)
    accepted = _bool(params, "risk_accepted")
    if accepted is True:
        q = q.filter(Finding.risk_accepted.is_(True), Finding.risk_accepted_until > now)
    elif accepted is False:
        q = q.filter(
            or_(
                Finding.risk_accepted.is_(False),
                Finding.risk_accepted_until.is_(None),
                Finding.risk_accepted_until <= now,
            )
        )

    signed = _bool(params, "risk_signed_off")
    if signed is True:
        q = q.filter(Finding.risk_signoff_at.isnot(None))
    elif signed is False:
        q = q.filter(awaiting_signoff_expr(now))

    kev = _bool(params, "known_exploited")
    if kev is not None:
        q = q.filter(Vulnerability.known_exploited.is_(kev))

    epss_min = params.get("epss_min")
    if epss_min not in (None, ""):
        try:
            value = float(epss_min)
        except ValueError:
            raise ValidationError("epss_min must be a number between 0 and 1", field="epss_min") from None
        if not 0 <= value <= 1:
            raise ValidationError("epss_min must be a number between 0 and 1", field="epss_min")
        q = q.filter(Vulnerability.epss_score >= value)

    states = _multi(params, "sla_state")
    if any(s not in SLA_STATES for s in states):
        raise ValidationError(f"sla_state must be among {list(SLA_STATES)}", field="sla_state")
    if states:
        due_soon = int(get_sla_policy().get("due_soon_days", DEFAULT_SLA_POLICY["due_soon_days"]))
        q = q.filter(or_(*[_sla_state_expr(s, now, due_soon) for s in states]))

    first_from, first_to = _date(params, "first_seen_from"), _date(params, "first_seen_to")
    if first_from:
        q = q.filter(Finding.first_seen_at >= datetime.combine(first_from, time.min, tzinfo=UTC))
    if first_to:
        q = q.filter(Finding.first_seen_at < datetime.combine(first_to + timedelta(days=1), time.min, tzinfo=UTC))

    search = (params.get("search") or "").strip()
    if search:
        like = f"%{escape_like(search)}%"
        q = q.filter(
            or_(
                Vulnerability.cve_id.ilike(like, escape="\\"),
                Vulnerability.title.ilike(like, escape="\\"),
                System.name.ilike(like, escape="\\"),
                System.identifier.ilike(like, escape="\\"),
                Finding.package_name.ilike(like, escape="\\"),
                Finding.evidence.any(FindingEvidence.package_name.ilike(like, escape="\\")),
            )
        )

    sort = params.get("sort") or "updated_at"
    if sort not in FINDING_SORT_FIELDS:
        raise ValidationError(f"sort must be one of {sorted(FINDING_SORT_FIELDS)}", field="sort")
    order = (params.get("order") or "desc").lower()
    if order not in ("asc", "desc"):
        raise ValidationError("order must be 'asc' or 'desc'", field="order")
    special = {
        "severity": lambda: case(_SEVERITY_RANK, value=sev, else_=-1),
        "status": lambda: case(_STATUS_RANK, value=Finding.status, else_=-1),
        "cvss_score": lambda: Vulnerability.cvss_score,
        "epss_score": lambda: Vulnerability.epss_score,
        "system": lambda: System.name,
        "cve_id": lambda: Vulnerability.cve_id,
    }
    sort_expr = special[sort]() if sort in special else getattr(Finding, sort)
    direction = desc if order == "desc" else asc
    q = q.order_by(sort_expr.is_(None), direction(sort_expr), direction(Finding.id))

    page = _int(params, "page") or 1
    page_size = _int(params, "page_size") or 25
    if page_size > max_page_size:
        raise ValidationError(f"page_size must be <= {max_page_size}", field="page_size")
    return q, {"page": page, "page_size": page_size, "sort": sort, "order": order}
