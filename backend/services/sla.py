from __future__ import annotations

from datetime import datetime, timedelta, timezone

from ..models import SlaPolicy
from ..models.systems import CRITICALITIES, ENVIRONMENTS

DEFAULT_SLA_POLICY = {
    "global": {
        "Critical": 7,
        "High": 14,
        "Medium": 30,
        "Low": 60,
        "None": 90,
    },
    "overrides": [],
    "due_soon_days": 7,
    # v4.10.0: a system's environment and criticality scale its findings'
    # days to fix (x1 = no change; 2 = twice as long, 0.5 = half).
    "system_factors": {
        "environment": {env: 1.0 for env in ENVIRONMENTS},
        "criticality": {crit: 1.0 for crit in CRITICALITIES},
    },
}

FACTOR_MIN, FACTOR_MAX = 0.1, 10.0


SEVERITIES = {"Critical", "High", "Medium", "Low", "None"}


def normalize_sla_policy(payload: dict | None) -> dict:
    payload = payload or {}
    global_map = dict(DEFAULT_SLA_POLICY["global"])
    for severity, value in (payload.get("global") or {}).items():
        if severity not in SEVERITIES:
            continue
        try:
            days = int(value)
        except (TypeError, ValueError):
            continue
        if days > 0:
            global_map[severity] = days

    overrides = []
    for raw in (payload.get("overrides") or []):
        if not isinstance(raw, dict):
            continue
        severity = raw.get("severity")
        product_id = raw.get("product_id")
        days = raw.get("days")
        if severity not in SEVERITIES:
            continue
        try:
            product_id = int(product_id)
            days = int(days)
        except (TypeError, ValueError):
            continue
        if product_id <= 0 or days <= 0:
            continue
        overrides.append({"product_id": product_id, "severity": severity, "days": days})

    try:
        due_soon_days = int(payload.get("due_soon_days", DEFAULT_SLA_POLICY["due_soon_days"]))
    except (TypeError, ValueError):
        due_soon_days = DEFAULT_SLA_POLICY["due_soon_days"]
    if due_soon_days < 0:
        due_soon_days = DEFAULT_SLA_POLICY["due_soon_days"]

    factors = {}
    raw_factors = payload.get("system_factors") if isinstance(payload.get("system_factors"), dict) else {}
    for kind, options in (("environment", ENVIRONMENTS), ("criticality", CRITICALITIES)):
        given = raw_factors.get(kind) if isinstance(raw_factors.get(kind), dict) else {}
        out = {}
        for option in options:
            try:
                value = float(given.get(option, 1.0))
            except (TypeError, ValueError):
                value = 1.0
            if value != value:  # NaN
                value = 1.0
            out[option] = round(min(max(value, FACTOR_MIN), FACTOR_MAX), 2)
        factors[kind] = out

    return {
        "global": global_map,
        "overrides": overrides,
        "due_soon_days": due_soon_days,
        "system_factors": factors,
    }


def system_sla_factor(policy: dict, environment: str | None, criticality: str | None) -> float:
    """How much a system's environment and criticality scale its days to fix."""
    factors = policy.get("system_factors") or {}
    env = (factors.get("environment") or {}).get(environment or "", 1.0)
    crit = (factors.get("criticality") or {}).get(criticality or "", 1.0)
    return float(env) * float(crit)


def get_sla_policy() -> dict:
    row = SlaPolicy.query.order_by(SlaPolicy.id.desc()).first()
    if not row or not isinstance(row.policy_json, dict):
        return normalize_sla_policy(None)
    return normalize_sla_policy(row.policy_json)


def _aware(value):
    # SQLite hands back naive datetimes; they are stored as UTC.
    if value is not None and value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value


def risk_acceptance_active(finding, now: datetime | None = None) -> bool:
    """An unexpired risk acceptance pauses the SLA for this finding."""
    if not getattr(finding, "risk_accepted", False):
        return False
    until = _aware(getattr(finding, "risk_accepted_until", None))
    return until is not None and until > (now or datetime.now(timezone.utc))


# Mitigation states that close out an app-level vulnerability link.
APP_LINK_DONE_STATES = ("Mitigated", "Not Applicable")


def app_link_sla_state(mapping, policy: dict | None = None) -> str | None:
    """SLA state of a vulnerability in a product version (app level).

    ``None`` when no due date has been set: app-level SLAs are optional and
    never assigned automatically.
    """
    due = _aware(getattr(mapping, "sla_due_at", None))
    if due is None:
        return None
    if not getattr(mapping, "affected", True) or getattr(mapping, "mitigation_status", None) in APP_LINK_DONE_STATES:
        return "met"
    policy = normalize_sla_policy(policy) if policy is not None else get_sla_policy()
    now = datetime.now(timezone.utc)
    if due < now:
        return "breached"
    if due <= now + timedelta(days=int(policy.get("due_soon_days", DEFAULT_SLA_POLICY["due_soon_days"]))):
        return "due_soon"
    return "on_track"


def app_link_json(mapping, policy: dict | None = None) -> dict:
    """Owner/SLA fields shared by every serializer of a vulnerability_versions row."""
    owner = getattr(mapping, "owner", None)
    due = _aware(getattr(mapping, "sla_due_at", None))
    return {
        "owner_id": mapping.owner_id,
        "owner": {"id": owner.id, "username": owner.username} if owner else None,
        "sla_due_at": due.isoformat() if due else None,
        "sla_state": app_link_sla_state(mapping, policy),
    }
