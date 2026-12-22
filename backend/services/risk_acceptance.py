"""Lapse expired risk acceptances back into the queue.

An acceptance has a mandatory expiry so the decision comes back for review —
but nothing acted on the expiry: the finding stayed flagged as accepted
indefinitely and nobody was told. This runs from beat.
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime

from ..database import db
from ..models import Finding
from .audit import log_audit_event

logger = logging.getLogger(__name__)


def expire_risk_acceptances(now: datetime | None = None) -> dict:
    """Lapse findings' expired acceptances and tell the people involved.
    (Vulnerabilities carried acceptances until v4.6.1; they are on findings.)"""
    now = now or datetime.now(UTC)
    expired, notified = _expire_finding_acceptances(now)
    db.session.commit()
    if expired:
        logger.info("Expired %d finding risk acceptance(s); %d notification(s)", expired, notified)
    return {"expired": expired, "notified": notified}


def _expire_finding_acceptances(now: datetime) -> tuple[int, int]:
    """Lapse findings' acceptances. The Admin sign-off goes with them: it
    signed an acceptance that no longer exists. The caller commits."""
    from .finding_notifications import notify_user, trigger_finding_event
    from .findings import clear_risk_acceptance

    lapsed = (
        Finding.query.filter(
            Finding.risk_accepted.is_(True) | Finding.risk_approval_required.is_(True),
            Finding.risk_accepted_until.is_not(None),
            Finding.risk_accepted_until <= now,
        )
        .order_by(Finding.id)
        .all()
    )
    notified = 0
    for finding in lapsed:
        old = {
            "until": finding.risk_accepted_until.isoformat() if finding.risk_accepted_until else None,
            "reason": finding.risk_acceptance_reason,
            "accepted_by": finding.risk_accepted_by,
            "signed_off_by": finding.risk_signoff_by,
        }
        recipients = {finding.risk_accepted_by, finding.assigned_to} - {None}
        clear_risk_acceptance(finding)
        db.session.add(
            log_audit_event(
                actor_id=None,
                action="finding.risk_acceptance_expired",
                resource="findings",
                record_id=finding.id,
                team_id=finding.team_id,
                old_values=old,
                new_values={"risk_accepted": False},
            )
        )
        vuln = finding.vulnerability
        label = f"{vuln.cve_id or vuln.title} on {finding.system.name}" if vuln and finding.system else f"#{finding.id}"
        for user_id in recipients:
            if notify_user(
                user_id,
                finding,
                f"Risk acceptance for finding #{finding.id} ({label}) expired; it is back on the SLA clock.",
                "risk_acceptance_expired",
            ):
                notified += 1
        trigger_finding_event(finding, "risk_acceptance_expired", actor_id=None, old_values=old)
    return len(lapsed), notified
