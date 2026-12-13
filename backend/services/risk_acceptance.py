"""Lapse expired risk acceptances back into the queue.

An acceptance has a mandatory expiry so the decision comes back for review —
but nothing acted on the expiry: the finding stayed flagged as accepted
indefinitely and nobody was told. This runs from beat.
"""
from __future__ import annotations

import logging
from datetime import datetime, timezone

from ..database import db
from ..live_notifications import publish_user_event
from ..models import Finding, Notification, User, Vulnerability
from .audit import log_audit_event

logger = logging.getLogger(__name__)


def expire_risk_acceptances(now: datetime | None = None) -> dict:
    now = now or datetime.now(timezone.utc)
    lapsed = (
        Vulnerability.query
        .filter(
            Vulnerability.risk_accepted.is_(True),
            Vulnerability.risk_accepted_until.is_not(None),
            Vulnerability.risk_accepted_until <= now,
        )
        .order_by(Vulnerability.id)
        .all()
    )

    notified = 0
    for vuln in lapsed:
        old = {
            "until": vuln.risk_accepted_until.isoformat() if vuln.risk_accepted_until else None,
            "reason": vuln.risk_acceptance_reason,
            "accepted_by": vuln.risk_accepted_by,
        }
        accepted_by = vuln.risk_accepted_by
        vuln.risk_accepted = False
        vuln.risk_accepted_at = None
        vuln.risk_accepted_until = None
        vuln.risk_accepted_by = None
        vuln.risk_acceptance_reason = None
        db.session.add(vuln)
        db.session.add(log_audit_event(  # builds the row; the caller adds it
            actor_id=None,
            action="vulnerability.risk_acceptance_expired",
            resource="vulnerabilities",
            record_id=vuln.id,
            team_id=vuln.team_id,
            old_values=old,
            new_values={"risk_accepted": False},
        ))

        # Whoever made the call and whoever owns the fix need to know it is
        # back on the clock.
        recipient_ids = {uid for uid in (accepted_by, vuln.assigned_to) if uid}
        recipients = User.query.filter(User.id.in_(recipient_ids), User.is_active.is_(True)).all() if recipient_ids else []
        for user in recipients:
            row = Notification(
                user_id=user.id,
                vulnerability_id=vuln.id,
                message=(
                    f"Risk acceptance for vulnerability #{vuln.id} "
                    f"({vuln.cve_id or vuln.title}) expired; it is back in the queue for review."
                ),
            )
            db.session.add(row)
            db.session.flush()
            notified += 1
            publish_user_event(
                user_id=user.id,
                event_type="risk_acceptance_expired",
                payload={"notification": {
                    "id": row.id,
                    "user_id": user.id,
                    "vulnerability_id": vuln.id,
                    "message": row.message,
                    "is_read": False,
                    "created_at": row.created_at.isoformat() if row.created_at else None,
                }},
            )

    findings_expired, findings_notified = _expire_finding_acceptances(now)

    db.session.commit()
    if lapsed or findings_expired:
        logger.info("Expired %d risk acceptance(s) and %d finding acceptance(s); %d notification(s)",
                    len(lapsed), findings_expired, notified + findings_notified)
    return {"expired": len(lapsed), "notified": notified,
            "findings_expired": findings_expired, "findings_notified": findings_notified}


def _expire_finding_acceptances(now: datetime) -> tuple[int, int]:
    """Lapse findings' acceptances. The Admin sign-off goes with them: it
    signed an acceptance that no longer exists. The caller commits."""
    from .finding_notifications import notify_user, trigger_finding_event
    from .findings import clear_risk_acceptance

    lapsed = (
        Finding.query
        .filter(
            Finding.risk_accepted.is_(True),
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
        db.session.add(log_audit_event(
            actor_id=None,
            action="finding.risk_acceptance_expired",
            resource="findings",
            record_id=finding.id,
            team_id=finding.team_id,
            old_values=old,
            new_values={"risk_accepted": False},
        ))
        vuln = finding.vulnerability
        label = f"{vuln.cve_id or vuln.title} on {finding.system.name}" if vuln and finding.system else f"#{finding.id}"
        for user_id in recipients:
            if notify_user(user_id, finding,
                           f"Risk acceptance for finding #{finding.id} ({label}) expired; it is back on the SLA clock.",
                           "risk_acceptance_expired"):
                notified += 1
        trigger_finding_event(finding, "risk_acceptance_expired", actor_id=None, old_values=old)
    return len(lapsed), notified
