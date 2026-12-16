"""Notifications about findings: event-driven rule delivery, in-app
notifications, and the scheduled overdue/high-risk scan.

Rules respect team isolation: a rule that belongs to a team only fires for
that team's findings; a rule with no team (made by an Admin) covers all.
Severity thresholds compare against the finding's *effective* severity, and a
rule's product scope matches the app versions a finding's system runs.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import and_, func, or_

from ..database import db
from ..live_notifications import publish_user_event
from ..models import (
    Finding,
    FindingNotificationCheckpoint,
    Notification,
    NotificationDeliveryLog,
    NotificationRule,
    ProductVersion,
    SystemDeployment,
    User,
    Vulnerability,
)
from ..models.findings import OPEN_FINDING_STATUSES
from .email_delivery import EmailDeliveryError
from .notification_rules import (
    _email_send,
    _merged_delivery_config,
    _resolve_targets,
    _severity_value,
    _slack_send,
    _webhook_send,
)
from .slack_alerts import SlackWebhookError
from .sla import _aware, risk_acceptance_active
from .ticketing import TRACKER_ERRORS, TRACKERS, sync_finding_ticket, tracker_for

FINDING_EVENT_TYPES = (
    "finding_created",
    "status_change",
    "assignment_change",
    "risk_acceptance_expired",
    "scheduled_scan",
)


def _label(finding: Finding) -> str:
    vuln = finding.vulnerability
    name = (vuln.cve_id or vuln.title) if vuln else f"vulnerability #{finding.vulnerability_id}"
    system = finding.system.name if finding.system else f"system #{finding.system_id}"
    return f"{name} on {system}"


def _system_product_ids(finding: Finding) -> set[int]:
    rows = (
        db.session.query(ProductVersion.product_id)
        .join(SystemDeployment, SystemDeployment.product_version_id == ProductVersion.id)
        .filter(SystemDeployment.system_id == finding.system_id)
        .all()
    )
    return {r[0] for r in rows}


def rule_applies(rule: NotificationRule, finding: Finding) -> bool:
    if rule.team_id is not None and rule.team_id != finding.team_id:
        return False
    if _severity_value(finding.effective_severity) < _severity_value(rule.severity_threshold):
        return False
    scope = rule.product_scope or []
    if scope:
        try:
            scoped = {int(pid) for pid in scope}
        except (TypeError, ValueError):
            return False
        if not scoped & _system_product_ids(finding):
            return False
    return True


def _event_allowed(rule: NotificationRule, event_type: str) -> bool:
    if event_type == "status_change" and not rule.notify_on_status_change:
        return False
    if event_type == "assignment_change" and not rule.notify_on_assignment_change:
        return False
    return True


def _message(finding: Finding, event_type: str) -> str:
    due = _aware(finding.sla_due_at)
    parts = [
        f"UVT {event_type.replace('_', ' ')}: finding #{finding.id}, {_label(finding)}",
        f"severity={finding.effective_severity}",
        f"status={finding.status}",
    ]
    if due:
        parts.append(f"SLA due {due.date().isoformat()}")
    if finding.assignee:
        parts.append(f"assignee={finding.assignee.username}")
    return " | ".join(parts)


def deliver(
    rule: NotificationRule, finding: Finding, event_type: str, context: dict | None = None, *, dry_run: bool = False
) -> tuple[bool, dict | None, str | None]:
    text = _message(finding, event_type)
    if dry_run:
        return True, {"dry_run": True, "message": text, "event_context": context or {}}, None
    config = _merged_delivery_config(rule.delivery_adapter, rule.delivery_config)
    payload = {
        "text": text,
        "event_type": event_type,
        "finding_id": finding.id,
        "vulnerability_id": finding.vulnerability_id,
        "system_id": finding.system_id,
        "team_id": finding.team_id,
        "severity": finding.effective_severity,
        "status": finding.status,
        "subject": f"UVT: {_label(finding)} ({event_type.replace('_', ' ')})",
        "body": f"{text}\n\nFinding ID: {finding.id}",
        **(context or {}),
    }
    try:
        if rule.delivery_adapter == "slack":
            response = _slack_send(config, text)
        elif rule.delivery_adapter in TRACKERS:
            # One issue per finding: created once, then commented on, closed
            # and reopened as the finding changes (v4.12.0).
            response = sync_finding_ticket(tracker_for(rule.delivery_adapter, config), finding, event_text=text)
        elif rule.delivery_adapter == "webhook":
            response = _webhook_send(config, {k: v for k, v in payload.items() if k not in ("subject", "body")})
        elif rule.delivery_adapter == "email":
            response = _email_send(config, payload)
        else:
            return False, None, f"Unsupported delivery_adapter '{rule.delivery_adapter}'"
        return True, response, None
    except EmailDeliveryError as exc:
        return False, exc.as_dict(), exc.message
    except (SlackWebhookError, *TRACKER_ERRORS, ValueError, TypeError) as exc:
        return False, None, str(exc)


def notify_user(user_id: int, finding: Finding, message: str, event_type: str) -> Notification | None:
    user = db.session.get(User, user_id)
    if user is None or not user.is_active:
        return None
    row = Notification(
        user_id=user.id, vulnerability_id=finding.vulnerability_id, finding_id=finding.id, message=message
    )
    db.session.add(row)
    db.session.flush()
    publish_user_event(
        user_id=user.id,
        event_type=event_type,
        payload={
            "notification": {
                "id": row.id,
                "user_id": user.id,
                "vulnerability_id": finding.vulnerability_id,
                "finding_id": finding.id,
                "message": row.message,
                "is_read": False,
                "created_at": row.created_at.isoformat() if row.created_at else None,
            }
        },
    )
    return row


def trigger_finding_event(
    finding: Finding,
    event_type: str,
    *,
    actor_id: int | None,
    old_values: dict | None = None,
    new_values: dict | None = None,
) -> list[NotificationDeliveryLog]:
    """Deliver an event about one finding to matching rules, tell a newly
    assigned user, and push a live update to the people involved. The caller
    commits."""
    if event_type == "assignment_change" and finding.assigned_to and finding.assigned_to != actor_id:
        notify_user(
            finding.assigned_to,
            finding,
            f"You were assigned finding #{finding.id}: {_label(finding)} ({finding.effective_severity}).",
            "finding_assigned",
        )

    live = {
        "event_type": event_type,
        "finding_id": finding.id,
        "vulnerability_id": finding.vulnerability_id,
        "status": finding.status,
        "severity": finding.effective_severity,
    }
    for user_id in {finding.created_by, finding.assigned_to, actor_id} - {None}:
        publish_user_event(user_id=user_id, event_type="finding_event", payload=live)

    logs: list[NotificationDeliveryLog] = []
    context = {"old_values": old_values or {}, "new_values": new_values or {}}
    for rule in NotificationRule.query.filter_by(is_enabled=True).order_by(NotificationRule.id).all():
        if not _event_allowed(rule, event_type) or not rule_applies(rule, finding):
            continue
        success, response, error = deliver(rule, finding, event_type, context)
        log = NotificationDeliveryLog(
            rule_id=rule.id,
            vulnerability_id=finding.vulnerability_id,
            finding_id=finding.id,
            event_type=event_type,
            delivery_adapter=rule.delivery_adapter,
            success=success,
            response_payload=response,
            error_message=error,
        )
        db.session.add(log)
        logs.append(log)
    return logs


def deliver_once(
    rule: NotificationRule, finding: Finding, event_type: str, context: dict | None = None, *, dry_run: bool = False
) -> NotificationDeliveryLog:
    """Deliver one event for one finding through one rule, ignoring the
    rule's filters (test sends, operator retries), and log it. The caller
    commits."""
    success, response, error = deliver(rule, finding, event_type, context, dry_run=dry_run)
    log = NotificationDeliveryLog(
        rule_id=rule.id,
        vulnerability_id=finding.vulnerability_id,
        finding_id=finding.id,
        event_type=event_type,
        delivery_adapter=rule.delivery_adapter,
        success=success,
        response_payload=response,
        error_message=error,
    )
    db.session.add(log)
    db.session.flush()
    return log


def _escalation_step(rule: NotificationRule, finding: Finding, now: datetime) -> int:
    due = _aware(finding.sla_due_at)
    if due is None or due > now:
        return 0
    every = max(int(rule.escalation_after_days or 0), 0)
    if every <= 0:
        return 1
    overdue_days = (now - due).days
    return 0 if overdue_days < every else (overdue_days // every) + 1


def run_finding_notification_scan(
    now: datetime | None = None, *, dry_run: bool = False
) -> list[NotificationDeliveryLog]:
    """Remind rules about open findings that are overdue (and not risk-accepted)
    or High/Critical, at most once per rule per finding every
    ``frequency_days``, escalating to the rule's escalation targets as the
    breach ages. The caller commits."""
    now = now or datetime.now(timezone.utc)
    rules = NotificationRule.query.filter_by(is_enabled=True).order_by(NotificationRule.id).all()
    if not rules:
        return []
    severity = func.coalesce(Finding.severity_override, Vulnerability.severity)
    accepted = and_(Finding.risk_accepted.is_(True), Finding.risk_accepted_until > now)
    candidates = (
        Finding.query.join(Vulnerability, Vulnerability.id == Finding.vulnerability_id)
        .filter(Finding.status.in_(OPEN_FINDING_STATUSES))
        .filter(
            or_(
                and_(Finding.sla_due_at.isnot(None), Finding.sla_due_at <= now, ~accepted),
                severity.in_(("High", "Critical")),
            )
        )
        .order_by(Finding.id)
        .all()
    )
    checkpoints = {
        (c.rule_id, c.finding_id): c
        for c in FindingNotificationCheckpoint.query.filter(
            FindingNotificationCheckpoint.finding_id.in_([f.id for f in candidates] or [-1])
        ).all()
    }

    logs: list[NotificationDeliveryLog] = []
    for rule in rules:
        window = timedelta(days=max(int(rule.frequency_days or 1), 1))
        for finding in candidates:
            if not rule_applies(rule, finding):
                continue
            checkpoint = checkpoints.get((rule.id, finding.id))
            last = _aware(checkpoint.last_notified_at) if checkpoint else None
            if last and now - last < window:
                continue
            due = _aware(finding.sla_due_at)
            overdue = due is not None and due <= now and not risk_acceptance_active(finding, now)
            step = _escalation_step(rule, finding, now) if overdue else 0
            channels, recipients = _resolve_targets(rule, step)
            context: dict[str, Any] = {
                "overdue": overdue,
                "escalation_step": step,
                "channels": channels,
                "recipients": recipients,
            }
            success, response, error = deliver(rule, finding, "scheduled_scan", context, dry_run=dry_run)
            log = NotificationDeliveryLog(
                rule_id=rule.id,
                vulnerability_id=finding.vulnerability_id,
                finding_id=finding.id,
                event_type="scheduled_scan",
                delivery_adapter=rule.delivery_adapter,
                success=success,
                response_payload=response,
                error_message=error,
            )
            db.session.add(log)
            logs.append(log)
            if not success:
                continue  # leave the checkpoint so the next scan retries
            if step > 0:
                for user_id in {finding.assigned_to, finding.created_by} - {None}:
                    publish_user_event(
                        user_id=user_id,
                        event_type="scheduled_scan_escalation_logged",
                        payload={
                            "finding_id": finding.id,
                            "vulnerability_id": finding.vulnerability_id,
                            "severity": finding.effective_severity,
                            "escalation_step": step,
                            "rule_id": rule.id,
                        },
                    )
            if checkpoint is None:
                checkpoint = FindingNotificationCheckpoint(rule_id=rule.id, finding_id=finding.id)
                db.session.add(checkpoint)
                checkpoints[(rule.id, finding.id)] = checkpoint
            checkpoint.last_notified_at = now
            checkpoint.last_escalation_step = step
            checkpoint.last_event_type = "scheduled_scan"
    return logs
