"""Notification plumbing shared by findings and the vulnerability catalog.

Rule-based delivery (Slack, Jira, webhook, email) is about work, so since v4
it runs on findings (``services/finding_notifications.py``), which reuses the
senders here. Catalog changes only reach people who chose to hear about them:
watchers of a vulnerability, and users @-mentioned in its notes.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import json
import re
from typing import Any
from urllib import request as urllib_request
from urllib import error as urllib_error

from ..database import db
from ..models import (
    NotificationDeliveryLog,
    NotificationRule,
    PluginConfig,
    Notification,
    User,
    UserPreferences,
    Vulnerability,
    VulnerabilityWatcher,
)
from .jira_sync import JiraApiError, JiraClient
from .slack_alerts import SlackWebhookClient, SlackWebhookError
from .email_delivery import EmailDeliveryError, send_email
from .url_guard import UnsafeOutboundUrlError, safe_urlopen, validate_outbound_url
from ..live_notifications import publish_user_event

SEVERITY_ORDER = {"None": 0, "Low": 1, "Medium": 2, "High": 3, "Critical": 4}

MENTION_PATTERN = re.compile(r"(?<!\w)@([A-Za-z0-9_.-]{1,100})")


def parse_mentions(text: str | None) -> set[str]:
    if not text:
        return set()
    return {match.group(1) for match in MENTION_PATTERN.finditer(text)}


def trigger_mention_notifications(
    *, vulnerability_id: int, actor_id: int | None, comment_id: int, comment_text: str, team_id: int | None,
) -> list[Notification]:
    """Notify the users @-mentioned in a note who can read it: members of the
    note's team, and Admins (v4.7.1). Anyone else is skipped, so a mention
    neither reaches them nor tells them the note exists."""
    from .team_scope import is_admin, team_ids_for_user

    mentioned_usernames = parse_mentions(comment_text)
    if not mentioned_usernames:
        return []

    users = User.query.filter(User.username.in_(mentioned_usernames), User.is_active.is_(True)).all()
    notifications: list[Notification] = []
    for user in users:
        if actor_id is not None and user.id == actor_id:
            continue
        if not is_admin(user) and (team_id is None or team_id not in team_ids_for_user(user)):
            continue
        row = Notification(
            user_id=user.id,
            vulnerability_id=vulnerability_id,
            message=(
                f"You were mentioned by user #{actor_id} in vulnerability #{vulnerability_id} "
                f"comment #{comment_id}."
            ),
        )
        db.session.add(row)
        db.session.flush()
        notifications.append(row)
        publish_user_event(
            user_id=user.id,
            event_type="mention_notification_created",
            payload={
                "notification": {
                    "id": row.id,
                    "user_id": user.id,
                    "vulnerability_id": vulnerability_id,
                    "message": row.message,
                    "is_read": False,
                    "comment_id": comment_id,
                    "created_at": row.created_at.isoformat() if row.created_at else None,
                }
            },
        )

    return notifications


@dataclass
class NotificationEvent:
    event_type: str
    vulnerability_id: int
    actor_id: int | None
    old_values: dict[str, Any] | None = None
    new_values: dict[str, Any] | None = None


def _severity_value(severity: str | None) -> int:
    if not severity:
        return 0
    return SEVERITY_ORDER.get(severity, 0)


def _plugin_config(plugin_id: str) -> dict[str, Any]:
    row = PluginConfig.query.filter_by(plugin_id=plugin_id).first()
    if not row or not row.config_json:
        return {}
    return dict(row.config_json)


def _merged_delivery_config(adapter: str, config: dict[str, Any] | None) -> dict[str, Any]:
    merged = _plugin_config(adapter)
    merged.update(config or {})
    return merged


def _slack_send(config: dict[str, Any], text: str) -> dict[str, Any]:
    webhook_url = config.get("webhook_url")
    if not webhook_url:
        raise SlackWebhookError("Missing webhook_url")
    try:
        validate_outbound_url(webhook_url, purpose="Slack webhook")
    except UnsafeOutboundUrlError as exc:
        raise SlackWebhookError(str(exc)) from exc
    client = SlackWebhookClient(webhook_url)
    response = client.send_message(
        text=text,
        channel=config.get("channel") or config.get("default_channel"),
        username=config.get("username"),
        icon_emoji=config.get("icon_emoji"),
    )
    return {"status": response.status, "body": response.body}


def _jira_send(config: dict[str, Any], vulnerability: Vulnerability, text: str) -> dict[str, Any]:
    base_url = config.get("base_url")
    api_token = config.get("api_token")
    project_key = config.get("project_key")
    if not base_url or not api_token or not project_key:
        raise JiraApiError("Missing Jira configuration (base_url, api_token, project_key)")
    try:
        validate_outbound_url(base_url, purpose="Jira base")
    except UnsafeOutboundUrlError as exc:
        raise JiraApiError(str(exc)) from exc

    client = JiraClient(base_url=base_url, api_token=api_token, user_email=config.get("user_email"))
    issue_key = client.create_issue(fields={
        "project": {"key": project_key},
        "summary": f"[{vulnerability.severity}] {vulnerability.title}",
        "description": text,
        "issuetype": {"name": config.get("issue_type", "Task")},
    })
    return {"issue_key": issue_key}


def _webhook_send(config: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
    webhook_url = config.get("webhook_url")
    if not webhook_url:
        raise ValueError("Missing webhook_url")
    body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    req = urllib_request.Request(webhook_url, data=body, method="POST")
    req.add_header("Content-Type", "application/json; charset=utf-8")
    try:
        # safe_urlopen re-validates after DNS resolution and refuses redirects,
        # so neither a rebound hostname nor a 302 can steer this at an
        # internal address.
        with safe_urlopen(req, timeout=10, purpose="notification webhook") as resp:
            return {"status": resp.status}
    except UnsafeOutboundUrlError:
        raise
    except urllib_error.URLError as exc:
        raise ValueError(f"webhook request failed: {exc}") from exc


def _email_send(config: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
    text = str(payload.get("text") or "")
    vuln_id = payload.get("vulnerability_id")
    event_type = payload.get("event_type")
    recipients = config.get("recipients")
    if isinstance(recipients, str):
        recipients = [item.strip() for item in recipients.split(",") if item.strip()]
    recipients = recipients or ([config.get("recipient")] if config.get("recipient") else [])
    if not recipients:
        raise EmailDeliveryError("invalid_recipient", "Email delivery requires recipient or recipients in config")

    results = []
    for recipient in recipients:
        subject = payload.get("subject") or f"UVT notification: vulnerability #{vuln_id} ({event_type})"
        body = payload.get("body") or f"{text}\n\nEvent: {event_type}\nVulnerability ID: {vuln_id}"
        results.append(
            send_email(
                recipient=str(recipient),
                subject=subject,
                body_text=body,
                config_overrides=config,
                plugin_id="email",
            )
        )
    return {"channel": "email", "deliveries": results, "count": len(results)}


def _resolve_targets(rule: NotificationRule, step: int) -> tuple[list[str], list[str]]:
    channels = list(rule.channels or [])
    recipients = list(rule.recipients or [])
    if step > 0:
        escalation_cfg = (rule.delivery_config or {}).get("escalation") or {}
        channels = list(escalation_cfg.get("channels") or channels)
        recipients = list(escalation_cfg.get("recipients") or recipients)
    return channels, recipients


_WATCHER_EVENT_TYPES = {"updated", "version_link_change"}


def notify_watchers_for_event(event: NotificationEvent, vulnerability: Vulnerability) -> list[Notification]:
    """Create in-app notifications for watchers of an updated vulnerability.

    Watchers opted out via the ``notify_on_watched_vuln_update`` preference are
    skipped (a missing preferences row means "use defaults" = opted in), as is
    the acting user.
    """
    if event.event_type not in _WATCHER_EVENT_TYPES:
        return []

    rows = (
        db.session.query(VulnerabilityWatcher, User, UserPreferences)
        .join(User, VulnerabilityWatcher.user_id == User.id)
        .outerjoin(UserPreferences, UserPreferences.user_id == User.id)
        .filter(
            VulnerabilityWatcher.vulnerability_id == vulnerability.id,
            User.is_active.is_(True),
        )
        .all()
    )

    from .team_scope import can_see_vulnerability

    notifications: list[Notification] = []
    for _watcher, user, prefs in rows:
        if event.actor_id is not None and user.id == event.actor_id:
            continue
        # A team advisory's watcher who has since left the team (v4.7.1).
        if not can_see_vulnerability(user, vulnerability):
            continue
        if prefs is not None and not prefs.notify_on_watched_vuln_update:
            continue

        detail = "app versions changed" if event.event_type == "version_link_change" else "was updated"
        row = Notification(
            user_id=user.id,
            vulnerability_id=vulnerability.id,
            message=f"Watched vulnerability #{vulnerability.id} ({vulnerability.title}) {detail}.",
        )
        db.session.add(row)
        db.session.flush()
        notifications.append(row)
        publish_user_event(
            user_id=user.id,
            event_type="watched_vulnerability_updated",
            payload={
                "notification": {
                    "id": row.id,
                    "user_id": user.id,
                    "vulnerability_id": vulnerability.id,
                    "message": row.message,
                    "is_read": False,
                    "event_type": event.event_type,
                    "created_at": row.created_at.isoformat() if row.created_at else None,
                }
            },
        )

    return notifications


def notify_vulnerability_event(event: NotificationEvent) -> list[Notification]:
    """A catalog change: tell the vulnerability's watchers. The caller commits."""
    vulnerability = db.session.get(Vulnerability, event.vulnerability_id)
    if not vulnerability:
        return []
    return notify_watchers_for_event(event, vulnerability)


def run_scheduled_notification_scan(now: datetime | None = None, *, dry_run: bool = False) -> list[NotificationDeliveryLog]:
    """The scheduled overdue/high-risk scan. Since v4 it covers findings (a
    vulnerability on a system); the CLI and beat task keep this name."""
    from .finding_notifications import run_finding_notification_scan
    return run_finding_notification_scan(now, dry_run=dry_run)
