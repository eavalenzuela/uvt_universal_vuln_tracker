from __future__ import annotations

from typing import Any

from backend.services.slack_alerts import SlackWebhookClient, SlackWebhookError

from .aws_security import AwsSecurityFindingsPlugin
from .base import BasePlugin
from .controls_import_plugins import (
    CisControlsImportPlugin,
    PciDssControlsImportPlugin,
    StigControlsImportPlugin,
)
from .vuln_feed_plugins import (
    ExploitDbVulnerabilityFeedPlugin,
    KevVulnerabilityFeedPlugin,
    NvdVulnerabilityFeedPlugin,
)


class SlackAlertsPlugin(BasePlugin):
    plugin_id = "slack"
    display_name = "Slack Alerts"
    version = "1.4.2"
    capabilities = ("notifications", "alerts")
    config_schema = {
        "fields": [
            {
                "name": "webhook_url",
                "label": "Webhook URL",
                "type": "string",
                "required": True,
                "secret": True,
            },
            {
                "name": "default_channel",
                "label": "Default channel",
                "type": "string",
                "default": "#security-triage",
            },
            {
                "name": "minimum_severity",
                "label": "Minimum severity",
                "type": "string",
                "default": "High",
            },
            {
                "name": "mention_group",
                "label": "Mention group",
                "type": "string",
            },
            {
                "name": "notify_on_status_change",
                "label": "Notify on status change",
                "type": "boolean",
                "default": True,
            },
        ],
    }

    def run(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
        webhook_url = self.config.get("webhook_url")
        if not webhook_url:
            raise SlackWebhookError("Missing Slack webhook URL.")

        channel = self.config.get("default_channel")
        mention_group = self.config.get("mention_group")
        minimum_severity = self.config.get("minimum_severity", "High")
        notify_on_status_change = self.config.get("notify_on_status_change", True)

        prefix = f"{mention_group} " if mention_group else ""
        text = (
            f"{prefix}UVT alert check-in. Minimum severity: {minimum_severity}. "
            f"Notify on status change: {bool(notify_on_status_change)}."
        )

        client = SlackWebhookClient(webhook_url)
        try:
            client.send_message(text=text, channel=channel)
        except SlackWebhookError as exc:
            raise SlackWebhookError(f"Slack webhook failed: {exc}") from exc

        return {"status": "success", "stats": {"sent": 1, "failed": 0}}


# Shared by the issue-tracker plugins (Jira, and Linear from v4.13.0).
TRACKER_SYNC_FIELDS = [
    {"name": "min_severity", "label": "Minimum severity", "type": "string", "default": "High",
     "help": "Low, Medium, High or Critical. Open findings at or above it get an issue."},
    {"name": "team_id", "label": "Only this team's findings (ID)", "type": "integer",
     "help": "Optional. Empty: findings of every team."},
    {"name": "max_issues_per_run", "label": "Most new issues per run", "type": "integer", "default": 50,
     "help": "Issues already made are always closed and reopened as their findings change."},
]


def _run_tracker_sync(tracker_name: str, config: dict[str, Any]) -> dict[str, Any]:
    from backend.services.ticketing import TicketError, reconcile_tickets, tracker_for

    tracker = tracker_for(tracker_name, config)
    try:
        team_id = int(config["team_id"]) if config.get("team_id") not in (None, "") else None
        limit = max(int(config.get("max_issues_per_run") or 50), 0)
    except (TypeError, ValueError) as exc:
        raise TicketError(f"Invalid team_id or max_issues_per_run: {exc}") from exc
    stats = reconcile_tickets(tracker, min_severity=str(config.get("min_severity") or "High"),
                              team_id=team_id, limit=limit)
    done = stats["created"] + stats["closed"] + stats["reopened"] + stats["renamed"]
    if stats["failed"] and not done:
        # Nothing got through (credentials, project, network): fail the run.
        raise TicketError("; ".join(stats["errors"]) or "every issue update failed")
    return {"status": "success", "stats": stats}


class JiraSyncPlugin(BasePlugin):
    """Keeps a Jira issue per finding (v4.12.0): opens one for each open
    finding at or above a severity, closes it when the finding is resolved
    or closed, reopens it if the finding comes back. Jira notification rules
    use the same connection settings and the same issues."""

    plugin_id = "jira"
    display_name = "Jira Sync"
    version = "3.0.0"
    capabilities = ("ticketing", "assignments")
    config_schema = {
        "fields": [
            {"name": "base_url", "label": "Base URL", "type": "string", "required": True,
             "help": "e.g. https://yourcompany.atlassian.net"},
            {"name": "project_key", "label": "Project key", "type": "string", "required": True},
            {"name": "issue_type", "label": "Issue type", "type": "string", "default": "Task"},
            {"name": "api_token", "label": "API token", "type": "string", "required": True, "secret": True},
            {"name": "user_email", "label": "User email", "type": "string",
             "help": "Jira Cloud: the account the API token belongs to. Empty: the token is a Data Center "
                     "personal access token."},
            {"name": "api_version", "label": "API version", "type": "string",
             "help": "Empty: 3 with a user email (Cloud), 2 without (Data Center)."},
            {"name": "labels", "label": "Labels", "type": "string", "default": "uvt",
             "help": "Space- or comma-separated labels on every issue."},
            {"name": "close_transition", "label": "Close transition", "type": "string",
             "help": "Workflow transition used when a finding is resolved. Empty: the first one into a Done status."},
            {"name": "reopen_transition", "label": "Reopen transition", "type": "string",
             "help": "Used when a finding reopens. Empty: the first one into a To Do (or In Progress) status."},
            *TRACKER_SYNC_FIELDS,
        ],
    }

    def run(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
        return _run_tracker_sync("jira", self.config)


BUILTIN_PLUGINS: tuple[type[BasePlugin], ...] = (
    SlackAlertsPlugin,
    JiraSyncPlugin,
    NvdVulnerabilityFeedPlugin,
    ExploitDbVulnerabilityFeedPlugin,
    KevVulnerabilityFeedPlugin,
    CisControlsImportPlugin,
    PciDssControlsImportPlugin,
    StigControlsImportPlugin,
    AwsSecurityFindingsPlugin,
)
