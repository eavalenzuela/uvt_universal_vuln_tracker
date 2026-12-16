"""One issue per finding in an external tracker (v4.12.0).

Before, every event a Jira rule matched opened a new issue. Now the issue made
for a finding is remembered (``finding_tickets``) and kept in step:

* first event while the finding is open: the issue is created;
* later events: a comment on that issue (the title follows severity changes);
* the finding is Resolved or Closed: a comment, then the issue is moved to a
  done status;
* the finding reopens: the issue is moved back to an open status.

A finding that is already resolved never gets a new issue. Notification rules
(event-driven, comment on every event they match) and the tracker plugins
(scheduled reconciliation: create for open findings at or above a severity,
close and reopen as findings change, no comments otherwise) both go through
``sync_finding_ticket``.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from flask import current_app, has_app_context

from ..database import db
from ..models import Finding, FindingTicket, Vulnerability
from ..models.findings import OPEN_FINDING_STATUSES
from .jira_sync import JiraApiError, JiraClient
from .linear_client import PRIORITY_BY_SEVERITY, LinearApiError, LinearClient
from .url_guard import UnsafeOutboundUrlError, validate_outbound_url

SEVERITY_ORDER = {"None": 0, "Low": 1, "Medium": 2, "High": 3, "Critical": 4}


class TicketError(RuntimeError):
    pass


@dataclass(frozen=True)
class IssueRef:
    issue_id: str
    issue_key: str | None = None
    url: str | None = None


def finding_url(finding: Finding) -> str | None:
    base = current_app.config.get("FRONTEND_URL") if has_app_context() else None
    return f"{base.rstrip('/')}/#/findings/{finding.id}" if base else None


def ticket_title(finding: Finding) -> str:
    vuln = finding.vulnerability
    what = (vuln.cve_id or vuln.title) if vuln else f"finding #{finding.id}"
    where = finding.system.name if finding.system else f"system #{finding.system_id}"
    return f"[{finding.effective_severity}] {what} on {where}"[:255]


def ticket_body(finding: Finding) -> str:
    vuln = finding.vulnerability
    lines = []
    if vuln is not None:
        lines.append(f"{vuln.cve_id + ': ' if vuln.cve_id else ''}{vuln.title}")
    if finding.system is not None:
        lines.append(f"System: {finding.system.name}")
    lines.append(f"Severity: {finding.effective_severity}")
    if finding.package_name:
        installed = f" {finding.installed_version}" if finding.installed_version else ""
        fixed = f" (fixed in {finding.fixed_version})" if finding.fixed_version else ""
        lines.append(f"Package: {finding.package_name}{installed}{fixed}")
    if finding.location:
        lines.append(f"Location: {finding.location}")
    if finding.sla_due_at:
        lines.append(f"SLA due: {finding.sla_due_at.date().isoformat()}")
    if vuln is not None and vuln.description:
        lines.extend(["", vuln.description[:2000]])
    url = finding_url(finding)
    lines.extend(["", f"Tracked in UVT as finding #{finding.id}."])
    if url:
        lines.append(url)
    return "\n".join(lines)


class Tracker:
    """What ``sync_finding_ticket`` needs from a tracker."""

    name = ""
    target = ""

    def create(self, finding: Finding, title: str, body: str) -> IssueRef:
        raise NotImplementedError

    def comment(self, ref: IssueRef, text: str) -> None:
        raise NotImplementedError

    def set_title(self, ref: IssueRef, title: str) -> None:
        raise NotImplementedError

    def close(self, ref: IssueRef) -> None:
        raise NotImplementedError

    def reopen(self, ref: IssueRef) -> None:
        raise NotImplementedError


class JiraTracker(Tracker):
    name = "jira"

    def __init__(self, config: dict[str, Any]):
        base_url = (config.get("base_url") or "").strip()
        api_token = config.get("api_token")
        project_key = (config.get("project_key") or "").strip()
        if not base_url or not api_token or not project_key:
            raise TicketError("Missing Jira configuration (base_url, api_token, project_key)")
        try:
            validate_outbound_url(base_url, purpose="Jira base")
        except UnsafeOutboundUrlError as exc:
            raise TicketError(str(exc)) from exc
        try:
            self.client = JiraClient(
                base_url=base_url,
                api_token=api_token,
                user_email=config.get("user_email"),
                api_version=config.get("api_version"),
            )
        except JiraApiError as exc:
            raise TicketError(str(exc)) from exc
        self.base_url = base_url.rstrip("/")
        self.project_key = project_key
        self.issue_type = config.get("issue_type") or "Task"
        self.labels = [label for label in str(config.get("labels") or "uvt").replace(",", " ").split() if label]
        self.close_transition = (config.get("close_transition") or "").strip() or None
        self.reopen_transition = (config.get("reopen_transition") or "").strip() or None
        self.target = f"{self.base_url}|{project_key}"[:255]

    def create(self, finding, title, body):
        fields = {
            "project": {"key": self.project_key},
            "summary": title,
            "description": self.client.text(body),
            "issuetype": {"name": self.issue_type},
        }
        if self.labels:
            fields["labels"] = self.labels
        key = self.client.create_issue(fields=fields)
        return IssueRef(issue_id=key, issue_key=key, url=f"{self.base_url}/browse/{key}")

    def comment(self, ref, text):
        self.client.add_comment(issue_key=ref.issue_id, body=text)

    def set_title(self, ref, title):
        self.client.update_issue(issue_key=ref.issue_id, fields={"summary": title})

    def close(self, ref):
        self.client.move_to(issue_key=ref.issue_id, name=self.close_transition, categories=("done",))

    def reopen(self, ref):
        self.client.move_to(issue_key=ref.issue_id, name=self.reopen_transition, categories=("new", "indeterminate"))


class LinearTracker(Tracker):
    """Linear (v4.13.0). Issues carry the finding's severity as their
    priority; closing moves to ``done_state`` or the team's first
    "completed" state, reopening to ``reopen_state`` or its first
    "unstarted" (else "backlog") state. Never "canceled" or "duplicate"."""

    name = "linear"

    def __init__(self, config: dict[str, Any]):
        try:
            self.client = LinearClient(api_key=config.get("api_key") or "")
            self.team_id = self.client.team_id(str(config.get("team") or ""))
        except LinearApiError as exc:
            raise TicketError(str(exc)) from exc
        self.done_state = (config.get("done_state") or "").strip() or None
        self.reopen_state = (config.get("reopen_state") or "").strip() or None
        self.target = self.team_id[:255]
        self._states: list[dict[str, Any]] | None = None

    def _state(self, name: str | None, types: tuple[str, ...]) -> str:
        if self._states is None:
            self._states = self.client.states(self.team_id)
        if name:
            match = next((s for s in self._states if str(s.get("name", "")).lower() == name.lower()), None)
            if match is None:
                names = ", ".join(str(s.get("name")) for s in self._states) or "none"
                raise TicketError(f"No Linear state named {name!r} (states: {names}).")
            return match["id"]
        for state_type in types:
            match = next((s for s in self._states if s.get("type") == state_type), None)
            if match:
                return match["id"]
        raise TicketError(f"The Linear team has no {'/'.join(types)} state; set done_state / reopen_state.")

    def create(self, finding, title, body):
        issue = self.client.create_issue(
            team_id=self.team_id,
            title=title,
            description=body,
            priority=PRIORITY_BY_SEVERITY.get(finding.effective_severity),
        )
        return IssueRef(issue_id=issue["id"], issue_key=issue.get("identifier"), url=issue.get("url"))

    def comment(self, ref, text):
        self.client.comment(ref.issue_id, text)

    def set_title(self, ref, title):
        # The title carries the severity, so the priority follows it.
        severity = title[1 : title.index("]")] if title.startswith("[") and "]" in title else None
        fields: dict[str, Any] = {"title": title}
        if severity in PRIORITY_BY_SEVERITY:
            fields["priority"] = PRIORITY_BY_SEVERITY[severity]
        self.client.update_issue(ref.issue_id, **fields)

    def close(self, ref):
        self.client.update_issue(ref.issue_id, stateId=self._state(self.done_state, ("completed",)))

    def reopen(self, ref):
        self.client.update_issue(ref.issue_id, stateId=self._state(self.reopen_state, ("unstarted", "backlog")))


TRACKERS: dict[str, type[Tracker]] = {"jira": JiraTracker, "linear": LinearTracker}
TRACKER_ERRORS: tuple[type[Exception], ...] = (TicketError, JiraApiError, LinearApiError)


def tracker_for(adapter: str, config: dict[str, Any]) -> Tracker:
    cls = TRACKERS.get(adapter)
    if cls is None:
        raise TicketError(f"No issue tracker called {adapter!r}")
    return cls(config)


def _ref(ticket: FindingTicket) -> IssueRef:
    return IssueRef(issue_id=ticket.issue_id, issue_key=ticket.issue_key, url=ticket.url)


def sync_finding_ticket(
    tracker: Tracker, finding: Finding, *, event_text: str | None = None, create: bool = True
) -> dict[str, Any]:
    """Create, comment on, close or reopen the finding's issue. Returns what
    happened. Does not commit; a tracker error is raised after it is noted
    on the ticket row (when there is one)."""
    ticket = FindingTicket.query.filter_by(finding_id=finding.id, tracker=tracker.name, target=tracker.target).first()
    is_open = finding.status in OPEN_FINDING_STATUSES
    if ticket is None:
        if not is_open or not create:
            return {
                "action": "skipped",
                "reason": "no issue, and the finding is not open" if not is_open else "no issue",
            }
        title = ticket_title(finding)
        ref = tracker.create(finding, title, ticket_body(finding))
        ticket = FindingTicket(
            finding_id=finding.id,
            tracker=tracker.name,
            target=tracker.target,
            issue_id=ref.issue_id[:100],
            issue_key=(ref.issue_key or ref.issue_id)[:100],
            url=(ref.url or None) and ref.url[:1000],
            title=title[:500],
            state="open",
        )
        db.session.add(ticket)
        db.session.flush()
        return _outcome(ticket, "created")

    ref = _ref(ticket)
    try:
        title = ticket_title(finding)
        if title != ticket.title:
            tracker.set_title(ref, title)
            ticket.title = title[:500]
        if is_open and ticket.state == "closed":
            tracker.reopen(ref)
            tracker.comment(ref, event_text or f"Reopened in UVT: finding #{finding.id} is {finding.status} again.")
            ticket.state = "open"
            action = "reopened"
        elif not is_open and ticket.state == "open":
            tracker.comment(ref, event_text or f"{finding.status} in UVT.")
            tracker.close(ref)
            ticket.state = "closed"
            action = "closed"
        elif event_text:
            tracker.comment(ref, event_text)
            action = "commented"
        else:
            action = "unchanged"
    except TRACKER_ERRORS as exc:
        ticket.last_error = str(exc)[:2000]
        raise
    ticket.last_error = None
    return _outcome(ticket, action)


def _outcome(ticket: FindingTicket, action: str) -> dict[str, Any]:
    return {
        "action": action,
        "tracker": ticket.tracker,
        "issue_key": ticket.issue_key,
        "url": ticket.url,
        "state": ticket.state,
    }


def reconcile_tickets(
    tracker: Tracker, *, min_severity: str = "High", team_id: int | None = None, limit: int = 50
) -> dict[str, Any]:
    """The tracker plugins' scheduled pass. Open findings at or above
    ``min_severity`` (in ``team_id``, if given) get an issue, at most
    ``limit`` new ones a run; issues whose finding was resolved, closed or
    reopened are moved to match. Commits after each issue so a failure later
    in the run cannot orphan one already made."""
    stats = {"created": 0, "closed": 0, "reopened": 0, "renamed": 0, "failed": 0, "errors": []}
    threshold = SEVERITY_ORDER.get(min_severity, SEVERITY_ORDER["High"])

    def run(finding: Finding, *, create: bool) -> None:
        before = FindingTicket.query.filter_by(
            finding_id=finding.id, tracker=tracker.name, target=tracker.target
        ).first()
        before_title = before.title if before else None
        try:
            result = sync_finding_ticket(tracker, finding, create=create)
        except TRACKER_ERRORS as exc:
            db.session.commit()  # keeps last_error on the ticket row
            stats["failed"] += 1
            if len(stats["errors"]) < 5:
                stats["errors"].append(f"finding #{finding.id}: {exc}"[:300])
            return
        if result["action"] in ("created", "closed", "reopened"):
            stats[result["action"]] += 1
        elif before is not None and before.title != before_title:
            stats["renamed"] += 1
        db.session.commit()

    # Existing issues first: they need no quota.
    tracked = (
        Finding.query.join(FindingTicket, FindingTicket.finding_id == Finding.id)
        .filter(FindingTicket.tracker == tracker.name, FindingTicket.target == tracker.target)
        .order_by(Finding.id)
        .all()
    )
    for finding in tracked:
        run(finding, create=False)

    candidates = (
        Finding.query.join(Vulnerability, Vulnerability.id == Finding.vulnerability_id)
        .filter(Finding.status.in_(OPEN_FINDING_STATUSES))
        .filter(
            ~Finding.tickets.any((FindingTicket.tracker == tracker.name) & (FindingTicket.target == tracker.target))
        )
    )
    if team_id is not None:
        candidates = candidates.filter(Finding.team_id == team_id)
    made = 0
    for finding in candidates.order_by(Finding.sla_due_at.asc(), Finding.id.asc()).all():
        if made >= limit:
            break
        if SEVERITY_ORDER.get(finding.effective_severity, 0) < threshold:
            continue
        before = stats["created"]
        run(finding, create=True)
        made += 1 if stats["created"] > before else 0
    return stats
