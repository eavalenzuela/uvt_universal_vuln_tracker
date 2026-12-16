"""v4.12.0: one Jira issue per finding, kept in step with it."""

from __future__ import annotations

import pytest

from backend.database import db
from backend.models import Finding, FindingTicket, NotificationRule, System, Vulnerability
from backend.services import jira_sync
from backend.services.jira_sync import JiraApiError, JiraClient, JiraResponse, adf_document
from backend.services.team_scope import ensure_default_team
from backend.services.ticketing import JiraTracker, Tracker, IssueRef, reconcile_tickets, sync_finding_ticket

JIRA = {
    "base_url": "https://jira.example.invalid",
    "project_key": "SEC",
    "api_token": "t0ken",
    "user_email": "bot@example.invalid",
}


class FakeJira:
    """Stands in for JiraClient._request: records calls, answers like Jira."""

    def __init__(self):
        self.calls = []
        self.next_key = 1
        self.fail = None

    def __call__(self, client, method, path, payload=None):
        self.calls.append((method, path, payload))
        if self.fail:
            raise JiraApiError(self.fail)
        if method == "POST" and path.endswith("/issue"):
            key = f"SEC-{self.next_key}"
            self.next_key += 1
            return JiraResponse(201, {"key": key})
        if method == "GET" and path.endswith("/transitions"):
            return JiraResponse(
                200,
                {
                    "transitions": [
                        {"id": "11", "name": "Start", "to": {"statusCategory": {"key": "indeterminate"}}},
                        {"id": "31", "name": "Done", "to": {"statusCategory": {"key": "done"}}},
                        {"id": "41", "name": "Reopen", "to": {"statusCategory": {"key": "new"}}},
                    ]
                },
            )
        return JiraResponse(204, None)

    def paths(self, method=None):
        return [(m, p) for m, p, _ in self.calls if method is None or m == method]


@pytest.fixture()
def jira(monkeypatch):
    fake = FakeJira()
    monkeypatch.setattr(JiraClient, "_request", lambda self, m, p, payload=None: fake(self, m, p, payload))
    return fake


@pytest.fixture()
def finding_id(app):
    with app.app_context():
        team = ensure_default_team()
        vuln = Vulnerability(title="OpenSSL flaw", cve_id="CVE-2099-9001", severity="High", description="Bad.")
        system = System(name="web-01", system_type="host", identifier="web-01", team_id=team.id)
        db.session.add_all([vuln, system])
        db.session.flush()
        f = Finding(
            vulnerability_id=vuln.id,
            system_id=system.id,
            team_id=team.id,
            status="Open",
            package_name="openssl",
            installed_version="3.0.1",
            fixed_version="3.0.8",
        )
        db.session.add(f)
        db.session.commit()
        return f.id


def _set_status(app, finding_id, status):
    with app.app_context():
        db.session.get(Finding, finding_id).status = status
        db.session.commit()


def test_adf_and_api_version():
    doc = adf_document("Line one\n\nhttps://uvt.example/#/findings/1")
    assert doc["type"] == "doc" and len(doc["content"]) == 2
    assert doc["content"][1]["content"][0]["marks"][0]["attrs"]["href"] == "https://uvt.example/#/findings/1"
    assert JiraClient(base_url="https://x", api_token="t", user_email="a@b").api_version == "3"
    assert JiraClient(base_url="https://x", api_token="t").api_version == "2"
    assert JiraClient(base_url="https://x", api_token="t").text("plain") == "plain"
    with pytest.raises(JiraApiError):
        JiraClient(base_url="https://x", api_token="t", api_version="9")


def test_one_issue_per_finding_through_its_life(app, jira, finding_id):
    with app.app_context():
        tracker = JiraTracker(JIRA)
        f = db.session.get(Finding, finding_id)
        created = sync_finding_ticket(tracker, f, event_text="status change")
        assert created["action"] == "created" and created["issue_key"] == "SEC-1"
        assert created["url"] == "https://jira.example.invalid/browse/SEC-1"
        method, path, payload = jira.calls[0]
        assert (method, path) == ("POST", "/rest/api/3/issue")
        fields = payload["fields"]
        assert fields["summary"] == "[High] CVE-2099-9001 on web-01" and fields["labels"] == ["uvt"]
        assert fields["description"]["type"] == "doc"  # Cloud wants a document, not a string
        text = str(fields["description"])
        assert "openssl 3.0.1 (fixed in 3.0.8)" in text and f"finding #{finding_id}" in text
        db.session.commit()

        # Another event: a comment on the same issue, no new issue.
        assert sync_finding_ticket(tracker, f, event_text="reminder")["action"] == "commented"
        assert jira.paths("POST")[-1] == ("POST", "/rest/api/3/issue/SEC-1/comment")

        # Severity override renames it.
        f.severity_override = "Critical"
        sync_finding_ticket(tracker, f)
        assert jira.calls[-1][0] == "PUT" and jira.calls[-1][2] == {
            "fields": {"summary": "[Critical] CVE-2099-9001 on web-01"}
        }

        # Resolved: comment, then the Done transition.
        f.status = "Resolved"
        assert sync_finding_ticket(tracker, f)["action"] == "closed"
        assert jira.calls[-1] == ("POST", "/rest/api/3/issue/SEC-1/transitions", {"transition": {"id": "31"}})
        # Reopened: back to To Do.
        f.status = "Open"
        assert sync_finding_ticket(tracker, f)["action"] == "reopened"
        assert ("POST", "/rest/api/3/issue/SEC-1/transitions", {"transition": {"id": "41"}}) in jira.calls
        db.session.commit()
        assert FindingTicket.query.filter_by(finding_id=finding_id).count() == 1
        assert [c for c in jira.paths("POST") if c[1] == "/rest/api/3/issue"] == [("POST", "/rest/api/3/issue")]


def test_resolved_findings_never_get_a_new_issue_and_errors_are_kept(app, jira, finding_id):
    _set_status(app, finding_id, "Resolved")
    with app.app_context():
        tracker = JiraTracker(JIRA)
        f = db.session.get(Finding, finding_id)
        assert sync_finding_ticket(tracker, f, event_text="x")["action"] == "skipped"
        assert jira.calls == []
        f.status = "Open"
        sync_finding_ticket(tracker, f)
        db.session.commit()
        jira.fail = "HTTP 401"
        with pytest.raises(JiraApiError):
            sync_finding_ticket(tracker, f, event_text="y")
        db.session.commit()
        assert FindingTicket.query.one().last_error == "HTTP 401"


def test_named_transition_and_missing_one(app, jira, finding_id):
    with app.app_context():
        tracker = JiraTracker({**JIRA, "close_transition": "done", "reopen_transition": "Nope"})
        f = db.session.get(Finding, finding_id)
        sync_finding_ticket(tracker, f)
        f.status = "Closed"
        sync_finding_ticket(tracker, f)
        assert jira.calls[-1][2] == {"transition": {"id": "31"}}  # matched case-insensitively
        f.status = "Open"
        with pytest.raises(JiraApiError, match="no transition named 'Nope'"):
            sync_finding_ticket(tracker, f)


def test_jira_rules_update_one_issue_instead_of_opening_one_per_event(app, jira, finding_id, admin_user):
    from backend.services.finding_notifications import trigger_finding_event

    with app.app_context():
        db.session.add(
            NotificationRule(
                name="to jira",
                delivery_adapter="jira",
                delivery_config=JIRA,
                severity_threshold="Low",
                is_enabled=True,
                notify_on_status_change=True,
                created_by=admin_user.id,
            )
        )
        db.session.commit()
        f = db.session.get(Finding, finding_id)
        logs = trigger_finding_event(f, "status_change", actor_id=None)
        assert logs[0].success and logs[0].response_payload["action"] == "created"
        f.status = "In Progress"
        logs = trigger_finding_event(f, "status_change", actor_id=None)
        assert logs[0].response_payload["action"] == "commented"
        f.status = "Resolved"
        logs = trigger_finding_event(f, "status_change", actor_id=None)
        assert logs[0].response_payload == {
            "action": "closed",
            "tracker": "jira",
            "issue_key": "SEC-1",
            "url": "https://jira.example.invalid/browse/SEC-1",
            "state": "closed",
        }
        db.session.commit()
        assert [p for m, p in jira.paths("POST") if p.endswith("/issue")] == ["/rest/api/3/issue"]
        # A tracker error is a failed delivery, not a crash.
        jira.fail = "HTTP 500"
        f.status = "Open"
        logs = trigger_finding_event(f, "status_change", actor_id=None)
        assert not logs[0].success and "HTTP 500" in logs[0].error_message


class ListTracker(Tracker):
    name = "fake"
    target = "t"

    def __init__(self, fail=False):
        self.made, self.closed, self.reopened, self.fail = [], [], [], fail

    def create(self, finding, title, body):
        if self.fail:
            from backend.services.ticketing import TicketError

            raise TicketError("no access")
        self.made.append(finding.id)
        return IssueRef(issue_id=f"X-{finding.id}")

    def comment(self, ref, text):
        pass

    def set_title(self, ref, title):
        pass

    def close(self, ref):
        self.closed.append(ref.issue_id)

    def reopen(self, ref):
        self.reopened.append(ref.issue_id)


def test_reconcile_creates_by_severity_and_limit_then_follows_status(app, finding_id):
    with app.app_context():
        f = db.session.get(Finding, finding_id)
        others = []
        for i, sev in enumerate(("Critical", "Low", "High")):
            v = Vulnerability(title=f"v{i}", cve_id=f"CVE-2099-91{i:02d}", severity=sev)
            db.session.add(v)
            db.session.flush()
            others.append(Finding(vulnerability_id=v.id, system_id=f.system_id, team_id=f.team_id, status="Open"))
        db.session.add_all(others)
        db.session.commit()
        crit, low, high = (o.id for o in others)

        tracker = ListTracker()
        stats = reconcile_tickets(tracker, min_severity="High", limit=2)
        assert stats["created"] == 2 and len(tracker.made) == 2 and low not in tracker.made
        stats = reconcile_tickets(tracker, min_severity="High", limit=2)
        assert stats["created"] == 1 and sorted(tracker.made) == sorted([finding_id, crit, high])

        db.session.get(Finding, crit).status = "Resolved"
        db.session.commit()
        assert reconcile_tickets(tracker, min_severity="High")["closed"] == 1
        assert tracker.closed == [f"X-{crit}"]
        db.session.get(Finding, crit).status = "Open"
        db.session.commit()
        assert reconcile_tickets(tracker, min_severity="High")["reopened"] == 1
        # Another team's filter sees nothing.
        assert reconcile_tickets(ListTracker(), team_id=f.team_id + 999)["created"] == 0


def test_plugin_fails_the_run_only_when_nothing_got_through(app, finding_id, monkeypatch):
    from backend.plugins import builtins
    from backend.services import ticketing

    monkeypatch.setitem(ticketing.TRACKERS, "jira", lambda config: ListTracker(fail=True))
    with app.app_context():
        with pytest.raises(ticketing.TicketError, match="no access"):
            builtins.JiraSyncPlugin(JIRA).run()
    monkeypatch.setitem(ticketing.TRACKERS, "jira", lambda config: ListTracker())
    with app.app_context():
        result = builtins.JiraSyncPlugin({**JIRA, "min_severity": "Low"}).run()
        assert result["status"] == "success" and result["stats"]["created"] == 1


def test_finding_detail_lists_its_issues(app, client, auth_header, admin_user, jira, finding_id):
    with app.app_context():
        sync_finding_ticket(JiraTracker(JIRA), db.session.get(Finding, finding_id))
        db.session.commit()
    body = client.get(f"/api/findings/{finding_id}", headers=auth_header(admin_user)).get_json()
    assert body["tickets"] == [
        {
            "tracker": "jira",
            "issue_key": "SEC-1",
            "state": "open",
            "last_error": None,
            "url": "https://jira.example.invalid/browse/SEC-1",
        }
    ]


def test_missing_configuration_is_a_clear_error():
    from backend.services.ticketing import TicketError

    with pytest.raises(TicketError, match="base_url, api_token, project_key"):
        JiraTracker({"base_url": "https://jira.example.invalid"})
    with pytest.raises(TicketError):
        JiraTracker({**JIRA, "base_url": "http://127.0.0.1"})
    assert jira_sync.adf_document("")["content"]
