"""v4.13.0: Linear issues for findings, through the same ticket store as Jira."""

from __future__ import annotations

import io
import json
from urllib.error import HTTPError

import pytest

from backend.database import db
from backend.models import Finding, FindingTicket, NotificationRule, System, Vulnerability
from backend.services import linear_client
from backend.services.linear_client import LinearApiError, LinearClient
from backend.services.team_scope import ensure_default_team
from backend.services.ticketing import LinearTracker, TicketError, sync_finding_ticket

TEAM_ID = "9cfb482a-81e3-4154-b5b9-2c805e70a02d"
LINEAR = {"api_key": "lin_api_test", "team": "ENG"}


class FakeLinear:
    """Answers the GraphQL operations the client sends."""

    def __init__(self):
        self.ops = []
        self.issues = {}
        self.fail = None

    def __call__(self, payload):
        query, variables = payload["query"], payload.get("variables") or {}
        op = query.split("{", 2)[1].split("(")[0].strip()
        self.ops.append((op, variables))
        if self.fail:
            return {"errors": [{"message": self.fail}]}
        if op == "teams":
            nodes = [{"id": TEAM_ID, "key": "ENG"}] if variables["key"] == "ENG" else []
            return {"data": {"teams": {"nodes": nodes}}}
        if op == "team":
            return {
                "data": {
                    "team": {
                        "states": {
                            "nodes": [
                                {"id": "s-dup", "name": "Duplicate", "type": "duplicate", "position": 0},
                                {"id": "s-done", "name": "Done", "type": "completed", "position": 3},
                                {"id": "s-todo", "name": "Todo", "type": "unstarted", "position": 1},
                                {"id": "s-back", "name": "Backlog", "type": "backlog", "position": 0},
                                {"id": "s-shipped", "name": "Shipped", "type": "completed", "position": 4},
                            ]
                        }
                    }
                }
            }
        if op == "issueCreate":
            n = len(self.issues) + 1
            issue = {"id": f"uuid-{n}", "identifier": f"ENG-{n}", "url": f"https://linear.app/acme/issue/ENG-{n}"}
            self.issues[issue["id"]] = dict(variables["input"])
            return {"data": {"issueCreate": {"success": True, "issue": issue}}}
        if op == "issueUpdate":
            self.issues[variables["id"]].update(variables["input"])
            return {"data": {"issueUpdate": {"success": True}}}
        if op == "commentCreate":
            return {"data": {"commentCreate": {"success": True}}}
        raise AssertionError(f"unexpected operation {op}")


@pytest.fixture()
def linear(monkeypatch):
    fake = FakeLinear()
    monkeypatch.setattr(LinearClient, "_post", lambda self, payload: fake(payload))
    linear_client._team_ids.clear()
    return fake


@pytest.fixture()
def finding_id(app):
    with app.app_context():
        team = ensure_default_team()
        vuln = Vulnerability(title="Heap overflow", cve_id="CVE-2099-9101", severity="Critical")
        system = System(name="api-01", system_type="host", identifier="api-01", team_id=team.id)
        db.session.add_all([vuln, system])
        db.session.flush()
        f = Finding(vulnerability_id=vuln.id, system_id=system.id, team_id=team.id, status="Open")
        db.session.add(f)
        db.session.commit()
        return f.id


def test_auth_header_forms():
    assert LinearClient(api_key="lin_api_abc").auth == "lin_api_abc"
    assert LinearClient(api_key="lin_oauth_abc").auth == "Bearer lin_oauth_abc"
    assert LinearClient(api_key="Bearer xyz").auth == "Bearer xyz"
    with pytest.raises(LinearApiError):
        LinearClient(api_key="")


def test_lifecycle_priority_and_states(app, linear, finding_id):
    with app.app_context():
        tracker = LinearTracker(LINEAR)
        assert tracker.target == TEAM_ID  # the key resolved to the team's id
        f = db.session.get(Finding, finding_id)
        out = sync_finding_ticket(tracker, f, event_text="created")
        assert out == {
            "action": "created",
            "tracker": "linear",
            "issue_key": "ENG-1",
            "url": "https://linear.app/acme/issue/ENG-1",
            "state": "open",
        }
        made = linear.issues["uuid-1"]
        assert made["teamId"] == TEAM_ID and made["priority"] == 1  # Critical = Urgent
        assert made["title"] == "[Critical] CVE-2099-9101 on api-01" and f"finding #{finding_id}" in made["description"]

        assert sync_finding_ticket(tracker, f, event_text="still open")["action"] == "commented"
        f.severity_override = "Low"
        sync_finding_ticket(tracker, f)
        assert linear.issues["uuid-1"]["priority"] == 4 and linear.issues["uuid-1"]["title"].startswith("[Low]")

        f.status = "Resolved"
        assert sync_finding_ticket(tracker, f)["action"] == "closed"
        assert linear.issues["uuid-1"]["stateId"] == "s-done"  # first completed by position, never duplicate
        f.status = "Open"
        assert sync_finding_ticket(tracker, f)["action"] == "reopened"
        assert linear.issues["uuid-1"]["stateId"] == "s-todo"
        db.session.commit()
        assert FindingTicket.query.filter_by(finding_id=finding_id, tracker="linear").count() == 1


def test_named_states_and_unknown_ones(app, linear, finding_id):
    with app.app_context():
        tracker = LinearTracker({**LINEAR, "done_state": "shipped", "reopen_state": "Nope"})
        f = db.session.get(Finding, finding_id)
        sync_finding_ticket(tracker, f)
        f.status = "Closed"
        sync_finding_ticket(tracker, f)
        assert linear.issues["uuid-1"]["stateId"] == "s-shipped"
        f.status = "Open"
        with pytest.raises(TicketError, match="No Linear state named 'Nope'"):
            sync_finding_ticket(tracker, f)


def test_team_lookup_and_graphql_errors(app, linear):
    with app.app_context():
        with pytest.raises(TicketError, match="No Linear team with key 'OPS'"):
            LinearTracker({**LINEAR, "team": "OPS"})
        assert LinearTracker({**LINEAR, "team": TEAM_ID}).target == TEAM_ID  # an id needs no lookup
        linear.fail = "Authentication required"
        with pytest.raises(TicketError, match="Authentication required"):
            LinearTracker({**LINEAR, "team": "ENG", "api_key": "lin_api_other"})


def test_rate_limit_and_http_errors(app, monkeypatch):
    def raise_429(request, **kwargs):
        raise HTTPError(
            request.full_url,
            429,
            "Too Many Requests",
            {"Retry-After": "30"},
            io.BytesIO(json.dumps({"errors": [{"message": "ratelimited"}]}).encode()),
        )

    monkeypatch.setattr(linear_client, "safe_urlopen", raise_429)
    with app.app_context():
        with pytest.raises(LinearApiError, match="rate limit reached; retry after 30s"):
            LinearClient(api_key="lin_api_x").query("query { viewer { id } }")

    def raise_400(request, **kwargs):
        raise HTTPError(
            request.full_url, 400, "Bad", {}, io.BytesIO(json.dumps({"errors": [{"message": "bad input"}]}).encode())
        )

    monkeypatch.setattr(linear_client, "safe_urlopen", raise_400)
    with app.app_context():
        with pytest.raises(LinearApiError, match="HTTP 400: bad input"):
            LinearClient(api_key="lin_api_x").query("query { viewer { id } }")


def test_linear_rules_and_plugin(app, client, auth_header, admin_user, linear, finding_id):
    from backend.plugins.builtins import LinearSyncPlugin
    from backend.services.finding_notifications import trigger_finding_event

    resp = client.post(
        "/api/notification-rules",
        json={
            "name": "to linear",
            "delivery_adapter": "linear",
            "delivery_config": LINEAR,
            "severity_threshold": "Low",
            "notify_on_status_change": True,
        },
        headers=auth_header(admin_user),
    )
    assert resp.status_code in (200, 201), resp.get_json()
    with app.app_context():
        f = db.session.get(Finding, finding_id)
        logs = trigger_finding_event(f, "status_change", actor_id=None)
        assert logs[0].success and logs[0].response_payload["issue_key"] == "ENG-1"
        db.session.commit()
        # The plugin sees the issue the rule made and does not make another.
        stats = LinearSyncPlugin({**LINEAR, "min_severity": "Low"}).run()["stats"]
        assert stats["created"] == 0
        db.session.get(Finding, finding_id).status = "Resolved"
        db.session.commit()
        assert LinearSyncPlugin(LINEAR).run()["stats"]["closed"] == 1
        assert NotificationRule.query.count() == 1


def test_plugin_is_listed(app, client, auth_header, admin_user):
    plugins = client.get("/api/plugins", headers=auth_header(admin_user)).get_json()
    items = plugins.get("items", plugins) if isinstance(plugins, dict) else plugins
    linear_entry = next(p for p in items if (p.get("plugin_id") or p.get("id")) == "linear")
    fields = {f["name"] for f in linear_entry["config_schema"]["fields"]}
    assert {"api_key", "team", "done_state", "min_severity", "max_issues_per_run"} <= fields


def test_unconfigured_tracker_plugins_skip_quietly(app):
    from backend.plugins.builtins import JiraSyncPlugin, LinearSyncPlugin

    with app.app_context():
        assert LinearSyncPlugin({}).run()["stats"] == {"skipped": "not configured"}
        assert JiraSyncPlugin({"issue_type": "Task"}).run()["stats"] == {"skipped": "not configured"}
        with pytest.raises(TicketError):  # half set up is a real error
            LinearSyncPlugin({"team": "ENG"}).run()
