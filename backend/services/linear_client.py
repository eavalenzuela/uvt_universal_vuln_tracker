"""Minimal Linear GraphQL client (v4.13.0).

POST https://api.linear.app/graphql. A personal API key goes in the
Authorization header as is; an OAuth access token is sent as
``Bearer <token>``. Errors come back in an ``errors`` array, also with HTTP
200 for partial failures, so the body is always checked; HTTP 429 means rate
limited (Retry-After gives the seconds to wait).
"""

from __future__ import annotations

import json
import re
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request

from .url_guard import safe_urlopen

LINEAR_API_URL = "https://api.linear.app/graphql"
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)

# Linear priorities: 0 none, 1 urgent, 2 high, 3 medium, 4 low.
PRIORITY_BY_SEVERITY = {"Critical": 1, "High": 2, "Medium": 3, "Low": 4, "None": 0}

_team_ids: dict[tuple[int, str], str] = {}


class LinearApiError(RuntimeError):
    pass


class LinearClient:
    def __init__(self, *, api_key: str, timeout: int = 15, api_url: str = LINEAR_API_URL) -> None:
        if not api_key:
            raise LinearApiError("Missing Linear api_key")
        key = api_key.strip()
        if key.lower().startswith("bearer "):
            self.auth = key
        elif key.startswith("lin_oauth_"):
            self.auth = f"Bearer {key}"
        else:
            self.auth = key  # personal API key (lin_api_...): no prefix
        self.timeout = timeout
        self.api_url = api_url

    # -- transport ----------------------------------------------------------
    def query(self, query: str, variables: dict[str, Any] | None = None) -> dict[str, Any]:
        body = self._post({"query": query, "variables": variables or {}})
        errors = body.get("errors") if isinstance(body, dict) else None
        if errors:
            messages = "; ".join(str((e or {}).get("message") or e) for e in errors)[:500]
            raise LinearApiError(f"Linear API error: {messages}")
        data = body.get("data") if isinstance(body, dict) else None
        if not isinstance(data, dict):
            raise LinearApiError("Linear API returned no data.")
        return data

    def _post(self, payload: dict[str, Any]) -> dict[str, Any]:
        request = Request(
            self.api_url,
            data=json.dumps(payload).encode("utf-8"),
            method="POST",
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
                "Authorization": self.auth,
            },
        )
        try:
            with safe_urlopen(request, timeout=self.timeout, purpose="Linear API") as response:
                text = response.read().decode("utf-8")
        except HTTPError as exc:
            text = exc.read().decode("utf-8") if exc.fp else ""
            if exc.code == 429:
                retry = exc.headers.get("Retry-After") if exc.headers else None
                raise LinearApiError(f"Linear rate limit reached{f'; retry after {retry}s' if retry else ''}.") from exc
            detail = text
            try:
                detail = "; ".join(e.get("message", "") for e in json.loads(text).get("errors", [])) or text
            except (ValueError, AttributeError):
                pass
            raise LinearApiError(f"Linear API error HTTP {exc.code}: {detail[:300]}") from exc
        except URLError as exc:
            raise LinearApiError(f"Linear API error: {exc}") from exc
        try:
            return json.loads(text) if text else {}
        except ValueError as exc:
            raise LinearApiError("Invalid Linear JSON response.") from exc

    # -- operations ---------------------------------------------------------
    def team_id(self, team: str) -> str:
        """A team's id, from its id or its key (the ENG in ENG-123)."""
        team = (team or "").strip()
        if not team:
            raise LinearApiError("Missing Linear team (its key, e.g. ENG, or its id)")
        if _UUID.match(team):
            return team
        cache_key = (hash(self.auth), team.upper())
        if cache_key in _team_ids:
            return _team_ids[cache_key]
        data = self.query(
            "query($key: String!) { teams(filter: { key: { eq: $key } }) { nodes { id key } } }", {"key": team.upper()}
        )
        nodes = ((data.get("teams") or {}).get("nodes")) or []
        if not nodes:
            raise LinearApiError(f"No Linear team with key {team!r} (or the API key cannot see it).")
        _team_ids[cache_key] = nodes[0]["id"]
        return nodes[0]["id"]

    def states(self, team_id: str) -> list[dict[str, Any]]:
        data = self.query(
            "query($id: String!) { team(id: $id) { states { nodes { id name type position } } } }", {"id": team_id}
        )
        nodes = (((data.get("team") or {}).get("states") or {}).get("nodes")) or []
        return sorted(nodes, key=lambda s: (s.get("position") is None, s.get("position") or 0))

    def create_issue(
        self,
        *,
        team_id: str,
        title: str,
        description: str,
        priority: int | None = None,
        label_ids: list[str] | None = None,
    ) -> dict[str, Any]:
        issue_input: dict[str, Any] = {"teamId": team_id, "title": title, "description": description}
        if priority is not None:
            issue_input["priority"] = priority
        if label_ids:
            issue_input["labelIds"] = label_ids
        data = self.query(
            "mutation($input: IssueCreateInput!) { issueCreate(input: $input) "
            "{ success issue { id identifier url } } }",
            {"input": issue_input},
        )
        payload = data.get("issueCreate") or {}
        issue = payload.get("issue")
        if not payload.get("success") or not issue or not issue.get("id"):
            raise LinearApiError("Linear did not create the issue.")
        return issue

    def update_issue(self, issue_id: str, **fields: Any) -> None:
        data = self.query(
            "mutation($id: String!, $input: IssueUpdateInput!) { issueUpdate(id: $id, input: $input) { success } }",
            {"id": issue_id, "input": fields},
        )
        if not (data.get("issueUpdate") or {}).get("success"):
            raise LinearApiError(f"Linear did not update issue {issue_id}.")

    def comment(self, issue_id: str, body: str) -> None:
        data = self.query(
            "mutation($input: CommentCreateInput!) { commentCreate(input: $input) { success } }",
            {"input": {"issueId": issue_id, "body": body}},
        )
        if not (data.get("commentCreate") or {}).get("success"):
            raise LinearApiError(f"Linear did not add the comment to {issue_id}.")
