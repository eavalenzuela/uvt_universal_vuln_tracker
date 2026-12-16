from __future__ import annotations

import base64
import json
from dataclasses import dataclass
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urljoin
from urllib.request import Request

from .url_guard import safe_urlopen


class JiraApiError(RuntimeError):
    pass


@dataclass(frozen=True)
class JiraResponse:
    status: int
    payload: dict[str, Any] | None


def adf_document(text: str) -> dict[str, Any]:
    """Plain text as an Atlassian Document (one paragraph per line; lines that
    are URLs become links). Jira Cloud's v3 API accepts nothing else for
    descriptions and comments, so the plain strings sent before v4.12.0 were
    rejected there."""
    content = []
    for line in (text or "").splitlines():
        line = line.rstrip()
        if not line:
            continue
        if line.startswith(("https://", "http://")) and " " not in line:
            node = {"type": "text", "text": line, "marks": [{"type": "link", "attrs": {"href": line}}]}
        else:
            node = {"type": "text", "text": line}
        content.append({"type": "paragraph", "content": [node]})
    return {"type": "doc", "version": 1, "content": content or [{"type": "paragraph", "content": []}]}


class JiraClient:
    """Jira REST client. API v3 (Jira Cloud: email + API token, rich-text
    documents) by default when ``user_email`` is set; v2 (Jira Data Center:
    personal access token, plain text) otherwise. ``api_version`` overrides."""

    def __init__(
        self,
        *,
        base_url: str,
        api_token: str,
        user_email: str | None = None,
        api_version: str | int | None = None,
        timeout: int = 15,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_token = api_token
        self.user_email = user_email
        version = str(api_version or "").strip() or ("3" if user_email else "2")
        if version not in ("2", "3"):
            raise JiraApiError(f"Unsupported Jira api_version {api_version!r} (use 2 or 3).")
        self.api_version = version
        self.timeout = timeout

    def text(self, value: str) -> Any:
        """A description or comment body in the form this API version takes."""
        return adf_document(value) if self.api_version == "3" else value

    def create_issue(self, *, fields: dict[str, Any]) -> str:
        response = self._request(
            "POST",
            f"/rest/api/{self.api_version}/issue",
            payload={"fields": fields},
        )
        if not response.payload or "key" not in response.payload:
            raise JiraApiError("Jira create issue response missing key.")
        return response.payload["key"]

    def update_issue(self, *, issue_key: str, fields: dict[str, Any]) -> None:
        self._request(
            "PUT",
            f"/rest/api/{self.api_version}/issue/{issue_key}",
            payload={"fields": fields},
        )

    def add_comment(self, *, issue_key: str, body: str) -> None:
        self._request(
            "POST", f"/rest/api/{self.api_version}/issue/{issue_key}/comment", payload={"body": self.text(body)}
        )

    def transitions(self, *, issue_key: str) -> list[dict[str, Any]]:
        response = self._request("GET", f"/rest/api/{self.api_version}/issue/{issue_key}/transitions")
        return list((response.payload or {}).get("transitions") or [])

    def transition(self, *, issue_key: str, transition_id: str) -> None:
        self._request(
            "POST",
            f"/rest/api/{self.api_version}/issue/{issue_key}/transitions",
            payload={"transition": {"id": str(transition_id)}},
        )

    def move_to(self, *, issue_key: str, name: str | None, categories: tuple[str, ...]) -> str:
        """Apply the transition called ``name`` (case-insensitive) if given,
        else the first one into a status of the first matching category
        (``done``, ``new``, ``indeterminate``). Returns the transition name."""
        available = self.transitions(issue_key=issue_key)
        chosen = None
        if name:
            chosen = next((t for t in available if str(t.get("name", "")).lower() == name.lower()), None)
            if chosen is None:
                names = ", ".join(str(t.get("name")) for t in available) or "none"
                raise JiraApiError(f"{issue_key}: no transition named {name!r} (available: {names}).")
        else:
            for category in categories:
                chosen = next(
                    (t for t in available if ((t.get("to") or {}).get("statusCategory") or {}).get("key") == category),
                    None,
                )
                if chosen:
                    break
            if chosen is None:
                raise JiraApiError(
                    f"{issue_key}: no transition into a {'/'.join(categories)} status; "
                    "set close_transition / reopen_transition."
                )
        self.transition(issue_key=issue_key, transition_id=chosen["id"])
        return str(chosen.get("name") or chosen["id"])

    def _request(self, method: str, path: str, payload: dict[str, Any] | None = None) -> JiraResponse:
        url = urljoin(f"{self.base_url}/", path.lstrip("/"))
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        request = Request(
            url,
            data=data,
            headers=self._headers(),
            method=method,
        )
        try:
            with safe_urlopen(request, timeout=self.timeout, purpose="Jira API") as response:
                status = response.getcode()
                body = response.read().decode("utf-8")
        except HTTPError as exc:
            body = exc.read().decode("utf-8") if exc.fp else ""
            raise JiraApiError(f"Jira API error HTTP {exc.code}: {body}") from exc
        except URLError as exc:
            raise JiraApiError(f"Jira API error: {exc}") from exc

        payload_data: dict[str, Any] | None = None
        if body:
            try:
                payload_data = json.loads(body)
            except json.JSONDecodeError as exc:
                raise JiraApiError(f"Invalid Jira JSON response: {body}") from exc

        if status >= 400:
            raise JiraApiError(f"Jira API error HTTP {status}: {body}")

        return JiraResponse(status=status, payload=payload_data)

    def _headers(self) -> dict[str, str]:
        headers = {
            "Accept": "application/json",
            "Content-Type": "application/json",
        }
        if self.user_email:
            token = f"{self.user_email}:{self.api_token}".encode("utf-8")
            headers["Authorization"] = f"Basic {base64.b64encode(token).decode('utf-8')}"
        else:
            headers["Authorization"] = f"Bearer {self.api_token}"
        return headers
