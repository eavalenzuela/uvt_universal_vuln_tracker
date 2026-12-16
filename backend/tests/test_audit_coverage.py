"""Security-relevant changes leave an audit row (and never a secret)."""

import json

from backend.models import AuditLog


def _rows(app, action):
    with app.app_context():
        return AuditLog.query.filter_by(action=action).all()


def _values(row):
    for attr in ("new_values", "new_values_json", "changes"):
        v = getattr(row, attr, None)
        if v is not None:
            return v if isinstance(v, dict) else json.loads(v)
    return {}


def test_api_token_create_and_revoke_are_audited_without_plaintext(app, client, user_factory, auth_header):
    user = user_factory(role="Analyst")
    res = client.post(
        "/api/users/me/api-tokens", json={"name": "ci", "scopes": ["vulnerabilities:read"]}, headers=auth_header(user)
    )
    assert res.status_code == 201, res.get_json()
    plaintext = res.get_json()["token"]
    token_id = res.get_json()["api_token"]["id"]
    [created] = _rows(app, "api_token.create")
    assert created.record_id == token_id
    assert plaintext not in json.dumps(_values(created))
    assert _values(created)["name"] == "ci"

    assert client.post(f"/api/users/me/api-tokens/{token_id}/revoke", headers=auth_header(user)).status_code == 200
    assert len(_rows(app, "api_token.revoke")) == 1
    # Revoking again is a no-op, not a second audit row.
    client.post(f"/api/users/me/api-tokens/{token_id}/revoke", headers=auth_header(user))
    assert len(_rows(app, "api_token.revoke")) == 1


def test_report_schedule_and_template_changes_are_audited(app, client, user_factory, auth_header):
    user = user_factory(role="Analyst")
    h = auth_header(user)
    sched = client.post(
        "/api/reports/schedules",
        json={
            "name": "weekly",
            "frequency": "weekly",
            "recipients": ["a@example.com"],
        },
        headers=h,
    ).get_json()
    client.patch(f"/api/reports/schedules/{sched['id']}", json={"recipients": ["b@example.com"]}, headers=h)
    client.delete(f"/api/reports/schedules/{sched['id']}", headers=h)
    assert _values(_rows(app, "report_schedule.create")[0])["recipients"] == ["a@example.com"]
    assert _values(_rows(app, "report_schedule.update")[0])["recipients"] == ["b@example.com"]
    assert len(_rows(app, "report_schedule.delete")) == 1

    tpl = client.post(
        "/api/reports/templates",
        json={
            "name": "t",
            "report_type": "vulnerabilities",
            "format": "csv",
            "delivery_channel": "email",
            "recipients": ["c@example.com"],
            "visibility": "private",
        },
        headers=h,
    ).get_json()
    client.delete(f"/api/reports/templates/{tpl['id']}", headers=h)
    assert len(_rows(app, "report_template.create")) == 1
    assert len(_rows(app, "report_template.delete")) == 1


def test_branding_update_is_audited(app, client, admin_user, auth_header):
    res = client.put(
        "/api/admin/branding",
        json={"primary_color": "#123456", "footer_text": "Internal"},
        headers=auth_header(admin_user),
    )
    assert res.status_code == 200, res.get_json()
    [row] = _rows(app, "branding.update")
    assert _values(row)["primary_color"] == "#123456"
