"""Audit log (v4.19.0): every row made during a request records the client IP
and user agent; rows can be found by IP or by record; the CSV export cannot
smuggle a spreadsheet formula; and the retention purge leaves its own trace."""

import csv
import io
import logging
from datetime import UTC, datetime, timedelta

from backend.config import load_config
from backend.database import db
from backend.models import AuditLog
from backend.services.audit import log_audit_event
from backend.services.data_retention import purge_old_records

STRONG = "k3Jx9vQ2mPz7wL4tR8nB1cY6hF0sD5gA-strong-secret-value"


def _create_team(client, headers, name, **extra):
    res = client.post("/api/teams", json={"name": name}, headers={**headers, **extra})
    assert res.status_code == 201, res.get_json()
    return res.get_json()


def test_every_audited_request_records_ip_and_user_agent(app, client, admin_user, auth_header):
    headers = {**auth_header(admin_user), "User-Agent": "audit-test/1.0", "X-Forwarded-For": "203.0.113.7"}
    _create_team(client, headers, "Red team")
    row = AuditLog.query.filter_by(action="team.create").one()
    # One trusted proxy hop by default (RATE_LIMIT_TRUSTED_PROXIES=1).
    assert row.ip_address == "203.0.113.7"
    assert row.user_agent == "audit-test/1.0"


def test_logins_keep_ip_and_user_agent_in_columns_not_new_values(app, client, user_factory):
    user_factory(username="audited", password="Correct-Horse-Battery-9")
    client.post(
        "/api/auth/login",
        json={"username": "audited", "password": "wrong-password"},
        headers={"User-Agent": "pytest-agent"},
    )
    row = AuditLog.query.filter_by(action="LOGIN_FAILED").one()
    assert row.ip_address == "127.0.0.1" and row.user_agent == "pytest-agent"
    assert "ip" not in row.new_values and "user_agent" not in row.new_values


def test_rows_outside_a_request_have_no_ip(app):
    row = log_audit_event(actor_id=None, action="JOB", resource="jobs", record_id=None)
    assert row.ip_address is None and row.user_agent is None


def test_a_very_long_user_agent_is_cut(app, client, admin_user, auth_header):
    _create_team(client, {**auth_header(admin_user), "User-Agent": "x" * 1000}, "Long agent")
    assert len(AuditLog.query.filter_by(action="team.create").one().user_agent) == 300


def test_the_list_shows_and_filters_by_ip_and_record(app, client, admin_user, auth_header):
    headers = auth_header(admin_user)
    first = _create_team(client, headers, "Alpha", **{"X-Forwarded-For": "198.51.100.1"})
    _create_team(client, headers, "Bravo", **{"X-Forwarded-For": "198.51.100.2"})

    res = client.get("/api/audit-logs?ip=198.51.100.1", headers=headers)
    items = res.get_json()["items"]
    assert [i["new_values"]["name"] for i in items] == ["Alpha"]
    assert items[0]["ip_address"] == "198.51.100.1" and "user_agent" in items[0]

    team_id = (first.get("team") or first)["id"]
    res = client.get(f"/api/audit-logs?table=teams&record_id={team_id}", headers=headers)
    assert [i["record_id"] for i in res.get_json()["items"]] == [team_id]

    assert client.get("/api/audit-logs?record_id=abc", headers=headers).status_code == 400


def test_csv_export_carries_ip_and_neutralises_formulas(app, client, admin_user, auth_header):
    # A failed login's user agent is whatever the client sent.
    client.post(
        "/api/auth/login",
        json={"username": "nobody", "password": "wrong-password"},
        headers={"User-Agent": '=HYPERLINK("https://evil.example","x")'},
    )
    res = client.get("/api/audit-logs/export.csv?action=LOGIN_FAILED", headers=auth_header(admin_user))
    assert res.status_code == 200
    rows = list(csv.DictReader(io.StringIO(res.get_data(as_text=True))))
    assert rows and rows[0]["ip_address"] == "127.0.0.1"
    assert rows[0]["user_agent"].startswith("'=HYPERLINK")


def _old_audit_row(days_ago):
    row = AuditLog(action="OLD", table_name="x", created_at=datetime.now(UTC) - timedelta(days=days_ago))
    db.session.add(row)
    db.session.commit()
    return row


def test_the_purge_leaves_its_own_trace(app):
    _old_audit_row(400)
    _old_audit_row(10)
    results = purge_old_records()
    assert results["audit_logs"] == 1
    trace = AuditLog.query.filter_by(action="DATA_PURGED").one()
    assert trace.new_values["deleted"] == {"audit_logs": 1}
    assert trace.new_values["retention_days"]["audit_logs"] == 365
    assert AuditLog.query.filter_by(action="OLD").count() == 1


def test_a_purge_that_removes_nothing_or_a_dry_run_leaves_no_trace(app):
    _old_audit_row(400)
    assert purge_old_records(dry_run=True)["audit_logs"] == 1
    _old_audit_row(10)
    db.session.query(AuditLog).filter(AuditLog.created_at < datetime.now(UTC) - timedelta(days=365)).delete()
    db.session.commit()
    purge_old_records()
    assert AuditLog.query.filter_by(action="DATA_PURGED").count() == 0


def test_zero_keeps_audit_history_forever(app):
    app.config["RETENTION_AUDIT_LOG_DAYS"] = 0
    _old_audit_row(4000)
    assert "audit_logs" not in purge_old_records()
    assert AuditLog.query.filter_by(action="OLD").count() == 1


def test_short_audit_retention_warns_in_production(monkeypatch, caplog):
    monkeypatch.setenv("FLASK_ENV", "production")
    monkeypatch.setenv("SECRET_KEY", STRONG)
    monkeypatch.setenv("JWT_SECRET", STRONG + "-jwt")
    monkeypatch.setenv("AUTH_COOKIE_SECURE", "true")
    for days, warns in (("30", True), ("365", False), ("0", False)):
        monkeypatch.setenv("RETENTION_AUDIT_LOG_DAYS", days)
        caplog.clear()
        with caplog.at_level(logging.WARNING, logger="backend.config"):
            load_config()
        assert any("RETENTION_AUDIT_LOG_DAYS" in r.getMessage() for r in caplog.records) is warns, days
