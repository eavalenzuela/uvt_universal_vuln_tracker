"""v4.14.0: imports in bulk, dashboard counts in SQL, exports streamed and queued."""

from __future__ import annotations

import csv
import io
import json
from datetime import datetime, timedelta, timezone

from sqlalchemy import event

from backend.database import db
from backend.models import AuditLog, Finding, FindingObservation, System, User, Vulnerability
from backend.services.team_scope import ensure_default_team


class _Statements:
    def __init__(self):
        self.count = 0
        self.seen = {}

    def __call__(self, conn, cursor, statement, *args, **kwargs):
        self.count += 1
        key = " ".join(statement.split())[:60]
        self.seen[key] = self.seen.get(key, 0) + 1


def _ingest(items, team_id, **kwargs):
    from backend.services.finding_ingest import ingest_results

    return ingest_results(items, source_label="scan.nessus", source="scanner:nessus", team_id=team_id, **kwargs)


def test_import_batches_and_keeps_its_records(app, admin_user):
    from backend.services import finding_ingest
    from backend.services.vuln_ingest import AssetRef, NormalizedVuln

    with app.app_context():
        team = ensure_default_team()
        items = [
            NormalizedVuln(
                cve_id=f"CVE-2099-{i % 5:04d}",
                title=f"Bug {i % 5}",
                severity="High",
                package_name="libx",
                asset=AssetRef(system_type="host", hostname=f"h{i // 5}"),
            )
            for i in range(60)
        ]
        # The same CVE on the same host twice in one import, and one the
        # scanner then reports fixed, later in the same file.
        items.append(
            NormalizedVuln(
                cve_id="CVE-2099-0000",
                title="Bug 0",
                severity="High",
                asset=AssetRef(system_type="host", hostname="h0"),
            )
        )
        items.append(
            NormalizedVuln(
                cve_id="CVE-2099-0001",
                title="Bug 1",
                state="resolved",
                asset=AssetRef(system_type="host", hostname="h1"),
            )
        )
        counter = _Statements()
        event.listen(db.engine, "before_cursor_execute", counter)
        old_chunk = finding_ingest._CHUNK
        finding_ingest._CHUNK = 25  # several chunks
        try:
            result = _ingest(items, team.id, actor_id=admin_user.id)
            db.session.commit()
        finally:
            finding_ingest._CHUNK = old_chunk
            event.remove(db.engine, "before_cursor_execute", counter)

        assert result.findings_created == 60 and result.findings_updated == 1 and result.findings_resolved == 1
        assert result.systems_created == 12 and Vulnerability.query.count() == 5
        assert Finding.query.count() == 60
        assert FindingObservation.query.count() == 61
        creates = AuditLog.query.filter_by(action="finding.create").all()
        assert len(creates) == 60 and all(a.record_id for a in creates)
        assert AuditLog.query.filter_by(action="finding.resolved_at_source").count() == 1
        resolved = (
            Finding.query.join(Vulnerability)
            .join(System)
            .filter(Vulnerability.cve_id == "CVE-2099-0001", System.identifier == "h1")
            .one()
        )
        assert resolved.status == "Resolved"
        assert all(f.sla_due_at for f in Finding.query)
        # Was ~12 statements a result (~750 here); now mostly per vulnerability
        # and system, plus inserts SQLite does not batch.
        assert counter.count < 350, sorted(counter.seen.items(), key=lambda kv: -kv[1])[:8]

        # A re-scan that drops a result resolves it (seen ids still work).
        rescan = [i for i in items[:60] if not (i.cve_id == "CVE-2099-0004" and i.asset.hostname == "h11")]
        result = _ingest(rescan, team.id, actor_id=admin_user.id, resolve_missing=True)
        db.session.commit()
        # The one the first file reported fixed is back, so it reopens.
        assert (result.findings_resolved, result.findings_updated, result.findings_reopened) == (1, 58, 1)


def _effective(finding):
    return finding.effective_severity


def test_dashboard_counts_match_the_findings(app, client, auth_header, admin_user):
    from backend.services.reporting_service import dashboard_aggregate

    now = datetime.now(timezone.utc)
    with app.app_context():
        team = ensure_default_team()
        analyst = User(username="ana", email="ana@example.invalid", role="Analyst", password_hash="x")
        db.session.add(analyst)
        vulns = [
            Vulnerability(title=f"V{i}", cve_id=f"CVE-2098-{i:04d}", severity=sev)
            for i, sev in enumerate(["Critical", "High", "Low", "Medium", None])
        ]
        systems = [System(name=f"s{i}", system_type="host", identifier=f"s{i}", team_id=team.id) for i in range(3)]
        db.session.add_all(vulns + systems)
        db.session.flush()
        rows = []
        for i, v in enumerate(vulns):
            for j, s in enumerate(systems):
                rows.append(
                    Finding(
                        vulnerability_id=v.id,
                        system_id=s.id,
                        team_id=team.id,
                        status=["Open", "In Progress", "Resolved"][(i + j) % 3],
                        severity_override="Critical" if (i, j) == (2, 1) else None,
                        assigned_to=[None, admin_user.id, analyst.id][j],
                        updated_at=now - timedelta(days=i + j * 7),
                    )
                )
        db.session.add_all(rows)
        db.session.commit()
        user = db.session.get(User, admin_user.id)
        for group_by in ("Severity", "Status", "Assignee"):
            agg = dashboard_aggregate({}, user=user, group_by=group_by, range_value="Last 14 days")
            findings = Finding.query.all()
            expect_sev, expect_status, expect_group = {}, {}, {}
            for f in findings:
                sev = _effective(f)
                expect_sev[sev] = expect_sev.get(sev, 0) + 1
                expect_status[f.status] = expect_status.get(f.status, 0) + 1
                key = {
                    "Severity": sev,
                    "Status": f.status,
                    "Assignee": f.assignee.username if f.assignee else "Unassigned",
                }[group_by]
                expect_group[key] = expect_group.get(key, 0) + 1
            assert agg["total"] == 15
            assert agg["by_severity"] == expect_sev
            assert agg["by_status"] == expect_status
            assert agg["group_totals"] == expect_group
        # Updated 0..13 days ago fall in the last 14 days: every j=0 and j=1 row.
        assert sum(b["count"] for b in agg["trend"]["buckets"]) == 10


def test_findings_export_streams_in_order(app, admin_user, sample_findings):
    from backend.services.finding_reports import iter_finding_rows

    with app.app_context():
        user = db.session.get(User, admin_user.id)
        # Updated 1, 2 and 3 days ago, in fixture order: oldest first reverses it.
        ordered = [r["id"] for r in iter_finding_rows({"sort": "updated_at", "order": "asc"}, user, batch=1)]
        assert ordered == list(reversed(sample_findings))


def test_json_and_csv_exports_are_whole(client, auth_header, admin_user, sample_findings):
    headers = auth_header(admin_user)
    for fmt in ("json", "csv"):
        artifact = client.get(f"/api/reports/findings/export?format={fmt}", headers=headers).get_json()["artifact"]
        assert artifact["status"] == "ready" and artifact["size"] > 0
        body = client.get(artifact["download_url"], headers=headers).get_data(as_text=True)
        if fmt == "json":
            assert sorted(r["id"] for r in json.loads(body)) == sorted(sample_findings)
        else:
            assert sorted(int(r["id"]) for r in csv.DictReader(io.StringIO(body))) == sorted(sample_findings)


def test_csv_exports_go_to_the_worker_when_there_is_one(app, client, auth_header, admin_user, sample_findings):
    from backend.celery_app import celery, init_celery

    init_celery(app)
    celery.conf.update(task_always_eager=True, task_eager_propagates=True)
    app.config["CELERY_ENABLED"] = True
    headers = auth_header(admin_user)
    try:
        resp = client.get("/api/reports/findings/export?format=csv", headers=headers)
        assert resp.status_code == 202
        final = client.get(f"/api/reports/artifacts/{resp.get_json()['artifact']['id']}", headers=headers).get_json()[
            "artifact"
        ]
        assert final["status"] == "ready" and final["format"] == "csv" and final["content_type"] == "text/csv"
        body = client.get(final["download_url"], headers=headers).get_data(as_text=True)
        assert len(list(csv.DictReader(io.StringIO(body)))) == len(sample_findings)

        resp = client.get("/api/reports/vulnerabilities/export?format=json", headers=headers)
        assert resp.status_code == 202
        final = client.get(f"/api/reports/artifacts/{resp.get_json()['artifact']['id']}", headers=headers).get_json()[
            "artifact"
        ]
        assert final["status"] == "ready"
        assert isinstance(json.loads(client.get(final["download_url"], headers=headers).get_data()), list)

        # Bad filters still answer 400 rather than queueing a job that fails.
        assert client.get("/api/reports/findings/export?format=csv&status=Nope", headers=headers).status_code == 400
        # The dashboard summary is small: CSV stays immediate.
        assert client.get("/api/reports/dashboard/export?format=csv", headers=headers).status_code == 200
    finally:
        celery.conf.update(task_always_eager=False, task_eager_propagates=False)
        app.config["CELERY_ENABLED"] = False
