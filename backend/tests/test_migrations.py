"""The guard that keeps schema drift from ever shipping again.

UVT used to build its schema with ``db.create_all()``, which creates missing
tables but never adds a column to an existing one. Every release that added a
column therefore left upgraded deployments running against a schema the ORM no
longer matched — the app booted, reported healthy, and 500'd on the first page
that selected the new column. The test suite could not catch it, because tests
ran ``create_all()`` against a fresh in-memory database every time.

These tests close that gap:

``test_migrations_match_models`` is the important one. It runs the real
revision history against an empty database and asserts Alembic finds nothing
left to generate. Change a model without writing a migration and this fails.
"""

from __future__ import annotations

import os
import tempfile

import pytest
from alembic.autogenerate import compare_metadata
from alembic.runtime.migration import MigrationContext
from flask_migrate import downgrade, upgrade
from sqlalchemy import inspect

from backend.database import db
from backend.uvt_app import create_app


@pytest.fixture()
def migrated_app(monkeypatch):
    """An app whose database was built by running the migrations."""
    fd, path = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{path}")
    monkeypatch.setenv("FLASK_ENV", "testing")
    # Let the schema guard apply the migrations itself — that is the code path
    # a real first boot takes.
    monkeypatch.setenv("DB_AUTO_UPGRADE_FRESH", "true")
    app = create_app()
    app.config.update(TESTING=True)
    try:
        yield app
    finally:
        with app.app_context():
            db.session.remove()
            db.engine.dispose()
        os.unlink(path)


def _diff_against_models(app) -> list:
    with app.app_context():
        with db.engine.connect() as connection:
            context = MigrationContext.configure(
                connection,
                opts={"compare_type": True, "compare_server_default": True},
            )
            return compare_metadata(context, db.metadata)


def test_migrations_match_models(migrated_app):
    """Running every migration must reproduce the models exactly.

    A failure here means a model changed without a matching revision. Fix it
    with::

        flask db revision --autogenerate -m "describe the change"
    """
    diff = _diff_against_models(migrated_app)
    assert diff == [], (
        "Database schema built from migrations does not match the models.\n"
        "Generate a revision with:\n"
        '  flask db revision --autogenerate -m "<describe the change>"\n\n'
        f"Differences: {diff}"
    )


def test_schema_guard_reports_ok_after_migrating(migrated_app):
    status = migrated_app.config["SCHEMA_STATUS"]
    assert status.ok, f"schema guard rejected a freshly migrated database: {status.detail}"
    assert status.state == "ok"


def test_migrated_schema_has_expected_tables(migrated_app):
    """Spot-check that the baseline actually created the domain tables."""
    with migrated_app.app_context():
        tables = set(inspect(db.engine).get_table_names())

    for expected in (
        "users",
        "vulnerabilities",
        "products",
        "teams",
        "systems",
        "findings",
        "webhook_endpoints",
        "alembic_version",
    ):
        assert expected in tables, f"migrations did not create {expected!r}"


def test_columns_added_in_v2_23_are_present(migrated_app):
    """Regression test for the exact drift this work was about.

    These four columns existed in the models but not in upgraded PostgreSQL
    databases, which is what made /api/vulnerabilities return 500.
    """
    with migrated_app.app_context():
        insp = inspect(db.engine)
        vuln_cols = {c["name"] for c in insp.get_columns("vulnerabilities")}

    for column in ("known_exploited", "kev_date_added"):
        assert column in vuln_cols, f"vulnerabilities.{column} missing after migration"


def test_v3_workflow_is_gone_from_vulnerabilities(migrated_app):
    """0009: status, assignee, SLA, risk acceptance and merge bookkeeping live
    on findings; the columns and the per-vulnerability tables are dropped.
    team_id stays (a team's own non-CVE advisories)."""
    with migrated_app.app_context():
        insp = inspect(db.engine)
        vuln_cols = {c["name"] for c in insp.get_columns("vulnerabilities")}
        tables = set(insp.get_table_names())
        checks = {c["name"] for c in insp.get_check_constraints("vulnerabilities")}
        fk_cols = {tuple(fk["constrained_columns"]) for fk in insp.get_foreign_keys("vulnerabilities")}

    gone = {
        "status",
        "sla_due_at",
        "resolved_at",
        "risk_accepted",
        "risk_accepted_at",
        "risk_accepted_until",
        "risk_accepted_by",
        "risk_acceptance_reason",
        "is_merged",
        "merged_into_id",
        "merge_metadata_json",
        "assigned_to",
    }
    assert not (gone & vuln_cols), sorted(gone & vuln_cols)
    assert {"team_id", "created_by", "severity", "epss_score"} <= vuln_cols
    assert "ck_vulnerabilities_status" not in checks
    assert fk_cols == {("team_id",), ("created_by",)}
    assert "vulnerability_attachments" not in tables
    assert "notification_delivery_checkpoints" not in tables


def test_migrations_downgrade_cleanly(migrated_app):
    """The history must be reversible, so a bad deploy can be rolled back."""
    with migrated_app.app_context():
        downgrade(revision="base")
        remaining = set(inspect(db.engine).get_table_names()) - {"alembic_version"}
        assert remaining == set(), f"downgrade left tables behind: {sorted(remaining)}"
        # Leave the database usable for teardown.
        upgrade()


def test_0010_gives_teamless_products_a_team_and_shares_cves(migrated_app):
    """0010: products without a team move to the Default team (recreated if
    missing) before team_id becomes NOT NULL; CVE rows lose their team."""
    from sqlalchemy import text

    with migrated_app.app_context():
        downgrade(revision="0009")
        with db.engine.begin() as conn:
            conn.execute(text("DELETE FROM teams WHERE slug = 'default'"))
            conn.execute(
                text(
                    "INSERT INTO teams (name, slug, is_default, created_at, updated_at) "
                    "VALUES ('Alpha', 'alpha', false, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)"
                )
            )
            alpha = conn.execute(text("SELECT id FROM teams WHERE slug = 'alpha'")).scalar()
            # Through the model tables, so their Python-side defaults fill in.
            from backend.models import Product, Vulnerability

            conn.execute(Product.__table__.insert().values(name="Orphan", team_id=None))
            conn.execute(
                Vulnerability.__table__.insert(),
                [
                    {"title": "Lib bug", "cve_id": "CVE-2026-0010", "team_id": alpha},
                    {"title": "Our check", "cve_id": None, "team_id": alpha},
                ],
            )
        upgrade(revision="0010")
        with db.engine.connect() as conn:
            default_id = conn.execute(text("SELECT id FROM teams WHERE slug = 'default'")).scalar()
            assert default_id is not None
            assert conn.execute(text("SELECT team_id FROM products WHERE name = 'Orphan'")).scalar() == default_id
            assert (
                conn.execute(text("SELECT team_id FROM vulnerabilities WHERE cve_id = 'CVE-2026-0010'")).scalar()
                is None
            )
            assert conn.execute(text("SELECT team_id FROM vulnerabilities WHERE title = 'Our check'")).scalar() == alpha
        cols = {c["name"]: c for c in inspect(db.engine).get_columns("products")}
        assert cols["team_id"]["nullable"] is False


def test_0011_gives_existing_notes_a_team(migrated_app):
    """0011: a note on a team advisory goes to that team; a note on a CVE to
    its author's default team; an author in no team leaves it NULL."""
    from sqlalchemy import text

    with migrated_app.app_context():
        downgrade(revision="0010")
        with db.engine.begin() as conn:
            for slug in ("alpha", "bravo"):
                conn.execute(
                    text(
                        "INSERT INTO teams (name, slug, is_default, created_at, updated_at) "
                        f"VALUES ('{slug}', '{slug}', false, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)"
                    )
                )
            alpha = conn.execute(text("SELECT id FROM teams WHERE slug = 'alpha'")).scalar()
            bravo = conn.execute(text("SELECT id FROM teams WHERE slug = 'bravo'")).scalar()
            from backend.models import User, UserTeam, Vulnerability

            conn.execute(
                User.__table__.insert(),
                [
                    {"username": "member", "email": "m@example.com", "password_hash": "x", "role": "Analyst"},
                    {"username": "loner", "email": "l@example.com", "password_hash": "x", "role": "Analyst"},
                ],
            )
            member = conn.execute(text("SELECT id FROM users WHERE username = 'member'")).scalar()
            loner = conn.execute(text("SELECT id FROM users WHERE username = 'loner'")).scalar()
            conn.execute(
                UserTeam.__table__.insert(),
                [
                    {"user_id": member, "team_id": alpha, "is_default": False},
                    {"user_id": member, "team_id": bravo, "is_default": True},
                ],
            )
            conn.execute(
                Vulnerability.__table__.insert(),
                [
                    {"title": "Lib bug", "cve_id": "CVE-2026-0011", "team_id": None},
                    {"title": "Our check", "cve_id": None, "team_id": alpha},
                ],
            )
            cve = conn.execute(text("SELECT id FROM vulnerabilities WHERE cve_id = 'CVE-2026-0011'")).scalar()
            advisory = conn.execute(text("SELECT id FROM vulnerabilities WHERE title = 'Our check'")).scalar()
            for author, vuln, body in (
                (member, cve, "on cve"),
                (member, advisory, "on advisory"),
                (loner, cve, "loner"),
            ):
                conn.execute(
                    text(
                        "INSERT INTO vulnerability_comments (vulnerability_id, author_id, body, created_at, updated_at) "
                        "VALUES (:v, :a, :b, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)"
                    ),
                    {"v": vuln, "a": author, "b": body},
                )
        upgrade(revision="0011")
        with db.engine.connect() as conn:
            teams = dict(conn.execute(text("SELECT body, team_id FROM vulnerability_comments")).all())
        assert teams == {"on cve": bravo, "on advisory": alpha, "loner": None}


def test_0014_copies_login_ip_and_user_agent_into_columns(migrated_app):
    """0014: login rows kept ip / user_agent in new_values; the columns get
    them, new_values stay as they were, and other rows are left alone."""
    import json

    from sqlalchemy import text

    with migrated_app.app_context():
        downgrade(revision="0013")
        with db.engine.begin() as conn:
            for action, values in (
                ("LOGIN_FAILED", {"username": "x", "method": "password", "ip": "192.0.2.9", "user_agent": "curl/8"}),
                ("LOGIN_SUCCESS", {"username": "y", "method": "oidc"}),
                ("UPDATE", {"ip": "not-a-login"}),
            ):
                conn.execute(
                    text(
                        "INSERT INTO audit_logs (action, table_name, new_values, created_at) "
                        "VALUES (:a, 'users', :v, CURRENT_TIMESTAMP)"
                    ),
                    {"a": action, "v": json.dumps(values)},
                )
        upgrade(revision="0014")
        with db.engine.connect() as conn:
            rows = {
                action: (ip, agent, values)
                for action, ip, agent, values in conn.execute(
                    text("SELECT action, ip_address, user_agent, new_values FROM audit_logs")
                ).all()
            }
        assert rows["LOGIN_FAILED"][:2] == ("192.0.2.9", "curl/8")
        failed_values = rows["LOGIN_FAILED"][2]
        failed_values = json.loads(failed_values) if isinstance(failed_values, str) else failed_values
        assert failed_values["ip"] == "192.0.2.9"
        assert rows["LOGIN_SUCCESS"][:2] == (None, None)
        assert rows["UPDATE"][:2] == (None, None)


@pytest.mark.skipif(
    not (os.getenv("UVT_TEST_DATABASE_URL") or "").startswith("postgresql"), reason="the migration lock is PostgreSQL's"
)
def test_concurrent_upgrades_take_turns(monkeypatch):
    """v4.15.0: every Kubernetes pod migrates in an init container, so several
    `flask db upgrade` processes can start on an empty database at once. The
    advisory lock in migrations/env.py makes them take turns."""
    import subprocess
    import sys
    import uuid

    from sqlalchemy import create_engine, text
    from sqlalchemy.engine import make_url

    base = make_url(os.environ["UVT_TEST_DATABASE_URL"])
    name = f"uvt_lock_{uuid.uuid4().hex[:8]}"
    admin = create_engine(base, isolation_level="AUTOCOMMIT")
    with admin.connect() as conn:
        conn.execute(text(f'CREATE DATABASE "{name}"'))
    url = base.set(database=name).render_as_string(hide_password=False)
    env = {
        **os.environ,
        "DATABASE_URL": url,
        "FLASK_APP": "backend.uvt_app",
        "FLASK_ENV": "testing",
        "DB_AUTO_UPGRADE_FRESH": "false",
    }  # only the explicit upgrades migrate
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    try:
        procs = [
            subprocess.Popen(
                [sys.executable, "-m", "flask", "db", "upgrade"],
                cwd=root,
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
            )
            for _ in range(3)
        ]
        outputs = [p.communicate(timeout=180)[0] for p in procs]
        assert [p.returncode for p in procs] == [0, 0, 0], outputs
        # Exactly one of them ran the revisions; the others found head.
        assert sum("Running upgrade" in out for out in outputs) == 1, outputs
        monkeypatch.setenv("DATABASE_URL", url)
        monkeypatch.setenv("FLASK_ENV", "testing")
        app = create_app()
        try:
            with app.app_context():
                assert _diff_against_models(app) == []
        finally:
            with app.app_context():
                db.session.remove()
                db.engine.dispose()
    finally:
        with admin.connect() as conn:
            conn.execute(text(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)'))
        admin.dispose()


@pytest.mark.parametrize(
    ("state", "migration_run", "level"),
    [
        ("fresh", True, "INFO"),
        ("behind", True, "INFO"),
        ("behind", False, "ERROR"),
        # Upgrading cannot fix these, so they stay errors even mid-migration.
        ("drifted", True, "ERROR"),
        ("unversioned", True, "ERROR"),
    ],
)
def test_schema_guard_quiet_only_for_what_a_migration_run_fixes(monkeypatch, caplog, state, migration_run, level):
    from flask import Flask

    from backend.schema_guard import SchemaStatus, install_schema_guard

    if migration_run:
        monkeypatch.setenv("UVT_MIGRATION_RUN", "1")
    else:
        monkeypatch.delenv("UVT_MIGRATION_RUN", raising=False)
    status = SchemaStatus(ok=False, state=state, detail="x", pending=["0014"])
    app = Flask(__name__)
    with caplog.at_level("INFO", logger="backend.schema_guard"):
        install_schema_guard(app, status)
    levels = {r.levelname for r in caplog.records if r.name == "backend.schema_guard"}
    assert levels == {level}
    # Logging aside, a bad schema still blocks the API either way.
    assert app.test_client().get("/api/anything").status_code == 503


def test_migrating_leaves_app_logging_alone(migrated_app):
    """Running migrations in-process must not silence the app's loggers.

    alembic.ini's logging section, applied with fileConfig's defaults, used to
    disable every backend.* logger that existed when a fresh database was
    migrated — after a first boot the app logged nothing for its lifetime.
    """
    import logging

    names = [
        name
        for name, obj in logging.Logger.manager.loggerDict.items()
        if name.startswith("backend") and isinstance(obj, logging.Logger)
    ]
    assert names
    assert [n for n in names if logging.getLogger(n).disabled] == []


def test_0015_preserves_the_current_imported_occurrence(migrated_app):
    from datetime import UTC, datetime

    from sqlalchemy import MetaData, Table

    from backend.models import FindingEvidence, RiskSnapshot, System, Team, Vulnerability

    with migrated_app.app_context():
        downgrade(revision="0014")
        team = Team.query.first()
        host = System(name="legacy", team_id=team.id, system_type="host")
        db.session.add(host)
        legacy = Table("findings", MetaData(), autoload_with=db.session.connection())
        now = datetime.now(UTC)
        for i, (status, source) in enumerate(
            [("Open", "scanner:qualys"), ("Resolved", "scanner:qualys"), ("Open", "manual")]
        ):
            vuln = Vulnerability(title=f"Example {i}")
            db.session.add(vuln)
            db.session.flush()
            db.session.execute(
                legacy.insert().values(
                    vulnerability_id=vuln.id,
                    system_id=host.id,
                    team_id=team.id,
                    status=status,
                    source=source,
                    package_name="old",
                    location="tcp/443",
                    first_seen_at=now,
                    last_seen_at=now,
                    created_at=now,
                    updated_at=now,
                )
            )
        db.session.commit()
        upgrade()
        row = FindingEvidence.query.one()
        assert (row.source, row.package_name, row.location) == ("scanner:qualys", "old", "tcp/443")
        assert RiskSnapshot.query.count() == 0
