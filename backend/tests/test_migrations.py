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
        "  flask db revision --autogenerate -m \"<describe the change>\"\n\n"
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

    for expected in ("users", "vulnerabilities", "products", "teams", "systems", "findings",
                     "webhook_endpoints", "alembic_version"):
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

    gone = {"status", "sla_due_at", "resolved_at", "risk_accepted", "risk_accepted_at", "risk_accepted_until",
            "risk_accepted_by", "risk_acceptance_reason", "is_merged", "merged_into_id", "merge_metadata_json",
            "assigned_to"}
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
            conn.execute(text(
                "INSERT INTO teams (name, slug, is_default, created_at, updated_at) "
                "VALUES ('Alpha', 'alpha', false, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)"))
            alpha = conn.execute(text("SELECT id FROM teams WHERE slug = 'alpha'")).scalar()
            # Through the model tables, so their Python-side defaults fill in.
            from backend.models import Product, Vulnerability
            conn.execute(Product.__table__.insert().values(name="Orphan", team_id=None))
            conn.execute(Vulnerability.__table__.insert(), [
                {"title": "Lib bug", "cve_id": "CVE-2026-0010", "team_id": alpha},
                {"title": "Our check", "cve_id": None, "team_id": alpha},
            ])
        upgrade(revision="0010")
        with db.engine.connect() as conn:
            default_id = conn.execute(text("SELECT id FROM teams WHERE slug = 'default'")).scalar()
            assert default_id is not None
            assert conn.execute(text("SELECT team_id FROM products WHERE name = 'Orphan'")).scalar() == default_id
            assert conn.execute(text("SELECT team_id FROM vulnerabilities WHERE cve_id = 'CVE-2026-0010'")).scalar() is None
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
                conn.execute(text(
                    "INSERT INTO teams (name, slug, is_default, created_at, updated_at) "
                    f"VALUES ('{slug}', '{slug}', false, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)"))
            alpha = conn.execute(text("SELECT id FROM teams WHERE slug = 'alpha'")).scalar()
            bravo = conn.execute(text("SELECT id FROM teams WHERE slug = 'bravo'")).scalar()
            from backend.models import User, UserTeam, Vulnerability
            conn.execute(User.__table__.insert(), [
                {"username": "member", "email": "m@example.com", "password_hash": "x", "role": "Analyst"},
                {"username": "loner", "email": "l@example.com", "password_hash": "x", "role": "Analyst"},
            ])
            member = conn.execute(text("SELECT id FROM users WHERE username = 'member'")).scalar()
            loner = conn.execute(text("SELECT id FROM users WHERE username = 'loner'")).scalar()
            conn.execute(UserTeam.__table__.insert(), [
                {"user_id": member, "team_id": alpha, "is_default": False},
                {"user_id": member, "team_id": bravo, "is_default": True},
            ])
            conn.execute(Vulnerability.__table__.insert(), [
                {"title": "Lib bug", "cve_id": "CVE-2026-0011", "team_id": None},
                {"title": "Our check", "cve_id": None, "team_id": alpha},
            ])
            cve = conn.execute(text("SELECT id FROM vulnerabilities WHERE cve_id = 'CVE-2026-0011'")).scalar()
            advisory = conn.execute(text("SELECT id FROM vulnerabilities WHERE title = 'Our check'")).scalar()
            for author, vuln, body in ((member, cve, "on cve"), (member, advisory, "on advisory"), (loner, cve, "loner")):
                conn.execute(text(
                    "INSERT INTO vulnerability_comments (vulnerability_id, author_id, body, created_at, updated_at) "
                    "VALUES (:v, :a, :b, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)"), {"v": vuln, "a": author, "b": body})
        upgrade(revision="0011")
        with db.engine.connect() as conn:
            teams = dict(conn.execute(text("SELECT body, team_id FROM vulnerability_comments")).all())
        assert teams == {"on cve": bravo, "on advisory": alpha, "loner": None}
