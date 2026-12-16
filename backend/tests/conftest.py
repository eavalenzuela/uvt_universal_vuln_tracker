import os
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import text

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from backend.auth import create_user, generate_token, hash_password  # noqa: E402  (after the sys.path insert)
from backend.database import create_all_for_tests, db  # noqa: E402  (after the sys.path insert)
from backend.models import Product, ProductVersion, User, Vulnerability  # noqa: E402  (after the sys.path insert)
from backend.rate_limiter import clear_rate_limit_state  # noqa: E402  (after the sys.path insert)
from backend.uvt_app import create_app  # noqa: E402  (after the sys.path insert)


@pytest.fixture()
def app(monkeypatch, tmp_path):
    # SQLite in-memory by default. CI also runs the suite against PostgreSQL
    # (UVT_TEST_DATABASE_URL), because production is Postgres and a class of
    # bugs — DISTINCT over JSON, naive vs aware datetimes — passes on SQLite.
    monkeypatch.setenv("DATABASE_URL", os.getenv("UVT_TEST_DATABASE_URL", "sqlite:///:memory:"))
    monkeypatch.setenv("ALLOW_PUBLIC_REGISTRATION", "true")
    monkeypatch.setenv("FLASK_ENV", "testing")
    app = create_app()
    # Runtime files (exports, logos, attachments) go to a per-test temp dir,
    # never into the repo's instance/ folder (which may not even be writable).
    app.config.update(TESTING=True, DATA_DIR=str(tmp_path / "uvt-data"))

    # Build the schema from metadata and stamp it at head. test_migrations.py
    # separately proves the real revisions produce this same schema.
    create_all_for_tests(app)

    with app.app_context():
        clear_rate_limit_state(app)
        yield app
        db.session.remove()
        clear_rate_limit_state(app)
        db.drop_all()
        # drop_all only knows model tables; on a persistent database the stamp
        # would otherwise survive into the next test.
        with db.engine.begin() as conn:
            conn.execute(text("DROP TABLE IF EXISTS alembic_version"))
        # Every test builds its own app and engine. On SQLite the pool dies
        # with the in-memory DB; on PostgreSQL undisposed pools pile up until
        # the server refuses connections ("too many clients") and the run hangs.
        db.engine.dispose()


@pytest.fixture()
def client(app):
    return app.test_client()


@pytest.fixture()
def user_factory(app):
    """Users in the Default team (an Admin's assignment: nobody joins a team
    automatically since v4.7.0). ``team=None`` makes a user in no team;
    ``team=<id>`` puts them in that team instead."""
    created = {"count": 0}

    def _create(*, role="Analyst", is_active=True, username=None, email=None, password="pass123", team="default"):
        created["count"] += 1
        suffix = created["count"]
        final_username = username or f"user_{role.lower()}_{suffix}"
        final_email = email or f"{final_username}@example.com"
        with app.app_context():
            user = User(
                username=final_username,
                email=final_email,
                password_hash=hash_password(password),
                role=role,
                is_active=is_active,
            )
            db.session.add(user)
            db.session.flush()
            _join(user.id, team)
            db.session.commit()
            db.session.refresh(user)
            db.session.expunge(user)
            return user

    return _create


def _join(user_id, team="default"):
    from backend.services.team_scope import add_membership, ensure_default_team

    if team is None:
        return
    add_membership(user_id, ensure_default_team().id if team == "default" else team)


@pytest.fixture()
def admin_user(app):
    with app.app_context():
        user = create_user("admin", "admin@example.com", "secret-pass-12", role="Admin")
        _join(user.id)
        db.session.commit()
        db.session.refresh(user)
        db.session.expunge(user)
        return user


@pytest.fixture()
def auth_header():
    def _for(user):
        token = generate_token(user.id, user.username, user.role, user.token_version, user.last_revoked_at)
        return {"Authorization": f"Bearer {token}"}

    return _for


@pytest.fixture()
def sample_product_version(app, admin_user):
    with app.app_context():
        from backend.services.team_scope import ensure_default_team

        product = Product(
            name="Widget",
            description="Representative test product",
            created_by=admin_user.id,
            team_id=ensure_default_team().id,
        )
        db.session.add(product)
        db.session.flush()

        version = ProductVersion(product_id=product.id, version="1.0.0")
        db.session.add(version)
        db.session.commit()
        db.session.refresh(product)
        db.session.refresh(version)
        db.session.expunge(product)
        db.session.expunge(version)
        return product, version


@pytest.fixture()
def sample_vulnerabilities(app, admin_user):
    """Three catalog CVEs (Critical, High, Medium). Titles keep their v3
    wording; the statuses now live on ``sample_findings``."""
    now = datetime.now(UTC)
    with app.app_context():
        vulns = [
            Vulnerability(
                cve_id="CVE-2026-3001",
                title="Critical Open Vulnerability",
                severity="Critical",
                created_by=admin_user.id,
                updated_at=now - timedelta(days=1),
            ),
            Vulnerability(
                cve_id="CVE-2026-3002",
                title="High In Progress Vulnerability",
                severity="High",
                created_by=admin_user.id,
                updated_at=now - timedelta(days=2),
            ),
            Vulnerability(
                cve_id="CVE-2026-3003",
                title="Medium Resolved Vulnerability",
                severity="Medium",
                created_by=admin_user.id,
                updated_at=now - timedelta(days=20),
            ),
        ]
        db.session.add_all(vulns)
        db.session.commit()
        for vuln in vulns:
            db.session.refresh(vuln)
            db.session.expunge(vuln)
        return vulns


@pytest.fixture()
def sample_findings(app, admin_user, sample_vulnerabilities, sample_product_version):
    """One finding per sample vulnerability (Open, In Progress, Resolved), on a
    Default-team host that runs the sample product version. The critical one
    is assigned to the admin. Returns the finding ids in the same order."""
    from backend.models import Finding, System, SystemDeployment
    from backend.services.team_scope import ensure_default_team

    now = datetime.now(UTC)
    _, version = sample_product_version
    with app.app_context():
        team = ensure_default_team()
        system = System(name="app-01", system_type="host", identifier="app-01", team_id=team.id)
        db.session.add(system)
        db.session.flush()
        db.session.add(SystemDeployment(system_id=system.id, product_version_id=version.id))
        statuses = ("Open", "In Progress", "Resolved")
        findings = [
            Finding(
                vulnerability_id=v.id,
                system_id=system.id,
                team_id=team.id,
                status=status,
                assigned_to=admin_user.id if i == 0 else None,
                first_seen_at=now - timedelta(days=3),
                updated_at=now - timedelta(days=i + 1),
                resolved_at=now - timedelta(days=1) if status == "Resolved" else None,
            )
            for i, (v, status) in enumerate(zip(sample_vulnerabilities, statuses, strict=True))
        ]
        db.session.add_all(findings)
        db.session.commit()
        return [f.id for f in findings]
