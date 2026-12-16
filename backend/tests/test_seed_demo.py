"""flask seed-demo (v4.17.0): demo data in teams of its own, removable."""

from collections import Counter
from datetime import UTC, datetime

import pytest
from click.testing import CliRunner

from backend.cli import seed_demo_cli
from backend.database import db
from backend.models import (
    Finding,
    FindingComment,
    Product,
    SavedVulnerabilityFilter,
    System,
    Team,
    User,
    Vulnerability,
    VulnerabilitySource,
)
from backend.services.demo_data import DEMO_SOURCE, PEOPLE, TEAMS, remove_demo, seed_demo
from backend.services.deployment_findings import sync_all_deployment_findings
from backend.services.findings import finding_sla_state

DEMO_SLUGS = [slug for slug, _, _ in TEAMS]


def _run(app, *args):
    with app.app_context():
        return CliRunner().invoke(seed_demo_cli, list(args), obj=None)


def _demo_team_ids():
    return [t.id for t in Team.query.filter(Team.slug.in_(DEMO_SLUGS))]


def test_seed_demo_loads_a_demo_with_something_in_every_state(app):
    result = _run(app, "--yes")
    assert result.exit_code == 0, result.output
    assert "Demo loaded: 2 teams" in result.output

    with app.app_context():
        team_ids = _demo_team_ids()
        assert len(team_ids) == 2
        findings = Finding.query.filter(Finding.team_id.in_(team_ids)).all()
        assert len(findings) > 40
        assert {f.status for f in findings} == {"Open", "In Progress", "Resolved", "Closed"}
        assert {finding_sla_state(f) for f in findings} >= {"breached", "due_soon", "on_track", "accepted", "met"}
        sources = {(f.source or "").split(":")[0] for f in findings}
        assert sources == {"deployment", "scanner"}
        # Some findings were resolved by moving a system to a fixed version.
        assert any(f.status == "Resolved" and f.source.startswith("deployment:") for f in findings)
        # Risk acceptance: one signed off by an Admin, one waiting for it.
        accepted = [f for f in findings if f.risk_accepted]
        assert len(accepted) == 2
        assert sorted(f.risk_signoff_by is not None for f in accepted) == [False, True]
        assert sum(1 for f in findings if f.severity_override) == 2
        assert FindingComment.query.count() >= 4
        for f in findings:
            assert f.first_seen_at <= f.updated_at
            assert f.resolved_at is None or f.first_seen_at <= f.resolved_at

        kev = Vulnerability.query.filter_by(known_exploited=True).count()
        assert kev >= 5
        advisory = Vulnerability.query.filter(Vulnerability.cve_id.is_(None)).one()
        assert advisory.team_id == Team.query.filter_by(slug="demo-payments").one().id

        systems = System.query.filter(System.team_id.in_(team_ids)).all()
        assert {s.system_type for s in systems} >= {"host", "vm", "image", "container", "cloud_resource"}
        assert any(s.cloud_account_id == "111122223333" for s in systems)

        # Nobody can sign in as a demo person.
        people = User.query.filter(User.username.in_([p[0] for p in PEOPLE])).all()
        assert len(people) == len(PEOPLE)
        assert not any(u.is_active for u in people)


def test_nightly_sync_leaves_the_demo_as_it_is(app):
    with app.app_context():
        seed_demo()
        db.session.commit()
        result = sync_all_deployment_findings()
        assert (result.created, result.reopened, result.resolved) == (0, 0, 0)


def test_same_seed_same_demo(app):
    now = datetime(2026, 6, 1, 12, tzinfo=UTC)

    def snapshot():
        return sorted(
            (
                f.system.name,
                f.vulnerability.cve_id or "",
                f.status,
                f.first_seen_at.isoformat(),
                f.assignee.username if f.assignee else None,
            )
            for f in Finding.query.all()
        )

    with app.app_context():
        seed_demo(seed=7, now=now)
        db.session.commit()
        first = snapshot()
        remove_demo()
        db.session.commit()
        seed_demo(seed=7, now=now)
        db.session.commit()
        assert snapshot() == first
        assert len(Counter(r[2] for r in first)) == 4


def test_demo_has_data_for_every_report_chart(app, client, auth_header, admin_user, monkeypatch):
    from backend.services import pdf_renderer
    from backend.services.reporting_service import executive_summary, remediation_metrics

    with app.app_context():
        seed_demo()
        db.session.commit()
        admin = db.session.get(User, admin_user.id)
        summary = executive_summary({}, user=admin)
        assert summary["kpi"]["total_open"] > 20
        assert summary["kpi"]["new_in_period"] > 0
        assert sum(b["count"] for b in summary["trend_buckets"]) > 5
        metrics = remediation_metrics({"range": "Last 180 days"}, user=admin)
        assert metrics["resolved"]["count"] > 10
        assert set(metrics["open"]["age_buckets"].values()) != {0}

    seen = {}
    real_render = pdf_renderer.render_pdf

    def spy(template, context):
        seen.update(context)
        return real_render(template, context)

    monkeypatch.setattr(pdf_renderer, "render_pdf", spy)
    h = auth_header(admin_user)
    resp = client.get("/api/reports/findings/export?format=pdf&pdf_layout=executive_summary", headers=h)
    assert resp.status_code == 200, resp.get_json()
    assert client.get(resp.get_json()["artifact"]["download_url"], headers=h).data.startswith(b"%PDF")
    for chart in ("severity_chart", "sla_chart", "trend_chart"):
        assert (seen.get(chart) or "").startswith("data:image/"), chart


def test_a_second_load_is_refused_and_reset_replaces_it(app):
    assert _run(app, "--yes").exit_code == 0
    again = _run(app, "--yes")
    assert again.exit_code != 0
    assert "already loaded" in again.output
    with app.app_context():
        before = Finding.query.count()

    reset = _run(app, "--reset", "--yes")
    assert reset.exit_code == 0, reset.output
    with app.app_context():
        assert Finding.query.count() == before
        assert Team.query.filter(Team.slug.in_(DEMO_SLUGS)).count() == 2


def test_it_asks_first_and_stops_on_no(app):
    with app.app_context():
        result = CliRunner().invoke(seed_demo_cli, [], input="n\n", obj=None)
    assert result.exit_code != 0
    assert "Aborted" in result.output
    with app.app_context():
        assert Team.query.filter(Team.slug.in_(DEMO_SLUGS)).count() == 0


def test_remove_takes_the_demo_away_and_leaves_real_data(app, admin_user, user_factory):
    with app.app_context():
        # A CVE that was in the catalog before: used, never changed or removed.
        existing = Vulnerability(cve_id="CVE-2021-44228", title="Our own Log4Shell record", severity="Critical")
        db.session.add(existing)
        db.session.commit()

    assert _run(app, "--yes").exit_code == 0

    with app.app_context():
        assert Vulnerability.query.filter_by(cve_id="CVE-2021-44228").one().title == "Our own Log4Shell record"
        payments = Team.query.filter_by(slug="demo-payments").one()
        # Real use of a CVE the demo added, after the fact.
        real_team = Team(slug="real", name="Real")
        db.session.add(real_team)
        db.session.flush()
        real_system = System(name="real-host", system_type="host", team_id=real_team.id)
        db.session.add(real_system)
        db.session.flush()
        rapid_reset = Vulnerability.query.filter_by(cve_id="CVE-2023-44487").one()
        db.session.add(
            Finding(vulnerability_id=rapid_reset.id, system_id=real_system.id, team_id=real_team.id, status="Open")
        )
        # Things people made inside the demo.
        demo_finding = Finding.query.filter_by(team_id=payments.id).first()
        db.session.add(FindingComment(finding_id=demo_finding.id, author_id=admin_user.id, body="looked at this"))
        saved = SavedVulnerabilityFilter(
            name="demo view", filter_json={"status": "Open"}, owner_id=admin_user.id, team_id=payments.id
        )
        db.session.add(saved)
        db.session.commit()
        saved_id = saved.id

    result = _run(app, "--remove", "--yes")
    assert result.exit_code == 0, result.output
    assert "Removed: 2 teams" in result.output

    with app.app_context():
        assert Team.query.filter(Team.slug.in_(DEMO_SLUGS)).count() == 0
        assert User.query.filter(User.username.in_([p[0] for p in PEOPLE])).count() == 0
        assert Product.query.count() == 0
        assert System.query.count() == 1
        assert Finding.query.count() == 1
        assert FindingComment.query.count() == 0
        assert Vulnerability.query.filter(Vulnerability.cve_id.is_(None)).count() == 0
        remaining = {v.cve_id for v in Vulnerability.query.all()}
        assert remaining == {"CVE-2021-44228", "CVE-2023-44487"}
        assert VulnerabilitySource.query.filter_by(source=DEMO_SOURCE).count() == 0
        assert db.session.get(SavedVulnerabilityFilter, saved_id).team_id is None
        assert db.session.get(User, admin_user.id) is not None

    # And it loads again afterwards, reusing what is in the catalog.
    again = _run(app, "--yes")
    assert again.exit_code == 0, again.output
    assert "2 already in the catalog" in again.output


@pytest.mark.parametrize("clash", ["team", "user"])
def test_it_never_touches_real_records_that_share_a_demo_name(app, clash):
    with app.app_context():
        if clash == "team":
            db.session.add(Team(slug="demo-payments", name="Our payments team"))
        else:
            db.session.add(User(username="demo.priya", email="priya@ourcompany.test", password_hash="x"))
        db.session.commit()

    for args in (("--yes",), ("--remove", "--yes")):
        result = _run(app, *args)
        if clash == "team" or args[0] != "--remove":
            assert result.exit_code != 0, result.output
            assert "Nothing was changed" in result.output or "nothing was" in result.output.lower()

    with app.app_context():
        assert Team.query.filter(Team.slug.in_(DEMO_SLUGS)).count() == (1 if clash == "team" else 0)
        if clash == "user":
            user = User.query.filter_by(username="demo.priya").one()
            assert user.email == "priya@ourcompany.test" and user.password_hash == "x"
        assert Finding.query.count() == 0
