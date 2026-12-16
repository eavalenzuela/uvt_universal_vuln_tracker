"""v4.10.0: a system's environment and criticality scale its findings' SLA."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from backend.database import db
from backend.models import Finding, Product, ProductVersion, SlaPolicy, System, SystemDeployment, Vulnerability
from backend.services.findings import resolve_finding_sla_days
from backend.services.sla import DEFAULT_SLA_POLICY, normalize_sla_policy, system_sla_factor
from backend.services.team_scope import ensure_default_team


def _policy(**factors):
    env = factors.get("environment", {})
    crit = factors.get("criticality", {})
    return normalize_sla_policy({"system_factors": {"environment": env, "criticality": crit}})


def test_factors_default_to_one_and_are_clamped():
    policy = normalize_sla_policy(None)
    assert set(policy["system_factors"]["environment"]) == {"production", "staging", "development", "test", "other"}
    assert all(v == 1.0 for v in policy["system_factors"]["environment"].values())
    assert all(v == 1.0 for v in policy["system_factors"]["criticality"].values())
    assert policy == normalize_sla_policy(DEFAULT_SLA_POLICY)
    odd = _policy(
        environment={"development": "3", "test": 99, "staging": 0, "production": "nope", "bogus": 2},
        criticality={"critical": float("nan")},
    )
    env = odd["system_factors"]["environment"]
    assert env["development"] == 3.0 and env["test"] == 10.0 and env["staging"] == 0.1
    assert env["production"] == 1.0 and "bogus" not in env
    assert odd["system_factors"]["criticality"]["critical"] == 1.0
    assert system_sla_factor(odd, "development", None) == 3.0
    assert system_sla_factor(odd, None, None) == 1.0


@pytest.fixture()
def world(app):
    with app.app_context():
        team = ensure_default_team()
        vuln = Vulnerability(title="Bug", cve_id="CVE-2099-8001", severity="Critical")  # 7 days by default
        dev = System(
            name="dev-01",
            system_type="host",
            identifier="dev-01",
            team_id=team.id,
            environment="development",
            criticality="low",
        )
        prod = System(
            name="prod-01",
            system_type="host",
            identifier="prod-01",
            team_id=team.id,
            environment="production",
            criticality="critical",
        )
        bare = System(name="bare-01", system_type="host", identifier="bare-01", team_id=team.id)
        db.session.add_all([vuln, dev, prod, bare])
        db.session.commit()
        return {"team": team.id, "vuln": vuln.id, "dev": dev.id, "prod": prod.id, "bare": bare.id}


def _days(app, world, system_key, policy):
    with app.app_context():
        f = Finding(vulnerability_id=world["vuln"], system_id=world[system_key], team_id=world["team"])
        f.vulnerability = db.session.get(Vulnerability, world["vuln"])
        f.system = db.session.get(System, world[system_key])
        days = resolve_finding_sla_days(f, policy)
        db.session.rollback()
        return days


def test_environment_and_criticality_multiply_rounded_up(app, world):
    policy = _policy(environment={"development": 2, "production": 1}, criticality={"critical": 0.5, "low": 1.5})
    assert _days(app, world, "dev", policy) == 21  # 7 x 2 x 1.5
    assert _days(app, world, "prod", policy) == 4  # 7 x 0.5 = 3.5, rounded up
    assert _days(app, world, "bare", policy) == 7  # no environment or criticality set
    assert _days(app, world, "prod", _policy(criticality={"critical": 0.1})) == 1  # never below a day


def test_product_override_is_the_base_that_gets_scaled(app, world):
    with app.app_context():
        product = Product(name="Portal", team_id=world["team"])
        db.session.add(product)
        db.session.flush()
        pv = ProductVersion(product_id=product.id, version="1.0")
        db.session.add(pv)
        db.session.flush()
        db.session.add(SystemDeployment(system_id=world["dev"], product_version_id=pv.id))
        db.session.commit()
        product_id = product.id
    policy = normalize_sla_policy(
        {
            "overrides": [{"product_id": product_id, "severity": "Critical", "days": 3}],
            "system_factors": {"environment": {"development": 2}},
        }
    )
    assert _days(app, world, "dev", policy) == 6  # min(7, 3) x 2


def test_api_round_trip_and_recompute(app, client, auth_header, admin_user, world):
    h = auth_header(admin_user)
    with app.app_context():
        first_seen = datetime(2026, 1, 1, tzinfo=timezone.utc)
        f = Finding(
            vulnerability_id=world["vuln"],
            system_id=world["dev"],
            team_id=world["team"],
            status="Open",
            first_seen_at=first_seen,
            sla_due_at=first_seen + timedelta(days=7),
        )
        db.session.add(f)
        db.session.commit()
        fid = f.id
    resp = client.put(
        "/api/sla_policy",
        json={
            "system_factors": {"environment": {"development": 2}},
            "recompute_open": True,
        },
        headers=h,
    )
    assert resp.status_code == 200, resp.get_json()
    body = resp.get_json()
    assert body["system_factors"]["environment"]["development"] == 2.0 and body["recomputed_count"] == 1
    assert client.get("/api/sla_policy", headers=h).get_json()["system_factors"]["environment"]["development"] == 2.0
    with app.app_context():
        due = db.session.get(Finding, fid).sla_due_at
        assert due.replace(tzinfo=timezone.utc) == datetime(2026, 1, 15, tzinfo=timezone.utc)  # 7 x 2


def test_changing_a_systems_environment_re_dates_its_open_findings(app, client, auth_header, admin_user, world):
    h = auth_header(admin_user)
    with app.app_context():
        db.session.add(
            SlaPolicy(
                policy_json=normalize_sla_policy(
                    {"system_factors": {"environment": {"development": 2, "production": 1}}}
                ),
                updated_by=admin_user.id,
            )
        )
        first_seen = datetime(2026, 1, 1, tzinfo=timezone.utc)
        open_f = Finding(
            vulnerability_id=world["vuln"],
            system_id=world["dev"],
            team_id=world["team"],
            status="Open",
            first_seen_at=first_seen,
            sla_due_at=first_seen + timedelta(days=14),
        )
        db.session.add(open_f)
        db.session.commit()
        fid = open_f.id
    resp = client.patch(f"/api/systems/{world['dev']}", json={"environment": "production"}, headers=h)
    assert resp.status_code == 200, resp.get_json()
    with app.app_context():
        due = db.session.get(Finding, fid).sla_due_at
        assert due.replace(tzinfo=timezone.utc) == datetime(2026, 1, 8, tzinfo=timezone.utc)  # 7 x 1
    # Other edits leave due dates alone.
    with app.app_context():
        db.session.get(Finding, fid).sla_due_at = datetime(2030, 1, 1, tzinfo=timezone.utc)
        db.session.commit()
    client.patch(f"/api/systems/{world['dev']}", json={"description": "renamed"}, headers=h)
    with app.app_context():
        assert db.session.get(Finding, fid).sla_due_at.year == 2030


def test_backend_and_frontend_agree_on_factor_options():
    import re
    from pathlib import Path

    from backend.models.systems import CRITICALITIES, ENVIRONMENTS

    src = (Path(__file__).resolve().parents[2] / "frontend/src/views/admin/adminSlaPolicyView.js").read_text()
    found = {
        key: re.findall(r'"([a-z]+)"', opts)
        for key, opts in re.findall(r'key: "(\w+)", title: "\w+", options: \[([^\]]*)\]', src)
    }
    assert found == {"environment": list(ENVIRONMENTS), "criticality": list(CRITICALITIES)}
