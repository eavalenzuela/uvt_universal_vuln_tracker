"""A rule's product scope matches a finding through what its system runs
(SystemDeployment -> ProductVersion -> Product)."""

from sqlalchemy import event

from backend.auth import create_user
from backend.database import db
from backend.models import (
    Finding,
    NotificationRule,
    Product,
    ProductVersion,
    System,
    SystemDeployment,
    Vulnerability,
)
from backend.services.finding_notifications import rule_applies
from backend.services.team_scope import add_membership, ensure_default_team


def _seed():
    admin = create_user("admin_scope", "admin_scope@example.com", "secret-pass-12", role="Admin")
    add_membership(admin.id, ensure_default_team().id)  # an Admin's assignment
    db.session.commit()
    db.session.flush()
    vuln = Vulnerability(title="Scoped vuln", severity="High")
    system = System(name="host-1", system_type="host", identifier="host-1", team_id=ensure_default_team().id)
    db.session.add_all([vuln, system])
    db.session.flush()
    finding = Finding(vulnerability_id=vuln.id, system_id=system.id, team_id=system.team_id, status="Open")
    db.session.add(finding)
    db.session.flush()
    return admin, system, finding


def _rule(admin_id: int, product_scope):
    rule = NotificationRule(
        name="scope rule",
        delivery_adapter="email",
        delivery_config={},
        severity_threshold="Low",
        product_scope=product_scope,
        frequency_days=1,
        escalation_after_days=1,
        channels=[],
        recipients=["owner@example.com"],
        created_by=admin_id,
        is_enabled=True,
    )
    db.session.add(rule)
    db.session.flush()
    return rule


def _deploy(system_id: int, product_id: int, version: str = "1.0.0"):
    pv = ProductVersion(product_id=product_id, version=version)
    db.session.add(pv)
    db.session.flush()
    db.session.add(SystemDeployment(system_id=system_id, product_version_id=pv.id))
    db.session.flush()


def test_unscoped_rule_applies(app):
    with app.app_context():
        admin, _, finding = _seed()
        assert rule_applies(_rule(admin.id, product_scope=[]), finding) is True


def test_scoped_rule_follows_the_systems_deployments(app):
    with app.app_context():
        admin, system, finding = _seed()
        in_scope = Product(name="In Scope Product", created_by=admin.id, team_id=ensure_default_team().id)
        out_scope = Product(name="Out Scope Product", created_by=admin.id, team_id=ensure_default_team().id)
        db.session.add_all([in_scope, out_scope])
        db.session.flush()
        _deploy(system.id, out_scope.id)

        assert rule_applies(_rule(admin.id, product_scope=[in_scope.id]), finding) is False
        assert rule_applies(_rule(admin.id, product_scope=[out_scope.id]), finding) is True
        assert rule_applies(_rule(admin.id, product_scope=["junk"]), finding) is False


def test_scope_check_is_one_query_for_many_deployments(app):
    with app.app_context():
        admin, system, finding = _seed()
        others = [
            Product(name=f"Other Product {idx}", created_by=admin.id, team_id=ensure_default_team().id)
            for idx in range(60)
        ]
        scoped = Product(name="Scoped Product", created_by=admin.id, team_id=ensure_default_team().id)
        db.session.add_all(others + [scoped])
        db.session.flush()
        for idx, product in enumerate(others):
            _deploy(system.id, product.id, version=f"1.{idx}.0")
        _deploy(system.id, scoped.id, version="9.9.9")
        rule = _rule(admin.id, product_scope=[scoped.id])
        assert finding.vulnerability is not None  # loaded up front: the count is about the scope check

        selects = []

        def _before(conn, cursor, statement, parameters, context, executemany):
            if statement.lstrip().upper().startswith("SELECT"):
                selects.append(statement)

        event.listen(db.engine, "before_cursor_execute", _before)
        try:
            assert rule_applies(rule, finding) is True
        finally:
            event.remove(db.engine, "before_cursor_execute", _before)
        assert len(selects) == 1
