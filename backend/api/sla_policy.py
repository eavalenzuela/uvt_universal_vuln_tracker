from datetime import datetime, timedelta, timezone

from flask import Blueprint, jsonify, request
from sqlalchemy import update

from ..database import db
from ..auth import login_required, role_required
from ..models import SlaPolicy, Vulnerability
from ..services.audit import log_audit_event
from ..services.sla import get_sla_policy, normalize_sla_policy, resolve_sla_days

OPEN_STATUSES = ("Open", "In Progress")

bp = Blueprint("sla_policy_api", __name__, url_prefix="/api")


@bp.get("/sla_policy")
@login_required
def get_policy():
    """Get the current SLA policy.
    ---
    get:
      summary: Get the current SLA policy
      security:
        - BearerAuth: []
      responses:
        200:
          description: Success
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/SlaPolicy'
    """
    return jsonify(get_sla_policy())


@bp.put("/sla_policy")
@role_required("Admin")
def update_policy():
    """Update the SLA policy.
    ---
    put:
      summary: Update the SLA policy
      security:
        - BearerAuth: []
      requestBody:
        required: true
        content:
          application/json:
            schema:
              allOf:
                - $ref: '#/components/schemas/SlaPolicy'
                - type: object
                  properties:
                    recompute_open:
                      type: boolean
                      description: Also recalculate due dates of open / in-progress vulnerabilities and findings under the new policy
      responses:
        200:
          description: SLA policy updated (plus recomputed_count and recomputed_findings when recompute_open was set)
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/SlaPolicy'
    """
    payload = request.get_json(silent=True) or {}
    recompute_open = payload.pop("recompute_open", False) is True
    normalized = normalize_sla_policy(payload)
    row = SlaPolicy.query.order_by(SlaPolicy.id.desc()).first()
    old_values = row.policy_json if row else None
    if not row:
        row = SlaPolicy(policy_json=normalized, updated_by=request.user.id)
        db.session.add(row)
    else:
        row.policy_json = normalized
        row.updated_by = request.user.id

    db.session.add(log_audit_event(
        actor_id=request.user.id,
        action="UPDATE",
        resource="sla_policies",
        record_id=row.id,
        old_values=old_values,
        new_values=normalized,
    ))
    recomputed = None
    if recompute_open:
        # A policy change used to apply to new findings only, so open ones
        # kept due dates from whatever policy was in force when they arrived.
        # A Core UPDATE that sets updated_at to itself: a policy change is not
        # an edit to each finding, and bumping updated_at would float every
        # open finding to the top of "Last updated".
        recomputed = 0
        open_vulns = Vulnerability.query.filter(Vulnerability.status.in_(OPEN_STATUSES)).order_by(Vulnerability.id).all()
        for vuln in open_vulns:
            created = vuln.created_at or datetime.now(timezone.utc)
            due = created + timedelta(days=resolve_sla_days(vuln, policy=normalized))
            db.session.execute(
                update(Vulnerability)
                .where(Vulnerability.id == vuln.id)
                .values(sla_due_at=due, updated_at=Vulnerability.updated_at)
                .execution_options(synchronize_session=False)
            )
            recomputed += 1
        findings_recomputed = _recompute_open_findings(normalized)
    db.session.commit()
    if recomputed is None:
        return jsonify(normalized)
    return jsonify({**normalized, "recomputed_count": recomputed, "recomputed_findings": findings_recomputed})


def _recompute_open_findings(policy: dict) -> int:
    """Re-date open findings under ``policy`` without touching updated_at."""
    from ..models import Finding
    from ..models.findings import OPEN_FINDING_STATUSES
    from ..services.findings import resolve_finding_sla_days

    count = 0
    for finding in Finding.query.filter(Finding.status.in_(OPEN_FINDING_STATUSES)).order_by(Finding.id).all():
        start = finding.first_seen_at or finding.created_at or datetime.now(timezone.utc)
        if start.tzinfo is None:
            start = start.replace(tzinfo=timezone.utc)
        due = start + timedelta(days=resolve_finding_sla_days(finding, policy))
        db.session.execute(
            update(Finding)
            .where(Finding.id == finding.id)
            .values(sla_due_at=due, updated_at=Finding.updated_at)
            .execution_options(synchronize_session=False)
        )
        count += 1
    return count
