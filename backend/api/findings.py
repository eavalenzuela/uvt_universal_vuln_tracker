"""Findings: a vulnerability (CVE) in a specific system.

Workflow lives here: status, assignee, SLA, severity override, risk
acceptance with configurable Admin
sign-off, comments and evidence. Every route is scoped to the caller's teams.
"""

from __future__ import annotations

import hashlib
import os
import uuid
from datetime import UTC, datetime
from pathlib import Path

from flask import Blueprint, current_app, jsonify, request, send_file
from sqlalchemy import or_
from sqlalchemy.orm import selectinload
from werkzeug.utils import secure_filename

from ..auth import login_required, role_required
from ..database import db
from ..models import (
    AuditLog,
    Finding,
    FindingAttachment,
    FindingComment,
    User,
    UserTeam,
    Vulnerability,
)
from ..models.findings import FINDING_STATUSES, OPEN_FINDING_STATUSES, SEVERITIES
from ..services.audit import record_audit
from ..services.finding_notifications import trigger_finding_event
from ..services.findings import (
    apply_status,
    build_finding_query,
    clear_risk_acceptance,
    clear_risk_signoff,
    finding_json,
    get_finding_or_404,
    get_system_or_404,
    recompute_finding_sla,
)
from ..services.sla import get_sla_policy, risk_acceptance_active
from ..services.team_scope import is_admin, team_scope
from ..storage import storage_dir
from .validation import ValidationError, error_response, parse_iso_datetime_field

bp = Blueprint("findings_api", __name__, url_prefix="/api")

# Attachment policy. Deliberately an allowlist: evidence is uploaded by one
# user and downloaded by another, so anything the browser might execute in our
# origin (HTML, SVG) stays out regardless of Content-Disposition.
ALLOWED_ATTACHMENT_EXTS = frozenset(
    {
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".webp",
        ".txt",
        ".log",
        ".csv",
        ".json",
        ".xml",
        ".yaml",
        ".yml",
        ".pdf",
        ".zip",
        ".nessus",
        ".sarif",
    }
)
MAX_ATTACHMENT_BYTES = 25 * 1024 * 1024
# An acceptance that never expires is a way of losing a finding.
MAX_ACCEPTANCE_DAYS = 365

MAX_ATTACHMENTS_PER_FINDING = 25
MAX_BULK = 500
_TEXT_FIELDS = {"package_name": 255, "installed_version": 120, "fixed_version": 120, "location": 500, "details": 20000}


def _now():
    return datetime.now(UTC)


def _text(data, key, limit):
    value = data.get(key)
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValidationError(f"{key} must be a string", field=key)
    return value.strip()[:limit] or None


def _assignee_for(finding_team_id: int, user_id):
    """Assignees must be active members of the finding's team (or Admins)."""
    if user_id is None:
        return None
    if not isinstance(user_id, int):
        raise ValidationError("assigned_to must be a user id or null", field="assigned_to")
    user = db.session.get(User, user_id)
    if user is None or not user.is_active:
        raise ValidationError("assignee not found", field="assigned_to")
    if user.role != "Admin" and not UserTeam.query.filter_by(user_id=user.id, team_id=finding_team_id).first():
        raise ValidationError("assignee is not in this finding's team", field="assigned_to")
    if user.role == "Viewer":
        raise ValidationError("Viewers cannot be assigned findings", field="assigned_to")
    return user.id


def _lookup_vulnerability(data):
    """Vulnerabilities with a CVE id are shared knowledge, visible to all;
    CVE-less (internal) entries stay team-scoped until v4 step 5."""
    q = Vulnerability.query
    if data.get("vulnerability_id") is not None:
        if not isinstance(data["vulnerability_id"], int):
            raise ValidationError("vulnerability_id must be an integer", field="vulnerability_id")
        q = q.filter(Vulnerability.id == data["vulnerability_id"])
    elif isinstance(data.get("cve_id"), str) and data["cve_id"].strip():
        q = q.filter(Vulnerability.cve_id == data["cve_id"].strip().upper())
    else:
        raise ValidationError("vulnerability_id or cve_id is required", field="vulnerability_id")
    visible = or_(
        Vulnerability.cve_id.isnot(None),
        Vulnerability.id.in_(
            team_scope(db.session.query(Vulnerability.id), Vulnerability, request.user, allow_null_team=True)
        ),
    )
    return q.filter(visible).first()


def _set_severity_override(finding: Finding, data) -> None:
    override = data.get("severity_override")
    if override in (None, ""):
        finding.severity_override = None
        finding.severity_override_reason = None
        finding.severity_override_by = None
        finding.severity_override_at = None
        return
    if override not in SEVERITIES:
        raise ValidationError(f"severity_override must be one of {list(SEVERITIES)}", field="severity_override")
    reason = data.get("severity_override_reason")
    if not isinstance(reason, str) or len(reason.strip()) < 5:
        raise ValidationError(
            "Say why this system's severity differs from the vulnerability's (at least 5 characters).",
            field="severity_override_reason",
        )
    finding.severity_override = override
    finding.severity_override_reason = reason.strip()
    finding.severity_override_by = request.user.id
    finding.severity_override_at = _now()


def _emit_change_events(finding: Finding, before: dict, changed: dict) -> None:
    if "status" in changed:
        trigger_finding_event(
            finding,
            "status_change",
            actor_id=request.user.id,
            old_values={"status": before.get("status")},
            new_values={"status": finding.status},
        )
    if "assigned_to" in changed:
        trigger_finding_event(
            finding,
            "assignment_change",
            actor_id=request.user.id,
            old_values={"assigned_to": before.get("assigned_to")},
            new_values={"assigned_to": finding.assigned_to},
        )


# ---------------------------------------------------------------------------
# List / create / read / update / delete
# ---------------------------------------------------------------------------


@bp.get("/findings")
@login_required
def list_findings():
    """List findings visible to the caller.
    ---
    get:
      summary: List findings
      security:
        - BearerAuth: []
      parameters:
        - {in: query, name: status, schema: {type: string}, description: "Comma-separated: Open, In Progress, Resolved, Closed"}
        - {in: query, name: severity, schema: {type: string}, description: Comma-separated effective severities}
        - {in: query, name: system_id, schema: {type: string}, description: Comma-separated ids}
        - {in: query, name: vulnerability_id, schema: {type: string}, description: Comma-separated ids}
        - {in: query, name: team_id, schema: {type: string}}
        - {in: query, name: system_type, schema: {type: string}}
        - {in: query, name: environment, schema: {type: string}}
        - {in: query, name: assigned_to, schema: {type: string}, description: "A user id, 'me' or 'unassigned'"}
        - {in: query, name: sla_state, schema: {type: string}, description: "Comma-separated: breached, due_soon, on_track, accepted, met"}
        - {in: query, name: campaign_id, schema: {type: integer}}
        - {in: query, name: risk_accepted, schema: {type: boolean}}
        - {in: query, name: risk_signed_off, schema: {type: boolean}, description: "false = awaiting Admin sign-off"}
        - {in: query, name: known_exploited, schema: {type: boolean}}
        - {in: query, name: epss_min, schema: {type: number}}
        - {in: query, name: first_seen_from, schema: {type: string, format: date}}
        - {in: query, name: first_seen_to, schema: {type: string, format: date}}
        - {in: query, name: search, schema: {type: string}, description: "CVE id, title, system, package"}
        - {in: query, name: sort, schema: {type: string}}
        - {in: query, name: order, schema: {type: string, enum: [asc, desc]}}
        - {in: query, name: page, schema: {type: integer}}
        - {in: query, name: page_size, schema: {type: integer, maximum: 200}}
      responses:
        200:
          description: Page of findings
    """
    q, meta = build_finding_query(request.args)
    q = q.options(selectinload(Finding.vulnerability), selectinload(Finding.system), selectinload(Finding.assignee))
    page = q.paginate(page=meta["page"], per_page=meta["page_size"], error_out=False)
    policy = get_sla_policy()
    return jsonify(
        {
            "items": [finding_json(f, policy=policy) for f in page.items],
            "page": meta["page"],
            "page_size": meta["page_size"],
            "total": page.total,
        }
    )


@bp.get("/findings/summary")
@login_required
def findings_summary_view():
    """Dashboard numbers for findings visible to the caller.
    ---
    get:
      summary: Findings summary
      description: Accepts the same filters as GET /api/findings. SLA, risk and per-system figures cover open findings.
      security:
        - BearerAuth: []
      responses:
        200:
          description: >
            total, open_total, by_status, open_by_severity (effective), sla
            (breached/due_soon/on_track/accepted), open_by_system_type,
            top_systems, risk (awaiting_signoff, expiring_within_30_days),
            known_exploited_open, unassigned_open, new_last_7_days,
            resolved_last_7_days
    """
    from ..services.finding_reports import findings_summary

    return jsonify(findings_summary(request.args, request.user))


@bp.post("/findings")
@role_required("Admin", "Analyst")
def create_finding():
    """Record a vulnerability in a system.
    ---
    post:
      summary: Create a finding
      security:
        - BearerAuth: []
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              required: [system_id]
              properties:
                system_id: {type: integer}
                vulnerability_id: {type: integer}
                cve_id: {type: string, description: Alternative to vulnerability_id}
                status: {type: string}
                assigned_to: {type: integer}
                severity_override: {type: string}
                severity_override_reason: {type: string}
                package_name: {type: string}
                installed_version: {type: string}
                fixed_version: {type: string}
                location: {type: string}
                details: {type: string}
      responses:
        201:
          description: Created
        404:
          description: System or vulnerability not found
        409:
          description: The system already has a finding for this vulnerability
    """
    data = request.get_json(silent=True) or {}
    if not isinstance(data.get("system_id"), int):
        raise ValidationError("system_id is required", field="system_id")
    system = get_system_or_404(data["system_id"])
    vuln = _lookup_vulnerability(data)
    if vuln is None:
        return error_response("vulnerability not found", field="vulnerability_id", status_code=404)
    existing = Finding.query.filter_by(vulnerability_id=vuln.id, system_id=system.id).first()
    if existing is not None:
        return error_response(
            "This system already has a finding for this vulnerability.",
            field="vulnerability_id",
            details={"finding_id": existing.id},
            status_code=409,
        )

    now = _now()
    finding = Finding(
        vulnerability_id=vuln.id,
        system_id=system.id,
        team_id=system.team_id,
        status="Open",
        source="manual",
        first_seen_at=now,
        last_seen_at=now,
        created_by=request.user.id,
    )
    finding.vulnerability = vuln
    finding.system = system
    for key, limit in _TEXT_FIELDS.items():
        if key in data:
            setattr(finding, key, _text(data, key, limit))
    if data.get("status"):
        apply_status(finding, data["status"])
    if "assigned_to" in data:
        finding.assigned_to = _assignee_for(system.team_id, data.get("assigned_to"))
    if data.get("severity_override"):
        _set_severity_override(finding, data)
    db.session.add(finding)
    db.session.flush()
    recompute_finding_sla(finding)
    record_audit(
        "finding.create",
        "findings",
        finding.id,
        team_id=finding.team_id,
        new_values={
            "vulnerability_id": vuln.id,
            "cve_id": vuln.cve_id,
            "system_id": system.id,
            "status": finding.status,
        },
    )
    trigger_finding_event(finding, "finding_created", actor_id=request.user.id)
    if finding.assigned_to:
        trigger_finding_event(
            finding, "assignment_change", actor_id=request.user.id, new_values={"assigned_to": finding.assigned_to}
        )
    db.session.commit()
    return jsonify(finding_json(finding, detail=True)), 201


@bp.get("/findings/<int:finding_id>")
@login_required
def get_finding(finding_id: int):
    """Get a finding.
    ---
    get:
      summary: Get a finding
      security:
        - BearerAuth: []
      responses:
        200:
          description: The finding with vulnerability facts, system and risk/sign-off detail
        404:
          description: Not found or not visible
    """
    return jsonify(finding_json(get_finding_or_404(finding_id), detail=True))


@bp.get("/findings/<int:finding_id>/activity")
@login_required
def finding_activity(finding_id: int):
    """History of one finding: created, updated, reopened, auto-resolved,
    risk decisions (newest first, at most 250).
    ---
    get:
      summary: Finding activity
      security:
        - BearerAuth: []
      responses:
        200:
          description: "[{id, action, old_values, new_values, created_at, user}]"
        404:
          description: Not found or not visible
    """
    finding = get_finding_or_404(finding_id)
    logs = (
        AuditLog.query.filter(AuditLog.table_name == "findings", AuditLog.record_id == finding.id)
        .order_by(AuditLog.created_at.desc(), AuditLog.id.desc())
        .limit(250)
        .all()
    )
    return jsonify(
        [
            {
                "id": log.id,
                "action": log.action,
                "table_name": log.table_name,
                "old_values": log.old_values,
                "new_values": log.new_values,
                "created_at": log.created_at.isoformat() if log.created_at else None,
                "user": {"id": log.user.id, "username": log.user.username} if log.user else None,
            }
            for log in logs
        ]
    )


@bp.patch("/findings/<int:finding_id>")
@role_required("Admin", "Analyst")
def update_finding(finding_id: int):
    """Update status, assignee, severity override or location details.
    ---
    patch:
      summary: Update a finding
      security:
        - BearerAuth: []
      requestBody:
        content:
          application/json:
            schema:
              type: object
              properties:
                status: {type: string, enum: [Open, In Progress, Resolved, Closed]}
                assigned_to: {type: integer, nullable: true}
                severity_override: {type: string, nullable: true, description: null clears the override}
                severity_override_reason: {type: string, description: Required when setting an override}
                package_name: {type: string}
                installed_version: {type: string}
                fixed_version: {type: string}
                location: {type: string}
                details: {type: string}
      responses:
        200:
          description: Updated
    """
    finding = get_finding_or_404(finding_id)
    data = request.get_json(silent=True) or {}
    before = {
        "status": finding.status,
        "assigned_to": finding.assigned_to,
        "severity_override": finding.severity_override,
        **{k: getattr(finding, k) for k in _TEXT_FIELDS},
    }

    if "status" in data:
        apply_status(finding, data["status"])
    if "assigned_to" in data:
        finding.assigned_to = _assignee_for(finding.team_id, data.get("assigned_to"))
    if "severity_override" in data:
        _set_severity_override(finding, data)
    for key, limit in _TEXT_FIELDS.items():
        if key in data:
            setattr(finding, key, _text(data, key, limit))
    if finding.severity_override != before["severity_override"]:
        recompute_finding_sla(finding)

    after = {
        "status": finding.status,
        "assigned_to": finding.assigned_to,
        "severity_override": finding.severity_override,
        **{k: getattr(finding, k) for k in _TEXT_FIELDS},
    }
    changed = {k: after[k] for k in after if after[k] != before[k]}
    if changed:
        if "severity_override" in changed:
            changed["severity_override_reason"] = finding.severity_override_reason
        record_audit(
            "finding.update",
            "findings",
            finding.id,
            team_id=finding.team_id,
            old_values={k: before.get(k) for k in changed if k in before},
            new_values=changed,
        )
    _emit_change_events(finding, before, changed)
    db.session.commit()
    return jsonify(finding_json(finding, detail=True))


@bp.delete("/findings/<int:finding_id>")
@role_required("Admin", "Analyst")
def delete_finding(finding_id: int):
    """Delete a finding (e.g. a false positive recorded by mistake).
    ---
    delete:
      summary: Delete a finding
      security:
        - BearerAuth: []
      responses:
        204:
          description: Deleted
    """
    finding = get_finding_or_404(finding_id)
    paths = [a.storage_path for a in finding.attachments]
    record_audit(
        "finding.delete",
        "findings",
        finding.id,
        team_id=finding.team_id,
        old_values={
            "vulnerability_id": finding.vulnerability_id,
            "system_id": finding.system_id,
            "status": finding.status,
        },
    )
    db.session.delete(finding)
    db.session.commit()
    for path in paths:
        Path(path).unlink(missing_ok=True)
    return "", 204


@bp.post("/findings/bulk")
@role_required("Admin", "Analyst")
def bulk_update_findings():
    """Set status and/or assignee on many findings at once.
    ---
    post:
      summary: Bulk-update findings
      security:
        - BearerAuth: []
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              required: [ids]
              properties:
                ids: {type: array, items: {type: integer}, maxItems: 500}
                status: {type: string}
                assigned_to: {type: integer, nullable: true}
      responses:
        200:
          description: "{updated: n, not_found: [ids], errors: [{id, error}]}"
    """
    data = request.get_json(silent=True) or {}
    ids = data.get("ids")
    if not isinstance(ids, list) or not ids or not all(isinstance(i, int) for i in ids):
        raise ValidationError("ids must be a non-empty list of integers", field="ids")
    if len(ids) > MAX_BULK:
        raise ValidationError(f"at most {MAX_BULK} findings per request", field="ids")
    if "status" not in data and "assigned_to" not in data:
        raise ValidationError("give status and/or assigned_to", field="status")
    if "status" in data and data["status"] not in FINDING_STATUSES:
        raise ValidationError(f"status must be one of {list(FINDING_STATUSES)}", field="status")

    rows = team_scope(Finding.query, Finding, request.user).filter(Finding.id.in_(set(ids))).all()
    found = {f.id for f in rows}
    errors, updated = [], 0
    for finding in rows:
        before_bulk = {"status": finding.status, "assigned_to": finding.assigned_to}
        try:
            changes = {}
            if "assigned_to" in data:
                new_assignee = _assignee_for(finding.team_id, data.get("assigned_to"))
                if new_assignee != finding.assigned_to:
                    changes["assigned_to"] = new_assignee
                    finding.assigned_to = new_assignee
            if "status" in data and data["status"] != finding.status:
                changes["status"] = data["status"]
                apply_status(finding, data["status"])
        except ValidationError as exc:
            errors.append({"id": finding.id, "error": exc.error})
            continue
        if changes:
            updated += 1
            record_audit("finding.bulk_update", "findings", finding.id, team_id=finding.team_id, new_values=changes)
            _emit_change_events(finding, before_bulk, changes)
    db.session.commit()
    return jsonify({"updated": updated, "not_found": sorted(set(ids) - found), "errors": errors})


# ---------------------------------------------------------------------------
# Risk acceptance and Admin sign-off
# ---------------------------------------------------------------------------


@bp.post("/findings/<int:finding_id>/risk-acceptance")
@role_required("Admin", "Analyst")
def accept_finding_risk(finding_id: int):
    """Request risk acceptance. Configured severities require independent
    Admin approval before the SLA pauses. Replacing a decision clears sign-off.
    ---
    post:
      summary: Accept a finding's risk
      security:
        - BearerAuth: []
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              required: [reason, until]
              properties:
                reason: {type: string, minLength: 10}
                until: {type: string, format: date-time, description: At most 365 days ahead}
      responses:
        200:
          description: Accepted
        400:
          description: Missing reason or expiry, or expiry out of range
    """
    finding = get_finding_or_404(finding_id, lock=True)
    data = request.get_json(silent=True) or {}
    reason = data.get("reason")
    if not isinstance(reason, str) or len(reason.strip()) < 10:
        return error_response(
            "Give a reason of at least 10 characters: this is the record of why the finding was not fixed.",
            field="reason",
        )
    until, err = parse_iso_datetime_field(data.get("until"), field="until")
    if err:
        return err
    if until is None:
        return error_response(
            "An acceptance must have an expiry date, so the decision comes back for review.", field="until"
        )
    now = _now()
    if until <= now:
        return error_response("Expiry must be in the future", field="until")
    if (until - now).days > MAX_ACCEPTANCE_DAYS:
        return error_response(f"Acceptances may run for at most {MAX_ACCEPTANCE_DAYS} days.", field="until")
    if finding.status not in OPEN_FINDING_STATUSES:
        return error_response("Only open findings can have their risk accepted.", field="status", status_code=409)

    had_signoff = finding.risk_signoff_at is not None
    clear_risk_signoff(finding)
    finding.risk_approval_required = finding.effective_severity in current_app.config["RISK_APPROVAL_SEVERITIES"]
    finding.risk_accepted = not finding.risk_approval_required
    finding.risk_accepted_at = now
    finding.risk_accepted_until = until
    finding.risk_accepted_by = request.user.id
    finding.risk_acceptance_reason = reason.strip()
    record_audit(
        "finding.risk_requested" if finding.risk_approval_required else "finding.risk_accepted",
        "findings",
        finding.id,
        team_id=finding.team_id,
        new_values={
            "until": until.isoformat(),
            "reason": finding.risk_acceptance_reason,
            "previous_signoff_cleared": had_signoff,
        },
    )
    db.session.commit()
    return jsonify(finding_json(finding, detail=True))


@bp.delete("/findings/<int:finding_id>/risk-acceptance")
@role_required("Admin", "Analyst")
def revoke_finding_risk(finding_id: int):
    """Revoke a risk acceptance (and its sign-off). The SLA clock resumes.
    ---
    delete:
      summary: Revoke a finding's risk acceptance
      security:
        - BearerAuth: []
      responses:
        200:
          description: Revoked
    """
    finding = get_finding_or_404(finding_id, lock=True)
    if not (finding.risk_accepted or finding.risk_approval_required):
        return error_response("This finding has no risk acceptance.", status_code=409)
    old = {
        "until": finding.risk_accepted_until.isoformat() if finding.risk_accepted_until else None,
        "reason": finding.risk_acceptance_reason,
        "signed_off_by": finding.risk_signoff_by,
    }
    clear_risk_acceptance(finding)
    record_audit("finding.risk_revoked", "findings", finding.id, team_id=finding.team_id, old_values=old)
    db.session.commit()
    return jsonify(finding_json(finding, detail=True))


@bp.post("/findings/<int:finding_id>/risk-signoff")
@role_required("Admin")
def sign_off_finding_risk(finding_id: int):
    """Record Admin review and activate a pending gated acceptance.
    ---
    post:
      summary: Sign off a risk acceptance (Admin)
      security:
        - BearerAuth: []
      requestBody:
        content:
          application/json:
            schema:
              type: object
              properties:
                note: {type: string}
      responses:
        200:
          description: Signed off
        409:
          description: No active acceptance to sign off
    """
    finding = get_finding_or_404(finding_id, lock=True)
    if finding.risk_approval_required:
        if finding.risk_accepted_by == request.user.id:
            return error_response("A different Admin must approve this request.", status_code=403)
        if (
            finding.status not in OPEN_FINDING_STATUSES
            or not finding.risk_accepted_until
            or finding.risk_accepted_until <= _now()
        ):
            return error_response("This request has expired or the finding is no longer unresolved.", status_code=409)
        if finding.risk_signoff_at:
            return error_response("Already approved.", status_code=409)
    elif not risk_acceptance_active(finding):
        return error_response("There is no active risk acceptance to sign off.", status_code=409)
    note = (request.get_json(silent=True) or {}).get("note")
    if note is not None and not isinstance(note, str):
        raise ValidationError("note must be a string", field="note")
    finding.risk_accepted = True
    finding.risk_signoff_by = request.user.id
    finding.risk_signoff_at = _now()
    finding.risk_signoff_note = (note or "").strip() or None
    record_audit(
        "finding.risk_signed_off",
        "findings",
        finding.id,
        team_id=finding.team_id,
        new_values={
            "note": finding.risk_signoff_note,
            "acceptance_until": finding.risk_accepted_until.isoformat() if finding.risk_accepted_until else None,
            "accepted_by": finding.risk_accepted_by,
        },
    )
    db.session.commit()
    return jsonify(finding_json(finding, detail=True))


@bp.delete("/findings/<int:finding_id>/risk-signoff")
@role_required("Admin")
def withdraw_finding_signoff(finding_id: int):
    """Withdraw sign-off. Gated decisions become pending again.
    ---
    delete:
      summary: Withdraw a risk sign-off (Admin)
      security:
        - BearerAuth: []
      responses:
        200:
          description: Withdrawn
    """
    finding = get_finding_or_404(finding_id, lock=True)
    if finding.risk_signoff_at is None:
        return error_response("This acceptance has not been signed off.", status_code=409)
    old = {"signed_off_by": finding.risk_signoff_by, "note": finding.risk_signoff_note}
    clear_risk_signoff(finding)
    if finding.risk_approval_required:
        finding.risk_accepted = False
    record_audit("finding.risk_signoff_withdrawn", "findings", finding.id, team_id=finding.team_id, old_values=old)
    db.session.commit()
    return jsonify(finding_json(finding, detail=True))


# ---------------------------------------------------------------------------
# Comments
# ---------------------------------------------------------------------------


def _comment_json(c: FindingComment) -> dict:
    return {
        "id": c.id,
        "finding_id": c.finding_id,
        "body": c.body,
        "author_id": c.author_id,
        "author_username": c.author.username if c.author else None,
        "created_at": c.created_at.isoformat() if c.created_at else None,
        "updated_at": c.updated_at.isoformat() if c.updated_at else None,
    }


@bp.get("/findings/<int:finding_id>/comments")
@login_required
def list_finding_comments(finding_id: int):
    """List a finding's comments, oldest first.
    ---
    get:
      summary: List finding comments
      security:
        - BearerAuth: []
      responses:
        200:
          description: Comments
    """
    finding = get_finding_or_404(finding_id)
    rows = (
        FindingComment.query.filter_by(finding_id=finding.id)
        .order_by(FindingComment.created_at, FindingComment.id)
        .all()
    )
    return jsonify({"items": [_comment_json(c) for c in rows]})


@bp.post("/findings/<int:finding_id>/comments")
@role_required("Admin", "Analyst")
def add_finding_comment(finding_id: int):
    """Comment on a finding.
    ---
    post:
      summary: Add a finding comment
      security:
        - BearerAuth: []
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              required: [body]
              properties:
                body: {type: string, maxLength: 20000}
      responses:
        201:
          description: Created
    """
    finding = get_finding_or_404(finding_id)
    body = (request.get_json(silent=True) or {}).get("body")
    if not isinstance(body, str) or not body.strip():
        raise ValidationError("body is required", field="body")
    if len(body) > 20000:
        raise ValidationError("body must be at most 20000 characters", field="body")
    comment = FindingComment(finding_id=finding.id, author_id=request.user.id, body=body.strip())
    db.session.add(comment)
    db.session.flush()
    record_audit(
        "finding.comment_add",
        "finding_comments",
        comment.id,
        team_id=finding.team_id,
        new_values={"finding_id": finding.id},
    )
    db.session.commit()
    return jsonify(_comment_json(comment)), 201


@bp.delete("/findings/<int:finding_id>/comments/<int:comment_id>")
@role_required("Admin", "Analyst")
def delete_finding_comment(finding_id: int, comment_id: int):
    """Delete a comment (its author or an Admin).
    ---
    delete:
      summary: Delete a finding comment
      security:
        - BearerAuth: []
      responses:
        204:
          description: Deleted
    """
    finding = get_finding_or_404(finding_id)
    comment = FindingComment.query.filter_by(id=comment_id, finding_id=finding.id).first()
    if comment is None:
        return error_response("Comment not found", status_code=404)
    if comment.author_id != request.user.id and not is_admin(request.user):
        return error_response("Only the author or an Admin can delete this comment.", status_code=403)
    record_audit(
        "finding.comment_delete",
        "finding_comments",
        comment.id,
        team_id=finding.team_id,
        old_values={"finding_id": finding.id, "author_id": comment.author_id},
    )
    db.session.delete(comment)
    db.session.commit()
    return "", 204


# ---------------------------------------------------------------------------
# Evidence attachments (same policy as vulnerability attachments)
# ---------------------------------------------------------------------------


def _attachment_json(row: FindingAttachment) -> dict:
    return {
        "id": row.id,
        "finding_id": row.finding_id,
        "filename": row.filename,
        "content_type": row.content_type,
        "size_bytes": row.size_bytes,
        "sha256": row.sha256,
        "description": row.description,
        "uploaded_by": row.uploaded_by,
        "uploader_username": row.uploader.username if row.uploader else None,
        "created_at": row.created_at.isoformat() if row.created_at else None,
        "download_url": f"/api/findings/{row.finding_id}/attachments/{row.id}/download",
    }


@bp.get("/findings/<int:finding_id>/attachments")
@login_required
def list_finding_attachments(finding_id: int):
    """List a finding's attachments.
    ---
    get:
      summary: List finding attachments
      security:
        - BearerAuth: []
      responses:
        200:
          description: Attachments
    """
    finding = get_finding_or_404(finding_id)
    rows = FindingAttachment.query.filter_by(finding_id=finding.id).order_by(FindingAttachment.created_at.desc()).all()
    return jsonify({"items": [_attachment_json(r) for r in rows]})


@bp.post("/findings/<int:finding_id>/attachments")
@role_required("Admin", "Analyst")
def upload_finding_attachment(finding_id: int):
    """Attach evidence to a finding (multipart field ``file``).
    ---
    post:
      summary: Upload a finding attachment
      security:
        - BearerAuth: []
      requestBody:
        required: true
        content:
          multipart/form-data:
            schema:
              type: object
              properties:
                file: {type: string, format: binary}
                description: {type: string}
      responses:
        201:
          description: Stored
        400:
          description: Missing file, disallowed type, or too large
    """
    finding = get_finding_or_404(finding_id)
    if FindingAttachment.query.filter_by(finding_id=finding.id).count() >= MAX_ATTACHMENTS_PER_FINDING:
        return error_response(f"This finding already has the maximum of {MAX_ATTACHMENTS_PER_FINDING} attachments.")
    file = request.files.get("file") if request.files else None
    if file is None or not file.filename:
        return error_response("A file is required (multipart field 'file')", field="file")
    filename = secure_filename(file.filename)
    ext = os.path.splitext(filename)[1].lower()
    if ext not in ALLOWED_ATTACHMENT_EXTS:
        return error_response(
            f"'{ext or 'no extension'}' is not an accepted attachment type. "
            f"Allowed: {', '.join(sorted(ALLOWED_ATTACHMENT_EXTS))}",
            field="file",
        )
    data = file.read()
    if not data:
        return error_response("The file is empty", field="file")
    if len(data) > MAX_ATTACHMENT_BYTES:
        return error_response(
            f"Attachments must be {MAX_ATTACHMENT_BYTES // (1024 * 1024)} MB or smaller", field="file"
        )

    digest = hashlib.sha256(data).hexdigest()
    target = storage_dir("FINDING_ATTACHMENT_DIR", "finding_attachments") / f"{uuid.uuid4().hex}{ext}"
    target.write_bytes(data)
    description = request.form.get("description")
    row = FindingAttachment(
        finding_id=finding.id,
        filename=filename[:255],
        content_type=(file.mimetype or "application/octet-stream")[:120],
        size_bytes=len(data),
        sha256=digest,
        storage_path=str(target),
        description=(description.strip()[:500] or None) if description else None,
        uploaded_by=request.user.id,
    )
    db.session.add(row)
    db.session.flush()
    record_audit(
        "finding.attachment_add",
        "finding_attachments",
        row.id,
        team_id=finding.team_id,
        new_values={"finding_id": finding.id, "filename": row.filename, "sha256": digest},
    )
    db.session.commit()
    return jsonify(_attachment_json(row)), 201


@bp.get("/findings/<int:finding_id>/attachments/<int:attachment_id>/download")
@login_required
def download_finding_attachment(finding_id: int, attachment_id: int):
    """Download an attachment (always as a file, never rendered).
    ---
    get:
      summary: Download a finding attachment
      security:
        - BearerAuth: []
      responses:
        200:
          description: The file
    """
    finding = get_finding_or_404(finding_id)
    row = FindingAttachment.query.filter_by(id=attachment_id, finding_id=finding.id).first()
    if row is None or not Path(row.storage_path).exists():
        return error_response("Attachment not found", status_code=404)
    return send_file(
        row.storage_path, mimetype="application/octet-stream", as_attachment=True, download_name=row.filename
    )


@bp.delete("/findings/<int:finding_id>/attachments/<int:attachment_id>")
@role_required("Admin", "Analyst")
def delete_finding_attachment(finding_id: int, attachment_id: int):
    """Delete an attachment.
    ---
    delete:
      summary: Delete a finding attachment
      security:
        - BearerAuth: []
      responses:
        204:
          description: Deleted
    """
    finding = get_finding_or_404(finding_id)
    row = FindingAttachment.query.filter_by(id=attachment_id, finding_id=finding.id).first()
    if row is None:
        return error_response("Attachment not found", status_code=404)
    try:
        Path(row.storage_path).unlink(missing_ok=True)
    except OSError:
        current_app.logger.warning("Could not remove attachment file %s", row.storage_path)
    record_audit(
        "finding.attachment_delete",
        "finding_attachments",
        row.id,
        team_id=finding.team_id,
        old_values={"finding_id": finding.id, "filename": row.filename},
    )
    db.session.delete(row)
    db.session.commit()
    return "", 204
