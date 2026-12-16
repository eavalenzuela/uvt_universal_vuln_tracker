"""Watchers of a vulnerability: users who get an in-app notification when
its catalog entry changes. (Until v4.6.1 this module also held bulk status
and assignee edits; that work is on findings: PATCH /api/findings/bulk.)
"""

from flask import Blueprint, jsonify, request
from sqlalchemy import asc

from ..database import db
from ..models import VulnerabilityWatcher, User
from ..auth import login_required, role_required
from ..services.team_scope import can_see_vulnerability, get_vulnerability_or_404, person_visible, teammate_ids
from .validation import ValidationError, error_response, parse_int
from ..serializers.vulnerability_serializers import serialize_watcher

bp = Blueprint("vuln_watchers_api", __name__, url_prefix="/api")


def _serialize_watcher(watcher):
    return serialize_watcher(watcher)


@bp.get("/vulnerabilities/<int:vuln_id>/watchers")
@login_required
def list_vulnerability_watchers(vuln_id: int):
    """List watchers for a vulnerability.
    ---
    get:
      summary: List watchers for a vulnerability
      security:
        - BearerAuth: []
      parameters:
        - in: path
          name: vuln_id
          required: true
          schema:
            type: integer
      responses:
        200:
          description: Array of watchers ordered by creation time
          content:
            application/json:
              schema:
                type: array
                items:
                  $ref: '#/components/schemas/VulnerabilityWatcher'
        401:
          description: Unauthorized
        404:
          description: Vulnerability not found
    """
    get_vulnerability_or_404(vuln_id)
    watchers = (
        VulnerabilityWatcher.query.filter_by(vulnerability_id=vuln_id)
        .order_by(asc(VulnerabilityWatcher.created_at), asc(VulnerabilityWatcher.id))
        .all()
    )
    # v4.7.1: a shared CVE is watched by people in many teams; each caller
    # sees only their teammates (and Admins). Admins see everyone.
    mates = teammate_ids(request.user)
    return jsonify(
        [_serialize_watcher(w) for w in watchers if person_visible(request.user, w.user_id, teammates=mates)]
    )


@bp.post("/vulnerabilities/<int:vuln_id>/watch")
@role_required("Admin", "Analyst")
def watch_vulnerability(vuln_id: int):
    """Add a watcher to a vulnerability.
    ---
    post:
      summary: Watch a vulnerability
      security:
        - BearerAuth: []
      parameters:
        - in: path
          name: vuln_id
          required: true
          schema:
            type: integer
      requestBody:
        required: false
        content:
          application/json:
            schema:
              type: object
              properties:
                user_id:
                  type: integer
                  description: User ID to add as watcher (defaults to current user; only admins can set other users)
      responses:
        200:
          description: User is already watching (returns existing watcher)
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/VulnerabilityWatcher'
        201:
          description: Watcher created
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/VulnerabilityWatcher'
        400:
          description: Invalid user_id
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Error'
        401:
          description: Unauthorized
        403:
          description: Forbidden — requires Admin or Analyst role; only admins can add watchers for other users
        404:
          description: Vulnerability or user not found
    """
    vuln = get_vulnerability_or_404(vuln_id)
    data = request.get_json(silent=True) or {}
    requested_user_id = data.get("user_id", request.user.id)
    try:
        user_id = parse_int(requested_user_id, field="user_id", minimum=1, required=True)
    except ValidationError as exc:
        return error_response(exc.error, field=exc.field, details=exc.details)

    if request.user.role != "Admin" and user_id != request.user.id:
        return error_response("Only admins can add watchers for other users", status_code=403)

    user = db.session.get(User, user_id)
    if not user:
        return error_response("User not found", field="user_id", status_code=404)
    if not can_see_vulnerability(user, vuln):
        return error_response("That user cannot see this vulnerability", field="user_id", status_code=400)

    existing = VulnerabilityWatcher.query.filter_by(vulnerability_id=vuln_id, user_id=user_id).first()
    if existing:
        return jsonify(_serialize_watcher(existing))

    watcher = VulnerabilityWatcher(vulnerability_id=vuln_id, user_id=user_id, added_by=request.user.id)
    db.session.add(watcher)
    db.session.commit()
    return jsonify(_serialize_watcher(watcher)), 201


@bp.delete("/vulnerabilities/<int:vuln_id>/watch/<int:user_id>")
@role_required("Admin", "Analyst")
def unwatch_vulnerability(vuln_id: int, user_id: int):
    """Remove a watcher from a vulnerability.
    ---
    delete:
      summary: Unwatch a vulnerability
      security:
        - BearerAuth: []
      parameters:
        - in: path
          name: vuln_id
          required: true
          schema:
            type: integer
        - in: path
          name: user_id
          required: true
          schema:
            type: integer
      responses:
        200:
          description: Watcher removed (or was not watching)
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Ok'
        401:
          description: Unauthorized
        403:
          description: Forbidden — requires Admin or Analyst role; only admins can remove watchers for other users
        404:
          description: Vulnerability not found
    """
    get_vulnerability_or_404(vuln_id)
    if request.user.role != "Admin" and user_id != request.user.id:
        return error_response("Only admins can remove watchers for other users", status_code=403)

    watcher = VulnerabilityWatcher.query.filter_by(vulnerability_id=vuln_id, user_id=user_id).first()
    if not watcher:
        return jsonify({"ok": True})

    db.session.delete(watcher)
    db.session.commit()
    return jsonify({"ok": True})
