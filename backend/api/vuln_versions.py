from flask import abort, Blueprint, jsonify, request

from ..database import db
from ..models import (
    ProductVersion,
    User,
    UserTeam,
    Vulnerability,
    VulnerabilityVersion,
)
from ..auth import role_required
from ..services.team_scope import get_vulnerability_or_404, product_version_visible
from ..services.audit import record_audit
from ..services.deployment_findings import sync_for_product_versions
from ..services.sla import app_link_json
from .validation import ValidationError, error_response, parse_iso_datetime_field

bp = Blueprint("vuln_versions_api", __name__, url_prefix="/api")


def _validate_link_owner(mapping: VulnerabilityVersion, owner_id):
    """An app-level owner must be an active, non-Viewer member of the
    product's team (Admins may own anything)."""
    if owner_id is None:
        return None
    if not isinstance(owner_id, int) or isinstance(owner_id, bool):
        raise ValidationError("owner_id must be a user id or null", field="owner_id")
    user = db.session.get(User, owner_id)
    if user is None or not user.is_active:
        raise ValidationError("owner not found", field="owner_id")
    if user.role == "Viewer":
        raise ValidationError("Viewers cannot own vulnerabilities", field="owner_id")
    product = mapping.product_version.product if mapping.product_version else None
    team_id = getattr(product, "team_id", None)
    if (
        user.role != "Admin"
        and team_id is not None
        and not UserTeam.query.filter_by(user_id=user.id, team_id=team_id).first()
    ):
        raise ValidationError("owner is not in this product's team", field="owner_id")
    return user.id


@bp.post("/vulnerabilities/<int:vuln_id>/versions")
@role_required("Admin", "Analyst")
def attach_versions(vuln_id: int):
    """Attach product versions to a vulnerability.
    ---
    post:
      summary: Attach product versions to a vulnerability
      security:
        - BearerAuth: []
      parameters:
        - in: path
          name: vuln_id
          required: true
          schema:
            type: integer
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              required:
                - product_version_ids
              properties:
                product_version_ids:
                  type: array
                  items:
                    type: integer
                  description: List of product version IDs to attach
      responses:
        200:
          description: Versions attached successfully
          content:
            application/json:
              schema:
                type: object
                properties:
                  ok:
                    type: boolean
                  added:
                    type: integer
                    description: Number of new version mappings created (duplicates skipped)
        401:
          description: Unauthorized
        403:
          description: Forbidden — requires Admin or Analyst role
        404:
          description: Vulnerability not found
    """
    v = get_vulnerability_or_404(vuln_id)
    data = request.get_json(silent=True) or {}
    pv_ids = data.get("product_version_ids") or []
    user = request.user
    added = 0
    added_ids = []

    for pv_id in pv_ids:
        try:
            pv_id = int(pv_id)
        except (TypeError, ValueError):
            continue
        pv = db.session.get(ProductVersion, pv_id)
        if pv is None:
            continue
        if not product_version_visible(pv_id, user):
            # Don't let a user link (or probe) product versions from teams they
            # can't access — silently skip so the version's existence isn't
            # revealed across the team boundary.
            continue
        existing = VulnerabilityVersion.query.filter_by(vulnerability_id=v.id, product_version_id=pv_id).first()
        if existing:
            continue
        db.session.add(VulnerabilityVersion(vulnerability_id=v.id, product_version_id=pv_id, affected=True))
        added += 1
        added_ids.append(pv_id)

    # Only the versions actually linked: the request may name other teams'
    # versions, which are skipped and must not show in anyone's activity.
    if added_ids:
        record_audit(
            "ATTACH",
            "vulnerability_versions",
            v.id,
            old_values=None,
            new_values={
                "vulnerability_id": v.id,
                "added": added,
                "product_version_ids": added_ids,
            },
        )
    # Systems running those versions now have this vulnerability (v4.9.0).
    synced = sync_for_product_versions(added_ids, actor_id=user.id)

    db.session.commit()
    return jsonify({"ok": True, "added": added, **synced.as_dict()})


@bp.patch("/vulnerabilities/<int:vuln_id>/versions/<int:mapping_id>")
@role_required("Admin", "Analyst")
def update_vulnerability_version(vuln_id: int, mapping_id: int):
    """Update a vulnerability-version mapping.
    ---
    patch:
      summary: Update a vulnerability-version mapping
      security:
        - BearerAuth: []
      parameters:
        - in: path
          name: vuln_id
          required: true
          schema:
            type: integer
        - in: path
          name: mapping_id
          required: true
          schema:
            type: integer
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              properties:
                affected:
                  type: boolean
                fixed_in_version:
                  type: string
                  nullable: true
                mitigation_status:
                  type: string
                  nullable: true
                notes:
                  type: string
                  nullable: true
                owner_id:
                  type: integer
                  nullable: true
                  description: App-level owner; must be in the product's team. null clears.
                sla_due_at:
                  type: string
                  format: date-time
                  nullable: true
                  description: Optional app-level fix deadline. null clears. Never set automatically.
      responses:
        200:
          description: Updated mapping
          content:
            application/json:
              schema:
                type: object
                properties:
                  id:
                    type: integer
                  vulnerability_id:
                    type: integer
                  product_version_id:
                    type: integer
                  affected:
                    type: boolean
                  fixed_in_version:
                    type: string
                    nullable: true
                  mitigation_status:
                    type: string
                    nullable: true
                  notes:
                    type: string
                    nullable: true
        401:
          description: Unauthorized
        403:
          description: Forbidden — requires Admin or Analyst role
        404:
          description: Vulnerability or mapping not found
    """
    get_vulnerability_or_404(vuln_id)
    mapping = VulnerabilityVersion.query.filter_by(id=mapping_id, vulnerability_id=vuln_id).first_or_404()
    if not product_version_visible(mapping.product_version_id):
        abort(404)
    data = request.get_json(silent=True) or {}

    old_values = {
        "vulnerability_id": mapping.vulnerability_id,
        "mapping_id": mapping.id,
        "product_version_id": mapping.product_version_id,
        "affected": mapping.affected,
        "fixed_in_version": mapping.fixed_in_version,
        "mitigation_status": mapping.mitigation_status,
        "notes": mapping.notes,
        "owner_id": mapping.owner_id,
        "sla_due_at": mapping.sla_due_at.isoformat() if mapping.sla_due_at else None,
    }

    if "owner_id" in data:
        mapping.owner_id = _validate_link_owner(mapping, data.get("owner_id"))
    if "sla_due_at" in data:
        due, err = parse_iso_datetime_field(data.get("sla_due_at"), field="sla_due_at")
        if err:
            return err
        mapping.sla_due_at = due

    if "affected" in data:
        val = data.get("affected")
        if isinstance(val, str):
            mapping.affected = val.lower() in {"true", "1", "yes", "on"}
        else:
            mapping.affected = bool(val)
    for field in ["fixed_in_version", "mitigation_status", "notes"]:
        if field in data:
            setattr(mapping, field, data.get(field))

    db.session.flush()
    # Recorded against the vulnerability (like ATTACH) so its activity finds
    # it; which link and version are in the values (v4.7.1).
    record_audit(
        "UPDATE",
        "vulnerability_versions",
        mapping.vulnerability_id,
        old_values=old_values,
        new_values={
            "vulnerability_id": mapping.vulnerability_id,
            "mapping_id": mapping.id,
            "product_version_id": mapping.product_version_id,
            "affected": mapping.affected,
            "fixed_in_version": mapping.fixed_in_version,
            "mitigation_status": mapping.mitigation_status,
            "notes": mapping.notes,
            "owner_id": mapping.owner_id,
            "sla_due_at": mapping.sla_due_at.isoformat() if mapping.sla_due_at else None,
        },
    )
    # "Not affected", "Mitigated" or "Not Applicable" resolve the findings
    # this version brought to systems; undoing that reopens them (v4.9.0).
    synced = sync_for_product_versions([mapping.product_version_id], actor_id=request.user.id)

    db.session.commit()

    return jsonify(
        {
            "id": mapping.id,
            "vulnerability_id": mapping.vulnerability_id,
            "product_version_id": mapping.product_version_id,
            "affected": mapping.affected,
            "fixed_in_version": mapping.fixed_in_version,
            "mitigation_status": mapping.mitigation_status,
            "notes": mapping.notes,
            **app_link_json(mapping),
            **synced.as_dict(),
        }
    )


@bp.delete("/vulnerabilities/<int:vuln_id>/versions/<int:mapping_id>")
@role_required("Admin", "Analyst")
def delete_vulnerability_version(vuln_id: int, mapping_id: int):
    """Delete a vulnerability-version mapping.
    ---
    delete:
      summary: Delete a vulnerability-version mapping
      security:
        - BearerAuth: []
      parameters:
        - in: path
          name: vuln_id
          required: true
          schema:
            type: integer
        - in: path
          name: mapping_id
          required: true
          schema:
            type: integer
      responses:
        200:
          description: Deletion successful
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Ok'
        401:
          description: Unauthorized
        403:
          description: Forbidden — requires Admin or Analyst role
        404:
          description: Vulnerability or mapping not found
    """
    get_vulnerability_or_404(vuln_id)
    mapping = VulnerabilityVersion.query.filter_by(id=mapping_id, vulnerability_id=vuln_id).first_or_404()
    if not product_version_visible(mapping.product_version_id):
        abort(404)

    record_audit(
        "DELETE",
        "vulnerability_versions",
        mapping.vulnerability_id,
        old_values={
            "vulnerability_id": mapping.vulnerability_id,
            "mapping_id": mapping.id,
            "product_version_id": mapping.product_version_id,
            "affected": mapping.affected,
            "fixed_in_version": mapping.fixed_in_version,
        },
        new_values=None,
    )

    pv_id = mapping.product_version_id
    db.session.delete(mapping)
    synced = sync_for_product_versions([pv_id], actor_id=request.user.id)
    db.session.commit()
    return jsonify({"ok": True, **synced.as_dict()})
