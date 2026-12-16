"""Systems: hosts, VMs, containers, images, cloud resources, services.

Team-owned inventory of deployed things. Findings (a vulnerability in a
system) hang off systems; app versions a system runs are its deployments.
"""

from __future__ import annotations

from flask import Blueprint, jsonify, request
from sqlalchemy import asc, desc, or_
from sqlalchemy.exc import IntegrityError

from ..auth import login_required, role_required
from ..database import db
from ..models import System, SystemDeployment, User
from ..models.systems import ENVIRONMENTS, SYSTEM_TYPES
from ..services.audit import record_audit
from ..services.deployment_findings import sync_deployment_findings
from ..services.findings import (
    deployment_json,
    get_system_or_404,
    recompute_system_finding_slas,
    set_system_team,
    system_identifier,
    system_json,
    system_open_counts,
    team_for_new_record,
    validate_system_fields,
    visible_product_version,
)
from ..services.team_scope import team_scope
from .validation import ValidationError, error_response, escape_like

bp = Blueprint("systems_api", __name__, url_prefix="/api")

_SORTS = {
    "name": System.name,
    "updated_at": System.updated_at,
    "created_at": System.created_at,
    "last_seen_at": System.last_seen_at,
    "system_type": System.system_type,
}


def _check_owner(owner_id):
    if owner_id is not None and db.session.get(User, owner_id) is None:
        raise ValidationError("owner not found", field="owner_id")


def _duplicate_error():
    return error_response(
        "A system with this identifier already exists in the team.",
        field="identifier",
        status_code=409,
    )


@bp.get("/systems")
@login_required
def list_systems():
    """List systems visible to the caller.
    ---
    get:
      summary: List systems
      security:
        - BearerAuth: []
      parameters:
        - {in: query, name: search, schema: {type: string}}
        - {in: query, name: system_type, schema: {type: string}, description: Comma-separated}
        - {in: query, name: cloud_provider, schema: {type: string}, description: Comma-separated (e.g. aws)}
        - {in: query, name: cloud_account_id, schema: {type: string}, description: Comma-separated}
        - {in: query, name: environment, schema: {type: string}, description: Comma-separated}
        - {in: query, name: team_id, schema: {type: integer}}
        - {in: query, name: is_active, schema: {type: boolean}}
        - {in: query, name: sort, schema: {type: string, enum: [name, updated_at, created_at, last_seen_at, system_type]}}
        - {in: query, name: order, schema: {type: string, enum: [asc, desc]}}
        - {in: query, name: page, schema: {type: integer}}
        - {in: query, name: page_size, schema: {type: integer, maximum: 200}}
      responses:
        200:
          description: Systems with open-finding counts by effective severity
    """
    q = team_scope(System.query, System, request.user)
    args = request.args

    search = (args.get("search") or "").strip()
    if search:
        like = f"%{escape_like(search)}%"
        q = q.filter(
            or_(
                System.name.ilike(like, escape="\\"),
                System.identifier.ilike(like, escape="\\"),
                System.hostname.ilike(like, escape="\\"),
                System.image_ref.ilike(like, escape="\\"),
                System.cloud_resource_id.ilike(like, escape="\\"),
            )
        )
    for key, column in (("cloud_provider", System.cloud_provider), ("cloud_account_id", System.cloud_account_id)):
        values = [v.strip() for v in (args.get(key) or "").split(",") if v.strip()]
        if values:
            q = q.filter(column.in_(values))
    for key, column, options in (
        ("system_type", System.system_type, SYSTEM_TYPES),
        ("environment", System.environment, ENVIRONMENTS),
    ):
        values = [v.strip() for v in (args.get(key) or "").split(",") if v.strip()]
        if any(v not in options for v in values):
            raise ValidationError(f"{key} must be among {list(options)}", field=key)
        if values:
            q = q.filter(column.in_(values))
    if args.get("team_id"):
        try:
            q = q.filter(System.team_id == int(args["team_id"]))
        except ValueError:
            raise ValidationError("team_id must be an integer", field="team_id") from None
    active = (args.get("is_active") or "").lower()
    if active in ("true", "1"):
        q = q.filter(System.is_active.is_(True))
    elif active in ("false", "0"):
        q = q.filter(System.is_active.is_(False))

    sort = args.get("sort") or "name"
    if sort not in _SORTS:
        raise ValidationError(f"sort must be one of {sorted(_SORTS)}", field="sort")
    direction = desc if (args.get("order") or ("asc" if sort == "name" else "desc")).lower() == "desc" else asc
    q = q.order_by(direction(_SORTS[sort]), System.id)

    try:
        page = max(1, int(args.get("page") or 1))
        page_size = int(args.get("page_size") or 25)
    except ValueError:
        raise ValidationError("page and page_size must be integers", field="page") from None
    if not 1 <= page_size <= 200:
        raise ValidationError("page_size must be between 1 and 200", field="page_size")

    result = q.paginate(page=page, per_page=page_size, error_out=False)
    counts = system_open_counts([s.id for s in result.items])
    items = []
    for s in result.items:
        row = system_json(s)
        row.update(counts.get(s.id, {}))
        items.append(row)
    return jsonify({"items": items, "page": page, "page_size": page_size, "total": result.total})


@bp.post("/systems")
@role_required("Admin", "Analyst")
def create_system():
    """Create a system.
    ---
    post:
      summary: Create a system
      security:
        - BearerAuth: []
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              required: [name]
              properties:
                name: {type: string}
                system_type: {type: string, enum: [host, vm, container, image, cloud_resource, service, other]}
                hostname: {type: string}
                fqdn: {type: string}
                ip_addresses: {type: array, items: {type: string}}
                image_ref: {type: string}
                identifier: {type: string, description: Matching key for imports; derived from hostname/FQDN/image if omitted}
                environment: {type: string, enum: [production, staging, development, test, other]}
                criticality: {type: string, enum: [critical, high, medium, low]}
                description: {type: string}
                tags: {type: array, items: {type: string}}
                owner_id: {type: integer}
                team_id: {type: integer, description: Defaults to the caller's active team}
      responses:
        201:
          description: Created
        409:
          description: Same identifier already in the team
    """
    data = request.get_json(silent=True) or {}
    fields = validate_system_fields(data, partial=False)
    _check_owner(fields.get("owner_id"))
    team_id = team_for_new_record(data.get("team_id"))
    identifier = system_identifier(
        fields["system_type"],
        hostname=fields.get("hostname"),
        fqdn=fields.get("fqdn"),
        image_ref=fields.get("image_ref"),
        identifier=data.get("identifier"),
    )
    system = System(**fields, identifier=identifier, team_id=team_id, created_by=request.user.id)
    db.session.add(system)
    try:
        db.session.flush()
    except IntegrityError:
        db.session.rollback()
        return _duplicate_error()
    record_audit(
        "system.create",
        "systems",
        system.id,
        team_id=team_id,
        new_values={"name": system.name, "system_type": system.system_type, "identifier": identifier},
    )
    db.session.commit()
    return jsonify(system_json(system, detail=True)), 201


@bp.get("/systems/<int:system_id>")
@login_required
def get_system(system_id: int):
    """Get one system with its deployments and open-finding counts.
    ---
    get:
      summary: Get a system
      security:
        - BearerAuth: []
      responses:
        200:
          description: The system
        404:
          description: Not found or not visible
    """
    system = get_system_or_404(system_id)
    data = system_json(system, detail=True)
    data.update(system_open_counts([system.id])[system.id])
    return jsonify(data)


@bp.patch("/systems/<int:system_id>")
@role_required("Admin", "Analyst")
def update_system(system_id: int):
    """Update a system. Moving it to another team moves its findings too.
    ---
    patch:
      summary: Update a system
      security:
        - BearerAuth: []
      responses:
        200:
          description: Updated
    """
    system = get_system_or_404(system_id)
    data = request.get_json(silent=True) or {}
    fields = validate_system_fields(data, partial=True)
    _check_owner(fields.get("owner_id"))
    old = system_json(system)

    for key, value in fields.items():
        setattr(system, key, value)
    if "identifier" in data or {"hostname", "fqdn", "image_ref", "system_type"} & set(fields):
        system.identifier = system_identifier(
            system.system_type,
            hostname=system.hostname,
            fqdn=system.fqdn,
            image_ref=system.image_ref,
            identifier=data.get("identifier") if "identifier" in data else None,
        )
    if "team_id" in data and data.get("team_id") != system.team_id:
        set_system_team(system, team_for_new_record(data.get("team_id")))
    try:
        db.session.flush()
    except IntegrityError:
        db.session.rollback()
        return _duplicate_error()

    new = system_json(system)
    changed = {k: new[k] for k in new if old.get(k) != new[k] and k != "updated_at"}
    record_audit(
        "system.update",
        "systems",
        system.id,
        team_id=system.team_id,
        old_values={k: old.get(k) for k in changed},
        new_values=changed,
    )
    if {"environment", "criticality"} & set(changed):
        # The SLA policy scales days to fix by both (v4.10.0).
        recompute_system_finding_slas(system.id)
    db.session.commit()
    return jsonify(system_json(system, detail=True))


@bp.delete("/systems/<int:system_id>")
@role_required("Admin", "Analyst")
def delete_system(system_id: int):
    """Delete a system and its findings. Prefer deactivating (is_active=false)
    to keep history.
    ---
    delete:
      summary: Delete a system
      security:
        - BearerAuth: []
      responses:
        204:
          description: Deleted
    """
    system = get_system_or_404(system_id)
    finding_count = len(system.findings)
    record_audit(
        "system.delete",
        "systems",
        system.id,
        team_id=system.team_id,
        old_values={"name": system.name, "identifier": system.identifier, "findings": finding_count},
    )
    db.session.delete(system)
    db.session.commit()
    return "", 204


# ---------------------------------------------------------------------------
# Deployments: which app versions a system runs
# ---------------------------------------------------------------------------


@bp.post("/systems/<int:system_id>/deployments")
@role_required("Admin", "Analyst")
def add_deployment(system_id: int):
    """Record that a system runs a product version.
    ---
    post:
      summary: Add a deployment
      security:
        - BearerAuth: []
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              required: [product_version_id]
              properties:
                product_version_id: {type: integer}
                notes: {type: string}
      responses:
        201:
          description: >
            Created. Also reports the findings this put on the system
            (vulnerabilities marked as affecting the version): findings_created,
            findings_reopened, findings_resolved.
        409:
          description: Already recorded
    """
    system = get_system_or_404(system_id)
    data = request.get_json(silent=True) or {}
    pv_id = data.get("product_version_id")
    if not isinstance(pv_id, int):
        raise ValidationError("product_version_id is required", field="product_version_id")
    if visible_product_version(pv_id) is None:
        return error_response("product version not found", field="product_version_id", status_code=404)
    if SystemDeployment.query.filter_by(system_id=system.id, product_version_id=pv_id).first():
        return error_response("This system already runs that version.", field="product_version_id", status_code=409)
    notes = data.get("notes")
    dep = SystemDeployment(
        system_id=system.id,
        product_version_id=pv_id,
        notes=notes.strip() if isinstance(notes, str) and notes.strip() else None,
        created_by=request.user.id,
    )
    db.session.add(dep)
    db.session.flush()
    record_audit(
        "system.deployment_add",
        "system_deployments",
        dep.id,
        team_id=system.team_id,
        new_values={"system_id": system.id, "product_version_id": pv_id},
    )
    # Running an affected version puts its vulnerabilities on this system (v4.9.0).
    synced = sync_deployment_findings([system.id], actor_id=request.user.id)
    db.session.commit()
    return jsonify({**deployment_json(dep), **synced.as_dict()}), 201


@bp.delete("/systems/<int:system_id>/deployments/<int:deployment_id>")
@role_required("Admin", "Analyst")
def remove_deployment(system_id: int, deployment_id: int):
    """Remove a deployment.
    ---
    delete:
      summary: Remove a deployment
      security:
        - BearerAuth: []
      responses:
        200:
          description: >
            Removed. Open findings the version brought to this system are
            resolved; the counts are findings_created, findings_reopened and
            findings_resolved.
    """
    system = get_system_or_404(system_id)
    dep = SystemDeployment.query.filter_by(id=deployment_id, system_id=system.id).first()
    if dep is None:
        return error_response("Deployment not found", status_code=404)
    record_audit(
        "system.deployment_remove",
        "system_deployments",
        dep.id,
        team_id=system.team_id,
        old_values={"system_id": system.id, "product_version_id": dep.product_version_id},
    )
    db.session.delete(dep)
    # Moving off an affected version resolves what it brought (v4.9.0).
    synced = sync_deployment_findings([system.id], actor_id=request.user.id)
    db.session.commit()
    return jsonify(synced.as_dict()), 200
