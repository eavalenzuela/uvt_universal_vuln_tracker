"""Systems: hosts, VMs, containers, images, cloud resources, services.

Team-owned inventory of deployed things. Findings (a vulnerability in a
system) hang off systems; app versions a system runs are its deployments.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from flask import Blueprint, jsonify, request
from sqlalchemy import asc, desc, or_
from sqlalchemy.exc import IntegrityError

from ..auth import login_required, role_required
from ..database import db
from ..models import Finding, System, SystemDeployment, User, WebhookEndpoint
from ..models.systems import ENVIRONMENTS, SYSTEM_TYPES, SystemAlias
from ..services.audit import record_audit
from ..services.deployment_findings import sync_deployment_findings
from ..services.findings import (
    INVENTORY_STALE_DAYS,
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
        - {in: query, name: quality, schema: {type: string, enum: [unowned, never, stale, gaps]}}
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

    quality = args.get("quality")
    if quality:
        stale = System.last_seen_at < datetime.now(UTC) - timedelta(days=INVENTORY_STALE_DAYS)
        missing = System.last_seen_at.is_(None)
        unowned = System.owner_id.is_(None)
        checks = {"unowned": unowned, "never": missing, "stale": stale, "gaps": or_(stale, missing, unowned)}
        if quality not in checks:
            raise ValidationError("Invalid inventory quality filter", field="quality")
        q = q.filter(checks[quality])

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
    if identifier and db.session.get(SystemAlias, (team_id, fields["system_type"], identifier)):
        return _duplicate_error()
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
        if SystemAlias.query.filter_by(system_id=system.id).first():
            return error_response("A merged system must keep its team to retain import aliases.", status_code=409)
        set_system_team(system, team_for_new_record(data.get("team_id")))
    with db.session.no_autoflush:
        if system.identifier and db.session.get(SystemAlias, (system.team_id, system.system_type, system.identifier)):
            return _duplicate_error()
    try:
        db.session.flush()
    except IntegrityError:
        db.session.rollback()
        return _duplicate_error()

    new = system_json(system)
    changed = {k: new[k] for k in new if old.get(k) != new[k] and k != "updated_at"}
    record_audit(
        ("system.reactivate" if system.is_active else "system.retire") if "is_active" in changed else "system.update",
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


@bp.post("/systems/<int:system_id>/merge")
@role_required("Admin", "Analyst")
def merge_system(system_id: int):
    """Consolidate a duplicate into a same-team system.
    ---
    post:
      summary: Merge a duplicate system
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              required: [target_id]
              properties:
                target_id: {type: integer}
      responses:
        200:
          description: Surviving system
        409:
          description: Conflicting workflows or incompatible systems
    """
    data = request.get_json(silent=True)
    get_system_or_404(system_id)
    target_id = data.get("target_id") if isinstance(data, dict) else None
    if type(target_id) is not int or target_id == system_id:
        raise ValidationError("Choose a different system", field="target_id")
    systems = (
        team_scope(System.query, System, request.user)
        .filter(System.id.in_([system_id, target_id]))
        .order_by(System.id)
        .with_for_update()
        .all()
    )
    if len(systems) != 2:
        return error_response("System not found", status_code=404)
    by_id = {s.id: s for s in systems}
    source, target = by_id[system_id], by_id[target_id]
    if source.team_id != target.team_id or not target.is_active or source.system_type != target.system_type:
        return error_response("Choose an active system of the same type and team.", status_code=409)
    existing = db.session.query(Finding.vulnerability_id).filter_by(system_id=target.id)
    if Finding.query.filter(Finding.system_id == source.id, Finding.vulnerability_id.in_(existing)).first():
        return error_response(
            "Both systems have findings for the same vulnerability. Their workflows cannot be combined automatically.",
            status_code=409,
        )
    old = system_json(source)
    try:
        # Preserve finding IDs, evidence, comments, tickets and audit references.
        moved = Finding.query.filter_by(system_id=source.id).update({Finding.system_id: target.id})
        versions = {d.product_version_id: d for d in target.deployments}
        for deployment in list(source.deployments):
            other = versions.get(deployment.product_version_id)
            if other is None:
                deployment.system = target
            elif deployment.notes and deployment.notes != other.notes:
                other.notes = "\n".join(filter(None, [other.notes, deployment.notes]))
        WebhookEndpoint.query.filter_by(system_id=source.id).update({WebhookEndpoint.system_id: target.id})
        SystemAlias.query.filter_by(system_id=source.id).update({SystemAlias.system_id: target.id})
        if source.identifier:
            db.session.add(
                SystemAlias(
                    team_id=target.team_id,
                    system_type=source.system_type,
                    identifier=source.identifier,
                    system_id=target.id,
                )
            )
        for attr in ("ip_addresses", "tags"):
            setattr(target, attr, list(dict.fromkeys([*(getattr(target, attr) or []), *(getattr(source, attr) or [])])))
        if not target.owner_id:
            target.owner_id = source.owner_id
        if source.last_seen_at and (not target.last_seen_at or source.last_seen_at > target.last_seen_at):
            target.last_seen_at = source.last_seen_at
        db.session.delete(source)
        db.session.flush()
        recompute_system_finding_slas(target.id)
        record_audit(
            "system.merge",
            "systems",
            target.id,
            team_id=target.team_id,
            old_values=old,
            new_values={"source_id": system_id, "target_id": target.id, "findings_moved": moved},
        )
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        return error_response("A conflicting record prevented this merge.", status_code=409)
    return jsonify(system_json(target, detail=True))
