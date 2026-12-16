from flask import Blueprint, current_app, jsonify, request
from sqlalchemy import asc
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import selectinload

from ..auth import login_required, role_required
from ..database import db
from ..models import (
    Product,
    ProductVersion,
    Vulnerability,
    VulnerabilityAttackVector,
    VulnerabilityTerminalImpact,
    VulnerabilityVersion,
)
from ..rate_limiter import rate_limit
from ..serializers.vulnerability_serializers import (
    audit_field_diff_payload,
    serialize_vulnerability_history_item,
)
from ..services.audit import build_field_diff, model_snapshot, record_audit
from ..services.cve_enrichment import (
    CveNotFoundError,
    CveUpstreamRequestError,
    CveUpstreamTimeoutError,
    fetch_cve_enrichment,
)
from ..services.findings import recompute_open_finding_slas
from ..services.notification_rules import NotificationEvent, notify_vulnerability_event
from ..services.severity_consistency import check_severity_consistency
from ..services.sla import app_link_json
from ..services.team_scope import (
    can_edit_vulnerability,
    person_visible,
    product_version_visible,
    team_scope,
)
from ..services.team_scope import get_vulnerability_or_404 as _get_vuln_or_404
from ..services.vuln_activity import OTHER_TEAM_LABEL, vulnerability_activity, vulnerability_history
from ..services.vuln_catalog import finding_stats_for as _finding_stats_for
from ..services.vulnerability_query import build_vulnerability_query
from ..services.vulnerability_service import attach_attack_vectors
from ..services.vulnerability_service import create_vulnerability as create_vulnerability_workflow
from ..services.vulnerability_service import update_vulnerability as update_vulnerability_workflow
from .validation import ValidationError, error_response, parse_query_bool

bp = Blueprint("vulns_api", __name__, url_prefix="/api")

MAX_PAGE_SIZE = 100

# v4.7.1: a CVE row is shared by every team.
SHARED_CVE_ADMIN_ONLY = (
    "Only an Admin can change or delete a shared CVE. To change the severity "
    "for one of your systems, override it on that finding."
)


def _is_empty_value(value):
    if value is None:
        return True
    if isinstance(value, str):
        return not value.strip()
    if isinstance(value, list):
        return len(value) == 0
    return False


def _attach_attack_vectors(vuln, items):
    try:
        attach_attack_vectors(vuln, items)
    except ValidationError as exc:
        db.session.rollback()
        return error_response(exc.error, field=exc.field, details=exc.details)
    return None


def _audit_field_diff_payload(log):
    return audit_field_diff_payload(log)


def _serialize_vulnerability_history_item(log):
    return serialize_vulnerability_history_item(log)


@bp.get("/product_versions")
@login_required
@rate_limit("RATE_LIMIT_VULN_LIST_LIMIT", "RATE_LIMIT_VULN_LIST_WINDOW_SECONDS", identifier="product_versions")
def list_product_versions():
    """List all product versions.
    ---
    get:
      summary: List all product versions
      security:
        - BearerAuth: []
      parameters:
        - in: query
          name: include_inactive
          required: false
          schema:
            type: boolean
            default: false
          description: Include inactive product versions
      responses:
        200:
          description: Array of product versions
          content:
            application/json:
              schema:
                type: array
                items:
                  type: object
                  properties:
                    id:
                      type: integer
                    product_id:
                      type: integer
                    product_name:
                      type: string
                      nullable: true
                    version:
                      type: string
                    release_date:
                      type: string
                      format: date
                      nullable: true
                    is_active:
                      type: boolean
        400:
          description: Invalid query parameter
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Error'
        401:
          description: Unauthorized
    """
    try:
        include_inactive = parse_query_bool(request.args.get("include_inactive"), field="include_inactive") or False
    except ValidationError as exc:
        return error_response(exc.error, field=exc.field, details=exc.details)
    q = team_scope(
        ProductVersion.query.join(Product, ProductVersion.product_id == Product.id),
        Product,
        getattr(request, "user", None),
    )
    if not include_inactive:
        q = q.filter(ProductVersion.is_active.is_(True))

    versions = q.order_by(asc(Product.name), asc(ProductVersion.version)).all()
    return jsonify(
        [
            {
                "id": pv.id,
                "product_id": pv.product_id,
                "product_name": pv.product.name if pv.product else None,
                "version": pv.version,
                "release_date": pv.release_date.isoformat() if pv.release_date else None,
                "is_active": pv.is_active,
            }
            for pv in versions
        ]
    )


@bp.get("/vulnerabilities")
@login_required
@rate_limit("RATE_LIMIT_VULN_LIST_LIMIT", "RATE_LIMIT_VULN_LIST_WINDOW_SECONDS", identifier="list_vulnerabilities")
def list_vulnerabilities():
    """List vulnerabilities with filtering, sorting, and pagination.
    ---
    get:
      summary: List vulnerabilities with filtering, sorting, and pagination
      security:
        - BearerAuth: []
      parameters:
        - in: query
          name: severity
          required: false
          schema:
            type: string
          description: Filter by severity (comma-separated for multiple, e.g. Critical,High)
        - in: query
          name: severity_in
          required: false
          schema:
            type: string
          description: Alternative multi-value severity filter (comma-separated)
        - in: query
          name: search
          required: false
          schema:
            type: string
          description: Search in title and cve_id (case-insensitive substring match)
        - in: query
          name: attack_complexity
          required: false
          schema:
            type: string
          description: Filter by attack complexity
        - in: query
          name: confidentiality_impact
          required: false
          schema:
            type: string
          description: Filter by confidentiality impact
        - in: query
          name: integrity_impact
          required: false
          schema:
            type: string
          description: Filter by integrity impact
        - in: query
          name: availability_impact
          required: false
          schema:
            type: string
          description: Filter by availability impact
        - in: query
          name: component_ecosystem
          required: false
          schema:
            type: string
          description: Filter by software component ecosystem
        - in: query
          name: component_name
          required: false
          schema:
            type: string
          description: Filter by software component name (substring match)
        - in: query
          name: component_depth_max
          required: false
          schema:
            type: integer
            minimum: 0
          description: Filter by maximum transitive dependency depth
        - in: query
          name: known_exploited
          required: false
          schema:
            type: boolean
          description: Filter by CISA KEV known-exploited flag
        - in: query
          name: product_id
          required: false
          schema:
            type: string
          description: Product id(s), comma-separated; vulnerabilities linked to any version of them (your products only)
        - in: query
          name: epss_min
          required: false
          schema:
            type: number
            minimum: 0
            maximum: 1
          description: Minimum EPSS probability
        - in: query
          name: created_from
          required: false
          schema:
            type: string
            format: date
          description: First recorded on or after this date (UTC)
        - in: query
          name: created_to
          required: false
          schema:
            type: string
            format: date
          description: First recorded on or before this date (UTC)
        - in: query
          name: published_from
          required: false
          schema:
            type: string
            format: date
          description: Published on or after this date
        - in: query
          name: published_to
          required: false
          schema:
            type: string
            format: date
          description: Published on or before this date
        - in: query
          name: sort
          required: false
          schema:
            type: string
            default: updated_at
            enum: [id, cve_id, title, severity, cvss_score, published_date, last_modified_date, created_at, updated_at, epss_score, open_findings, affected_systems]
          description: Field to sort by (open_findings and affected_systems count your teams' findings)
        - in: query
          name: in_environment
          required: false
          schema:
            type: boolean
          description: Only vulnerabilities with open findings on your systems
        - in: query
          name: order
          required: false
          schema:
            type: string
            default: desc
            enum: [asc, desc]
          description: Sort direction
        - in: query
          name: page
          required: false
          schema:
            type: integer
            minimum: 1
            default: 1
          description: Page number
        - in: query
          name: page_size
          required: false
          schema:
            type: integer
            minimum: 1
            maximum: 100
            default: 25
          description: Number of items per page
      responses:
        200:
          description: Paginated list of vulnerabilities
          content:
            application/json:
              schema:
                type: object
                properties:
                  items:
                    type: array
                    items:
                      $ref: '#/components/schemas/Vulnerability'
                  page:
                    type: integer
                  page_size:
                    type: integer
                  total:
                    type: integer
        400:
          description: Invalid query parameter (status, assigned_to, risk_accepted and sla_state are finding filters since v4)
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Error'
        401:
          description: Unauthorized
    """
    from sqlalchemy import desc as _desc
    from sqlalchemy import func as _func
    from werkzeug.datastructures import MultiDict

    from ..services.team_scope import team_scope as _team_scope
    from ..services.vuln_catalog import (
        CATALOG_SORTS,
        affected_version_counts,
        finding_stats_for,
        open_finding_stats_subquery,
    )

    # Catalog extras (v4): sort by how many of the caller's systems a
    # vulnerability is on, and limit to those it is on at all. Both work on a
    # team-scoped subquery of open findings.
    args = MultiDict(request.args)
    catalog_sort = args.get("sort") if args.get("sort") in CATALOG_SORTS else None
    if catalog_sort:
        args.pop("sort")
    try:
        in_environment = parse_query_bool(args.pop("in_environment", None), field="in_environment") or False
    except ValidationError as exc:
        return error_response(exc.error, field=exc.field, details=exc.details)
    try:
        q, query_meta = build_vulnerability_query(
            args,
            base_query=_team_scope(
                Vulnerability.query,
                Vulnerability,
                getattr(request, "user", None),
                allow_null_team=True,  # shared-pool vulns visible to all authenticated users
            ),
            default_page=1,
            default_page_size=25,
            max_page_size=MAX_PAGE_SIZE,
        )
    except ValueError as exc:
        message = str(exc)
        field = None
        if message.startswith("page "):
            field = "page"
        elif message.startswith("page_size "):
            field = "page_size"
        return error_response(message, field=field, status_code=400)

    page = query_meta["page"]
    page_size = query_meta["page_size"]

    user = getattr(request, "user", None)
    # Filtering by another team's product would reveal which CVEs it has.
    if query_meta.get("product_ids"):
        visible = {
            pid
            for (pid,) in _team_scope(db.session.query(Product.id), Product, user)
            .filter(Product.id.in_(query_meta["product_ids"]))
            .all()
        }
        if visible != set(query_meta["product_ids"]):
            q = q.filter(False)
    if catalog_sort or in_environment:
        stats = open_finding_stats_subquery(user)
        on = stats.c.vulnerability_id == Vulnerability.id
        q = q.join(stats, on) if in_environment else q.outerjoin(stats, on)
        if catalog_sort:
            key = _func.coalesce(getattr(stats.c, catalog_sort), 0)
            direction = asc if (args.get("order") or "desc") == "asc" else _desc
            # Ties: the more severe first, then id so pages are stable.
            q = q.order_by(None).order_by(
                direction(key),
                _desc(Vulnerability.cvss_score.isnot(None)),
                _desc(Vulnerability.cvss_score),
                direction(Vulnerability.id),
            )
        query_meta["sort"] = catalog_sort or query_meta["sort"]

    # Eager-load affected_components so the per-row affected_components_count below
    # is one extra query for the whole page instead of an N+1 lazy load per vuln.
    q = q.options(selectinload(Vulnerability.affected_components))

    items = q.paginate(page=page, per_page=page_size, error_out=False)
    page_ids = [v.id for v in items.items]
    finding_stats = finding_stats_for(page_ids, user)
    version_counts = affected_version_counts(page_ids, user)
    no_findings = {"open_findings": 0, "total_findings": 0, "affected_systems": 0}

    return jsonify(
        {
            "items": [
                {
                    "id": v.id,
                    "cve_id": v.cve_id,
                    "title": v.title,
                    "severity": v.severity,
                    "cvss_score": float(v.cvss_score) if v.cvss_score is not None else None,
                    "cvss_vector": v.cvss_vector,
                    "cvss_version": v.cvss_version,
                    "cwe_id": v.cwe_id,
                    "references_json": v.references_json or [],
                    "known_exploited": bool(v.known_exploited),
                    "kev_date_added": v.kev_date_added.isoformat() if v.kev_date_added else None,
                    "epss_score": float(v.epss_score) if v.epss_score is not None else None,
                    "epss_percentile": float(v.epss_percentile) if v.epss_percentile is not None else None,
                    "attack_complexity": v.attack_complexity,
                    "confidentiality_impact": v.confidentiality_impact,
                    "integrity_impact": v.integrity_impact,
                    "availability_impact": v.availability_impact,
                    "team_id": v.team_id,
                    "published_date": v.published_date.isoformat() if v.published_date else None,
                    "last_modified_date": v.last_modified_date.isoformat() if v.last_modified_date else None,
                    "created_at": v.created_at.isoformat(),
                    "updated_at": v.updated_at.isoformat(),
                    "affected_components_count": len(v.affected_components or []),
                    "affected_versions_count": version_counts.get(v.id, 0),
                    "findings": finding_stats.get(v.id, no_findings),
                }
                for v in items.items
            ],
            "page": page,
            "page_size": page_size,
            "total": items.total,
        }
    )


@bp.post("/vulnerabilities")
@role_required("Admin", "Analyst")
def create_vulnerability():
    """Create a new vulnerability.
    ---
    post:
      summary: Create a new vulnerability
      security:
        - BearerAuth: []
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              required:
                - title
                - severity
              properties:
                cve_id:
                  type: string
                title:
                  type: string
                description:
                  type: string
                severity:
                  type: string
                  enum: [Critical, High, Medium, Low, None]
                cvss_score:
                  type: number
                  format: float
                cvss_vector:
                  type: string
                cvss_version:
                  type: string
                cwe_id:
                  type: string
                references_json:
                  type: array
                  items:
                    type: string
                attack_complexity:
                  type: string
                confidentiality_impact:
                  type: string
                integrity_impact:
                  type: string
                availability_impact:
                  type: string
                published_date:
                  type: string
                  format: date-time
                attack_vectors:
                  type: array
                  items:
                    type: object
      responses:
        201:
          description: Vulnerability created
          content:
            application/json:
              schema:
                type: object
                properties:
                  id:
                    type: integer
        400:
          description: Validation error or duplicate CVE (status, assignee, SLA and risk acceptance are set on findings)
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Error'
        401:
          description: Unauthorized
        403:
          description: Forbidden — requires Admin or Analyst role
    """
    data = request.get_json(silent=True) or {}

    try:
        # A CVE is shared (no team); anything else gets the caller's team,
        # or data["team_id"] for members of several.
        v = create_vulnerability_workflow(data=data, actor_id=request.user.id)
    except ValidationError as exc:
        db.session.rollback()
        return error_response(exc.error, field=exc.field, details=exc.details)

    record_audit(
        "CREATE",
        "vulnerabilities",
        v.id,
        old_values=None,
        new_values={
            "cve_id": v.cve_id,
            "title": v.title,
            "severity": v.severity,
            "cvss_score": float(v.cvss_score) if v.cvss_score is not None else None,
            "attack_complexity": v.attack_complexity,
            "confidentiality_impact": v.confidentiality_impact,
            "integrity_impact": v.integrity_impact,
            "availability_impact": v.availability_impact,
        },
    )

    try:
        db.session.commit()
    except IntegrityError:
        current_app.logger.exception("Failed to create vulnerability")
        db.session.rollback()
        return error_response("Failed to create vulnerability (duplicate CVE? invalid data?)", status_code=400)

    return jsonify({"id": v.id}), 201


@bp.get("/vulnerabilities/<int:vuln_id>")
@login_required
def get_vulnerability(vuln_id: int):
    """Get a single vulnerability with full details.
    ---
    get:
      summary: Get vulnerability details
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
          description: Full vulnerability details including affected versions, attack vectors, terminal impacts, and components
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Vulnerability'
        401:
          description: Unauthorized
        404:
          description: Vulnerability not found
    """
    v = _get_vuln_or_404(vuln_id)

    # Stable order: on PostgreSQL an UPDATE moves the row, so an unordered
    # query made a just-saved version jump to another position.
    # CVE rows are shared across teams; links to app versions are not (v4).
    mappings = [
        m
        for m in VulnerabilityVersion.query.filter_by(vulnerability_id=v.id).order_by(VulnerabilityVersion.id).all()
        if product_version_visible(m.product_version_id)
    ]
    version_rows = []
    for m in mappings:
        pv = db.session.get(ProductVersion, m.product_version_id)
        version_rows.append(
            {
                "id": m.id,
                "product_version_id": m.product_version_id,
                "affected": m.affected,
                "fixed_in_version": m.fixed_in_version,
                "mitigation_status": m.mitigation_status,
                "notes": m.notes,
                "product_id": pv.product_id if pv else None,
                "product_name": pv.product.name if getattr(pv, "product", None) else None,
                "version": pv.version if pv else None,
                "release_date": pv.release_date.isoformat() if getattr(pv, "release_date", None) else None,
                **app_link_json(m),
            }
        )

    attack_vector_mappings = [
        m
        for m in VulnerabilityAttackVector.query.filter_by(vulnerability_id=v.id)
        .order_by(VulnerabilityAttackVector.id)
        .all()
        if product_version_visible(m.product_version_id)
    ]
    attack_vector_rows = []
    for mapping in attack_vector_mappings:
        pv = db.session.get(ProductVersion, mapping.product_version_id) if mapping.product_version_id else None
        attack_vector_rows.append(
            {
                "id": mapping.id,
                "attack_vector_id": mapping.attack_vector_id,
                "attack_vector_name": mapping.attack_vector.name if mapping.attack_vector else None,
                "attack_vector_description": mapping.attack_vector.description if mapping.attack_vector else None,
                "product_version_id": mapping.product_version_id,
                "product_id": pv.product_id if pv else None,
                "product_name": pv.product.name if getattr(pv, "product", None) else None,
                "version": pv.version if pv else None,
                "release_date": pv.release_date.isoformat() if getattr(pv, "release_date", None) else None,
            }
        )

    terminal_impact_mappings = (
        VulnerabilityTerminalImpact.query.filter_by(vulnerability_id=v.id)
        .order_by(VulnerabilityTerminalImpact.id)
        .all()
    )
    terminal_impact_rows = []
    for mapping in terminal_impact_mappings:
        terminal_impact_rows.append(
            {
                "id": mapping.id,
                "terminal_impact_id": mapping.terminal_impact_id,
                "terminal_impact_name": mapping.terminal_impact.name if mapping.terminal_impact else None,
                "terminal_impact_description": mapping.terminal_impact.description if mapping.terminal_impact else None,
            }
        )

    component_rows = []
    for mapping in v.affected_components:
        component = mapping.component
        component_rows.append(
            {
                "id": mapping.id,
                "component_id": component.id if component else None,
                "name": component.name if component else None,
                "version": component.version if component else None,
                "ecosystem": component.ecosystem if component else None,
                "purl": component.purl if component else None,
                "cpe": component.cpe if component else None,
                "source": mapping.source,
                "match_type": mapping.match_type,
                "dependency_path": mapping.dependency_path,
                "transitive_depth": mapping.transitive_depth,
            }
        )

    return jsonify(
        {
            "id": v.id,
            "cve_id": v.cve_id,
            "title": v.title,
            "description": v.description,
            "severity": v.severity,
            "cvss_score": float(v.cvss_score) if v.cvss_score is not None else None,
            "cvss_vector": v.cvss_vector,
            "cvss_version": v.cvss_version,
            "cwe_id": v.cwe_id,
            "references_json": v.references_json or [],
            "known_exploited": bool(v.known_exploited),
            "kev_date_added": v.kev_date_added.isoformat() if v.kev_date_added else None,
            "epss_score": float(v.epss_score) if v.epss_score is not None else None,
            "epss_percentile": float(v.epss_percentile) if v.epss_percentile is not None else None,
            "epss_updated_at": v.epss_updated_at.isoformat() if v.epss_updated_at else None,
            "severity_consistency": check_severity_consistency(v.severity, v.cvss_score),
            "attack_complexity": v.attack_complexity,
            "confidentiality_impact": v.confidentiality_impact,
            "integrity_impact": v.integrity_impact,
            "availability_impact": v.availability_impact,
            "published_date": v.published_date.isoformat() if v.published_date else None,
            "last_modified_date": v.last_modified_date.isoformat() if v.last_modified_date else None,
            "created_by": v.created_by if person_visible(request.user, v.created_by) else None,
            "creator_username": (v.creator.username if person_visible(request.user, v.created_by) else OTHER_TEAM_LABEL)
            if v.creator
            else None,
            "can_edit": can_edit_vulnerability(request.user, v),
            "created_at": v.created_at.isoformat(),
            "updated_at": v.updated_at.isoformat(),
            "team_id": getattr(v, "team_id", None),
            "team_name": v.team.name if getattr(v, "team", None) else None,
            "affected_versions": version_rows,
            # v4: how many of the caller's systems have it (team-scoped).
            "findings": _finding_stats_for([v.id], getattr(request, "user", None)).get(
                v.id, {"open_findings": 0, "total_findings": 0, "affected_systems": 0}
            ),
            "attack_vectors": attack_vector_rows,
            "terminal_impacts": terminal_impact_rows,
            "affected_components": component_rows,
        }
    )


@bp.get("/vulnerabilities/<int:vuln_id>/activity")
@login_required
def get_vulnerability_activity(vuln_id: int):
    """Get activity log for a vulnerability.
    ---
    get:
      summary: Get vulnerability activity log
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
          description: List of audit log entries (max 250)
          content:
            application/json:
              schema:
                type: array
                items:
                  type: object
                  properties:
                    id:
                      type: integer
                    action:
                      type: string
                    table_name:
                      type: string
                    record_id:
                      type: integer
                    old_values:
                      type: object
                      nullable: true
                    new_values:
                      type: object
                      nullable: true
                    created_at:
                      type: string
                      format: date-time
                      nullable: true
                    user:
                      type: object
                      nullable: true
                      properties:
                        id:
                          type: integer
                        username:
                          type: string
                        email:
                          type: string
        401:
          description: Unauthorized
        404:
          description: Vulnerability not found
    """
    _get_vuln_or_404(vuln_id)
    # Links to other teams' app versions and people outside the caller's
    # teams are not shown (v4.7.1).
    return jsonify(vulnerability_activity(vuln_id, request.user))


@bp.get("/vulnerabilities/<int:vuln_id>/history")
@login_required
def get_vulnerability_history(vuln_id: int):
    """Get change history for a vulnerability.
    ---
    get:
      summary: Get vulnerability change history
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
          description: List of history entries (max 250)
          content:
            application/json:
              schema:
                type: array
                items:
                  type: object
        401:
          description: Unauthorized
        404:
          description: Vulnerability not found
    """
    _get_vuln_or_404(vuln_id)
    return jsonify(vulnerability_history(vuln_id, request.user))


@bp.put("/vulnerabilities/<int:vuln_id>")
@role_required("Admin", "Analyst")
def update_vulnerability(vuln_id: int):
    """Update a vulnerability.
    ---
    put:
      summary: Update a vulnerability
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
              properties:
                cve_id:
                  type: string
                title:
                  type: string
                description:
                  type: string
                severity:
                  type: string
                  enum: [Critical, High, Medium, Low, None]
                cvss_score:
                  type: number
                  format: float
                  nullable: true
                cvss_vector:
                  type: string
                cvss_version:
                  type: string
                cwe_id:
                  type: string
                references_json:
                  type: array
                  items:
                    type: string
                attack_complexity:
                  type: string
                confidentiality_impact:
                  type: string
                integrity_impact:
                  type: string
                availability_impact:
                  type: string
                attack_vectors:
                  type: array
                  items:
                    type: object
      responses:
        200:
          description: Update successful
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Ok'
        400:
          description: Validation error
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Error'
        401:
          description: Unauthorized
        403:
          description: Forbidden — requires Admin or Analyst role; a shared CVE (no team) only an Admin may change
        404:
          description: Vulnerability not found
    """
    v = _get_vuln_or_404(vuln_id)
    if not can_edit_vulnerability(request.user, v):
        return error_response(SHARED_CVE_ADMIN_ONLY, status_code=403)
    data = request.get_json(silent=True) or {}

    def snapshot():
        return {
            "cve_id": v.cve_id,
            "title": v.title,
            "severity": v.severity,
            "cvss_score": float(v.cvss_score) if v.cvss_score is not None else None,
            "cvss_vector": v.cvss_vector,
            "cwe_id": v.cwe_id,
            "attack_complexity": v.attack_complexity,
            "confidentiality_impact": v.confidentiality_impact,
            "integrity_impact": v.integrity_impact,
            "availability_impact": v.availability_impact,
        }

    old = snapshot()
    try:
        update_vulnerability_workflow(v, data)
    except ValidationError as exc:
        db.session.rollback()
        return error_response(exc.error, field=exc.field, details=exc.details)

    new_values = snapshot()
    new_values["field_diff"] = build_field_diff(old, new_values, ["severity", "cvss_score", "cvss_vector", "cwe_id"])
    record_audit("UPDATE", "vulnerabilities", v.id, old_values=old, new_values=new_values)

    # Findings take their SLA from the (effective) severity.
    if old["severity"] != v.severity:
        recompute_open_finding_slas(v.id)
    notify_vulnerability_event(
        NotificationEvent(
            event_type="updated",
            vulnerability_id=v.id,
            actor_id=request.user.id,
            old_values=old,
            new_values=new_values,
        )
    )

    db.session.commit()
    return jsonify({"ok": True})


@bp.delete("/vulnerabilities/<int:vuln_id>")
@role_required("Admin", "Analyst")
def delete_vulnerability(vuln_id: int):
    """Delete a vulnerability.
    ---
    delete:
      summary: Delete a vulnerability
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
          description: Deletion successful
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Ok'
        401:
          description: Unauthorized
        403:
          description: Forbidden — requires Admin or Analyst role; a shared CVE (no team) only an Admin may delete
        404:
          description: Vulnerability not found
    """
    v = _get_vuln_or_404(vuln_id)
    if not can_edit_vulnerability(request.user, v):
        return error_response(SHARED_CVE_ADMIN_ONLY, status_code=403)
    old = model_snapshot(v)

    record_audit("DELETE", "vulnerabilities", v.id, old_values=old, new_values=None)

    db.session.delete(v)
    db.session.commit()
    return jsonify({"ok": True})


@bp.post("/vulnerabilities/<int:vuln_id>/enrich")
@role_required("Admin", "Analyst")
def enrich_vulnerability(vuln_id: int):
    """Enrich a vulnerability with CVE data from upstream sources.
    ---
    post:
      summary: Enrich vulnerability with CVE data
      security:
        - BearerAuth: []
      parameters:
        - in: path
          name: vuln_id
          required: true
          schema:
            type: integer
        - in: query
          name: force
          required: false
          schema:
            type: boolean
            default: false
          description: Overwrite existing non-empty fields with enriched data
      responses:
        200:
          description: Enrichment successful
          content:
            application/json:
              schema:
                type: object
                properties:
                  ok:
                    type: boolean
                  enrichment:
                    type: object
                    properties:
                      status:
                        type: string
                        enum: [enriched]
                      error:
                        type: string
                        nullable: true
                      force:
                        type: boolean
                      applied_fields:
                        type: array
                        items:
                          type: string
                  vulnerability:
                    type: object
                    properties:
                      id:
                        type: integer
                      severity:
                        type: string
                      cvss_score:
                        type: number
                        nullable: true
                      cvss_vector:
                        type: string
                        nullable: true
                      cvss_version:
                        type: string
                        nullable: true
                      cwe_id:
                        type: string
                        nullable: true
                      references_json:
                        type: array
                        items:
                          type: string
        400:
          description: Vulnerability has no cve_id
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Error'
        401:
          description: Unauthorized
        403:
          description: Forbidden — requires Admin or Analyst role
        404:
          description: Vulnerability or CVE not found
        502:
          description: Upstream CVE source request error
        504:
          description: Upstream CVE source timeout
    """
    v = _get_vuln_or_404(vuln_id)
    try:
        force = parse_query_bool(request.args.get("force"), field="force") or False
    except ValidationError as exc:
        return error_response(exc.error, field=exc.field, details=exc.details)

    if not v.cve_id:
        return jsonify(
            {
                "ok": False,
                "enrichment": {
                    "status": "error",
                    "error": "vulnerability has no cve_id",
                    "applied_fields": [],
                },
            }
        ), 400

    try:
        enriched = fetch_cve_enrichment(v.cve_id)
    except CveNotFoundError as exc:
        return jsonify(
            {"ok": False, "enrichment": {"status": "not_found", "error": str(exc), "applied_fields": []}}
        ), 404
    except CveUpstreamTimeoutError as exc:
        return jsonify({"ok": False, "enrichment": {"status": "timeout", "error": str(exc), "applied_fields": []}}), 504
    except CveUpstreamRequestError as exc:
        return jsonify({"ok": False, "enrichment": {"status": "error", "error": str(exc), "applied_fields": []}}), 502

    old = {
        "title": v.title,
        "description": v.description,
        "severity": v.severity,
        "cvss_score": float(v.cvss_score) if v.cvss_score is not None else None,
        "cvss_vector": v.cvss_vector,
        "cvss_version": v.cvss_version,
        "cwe_id": v.cwe_id,
        "references_json": v.references_json or [],
        "published_date": v.published_date.isoformat() if v.published_date else None,
        "last_modified_date": v.last_modified_date.isoformat() if v.last_modified_date else None,
    }

    updates = {
        "title": enriched.title,
        "description": enriched.description,
        "severity": enriched.severity,
        "cvss_score": round(enriched.cvss_score, 1) if enriched.cvss_score is not None else None,
        "cvss_vector": enriched.cvss_vector,
        "cvss_version": enriched.cvss_version,
        "cwe_id": enriched.cwe_id,
        "references_json": enriched.references_json,
        "published_date": enriched.published_date,
        "last_modified_date": enriched.last_modified_date,
    }

    applied_fields = []
    for field, value in updates.items():
        if value is None:
            continue
        if not force and not _is_empty_value(getattr(v, field)):
            continue
        setattr(v, field, value)
        applied_fields.append(field)

    if old["severity"] != v.severity:
        recompute_open_finding_slas(v.id)

    new_values = {
        "title": v.title,
        "description": v.description,
        "severity": v.severity,
        "cvss_score": float(v.cvss_score) if v.cvss_score is not None else None,
        "cvss_vector": v.cvss_vector,
        "cvss_version": v.cvss_version,
        "cwe_id": v.cwe_id,
        "references_json": v.references_json or [],
        "published_date": v.published_date.isoformat() if v.published_date else None,
        "last_modified_date": v.last_modified_date.isoformat() if v.last_modified_date else None,
        "force": force,
        "applied_fields": applied_fields,
    }

    record_audit("ENRICH", "vulnerabilities", v.id, old_values=old, new_values=new_values)
    notify_vulnerability_event(
        NotificationEvent(
            event_type="updated",
            vulnerability_id=v.id,
            actor_id=request.user.id,
            old_values=old,
            new_values=new_values,
        )
    )

    db.session.commit()
    return jsonify(
        {
            "ok": True,
            "enrichment": {
                "status": "enriched",
                "error": None,
                "force": force,
                "applied_fields": applied_fields,
            },
            "vulnerability": {
                "id": v.id,
                "severity": v.severity,
                "cvss_score": float(v.cvss_score) if v.cvss_score is not None else None,
                "cvss_vector": v.cvss_vector,
                "cvss_version": v.cvss_version,
                "cwe_id": v.cwe_id,
                "references_json": v.references_json or [],
            },
        }
    )
