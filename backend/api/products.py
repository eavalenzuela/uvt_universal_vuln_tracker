from flask import Blueprint, current_app, jsonify, request

from ..auth import login_required, role_required
from ..cache import cache_get, cache_invalidate, cache_set, request_scope_key
from ..serializers.product_serializers import product_json as _product_json
from ..serializers.product_serializers import version_json as _version_json
from ..services.product_service import create_product as svc_create_product
from ..services.product_service import create_version as svc_create_version
from ..services.product_service import delete_product as svc_delete_product
from ..services.product_service import delete_version as svc_delete_version
from ..services.product_service import get_product as svc_get_product
from ..services.product_service import list_products as svc_list_products
from ..services.product_service import list_versions as svc_list_versions
from ..services.product_service import product_list_stats
from ..services.product_service import update_product as svc_update_product
from ..services.product_service import update_version as svc_update_version
from .validation import ValidationError, error_response, paginate_query

bp = Blueprint("products_api", __name__, url_prefix="/api")


@bp.get("/products")
@login_required
def list_products():
    """List all products with pagination.
    ---
    get:
      summary: List all products with pagination
      security:
        - BearerAuth: []
      parameters:
        - in: query
          name: page
          schema:
            type: integer
            default: 1
        - in: query
          name: per_page
          schema:
            type: integer
            default: 25
      responses:
        200:
          description: Paginated list of products
          content:
            application/json:
              schema:
                type: object
                properties:
                  items:
                    type: array
                    items:
                      $ref: '#/components/schemas/Product'
                  page:
                    type: integer
                  per_page:
                    type: integer
                  total:
                    type: integer
                  pages:
                    type: integer
        422:
          description: Validation error
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Error'
    """
    # Scoped list: the cache key must carry the caller's scope, or the first
    # caller's product list is served to everyone (cross-team disclosure).
    cache_params = {
        "page": request.args.get("page", "1"),
        "per_page": request.args.get("per_page", "25"),
        "_scope": request_scope_key(),
    }
    payload = cache_get("products_list", cache_params)
    if payload is None:
        query = svc_list_products()
        try:
            products, meta = paginate_query(query)
        except ValidationError as exc:
            return error_response(exc.error, field=exc.field, details=exc.details)
        payload = {"items": [_product_json(p) for p in products], **meta}
        cache_set("products_list", cache_params, payload, ttl=current_app.config.get("CACHE_PRODUCTS_TTL", 60))
    # Counts are computed fresh, outside the cache: closing a finding should
    # show on the product card at once, not a minute later.
    stats = product_list_stats([item["id"] for item in payload["items"]])
    items = [{**item, **stats.get(item["id"], {})} for item in payload["items"]]
    return jsonify({**payload, "items": items})


@bp.post("/products")
@role_required("Admin", "Analyst")
def create_product():
    """Create a new product.
    ---
    post:
      summary: Create a new product
      security:
        - BearerAuth: []
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              required:
                - name
              properties:
                name:
                  type: string
                description:
                  type: string
      responses:
        201:
          description: Product created
          content:
            application/json:
              schema:
                type: object
                properties:
                  id:
                    type: integer
                  name:
                    type: string
                  description:
                    type: string
        422:
          description: Validation error
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Error'
    """
    data = request.get_json(silent=True) or {}
    try:
        p = svc_create_product(
            name=data.get("name"),
            description=data.get("description"),
            created_by=getattr(request, "user", None).id if getattr(request, "user", None) else None,
            team_id=data.get("team_id"),
        )
    except ValidationError as exc:
        return error_response(exc.error, field=exc.field, details=exc.details, status_code=exc.status_code)
    cache_invalidate("products_list")
    return jsonify({"id": p.id, "name": p.name, "description": p.description, "team_id": p.team_id}), 201


@bp.get("/products/<int:product_id>")
@login_required
def get_product(product_id: int):
    """Get a single product with full details.
    ---
    get:
      summary: Get a single product with full details
      security:
        - BearerAuth: []
      parameters:
        - in: path
          name: product_id
          required: true
          schema:
            type: integer
      responses:
        200:
          description: Product detail
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/ProductDetail'
        404:
          description: Product not found
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Error'
    """
    p = svc_get_product(product_id)
    return jsonify(_product_json(p, include_details=True))


@bp.patch("/products/<int:product_id>")
@role_required("Admin", "Analyst")
def update_product(product_id: int):
    """Update an existing product.
    ---
    patch:
      summary: Update an existing product
      security:
        - BearerAuth: []
      parameters:
        - in: path
          name: product_id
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
                name:
                  type: string
                description:
                  type: string
      responses:
        200:
          description: Updated product detail
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/ProductDetail'
        404:
          description: Product not found
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Error'
        422:
          description: Validation error
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Error'
    """
    data = request.get_json(silent=True) or {}
    try:
        p = svc_update_product(product_id, data)
    except ValidationError as exc:
        return error_response(exc.error, field=exc.field, details=exc.details)
    cache_invalidate("products_list")
    return jsonify(_product_json(p, include_details=True))


@bp.delete("/products/<int:product_id>")
@role_required("Admin")
def delete_product(product_id: int):
    """Delete a product.
    ---
    delete:
      summary: Delete a product
      security:
        - BearerAuth: []
      parameters:
        - in: path
          name: product_id
          required: true
          schema:
            type: integer
      responses:
        200:
          description: Product deleted
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Ok'
        404:
          description: Product not found
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Error'
    """
    svc_delete_product(product_id)
    cache_invalidate("products_list")
    return jsonify({"ok": True})


@bp.get("/products/<int:product_id>/versions")
@login_required
def list_versions(product_id: int):
    """List all versions for a product.
    ---
    get:
      summary: List all versions for a product
      security:
        - BearerAuth: []
      parameters:
        - in: path
          name: product_id
          required: true
          schema:
            type: integer
      responses:
        200:
          description: List of product versions
          content:
            application/json:
              schema:
                type: array
                items:
                  $ref: '#/components/schemas/ProductVersion'
        404:
          description: Product not found
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Error'
    """
    versions = svc_list_versions(product_id)
    return jsonify([_version_json(v) for v in versions])


@bp.post("/products/<int:product_id>/versions")
@role_required("Admin", "Analyst")
def create_version(product_id: int):
    """Create a new version for a product.
    ---
    post:
      summary: Create a new version for a product
      security:
        - BearerAuth: []
      parameters:
        - in: path
          name: product_id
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
                - version
              properties:
                version:
                  type: string
                release_date:
                  type: string
                  format: date
                is_active:
                  type: boolean
                  default: true
      responses:
        201:
          description: Version created
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/ProductVersion'
        404:
          description: Product not found
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Error'
        422:
          description: Validation error
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Error'
    """
    data = request.get_json(silent=True) or {}
    try:
        v = svc_create_version(
            product_id=product_id,
            version=data.get("version"),
            release_date=data.get("release_date"),
            is_active=data.get("is_active", True),
        )
    except ValidationError as exc:
        return error_response(exc.error, field=exc.field, details=exc.details)
    return jsonify(_version_json(v)), 201


@bp.patch("/products/<int:product_id>/versions/<int:version_id>")
@role_required("Admin", "Analyst")
def update_version(product_id: int, version_id: int):
    """Update an existing product version.
    ---
    patch:
      summary: Update an existing product version
      security:
        - BearerAuth: []
      parameters:
        - in: path
          name: product_id
          required: true
          schema:
            type: integer
        - in: path
          name: version_id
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
                version:
                  type: string
                release_date:
                  type: string
                  format: date
                is_active:
                  type: boolean
      responses:
        200:
          description: Updated product version
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/ProductVersion'
        404:
          description: Product or version not found
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Error'
        422:
          description: Validation error
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Error'
    """
    data = request.get_json(silent=True) or {}
    try:
        v = svc_update_version(product_id, version_id, data)
    except ValidationError as exc:
        return error_response(exc.error, field=exc.field, details=exc.details)
    return jsonify(_version_json(v))


@bp.delete("/products/<int:product_id>/versions/<int:version_id>")
@role_required("Admin", "Analyst")
def delete_version(product_id: int, version_id: int):
    """Delete a product version.
    ---
    delete:
      summary: Delete a product version
      security:
        - BearerAuth: []
      parameters:
        - in: path
          name: product_id
          required: true
          schema:
            type: integer
        - in: path
          name: version_id
          required: true
          schema:
            type: integer
      responses:
        200:
          description: Version deleted
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Ok'
        404:
          description: Product or version not found
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Error'
    """
    svc_delete_version(product_id, version_id)
    return jsonify({"ok": True})


@bp.get("/products/<int:product_id>/vulnerabilities")
@login_required
def list_product_vulnerabilities(product_id: int):
    """Vulnerabilities recorded against each version of a product (v4).
    ---
    get:
      summary: Vulnerabilities per version of a product, with owner/SLA and deployments
      security:
        - BearerAuth: []
      parameters:
        - in: path
          name: product_id
          required: true
          schema:
            type: integer
      responses:
        200:
          description: One entry per product version
        404:
          description: Product not found
    """
    from sqlalchemy import func

    from ..database import db
    from ..models import ProductVersion, System, SystemDeployment, Vulnerability, VulnerabilityVersion
    from ..services.sla import app_link_json, get_sla_policy
    from ..services.team_scope import team_scope

    product = svc_get_product(product_id)  # 404 unless visible
    versions = ProductVersion.query.filter_by(product_id=product.id).all()
    version_ids = [v.id for v in versions]
    links = (
        db.session.query(VulnerabilityVersion, Vulnerability)
        .join(Vulnerability, Vulnerability.id == VulnerabilityVersion.vulnerability_id)
        .filter(VulnerabilityVersion.product_version_id.in_(version_ids) if version_ids else False)
        .order_by(VulnerabilityVersion.id)
        .all()
    )
    # Systems running each version, counted only among systems the caller can see.
    deployed = dict(
        team_scope(
            db.session.query(SystemDeployment.product_version_id, func.count(SystemDeployment.id))
            .join(System, System.id == SystemDeployment.system_id)
            .filter(SystemDeployment.product_version_id.in_(version_ids) if version_ids else False),
            System,
            getattr(request, "user", None),
        )
        .group_by(SystemDeployment.product_version_id)
        .all()
    )
    policy = get_sla_policy()
    by_version: dict[int, list] = {vid: [] for vid in version_ids}
    for link, vuln in links:
        by_version[link.product_version_id].append(
            {
                "id": link.id,
                "affected": bool(link.affected),
                "fixed_in_version": link.fixed_in_version,
                "mitigation_status": link.mitigation_status,
                "notes": link.notes,
                **app_link_json(link, policy),
                "vulnerability": {
                    "id": vuln.id,
                    "cve_id": vuln.cve_id,
                    "title": vuln.title,
                    "severity": vuln.severity,
                    "cvss_score": float(vuln.cvss_score) if vuln.cvss_score is not None else None,
                    "epss_score": float(vuln.epss_score) if vuln.epss_score is not None else None,
                    "known_exploited": bool(vuln.known_exploited),
                },
            }
        )
    rank = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1}
    out = []
    for v in versions:
        rows = sorted(
            by_version[v.id],
            key=lambda r: (
                not r["affected"],
                -rank.get(r["vulnerability"]["severity"], 0),
                r["vulnerability"]["cve_id"] or "",
            ),
        )
        out.append(
            {
                "product_version_id": v.id,
                "version": v.version,
                "release_date": v.release_date.isoformat() if v.release_date else None,
                "is_active": bool(v.is_active),
                "deployed_systems": deployed.get(v.id, 0),
                "affected_count": sum(1 for r in rows if r["affected"]),
                "items": rows,
            }
        )
    return jsonify({"product_id": product.id, "versions": out})
