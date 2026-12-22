"""Bulk scanner import endpoints (F19).

POST /api/imports/<scanner>
  multipart/form-data with a ``file`` field; scanner is one of ``nessus``,
  ``qualys``, ``trivy``, ``aws_securityhub``, ``aws_guardduty``,
  ``aws_inspector``, ``aws_ecr``. Optional fields:

  * ``product_version_id``: the app version the scan was of (app-level link);
  * ``system_id``: record every result on this system;
  * ``resolve_missing``: resolve open findings from this scanner on the
    scanned systems that the file no longer reports.

Analyst or Admin role required. File size is capped to mitigate resource
abuse. The import is one transaction.
"""

from __future__ import annotations

import hashlib
import json

from flask import Blueprint, jsonify, request

from ..auth import role_required
from ..database import db
from ..models import AuditLog, Product, ProductVersion
from ..services.audit import record_audit as _audit
from ..services.findings import get_system_or_404
from ..services.scanner_imports import PARSERS, ScannerImportError, import_scanner_file
from ..services.team_scope import current_team_id, team_scope
from .validation import error_response

bp = Blueprint("scanner_imports_api", __name__, url_prefix="/api")

_MAX_UPLOAD_BYTES = 25 * 1024 * 1024  # 25 MB


@bp.get("/imports")
@role_required("Admin", "Analyst")
def list_supported_scanners():
    """List supported scanners.
    ---
    get:
      summary: List supported scanners
      responses:
        200: {description: Successful response}
    """
    return jsonify({"supported": sorted(PARSERS.keys())})


@bp.post("/imports/<scanner>")
@role_required("Admin", "Analyst")
def import_scanner(scanner: str):
    """Import a scanner report or preview its changes.
    ---
    post:
      summary: Import or preview a scanner report
      parameters:
        - {in: path, name: scanner, required: true, schema: {type: string}}
      requestBody:
        required: true
        content:
          multipart/form-data:
            schema:
              type: object
              required: [file]
              properties:
                file: {type: string, format: binary}
                system_id: {type: integer}
                product_version_id: {type: integer}
                resolve_missing: {type: boolean, default: false, description: Only for complete rescans}
                preview: {type: boolean, default: false}
                preview_revision: {type: string, description: Reject changed preview totals or resolution IDs}
      responses:
        200: {description: Preview counts and IDs of findings that would resolve. No changes saved.}
        202: {description: Import committed}
        409: {description: Import changed since preview}
        422: {description: Invalid report}
    """
    if scanner not in PARSERS:
        return error_response(
            f"unsupported scanner '{scanner}'",
            field="scanner",
            details={"supported": sorted(PARSERS.keys())},
            status_code=400,
        )

    upload = request.files.get("file")
    if upload is None or not upload.filename:
        return error_response("file upload required (multipart field 'file')", status_code=400)

    data = upload.read(_MAX_UPLOAD_BYTES + 1)
    if len(data) > _MAX_UPLOAD_BYTES:
        return error_response(
            f"file exceeds maximum size of {_MAX_UPLOAD_BYTES // (1024 * 1024)} MB",
            status_code=413,
        )

    # Optional: the product version the scan was taken of. Team-scoped, so
    # findings cannot be attached to another team's product.
    product_version_id = None
    raw_pv = (request.form.get("product_version_id") or "").strip()
    if raw_pv:
        try:
            product_version_id = int(raw_pv)
        except ValueError:
            return error_response("product_version_id must be an integer", field="product_version_id", status_code=400)
        visible = team_scope(
            ProductVersion.query.join(Product, ProductVersion.product_id == Product.id).filter(
                ProductVersion.id == product_version_id
            ),
            Product,
            getattr(request, "user", None),
        ).first()
        if visible is None:
            return error_response("product version not found", field="product_version_id", status_code=404)

    target_system = None
    raw_system = (request.form.get("system_id") or "").strip()
    if raw_system:
        try:
            target_system = get_system_or_404(int(raw_system))
        except ValueError:
            return error_response("system_id must be an integer", field="system_id", status_code=400)
    resolve_missing = (request.form.get("resolve_missing") or "").strip().lower() in {"1", "true", "yes", "on"}

    preview = (request.form.get("preview") or "").strip().lower() in {"1", "true", "yes", "on"}
    user = getattr(request, "user", None)
    team_id = target_system.team_id if target_system is not None else current_team_id()
    try:
        result = import_scanner_file(
            scanner=scanner,
            file_bytes=data,
            source_label=f"import:{scanner}:{upload.filename}"[:255],
            # Findings on a chosen system belong to that system's team.
            team_id=team_id,
            product_version_id=product_version_id,
            target_system=target_system,
            resolve_missing=resolve_missing,
            actor_id=getattr(user, "id", None),
        )
    except ScannerImportError as exc:
        db.session.rollback()
        return error_response(str(exc), status_code=422)
    counts = result.as_dict()
    # Recompute the impact on submit. A concurrent import can change what
    # would close between the two requests. New IDs can differ on PostgreSQL.
    expected = request.form.get("preview_revision")
    if preview or expected is not None:
        impact = [scanner, team_id, counts, sorted(result.resolved_ids)]
        revision = hashlib.sha256(json.dumps(impact, sort_keys=True).encode()).hexdigest()
        if preview:
            db.session.rollback()
            return jsonify(
                {
                    "preview": True,
                    "preview_revision": revision,
                    "scanner": scanner,
                    "resolved_finding_ids": result.resolved_ids,
                    **counts,
                }
            )
        if expected != revision:
            db.session.rollback()
            return error_response("Import impact changed. Preview the rescan again.", status_code=409)

    _audit(
        "scanner_import",
        "vulnerabilities",
        None,
        team_id=team_id,
        new_values={
            "scanner": scanner,
            "filename": upload.filename,
            "product_version_id": product_version_id,
            "system_id": target_system.id if target_system is not None else None,
            "resolve_missing": resolve_missing,
            "covered_system_ids": sorted(result.system_ids),
            **counts,
        },
    )
    db.session.commit()

    return jsonify({"accepted": True, "scanner": scanner, **counts}), 202


@bp.get("/imports/history")
@role_required("Admin", "Analyst")
def import_history():
    """List completed scanner uploads for the caller's teams.
    ---
    get:
      summary: List completed scanner imports
      parameters:
        - {in: query, name: page, schema: {type: integer, minimum: 1}}
      responses:
        200:
          description: Newest first, up to 25 per page
    """
    page = request.args.get("page", 1, type=int)
    if page < 1:
        return error_response("Invalid page", field="page")
    logs = team_scope(AuditLog.query, AuditLog, request.user).filter_by(action="scanner_import")
    rows = logs.order_by(AuditLog.created_at.desc(), AuditLog.id.desc()).paginate(
        page=page, per_page=25, error_out=False
    )
    return jsonify(
        items=[
            {
                "id": row.id,
                "team_id": row.team_id,
                "created_at": row.created_at.isoformat(),
                "result": row.new_values or {},
            }
            for row in rows.items
        ],
        page=page,
        total=rows.total,
    )
