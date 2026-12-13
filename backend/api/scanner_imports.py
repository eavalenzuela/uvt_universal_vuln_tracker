"""Bulk scanner import endpoints (F19).

POST /api/imports/<scanner>
  multipart/form-data with a ``file`` field; scanner is one of
  ``nessus``, ``qualys``, ``trivy``.

Analyst or Admin role required. File size is capped to mitigate resource
abuse; parsing is streaming-friendly but commit still happens per-row via the
shared ``upsert_vulnerability`` path.
"""

from __future__ import annotations

from flask import Blueprint, jsonify, request

from ..auth import role_required
from ..database import db
from ..services.audit import record_audit as _audit
from ..services.scanner_imports import PARSERS, ScannerImportError, import_scanner_file
from ..models import Product, ProductVersion
from ..services.team_scope import current_team_id, team_scope
from .validation import error_response

bp = Blueprint("scanner_imports_api", __name__, url_prefix="/api")

_MAX_UPLOAD_BYTES = 25 * 1024 * 1024  # 25 MB


@bp.get("/imports")
@role_required("Admin", "Analyst")
def list_supported_scanners():
    return jsonify({"supported": sorted(PARSERS.keys())})


@bp.post("/imports/<scanner>")
@role_required("Admin", "Analyst")
def import_scanner(scanner: str):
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
            ProductVersion.query.join(Product, ProductVersion.product_id == Product.id)
            .filter(ProductVersion.id == product_version_id),
            Product, getattr(request, "user", None),
        ).first()
        if visible is None:
            return error_response("product version not found", field="product_version_id", status_code=404)

    try:
        ingested = import_scanner_file(
            scanner=scanner,
            file_bytes=data,
            source_label=f"import:{scanner}:{upload.filename}",
            team_id=current_team_id(),
            product_version_id=product_version_id,
        )
    except ScannerImportError as exc:
        return error_response(str(exc), status_code=422)

    _audit(
        "scanner_import",
        "vulnerabilities",
        None,
        new_values={
            "scanner": scanner,
            "filename": upload.filename,
            "product_version_id": product_version_id,
            "vulnerabilities_ingested": ingested,
        },
    )
    db.session.commit()

    return jsonify({"accepted": True, "scanner": scanner, "vulnerabilities_ingested": ingested}), 202
