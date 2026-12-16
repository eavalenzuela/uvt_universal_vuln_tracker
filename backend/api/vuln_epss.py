"""EPSS refresh for the vulnerability catalog.

KEV says what *is* exploited; EPSS (FIRST.org) says what is *likely* to be.
(Until v4.6.1 this module also held v3 risk acceptance and attachments on
vulnerabilities; both live on findings now.)
"""

from __future__ import annotations

from flask import Blueprint, current_app, jsonify

from ..auth import role_required
from ..services.epss import enrich_vulnerabilities_with_epss
from .validation import error_response

bp = Blueprint("vuln_epss_api", __name__, url_prefix="/api")


@bp.post("/vulnerabilities/epss-refresh")
@role_required("Admin", "Analyst")
def refresh_epss():
    """Refresh EPSS scores from FIRST.org for all CVEs on record.
    ---
    post:
      summary: Refresh EPSS scores
      security:
        - BearerAuth: []
      responses:
        200:
          description: Number of vulnerabilities updated
          content:
            application/json:
              schema:
                type: object
                properties:
                  updated:
                    type: integer
        502:
          description: The EPSS service could not be reached
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Error'
    """
    try:
        updated = enrich_vulnerabilities_with_epss()
    except Exception as exc:
        current_app.logger.warning("EPSS refresh failed: %s", exc)
        return error_response(f"EPSS refresh failed: {exc}", status_code=502)
    return jsonify({"updated": updated})
