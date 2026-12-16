import contextlib
import csv
import hashlib
import io
import json
import os
from datetime import datetime, timedelta, timezone
from uuid import uuid4

from flask import Blueprint, current_app, jsonify, request, Response, send_file
from itsdangerous import URLSafeTimedSerializer, BadSignature, SignatureExpired

from ..auth import login_required
from ..database import db
from ..storage import storage_dir
from ..models import ReportArtifact
from ..rate_limiter import rate_limit
from ..services.team_scope import team_scope as _team_scope


from .validation import ValidationError, error_response
from ..services.reporting_service import dashboard_aggregate, remediation_metrics, risk_trends, summary_counts
from ..services.slack_alerts import SlackWebhookClient, SlackWebhookError
from ..services.email_delivery import EmailDeliveryError, send_email

bp = Blueprint("report_exports_api", __name__, url_prefix="/api")

EXPORT_FIELDS = [
    "id",
    "cve_id",
    "title",
    "severity",
    "cvss_score",
    "epss_score",
    "known_exploited",
    "cwe_id",
    "open_findings",
    "affected_systems",
    "attack_complexity",
    "confidentiality_impact",
    "integrity_impact",
    "availability_impact",
    "published_date",
    "last_modified_date",
    "created_at",
    "updated_at",
    "component_ecosystems",
    "component_packages",
    "max_transitive_depth",
]

ALLOWED_FREQUENCIES = {"daily", "weekly"}
ALLOWED_CHANNELS = {"email", "slack"}
ALLOWED_REPORT_TYPES = {"vulnerabilities", "dashboard_summary", "findings"}
RUN_STATUS_VALUES = {"never", "success", "failed", "retrying"}
SEVERITY_WEIGHTS = {"Critical": 10, "High": 6, "Medium": 3, "Low": 1, "None": 0}
OPEN_STATUSES = {"Open", "In Progress"}

ALLOWED_EXPORT_FORMATS = {"csv", "json", "pdf"}
REPORT_EXPORT_TOKEN_SALT = "reports-artifact-download"


VISIBILITY_OPTIONS = {"private", "team"}


# ---------------------------------------------------------------------------
# Shared helper functions
# ---------------------------------------------------------------------------


def _merged_schedule_settings(schedule):
    template = schedule.report_template
    payload = {
        "report_type": schedule.report_type,
        "delivery_channel": schedule.delivery_channel,
        "recipients": (schedule.recipients_json or []) or ([schedule.recipient] if schedule.recipient else []),
        "filters": schedule.filters_json or {},
        "delivery_preferences": schedule.delivery_preferences_json or {},
        "format": "csv",
        "fields": None,
    }
    if template:
        payload["report_type"] = template.report_type or payload["report_type"]
        payload["delivery_channel"] = template.delivery_channel or payload["delivery_channel"]
        payload["recipients"] = template.recipients_json or payload["recipients"]
        payload["filters"] = template.filters_json or payload["filters"]
        payload["delivery_preferences"] = template.delivery_preferences_json or payload["delivery_preferences"]
        payload["format"] = template.export_format or payload["format"]
        payload["fields"] = template.fields_json or payload["fields"]
    if not payload["fields"]:
        # Default columns follow the report type: findings have their own.
        if payload["report_type"] == "findings":
            from ..services.finding_reports import FINDING_EXPORT_FIELDS

            payload["fields"] = FINDING_EXPORT_FIELDS
        else:
            payload["fields"] = EXPORT_FIELDS
    return payload


def _parse_recipients(payload):
    recipients = payload.get("recipients")
    if recipients is None:
        from .validation import required_string

        return [required_string(payload, "recipient")]

    if not isinstance(recipients, list):
        raise ValidationError("recipients must be an array of strings", field="recipients")

    cleaned = [str(item).strip() for item in recipients if str(item).strip()]
    if not cleaned:
        raise ValidationError("recipients must include at least one recipient", field="recipients")
    return cleaned


def _retry_window_minutes(retry_count):
    if retry_count <= 0:
        return 0
    return min(5 * (2 ** max(retry_count - 1, 0)), 240)


def _mark_schedule_delivery_state(schedule, *, ok, failure_reason=None):
    now = datetime.now(timezone.utc)
    schedule.last_run_at = now if ok else schedule.last_run_at
    schedule.last_attempted_at = now
    if ok:
        schedule.last_failure_reason = None
    elif isinstance(failure_reason, str):
        schedule.last_failure_reason = failure_reason
    elif failure_reason is None:
        schedule.last_failure_reason = "Unknown delivery failure"
    elif isinstance(failure_reason, dict) and failure_reason.get("message"):
        # Email errors arrive as {code, message, metadata}; the raw JSON was
        # what users saw as the reason.
        schedule.last_failure_reason = str(failure_reason["message"])
    else:
        schedule.last_failure_reason = json.dumps(failure_reason)
    if ok:
        schedule.last_run_status = "success"
        schedule.retry_count = 0
        schedule.next_retry_at = None
        return

    next_retry_count = (schedule.retry_count or 0) + 1
    schedule.retry_count = next_retry_count
    delay_minutes = _retry_window_minutes(next_retry_count)
    schedule.next_retry_at = now + timedelta(minutes=delay_minutes)
    schedule.last_run_status = "retrying" if next_retry_count < 5 else "failed"


def _parse_csv_ints(value):
    if not value:
        return []
    parts = str(value).split(",")
    parsed = []
    for part in parts:
        item = part.strip()
        if not item:
            continue
        try:
            parsed.append(int(item))
        except ValueError as exc:
            raise ValueError("Filter values must be integer ids") from exc
    return parsed


def _parse_iso_datetime(value, *, field):
    if not value:
        return None
    try:
        return datetime.fromisoformat(str(value))
    except ValueError as exc:
        raise ValueError(f"{field} must be ISO-8601 datetime") from exc


def _range_start(range_value):
    now = datetime.now(timezone.utc)
    if range_value == "Month to date":
        return datetime(now.year, now.month, 1)
    if range_value == "Quarter to date":
        quarter_start_month = (now.month - 1) // 3 * 3 + 1
        return datetime(now.year, quarter_start_month, 1)
    if range_value:
        import re

        match = re.match(r"Last\s+(\d+)\s+days", range_value, flags=re.IGNORECASE)
        if match:
            return now - timedelta(days=int(match.group(1)))
    return now - timedelta(days=14)


def _dashboard_aggregate(filters, *, group_by="severity", range_value="Last 14 days"):
    return dashboard_aggregate(filters, user=request.user, group_by=group_by, range_value=range_value)


def _risk_trends(filters):
    return risk_trends(filters, user=request.user)


def iter_catalog_rows(vulns, user, *, batch: int = 1000):
    """Catalog export rows, with the user's finding numbers for each CVE,
    ``batch`` vulnerabilities at a time."""
    from ..services.vuln_catalog import finding_stats_for

    chunk = []
    for v in vulns:
        chunk.append(v)
        if len(chunk) >= batch:
            stats = finding_stats_for([x.id for x in chunk], user)
            yield from (_vuln_row(x, stats.get(x.id)) for x in chunk)
            chunk = []
    if chunk:
        stats = finding_stats_for([x.id for x in chunk], user)
        yield from (_vuln_row(x, stats.get(x.id)) for x in chunk)


def catalog_rows(vulns, user) -> list[dict]:
    return list(iter_catalog_rows(vulns, user))


def _vuln_row(v, finding_stats=None):
    components = [link.component for link in (v.affected_components or []) if link.component]
    ecosystems = sorted({c.ecosystem for c in components if c.ecosystem})
    packages = sorted({c.name for c in components if c.name})
    max_depth = max([link.transitive_depth for link in (v.affected_components or [])], default=0)
    return {
        "id": v.id,
        "cve_id": v.cve_id or "",
        "title": v.title,
        "severity": v.severity,
        "cvss_score": float(v.cvss_score) if v.cvss_score is not None else "",
        "epss_score": float(v.epss_score) if v.epss_score is not None else "",
        "known_exploited": bool(v.known_exploited),
        "cwe_id": v.cwe_id or "",
        "open_findings": (finding_stats or {}).get("open_findings", 0),
        "affected_systems": (finding_stats or {}).get("affected_systems", 0),
        "attack_complexity": v.attack_complexity,
        "confidentiality_impact": v.confidentiality_impact,
        "integrity_impact": v.integrity_impact,
        "availability_impact": v.availability_impact,
        "published_date": v.published_date.isoformat() if v.published_date else "",
        "last_modified_date": v.last_modified_date.isoformat() if v.last_modified_date else "",
        "created_at": v.created_at.isoformat() if v.created_at else "",
        "updated_at": v.updated_at.isoformat() if v.updated_at else "",
        "component_ecosystems": ";".join(ecosystems),
        "component_packages": ";".join(packages),
        "max_transitive_depth": max_depth,
    }


def _csv_response(filename, fieldnames, rows):
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=fieldnames)
    writer.writeheader()
    for row in rows:
        writer.writerow(row)
    return Response(
        buf.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


def _json_bytes(payload):
    return json.dumps(payload, indent=2, sort_keys=True).encode("utf-8")


PDF_LAYOUTS = {"default", "executive_summary"}


def _filters_summary(filters):
    if not filters:
        return None
    parts = [f"{k}={v}" for k, v in sorted(filters.items()) if v not in (None, "")]
    return ", ".join(parts) if parts else None


def _pdf_bytes(report_type, payload, *, filters=None, layout="default", user=None):
    from ..services.pdf_renderer import render_pdf
    from ..services.pdf_charts import severity_donut, sla_bar
    from ..services.reporting_service import executive_summary

    layout = layout if layout in PDF_LAYOUTS else "default"

    if layout == "executive_summary" and report_type == "findings":
        from ..services.pdf_charts import trend_line

        context = {
            "title": "UVT Executive Summary",
            "report_type": report_type,
        }
        exec_data = executive_summary(filters or {}, user=user if user is not None else request.user)
        primary = "#2563eb"
        context["kpi"] = exec_data["kpi"]
        context["period_days"] = exec_data["period_days"]
        context["severity_chart"] = severity_donut(exec_data["by_severity"], primary)
        context["sla_chart"] = sla_bar(exec_data["sla_status"], primary)
        context["trend_chart"] = trend_line(exec_data.get("trend_buckets") or [], primary)
        context["top_components"] = exec_data.get("top_components") or []
        from ..services.finding_reports import finding_row

        context["rows"] = [finding_row(f) for f in exec_data["findings"]]
        summary = _filters_summary(filters)
        if summary:
            context["filters_summary"] = summary
        return render_pdf("executive_summary", context)

    title = {
        "dashboard_summary": "UVT Dashboard Summary",
        "findings": "UVT Findings Report",
    }.get(report_type, "UVT Vulnerabilities Report")
    context = {"title": title, "report_type": report_type}
    if report_type == "dashboard_summary":
        context["summary"] = payload
    else:
        context["rows"] = payload
    summary = _filters_summary(filters)
    if summary:
        context["filters_summary"] = summary
    return render_pdf("default", context)


def _report_serializer():
    return URLSafeTimedSerializer(current_app.config["SECRET_KEY"], salt=REPORT_EXPORT_TOKEN_SALT)


def _report_dir():
    return str(storage_dir("REPORT_ARTIFACT_DIR", "report_artifacts"))


EXPORT_CONTENT_TYPES = {"csv": "text/csv", "json": "application/json", "pdf": "application/pdf"}
EXPORT_PREFIXES = {"vulnerabilities": "vulnerabilities_export", "findings": "findings_export"}
# Exports a worker builds when Celery is enabled, in every format: they can
# run to 50,000 rows (v4.14.0). PDFs of any report always go to the worker.
ASYNC_REPORT_TYPES = {"findings", "vulnerabilities"}


def _export_chunks(report_type, export_format, payload, *, filters, pdf_layout, user):
    """The export file's bytes, in pieces. Rows may be a generator, so CSV
    and JSON are written as they are read instead of built in memory."""
    if export_format == "csv":
        if report_type == "dashboard_summary":
            fieldnames, rows = ["metric", "group", "value"], _summary_rows(payload)
        elif report_type == "findings":
            from ..services.finding_reports import FINDING_EXPORT_FIELDS

            fieldnames, rows = FINDING_EXPORT_FIELDS, payload
        else:
            fieldnames, rows = EXPORT_FIELDS, payload
        buf = io.StringIO()
        writer = csv.DictWriter(buf, fieldnames=fieldnames)
        writer.writeheader()
        for i, row in enumerate(rows, 1):
            writer.writerow(row)
            if i % 1000 == 0:
                yield buf.getvalue().encode("utf-8")
                buf.seek(0)
                buf.truncate()
        yield buf.getvalue().encode("utf-8")
    elif export_format == "json":
        if isinstance(payload, dict):
            yield _json_bytes(payload)
            return
        yield b"["
        for i, row in enumerate(payload):
            yield (",\n" if i else "\n").encode("utf-8") + json.dumps(row, sort_keys=True).encode("utf-8")
        yield b"\n]\n"
    else:
        rows = payload if isinstance(payload, (dict, list)) else list(payload)
        yield _pdf_bytes(report_type, rows, filters=filters, layout=pdf_layout, user=user)


def _write_export_file(report_type, export_format, payload, *, filters, pdf_layout, user, filename_prefix=None):
    """Write the export to the report directory; returns (path, sha256, size)."""
    prefix = filename_prefix or EXPORT_PREFIXES.get(report_type, "dashboard_summary")
    storage_name = f"{prefix}-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}-{uuid4().hex[:8]}.{export_format}"
    storage_path = os.path.join(_report_dir(), storage_name)
    digest, size = hashlib.sha256(), 0
    try:
        with open(storage_path, "wb") as handle:
            for chunk in _export_chunks(
                report_type, export_format, payload, filters=filters, pdf_layout=pdf_layout, user=user
            ):
                handle.write(chunk)
                digest.update(chunk)
                size += len(chunk)
    except BaseException:
        with contextlib.suppress(OSError):
            os.remove(storage_path)
        raise
    return storage_path, digest.hexdigest(), size


def _build_export_artifact(
    *, report_type, export_format, filters, payload, filename_prefix, created_by_user_id=None, pdf_layout="default"
):
    storage_path, digest, size = _write_export_file(
        report_type,
        export_format,
        payload,
        filters=filters,
        pdf_layout=pdf_layout,
        user=request.user,
        filename_prefix=filename_prefix,
    )
    artifact = ReportArtifact(
        report_type=report_type,
        format=export_format,
        storage_path=storage_path,
        checksum=digest,
        size=size,
        content_type=EXPORT_CONTENT_TYPES[export_format],
        filters_json=dict(filters or {}),
        created_by=created_by_user_id or request.user.id,
        team_id=getattr(request, "current_team_id", None),
    )
    db.session.add(artifact)
    db.session.commit()
    return artifact


def _artifact_download_url(artifact):
    token = _report_serializer().dumps({"artifact_id": artifact.id, "user_id": request.user.id})
    return f"/api/reports/artifacts/{artifact.id}/download?token={token}"


def _report_artifact_json(artifact):
    payload = {
        "id": artifact.id,
        "report_type": artifact.report_type,
        "format": artifact.format,
        "content_type": artifact.content_type,
        "size": artifact.size,
        "checksum": artifact.checksum,
        "created_at": artifact.created_at.isoformat() if artifact.created_at else None,
        "status": getattr(artifact, "status", "ready"),
        "error": getattr(artifact, "error", None),
        "status_url": f"/api/reports/artifacts/{artifact.id}",
    }
    if payload["status"] == "ready":
        payload["download_url"] = _artifact_download_url(artifact)
    else:
        payload["download_url"] = None
    return payload


def _csv_content(fieldnames, rows):
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=fieldnames)
    writer.writeheader()
    for row in rows:
        writer.writerow(row)
    return buf.getvalue()


def _dashboard_summary(filters, user=None):
    """Totals by severity and status over the user's findings (v4)."""
    return summary_counts(filters, user=user if user is not None else request.user)


def _summary_rows(summary):
    rows = [{"metric": "total", "group": "all", "value": summary["total"]}]
    rows.extend({"metric": "severity", "group": k, "value": v} for k, v in sorted(summary["by_severity"].items()))
    rows.extend({"metric": "status", "group": k, "value": v} for k, v in sorted(summary["by_status"].items()))
    return rows


def _queue_export(*, report_type, export_format, filters, pdf_layout):
    """Hand the export to the worker; the client polls the artifact (202)."""
    artifact = _create_pending_artifact(
        report_type=report_type,
        export_format=export_format,
        filters=filters,
        pdf_layout=pdf_layout,
        created_by_user_id=request.user.id,
    )
    from ..tasks import generate_report_task

    async_result = generate_report_task.delay(artifact_id=artifact.id)
    artifact.celery_task_id = async_result.id
    db.session.commit()
    return jsonify({"artifact": _report_artifact_json(artifact)}), 202


def _goes_to_worker(report_type, export_format):
    return bool(current_app.config.get("CELERY_ENABLED")) and (
        export_format == "pdf" or report_type in ASYNC_REPORT_TYPES
    )


def _create_pending_artifact(*, report_type, filters, pdf_layout, created_by_user_id, export_format="pdf"):
    """Create a placeholder ReportArtifact row in 'pending' state (no file yet)."""
    artifact = ReportArtifact(
        report_type=report_type,
        format=export_format,
        storage_path=None,
        content_type=EXPORT_CONTENT_TYPES[export_format],
        filters_json=dict(filters or {}),
        created_by=created_by_user_id,
        team_id=getattr(request, "current_team_id", None),
        status="pending",
    )
    # Stash layout in filters_json under reserved key — the worker reads it back.
    artifact.filters_json = {**(artifact.filters_json or {}), "_pdf_layout": pdf_layout}
    db.session.add(artifact)
    db.session.commit()
    return artifact


def _finalize_artifact(artifact_id):
    """Build the file for a pending artifact (any format) and persist it.

    Called from the celery worker. Reads layout/filters off the row, renders,
    writes file + checksum + size, flips status to 'ready' (or 'failed').
    Re-applies team_scope using ``artifact.created_by`` since there is no
    request context inside the worker.
    """
    from ..models import User

    artifact = ReportArtifact.query.filter_by(id=artifact_id).first()
    if artifact is None:
        return None
    try:
        layout = "default"
        filters = dict(artifact.filters_json or {})
        if "_pdf_layout" in filters:
            layout = filters.pop("_pdf_layout") or "default"

        owner = User.query.filter_by(id=artifact.created_by).first()

        if artifact.report_type == "dashboard_summary":
            payload = summary_counts(filters, user=owner)
        elif artifact.report_type == "findings":
            from ..services.finding_reports import iter_finding_rows

            payload = iter_finding_rows(filters, owner)
        else:
            from ..services.vuln_catalog import catalog_export_query

            payload = iter_catalog_rows(catalog_export_query(filters, owner), owner)

        storage_path, digest, size = _write_export_file(
            artifact.report_type,
            artifact.format or "pdf",
            payload,
            filters=filters,
            pdf_layout=layout,
            user=owner,
        )
        artifact.storage_path = storage_path
        artifact.checksum = digest
        artifact.size = size
        artifact.status = "ready"
        artifact.error = None
        # Strip the reserved layout key so download links don't surface it.
        artifact.filters_json = filters
        db.session.commit()
        return artifact
    except Exception as exc:  # noqa: BLE001 — record the failure for the user
        db.session.rollback()
        artifact = ReportArtifact.query.filter_by(id=artifact_id).first()
        if artifact is not None:
            artifact.status = "failed"
            artifact.error = str(exc)[:500]
            db.session.commit()
        raise


def _deliver_report(schedule, content):
    effective = _merged_schedule_settings(schedule)
    recipients = effective["recipients"]
    prefs = effective["delivery_preferences"]
    subject_suffix = prefs.get("subject_suffix")
    subject = f"UVT scheduled report: {schedule.name} ({schedule.frequency})"
    if subject_suffix:
        subject = f"{subject} {subject_suffix}".strip()

    if effective["delivery_channel"] == "email":
        try:
            result = send_email(
                recipient=", ".join(recipients),
                subject=subject,
                body_text=(
                    f"UVT scheduled report generated\n"
                    f"Report: {schedule.name}\n"
                    f"Type: {effective['report_type']}\n"
                    f"Frequency: {schedule.frequency}\n"
                    f"Timezone: {schedule.timezone}\n"
                    f"CSV bytes: {len(content.encode('utf-8'))}\n\n"
                    f"{content}"
                ),
                plugin_id="email",
            )
            result["ok"] = not result.get("error")
            result["recipients"] = recipients
            return result
        except EmailDeliveryError as exc:
            payload = exc.as_dict()
            payload["ok"] = False
            payload["recipients"] = recipients
            return payload

    webhook = recipients[0] if recipients else schedule.recipient
    try:
        client = SlackWebhookClient(webhook)
        response = client.send_message(
            text=(
                f"UVT scheduled report: {schedule.name} ({schedule.frequency})\n"
                f"Report type: {effective['report_type']}\n"
                f"Timezone: {schedule.timezone}\n"
                f"CSV bytes: {len(content.encode('utf-8'))}"
            )
        )
        return {
            "channel": "slack",
            "status": response.status,
            "body": response.body,
            "ok": True,
            "recipients": recipients,
        }
    except SlackWebhookError as exc:
        return {"channel": "slack", "error": str(exc), "ok": False, "recipients": recipients}


# ---------------------------------------------------------------------------
# Route: resolve template helper (used by export routes)
# ---------------------------------------------------------------------------


def _resolve_template_for_user(template_id, *, user, required=False):
    from ..models import ReportTemplate
    from sqlalchemy import or_

    if template_id in (None, ""):
        return None
    try:
        template_id = int(template_id)
    except (TypeError, ValueError):
        raise ValidationError("report_template_id must be an integer", field="report_template_id")

    if user.role == "Admin":
        query = ReportTemplate.query
    else:
        query = ReportTemplate.query.filter(
            or_(
                ReportTemplate.owner_id == user.id,
                ReportTemplate.visibility == "team",
            )
        )

    template = query.filter(ReportTemplate.id == template_id).first()
    if template is None and required:
        raise ValidationError("report template not found", field="report_template_id")
    return template


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------


@bp.get("/reports/vulnerabilities/export")
@login_required
@rate_limit("RATE_LIMIT_VULN_EXPORT_LIMIT", "RATE_LIMIT_VULN_EXPORT_WINDOW_SECONDS", identifier="report_vuln_export")
def export_vulnerabilities():
    """Export vulnerabilities as CSV, JSON, or PDF.
    ---
    get:
      summary: Export vulnerabilities report
      security:
        - BearerAuth: []
      parameters:
        - in: query
          name: format
          schema:
            type: string
            enum: [csv, json, pdf]
            default: csv
        - in: query
          name: report_template_id
          schema:
            type: integer
          description: Optional report template to apply filters and format from
        - in: query
          name: severity
          schema:
            type: string
        - in: query
          name: status
          schema:
            type: string
        - in: query
          name: product_id
          schema:
            type: integer
      responses:
        200:
          description: Export artifact created
          content:
            application/json:
              schema:
                type: object
                properties:
                  artifact:
                    $ref: '#/components/schemas/ReportArtifact'
        400:
          description: Invalid format or filter error
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Error'
        429:
          description: Rate limit exceeded
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Error'
    """
    export_format = (request.args.get("format") or "csv").lower()
    if export_format not in ALLOWED_EXPORT_FORMATS:
        return error_response("format must be one of csv, json, pdf", status_code=400)
    pdf_layout = (request.args.get("pdf_layout") or "default").lower()
    if pdf_layout not in PDF_LAYOUTS:
        return error_response(f"pdf_layout must be one of {sorted(PDF_LAYOUTS)}", status_code=400, field="pdf_layout")
    if pdf_layout == "executive_summary":
        return error_response(
            "The executive summary is a findings report: use /api/reports/findings/export",
            status_code=400,
            field="pdf_layout",
        )
    filters = request.args.to_dict(flat=True)
    filters.pop("format", None)
    filters.pop("pdf_layout", None)
    template = None
    try:
        template = _resolve_template_for_user(request.args.get("report_template_id"), user=request.user)
    except ValidationError as exc:
        return error_response(exc.error, field=exc.field, details=exc.details)
    if template:
        filters = template.filters_json or filters
        export_format = template.export_format or export_format

    from ..services.vuln_catalog import catalog_export_query

    try:
        items = catalog_export_query(filters, request.user)  # bad filters raise here, before queueing
    except ValueError as exc:
        return error_response(str(exc), status_code=400)
    if _goes_to_worker("vulnerabilities", export_format):
        return _queue_export(
            report_type="vulnerabilities", export_format=export_format, filters=filters, pdf_layout=pdf_layout
        )
    rows = iter_catalog_rows(items, request.user)  # collections are joined-loaded: no yield_per
    artifact = _build_export_artifact(
        report_type="vulnerabilities",
        export_format=export_format,
        filters=filters,
        payload=rows,
        filename_prefix="vulnerabilities_export",
        pdf_layout=pdf_layout,
    )
    return jsonify({"artifact": _report_artifact_json(artifact)})


@bp.get("/reports/findings/export")
@login_required
@rate_limit(
    "RATE_LIMIT_VULN_EXPORT_LIMIT", "RATE_LIMIT_VULN_EXPORT_WINDOW_SECONDS", identifier="report_findings_export"
)
def export_findings():
    """Export findings (a vulnerability in a system) as CSV, JSON, or PDF.
    ---
    get:
      summary: Export findings report
      description: Accepts the same filters as GET /api/findings. At most 50,000 rows.
      security:
        - BearerAuth: []
      parameters:
        - in: query
          name: format
          schema:
            type: string
            enum: [csv, json, pdf]
            default: csv
        - in: query
          name: pdf_layout
          schema:
            type: string
            enum: [default, executive_summary]
            default: default
        - in: query
          name: report_template_id
          schema:
            type: integer
        - in: query
          name: status
          schema:
            type: string
        - in: query
          name: severity
          schema:
            type: string
        - in: query
          name: sla_state
          schema:
            type: string
      responses:
        200:
          description: Export artifact created
          content:
            application/json:
              schema:
                type: object
                properties:
                  artifact:
                    $ref: '#/components/schemas/ReportArtifact'
        202:
          description: PDF queued (when background workers are enabled)
        400:
          description: Invalid format or filter
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Error'
    """
    from ..services.finding_reports import iter_finding_rows

    export_format = (request.args.get("format") or "csv").lower()
    if export_format not in ALLOWED_EXPORT_FORMATS:
        return error_response("format must be one of csv, json, pdf", status_code=400)
    pdf_layout = (request.args.get("pdf_layout") or "default").lower()
    if pdf_layout not in PDF_LAYOUTS:
        return error_response(f"pdf_layout must be one of {sorted(PDF_LAYOUTS)}", status_code=400, field="pdf_layout")
    filters = request.args.to_dict(flat=True)
    filters.pop("format", None)
    filters.pop("pdf_layout", None)
    try:
        template = _resolve_template_for_user(request.args.get("report_template_id"), user=request.user)
    except ValidationError as exc:
        return error_response(exc.error, field=exc.field, details=exc.details)
    if template:
        filters = template.filters_json or filters
        export_format = template.export_format or export_format
    filters.pop("report_template_id", None)

    rows = iter_finding_rows(filters, request.user)  # bad filters raise here, before queueing
    if _goes_to_worker("findings", export_format):
        return _queue_export(
            report_type="findings", export_format=export_format, filters=filters, pdf_layout=pdf_layout
        )
    artifact = _build_export_artifact(
        report_type="findings",
        export_format=export_format,
        filters=filters,
        payload=rows,
        filename_prefix="findings_export",
        pdf_layout=pdf_layout,
    )
    return jsonify({"artifact": _report_artifact_json(artifact)})


@bp.get("/reports/dashboard/export")
@login_required
@rate_limit(
    "RATE_LIMIT_VULN_EXPORT_LIMIT", "RATE_LIMIT_VULN_EXPORT_WINDOW_SECONDS", identifier="report_dashboard_export"
)
def export_dashboard_summary():
    """Export dashboard summary as CSV, JSON, or PDF.
    ---
    get:
      summary: Export dashboard summary report
      security:
        - BearerAuth: []
      parameters:
        - in: query
          name: format
          schema:
            type: string
            enum: [csv, json, pdf]
            default: csv
        - in: query
          name: report_template_id
          schema:
            type: integer
          description: Optional report template to apply filters and format from
      responses:
        200:
          description: Export artifact created
          content:
            application/json:
              schema:
                type: object
                properties:
                  artifact:
                    $ref: '#/components/schemas/ReportArtifact'
        400:
          description: Invalid format or filter error
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Error'
        429:
          description: Rate limit exceeded
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Error'
    """
    export_format = (request.args.get("format") or "csv").lower()
    if export_format not in ALLOWED_EXPORT_FORMATS:
        return error_response("format must be one of csv, json, pdf", status_code=400)
    pdf_layout = (request.args.get("pdf_layout") or "default").lower()
    if pdf_layout not in PDF_LAYOUTS:
        return error_response(f"pdf_layout must be one of {sorted(PDF_LAYOUTS)}", status_code=400, field="pdf_layout")
    filters = request.args.to_dict(flat=True)
    filters.pop("format", None)
    filters.pop("pdf_layout", None)
    template = None
    try:
        template = _resolve_template_for_user(request.args.get("report_template_id"), user=request.user)
    except ValidationError as exc:
        return error_response(exc.error, field=exc.field, details=exc.details)
    if template:
        filters = template.filters_json or filters
        export_format = template.export_format or export_format

    if _goes_to_worker("dashboard_summary", export_format):
        return _queue_export(
            report_type="dashboard_summary", export_format=export_format, filters=filters, pdf_layout=pdf_layout
        )

    try:
        summary = _dashboard_summary(filters)
    except ValueError as exc:
        return error_response(str(exc), status_code=400)
    artifact = _build_export_artifact(
        report_type="dashboard_summary",
        export_format=export_format,
        filters=filters,
        payload=summary,
        filename_prefix="dashboard_summary",
        pdf_layout=pdf_layout,
    )
    return jsonify({"artifact": _report_artifact_json(artifact)})


@bp.get("/reports/artifacts/<int:artifact_id>")
@login_required
def get_report_artifact(artifact_id):
    """Get the status of a report artifact (used to poll async PDF jobs).
    ---
    get:
      summary: Get report artifact status
      security:
        - BearerAuth: []
      parameters:
        - in: path
          name: artifact_id
          required: true
          schema:
            type: integer
      responses:
        200:
          description: Artifact metadata + status (pending|ready|failed)
        404:
          description: Artifact not found
    """
    artifact = (
        _team_scope(ReportArtifact.query, ReportArtifact, getattr(request, "user", None))
        .filter(ReportArtifact.id == artifact_id)
        .first()
    )
    if not artifact:
        return error_response("Artifact not found", status_code=404)
    if request.user.role != "Admin" and artifact.created_by != request.user.id:
        return error_response("Forbidden", status_code=403)
    return jsonify({"artifact": _report_artifact_json(artifact)})


@bp.get("/reports/artifacts/<int:artifact_id>/download")
@login_required
def download_report_artifact(artifact_id):
    """Download a report artifact file.
    ---
    get:
      summary: Download a report artifact
      security:
        - BearerAuth: []
      parameters:
        - in: path
          name: artifact_id
          required: true
          schema:
            type: integer
        - in: query
          name: token
          required: true
          schema:
            type: string
          description: Signed download token (valid for 10 minutes)
      responses:
        200:
          description: Artifact file download
          content:
            text/csv:
              schema:
                type: string
                format: binary
            application/json:
              schema:
                type: string
                format: binary
            application/pdf:
              schema:
                type: string
                format: binary
        403:
          description: Missing, invalid, or expired token, or forbidden access
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Error'
        404:
          description: Artifact not found
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Error'
    """
    # F15: the token already binds artifact_id to user_id, but we still apply
    # team_scope so an old token doesn't let a user re-download an artifact
    # whose team they've since left.
    artifact = (
        _team_scope(ReportArtifact.query, ReportArtifact, getattr(request, "user", None))
        .filter(ReportArtifact.id == artifact_id)
        .first()
    )
    if not artifact:
        return error_response("Artifact not found", status_code=404)

    token = request.args.get("token")
    if not token:
        return error_response("Missing token", status_code=403)

    try:
        payload = _report_serializer().loads(token, max_age=600)
    except (BadSignature, SignatureExpired):
        return error_response("Invalid token", status_code=403)

    if payload.get("artifact_id") != artifact.id or payload.get("user_id") != request.user.id:
        return error_response("Forbidden", status_code=403)

    if request.user.role != "Admin" and artifact.created_by != request.user.id:
        return error_response("Forbidden", status_code=403)

    if getattr(artifact, "status", "ready") != "ready" or not artifact.storage_path:
        return error_response(
            f"Artifact is not ready (status={getattr(artifact, 'status', 'unknown')})",
            status_code=409,
        )

    filename = f"{artifact.report_type}.{artifact.format}"
    return send_file(
        artifact.storage_path,
        mimetype=artifact.content_type or "application/octet-stream",
        as_attachment=True,
        download_name=filename,
    )


@bp.get("/dashboard/summary")
@login_required
@rate_limit("RATE_LIMIT_VULN_LIST_LIMIT", "RATE_LIMIT_VULN_LIST_WINDOW_SECONDS", identifier="dashboard_summary")
def dashboard_summary():
    """Get aggregated dashboard summary with by_severity, by_status, and total.
    ---
    get:
      summary: Get dashboard summary
      security:
        - BearerAuth: []
      parameters:
        - in: query
          name: group_by
          schema:
            type: string
            default: Severity
        - in: query
          name: range
          schema:
            type: string
            default: Last 14 days
          description: Time range filter (e.g. "Last 14 days", "Month to date", "Quarter to date")
      responses:
        200:
          description: Dashboard summary data
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/DashboardSummary'
        400:
          description: Invalid filter parameters
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Error'
        429:
          description: Rate limit exceeded
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Error'
    """
    from ..cache import cache_get, cache_set, request_scope_key

    filters = request.args
    group_by = request.args.get("group_by") or "Severity"
    range_value = request.args.get("range") or "Last 14 days"
    # The payload is team-scoped, so the cache key must be too — otherwise the
    # first caller's numbers are served to everyone with the same filters.
    cache_params = {
        "group_by": group_by,
        "range": range_value,
        **dict(filters),
        "_scope": request_scope_key(),
    }
    cached = cache_get("dashboard_summary", cache_params)
    if cached is not None:
        return jsonify(cached)
    try:
        payload = _dashboard_aggregate(filters, group_by=group_by, range_value=range_value)
    except ValueError as exc:
        return error_response(str(exc), status_code=400)
    cache_set("dashboard_summary", cache_params, payload, ttl=current_app.config.get("CACHE_DASHBOARD_TTL", 30))
    return jsonify(payload)


@bp.get("/reports/risk-trends")
@login_required
@rate_limit("RATE_LIMIT_VULN_LIST_LIMIT", "RATE_LIMIT_VULN_LIST_WINDOW_SECONDS", identifier="risk_trends")
def report_risk_trends():
    """Get risk trend data over time.
    ---
    get:
      summary: Get risk trend data
      security:
        - BearerAuth: []
      responses:
        200:
          description: Risk trend data
          content:
            application/json:
              schema:
                type: object
        400:
          description: Invalid filter parameters
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Error'
        429:
          description: Rate limit exceeded
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Error'
    """
    try:
        payload = _risk_trends(request.args)
    except ValueError as exc:
        return error_response(str(exc), status_code=400)
    return jsonify(payload)


@bp.get("/reports/remediation-metrics")
@login_required
@rate_limit("RATE_LIMIT_VULN_LIST_LIMIT", "RATE_LIMIT_VULN_LIST_WINDOW_SECONDS", identifier="remediation_metrics")
def report_remediation_metrics():
    """Get remediation-velocity metrics (MTTR and open-vulnerability aging).
    ---
    get:
      summary: Get remediation metrics (MTTR + open aging)
      security:
        - BearerAuth: []
      parameters:
        - in: query
          name: range
          required: false
          schema:
            type: string
            default: Last 90 days
          description: Range expression (e.g. "Last 30 days", "Month to date")
      responses:
        200:
          description: MTTR by severity and open-age buckets
          content:
            application/json:
              schema:
                type: object
                properties:
                  range:
                    type: string
                  resolved:
                    type: object
                  open:
                    type: object
        400:
          description: Invalid parameters
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Error'
        429:
          description: Rate limit exceeded
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Error'
    """
    try:
        payload = remediation_metrics(request.args, user=request.user)
    except ValueError as exc:
        return error_response(str(exc), status_code=400)
    return jsonify(payload)
