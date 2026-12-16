import logging
from datetime import datetime, timedelta, timezone

from flask import Blueprint, jsonify, request
from sqlalchemy import desc

from ..auth import login_required, role_required
from ..database import db
from ..models import ReportSchedule
from ..rate_limiter import rate_limit
from .validation import ValidationError, enum_value, error_response, paginate_query, required_string
from ..serializers.report_serializers import serialize_template
from ..services.audit import record_audit


def _check_filters_fit(report_type, filters):
    """A catalog report cannot take finding filters (status, assignee, SLA
    state, risk acceptance): the run would fail every time. Say so now."""
    from ..services.vulnerability_query import FINDING_ONLY_FILTERS

    if filters is None:
        return
    if not isinstance(filters, dict):
        raise ValidationError("filters must be an object", field="filters")
    if report_type == "vulnerabilities":
        moved = [k for k in FINDING_ONLY_FILTERS if filters.get(k) not in (None, "")]
        if moved:
            raise ValidationError(
                f"{', '.join(moved)} {'is a finding filter' if len(moved) == 1 else 'are finding filters'}: "
                "schedule a findings report for them",
                field="filters",
            )


def _audit_schedule(action, schedule, *, team_id=None):
    # Recipients matter most here: a schedule mails data out of the system.
    record_audit(
        action,
        "report_schedules",
        schedule.id,
        team_id=team_id or schedule.team_id,
        new_values={
            "name": schedule.name,
            "report_type": schedule.report_type,
            "frequency": schedule.frequency,
            "delivery_channel": schedule.delivery_channel,
            "recipients": schedule.recipients_json or ([schedule.recipient] if schedule.recipient else []),
            "filters": schedule.filters_json or {},
        },
    )


from .report_exports import (
    ALLOWED_CHANNELS,
    ALLOWED_FREQUENCIES,
    ALLOWED_REPORT_TYPES,
    EXPORT_FIELDS,
    RUN_STATUS_VALUES,
    _csv_content,
    _dashboard_summary,
    _deliver_report,
    _mark_schedule_delivery_state,
    _merged_schedule_settings,
    _parse_recipients,
    _resolve_template_for_user,
    _summary_rows,
    catalog_rows,
)

bp = Blueprint("report_schedules_api", __name__, url_prefix="/api")
logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _serialize_template(template):
    return serialize_template(template)


def _get_schedule_or_404(schedule_id: int):
    from flask import abort
    from ..services.team_scope import team_scope as _team_scope

    scoped = _team_scope(
        ReportSchedule.query,
        ReportSchedule,
        getattr(request, "user", None),
    ).filter(ReportSchedule.id == schedule_id)
    row = scoped.first()
    if row is None:
        abort(404)
    return row


def _schedule_json(schedule):
    status = schedule.last_run_status if schedule.last_run_status in RUN_STATUS_VALUES else "never"
    return {
        "id": schedule.id,
        "name": schedule.name,
        "report_type": schedule.report_type,
        "frequency": schedule.frequency,
        "delivery_channel": schedule.delivery_channel,
        "recipient": schedule.recipient,
        "recipients": (schedule.recipients_json or []) or ([schedule.recipient] if schedule.recipient else []),
        "timezone": schedule.timezone or "UTC",
        "filter_preset": schedule.filter_preset,
        "filters": schedule.filters_json or {},
        "delivery_preferences": schedule.delivery_preferences_json or {},
        "created_by": schedule.created_by,
        "report_template_id": schedule.report_template_id,
        "report_template": _serialize_template(schedule.report_template) if schedule.report_template else None,
        "last_run_at": schedule.last_run_at.isoformat() if schedule.last_run_at else None,
        "last_attempted_at": schedule.last_attempted_at.isoformat() if schedule.last_attempted_at else None,
        "last_run_status": status,
        "last_failure_reason": schedule.last_failure_reason,
        "retry_count": schedule.retry_count or 0,
        "next_retry_at": schedule.next_retry_at.isoformat() if schedule.next_retry_at else None,
        "created_at": schedule.created_at.isoformat() if schedule.created_at else None,
    }


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------


@bp.post("/reports/schedules")
@role_required("Admin", "Analyst")
def create_report_schedule():
    """Create a new report schedule.
    ---
    post:
      summary: Create a new report schedule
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
                report_type:
                  type: string
                  enum: [vulnerabilities, dashboard_summary]
                  default: vulnerabilities
                frequency:
                  type: string
                  enum: [daily, weekly]
                  default: daily
                delivery_channel:
                  type: string
                  enum: [email, slack]
                  default: email
                recipient:
                  type: string
                recipients:
                  type: array
                  items:
                    type: string
                timezone:
                  type: string
                  default: UTC
                filter_preset:
                  type: string
                  nullable: true
                filters:
                  type: object
                delivery_preferences:
                  type: object
                report_template_id:
                  type: integer
                  nullable: true
      responses:
        201:
          description: Report schedule created
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/ReportSchedule'
        400:
          description: Validation error
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Error'
        403:
          description: Forbidden — Admin or Analyst role required
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Error'
    """
    payload = request.get_json(silent=True) or {}

    try:
        name = required_string(payload, "name")
        report_type = enum_value(
            payload.get("report_type") or "vulnerabilities",
            field="report_type",
            options=ALLOWED_REPORT_TYPES,
            required=True,
        )
        frequency = enum_value(
            (payload.get("frequency") or "daily").lower(), field="frequency", options=ALLOWED_FREQUENCIES, required=True
        )
        report_template = _resolve_template_for_user(payload.get("report_template_id"), user=request.user)
        delivery_channel = enum_value(
            (payload.get("delivery_channel") or "email").lower(),
            field="delivery_channel",
            options=ALLOWED_CHANNELS,
            required=True,
        )
        if "recipient" in payload or "recipients" in payload:
            recipients = _parse_recipients(payload)
        elif report_template:
            recipients = report_template.recipients_json or []
        else:
            raise ValidationError("recipient is required", field="recipient")
        timezone = str(payload.get("timezone") or "UTC").strip() or "UTC"
        filter_preset = str(payload.get("filter_preset")).strip() if payload.get("filter_preset") is not None else None
        delivery_preferences = payload.get("delivery_preferences") or {}
        if not isinstance(delivery_preferences, dict):
            raise ValidationError("delivery_preferences must be an object", field="delivery_preferences")
    except ValidationError as exc:
        return error_response(exc.error, field=exc.field, details=exc.details)

    if report_template:
        report_type = report_template.report_type
        delivery_channel = report_template.delivery_channel
        recipients = report_template.recipients_json or recipients
        payload["filters"] = report_template.filters_json or payload.get("filters")
        delivery_preferences = report_template.delivery_preferences_json or delivery_preferences
    try:
        _check_filters_fit(report_type, payload.get("filters"))
    except ValidationError as exc:
        return error_response(exc.error, field=exc.field, details=exc.details)

    schedule = ReportSchedule(
        name=name,
        report_type=report_type,
        frequency=frequency,
        delivery_channel=delivery_channel,
        recipient=recipients[0],
        recipients_json=recipients,
        timezone=timezone,
        filter_preset=filter_preset,
        filters_json=payload.get("filters") or {},
        delivery_preferences_json=delivery_preferences,
        created_by=request.user.id,
        report_template_id=(report_template.id if report_template else None),
        team_id=getattr(request, "current_team_id", None),
    )
    db.session.add(schedule)
    db.session.flush()
    _audit_schedule("report_schedule.create", schedule)
    db.session.commit()
    return jsonify(_schedule_json(schedule)), 201


@bp.get("/reports/schedules")
@login_required
def list_report_schedules():
    """List report schedules visible to the current user.
    ---
    get:
      summary: List report schedules
      security:
        - BearerAuth: []
      parameters:
        - in: query
          name: page
          schema:
            type: integer
            default: 1
        - in: query
          name: page_size
          schema:
            type: integer
            default: 20
      responses:
        200:
          description: Paginated list of report schedules
          content:
            application/json:
              schema:
                type: object
                properties:
                  items:
                    type: array
                    items:
                      $ref: '#/components/schemas/ReportSchedule'
                  page:
                    type: integer
                  page_size:
                    type: integer
                  total:
                    type: integer
                  pages:
                    type: integer
        400:
          description: Validation error
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Error'
    """
    from ..services.team_scope import team_scope as _team_scope

    q = _team_scope(ReportSchedule.query, ReportSchedule, request.user)
    if request.user.role != "Admin":
        q = q.filter(ReportSchedule.created_by == request.user.id)
    q = q.order_by(desc(ReportSchedule.created_at))
    try:
        rows, meta = paginate_query(q)
    except ValidationError as exc:
        return error_response(exc.error, field=exc.field, details=exc.details)
    return jsonify({"items": [_schedule_json(r) for r in rows], **meta})


@bp.patch("/reports/schedules/<int:schedule_id>")
@role_required("Admin", "Analyst")
def update_report_schedule(schedule_id):
    """Update an existing report schedule.
    ---
    patch:
      summary: Update a report schedule
      security:
        - BearerAuth: []
      parameters:
        - in: path
          name: schedule_id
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
                report_type:
                  type: string
                  enum: [vulnerabilities, dashboard_summary]
                frequency:
                  type: string
                  enum: [daily, weekly]
                delivery_channel:
                  type: string
                  enum: [email, slack]
                recipient:
                  type: string
                recipients:
                  type: array
                  items:
                    type: string
                timezone:
                  type: string
                filter_preset:
                  type: string
                  nullable: true
                filters:
                  type: object
                delivery_preferences:
                  type: object
                report_template_id:
                  type: integer
                  nullable: true
      responses:
        200:
          description: Updated report schedule
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/ReportSchedule'
        400:
          description: Validation error
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Error'
        403:
          description: Forbidden — not owner or Admin
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Error'
        404:
          description: Schedule not found
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Error'
    """
    schedule = _get_schedule_or_404(schedule_id)
    if request.user.role != "Admin" and schedule.created_by != request.user.id:
        return error_response("Forbidden", status_code=403)

    payload = request.get_json(silent=True) or {}
    try:
        if "report_template_id" in payload:
            report_template = _resolve_template_for_user(
                payload.get("report_template_id"),
                user=request.user,
                required=payload.get("report_template_id") is not None,
            )
            schedule.report_template_id = report_template.id if report_template else None

        if "name" in payload:
            schedule.name = required_string(payload, "name")
        if "report_type" in payload:
            schedule.report_type = enum_value(
                payload.get("report_type"), field="report_type", options=ALLOWED_REPORT_TYPES, required=True
            )
        if "frequency" in payload:
            schedule.frequency = enum_value(
                str(payload.get("frequency") or "").lower(),
                field="frequency",
                options=ALLOWED_FREQUENCIES,
                required=True,
            )
        if "delivery_channel" in payload:
            schedule.delivery_channel = enum_value(
                str(payload.get("delivery_channel") or "").lower(),
                field="delivery_channel",
                options=ALLOWED_CHANNELS,
                required=True,
            )
        if "recipient" in payload or "recipients" in payload:
            recipients = _parse_recipients(payload)
            schedule.recipient = recipients[0]
            schedule.recipients_json = recipients
        if "timezone" in payload:
            schedule.timezone = str(payload.get("timezone") or "UTC").strip() or "UTC"
        if "filter_preset" in payload:
            raw = payload.get("filter_preset")
            schedule.filter_preset = str(raw).strip() if raw is not None else None
        if "filters" in payload:
            schedule.filters_json = payload.get("filters") or {}
        if "delivery_preferences" in payload:
            prefs = payload.get("delivery_preferences") or {}
            if not isinstance(prefs, dict):
                raise ValidationError("delivery_preferences must be an object", field="delivery_preferences")
            schedule.delivery_preferences_json = prefs
        if "filters" in payload or "report_type" in payload:
            _check_filters_fit(schedule.report_type, schedule.filters_json)
    except ValidationError as exc:
        return error_response(exc.error, field=exc.field, details=exc.details)

    db.session.add(schedule)
    _audit_schedule("report_schedule.update", schedule)
    db.session.commit()
    return jsonify(_schedule_json(schedule))


@bp.delete("/reports/schedules/<int:schedule_id>")
@role_required("Admin", "Analyst")
def delete_report_schedule(schedule_id):
    """Delete a report schedule.
    ---
    delete:
      summary: Delete a report schedule
      security:
        - BearerAuth: []
      parameters:
        - in: path
          name: schedule_id
          required: true
          schema:
            type: integer
      responses:
        200:
          description: Schedule deleted
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Ok'
        403:
          description: Forbidden — not owner or Admin
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Error'
        404:
          description: Schedule not found
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Error'
    """
    schedule = _get_schedule_or_404(schedule_id)
    if request.user.role != "Admin" and schedule.created_by != request.user.id:
        return error_response("Forbidden", status_code=403)
    _audit_schedule("report_schedule.delete", schedule)
    db.session.delete(schedule)
    db.session.commit()
    return jsonify({"ok": True})


@bp.post("/reports/schedules/<int:schedule_id>/run")
@role_required("Admin", "Analyst")
@rate_limit("RATE_LIMIT_SENSITIVE_LIMIT", "RATE_LIMIT_SENSITIVE_WINDOW_SECONDS", identifier="report_run")
def run_report_schedule(schedule_id):
    """Manually trigger a report schedule delivery.
    ---
    post:
      summary: Run a report schedule now
      security:
        - BearerAuth: []
      parameters:
        - in: path
          name: schedule_id
          required: true
          schema:
            type: integer
      responses:
        200:
          description: Report delivery result
          content:
            application/json:
              schema:
                type: object
                properties:
                  status:
                    type: string
                    enum: [sent, failed]
                  delivery:
                    type: object
                  schedule:
                    $ref: '#/components/schemas/ReportSchedule'
        400:
          description: Filter or query error
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Error'
        403:
          description: Forbidden — not owner or Admin
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Error'
        404:
          description: Schedule not found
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
    schedule = _get_schedule_or_404(schedule_id)
    if request.user.role != "Admin" and schedule.created_by != request.user.id:
        return error_response("Forbidden", status_code=403)

    try:
        ok, delivery_result = execute_report_schedule(schedule)
    except ValueError as exc:
        return error_response(str(exc), status_code=400)
    return jsonify(
        {"status": "sent" if ok else "failed", "delivery": delivery_result, "schedule": _schedule_json(schedule)}
    )


SCHEDULE_PERIODS = {"daily": timedelta(days=1), "weekly": timedelta(days=7)}


def execute_report_schedule(schedule) -> tuple[bool, dict]:
    """Build and deliver one schedule's report; record the outcome.

    Shared by the manual "run" endpoint and the beat-driven
    run_due_report_schedules task. Raises ValueError for invalid filters.
    """
    effective = _merged_schedule_settings(schedule)
    filters = effective["filters"]
    # Scope to the schedule's creator: the report goes to the recipients they
    # chose, so it must contain only what they can see.
    if effective["report_type"] == "dashboard_summary":
        content = _csv_content(
            ["metric", "group", "value"],
            _summary_rows(_dashboard_summary(filters, user=schedule.creator)),
        )
    elif effective["report_type"] == "findings":
        from ..services.finding_reports import FINDING_EXPORT_FIELDS, finding_rows

        rows = finding_rows(filters, schedule.creator)
        fieldnames = [f for f in effective["fields"] if f in FINDING_EXPORT_FIELDS] or FINDING_EXPORT_FIELDS
        content = _csv_content(fieldnames, [{k: row.get(k) for k in fieldnames} for row in rows])
    else:
        from ..services.vuln_catalog import catalog_export_query

        rows = catalog_rows(catalog_export_query(filters, schedule.creator).all(), schedule.creator)
        fieldnames = [f for f in effective["fields"] if f in EXPORT_FIELDS] or EXPORT_FIELDS
        content = _csv_content(fieldnames, [{k: row.get(k) for k in fieldnames} for row in rows])

    delivery_result = _deliver_report(schedule, content)
    ok = delivery_result.get("ok", False)
    _mark_schedule_delivery_state(schedule, ok=ok, failure_reason=delivery_result.get("error"))
    db.session.add(schedule)
    db.session.commit()
    return ok, delivery_result


def schedule_is_due(schedule, now: datetime) -> bool:
    """Daily/weekly schedules were stored but nothing ever ran them."""
    if schedule.creator is None or not schedule.creator.is_active:
        return False
    if schedule.last_run_status == "retrying":
        return schedule.next_retry_at is not None and schedule.next_retry_at <= now
    period = SCHEDULE_PERIODS.get(schedule.frequency)
    if period is None:
        return False
    # After exhausting retries, wait a full period from the last attempt
    # rather than hammering a broken delivery target every tick.
    reference = schedule.last_attempted_at if schedule.last_run_status == "failed" else schedule.last_run_at
    return reference is None or now - reference >= period


def run_due_report_schedules(now: datetime | None = None) -> dict:
    now = now or datetime.now(timezone.utc)
    sent = failed = errored = 0
    for schedule in ReportSchedule.query.order_by(ReportSchedule.id).all():
        if not schedule_is_due(schedule, now):
            continue
        try:
            ok, _ = execute_report_schedule(schedule)
        except Exception:
            db.session.rollback()
            errored += 1
            logger.exception("Scheduled report %s failed to build", schedule.id)
            continue
        if ok:
            sent += 1
        else:
            failed += 1
    return {"sent": sent, "failed": failed, "errored": errored}
