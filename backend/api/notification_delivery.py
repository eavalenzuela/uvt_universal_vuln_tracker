from __future__ import annotations

from datetime import timedelta

from flask import Blueprint, jsonify, request

from ..auth import role_required
from ..database import db
from ..models import Finding, NotificationDeliveryLog, NotificationRule
from ..services.audit import record_audit
from ..services.finding_notifications import deliver_once
from ..services.team_scope import team_ids_for_user
from .validation import ValidationError, error_response, parse_int


def _scope_delivery_query(query):
    user = getattr(request, "user", None)
    if user is None or user.role == "Admin":
        return query
    ids = team_ids_for_user(user)
    if not ids:
        return query.filter(False)
    return query.join(NotificationRule, NotificationDeliveryLog.rule_id == NotificationRule.id).filter(
        NotificationRule.team_id.in_(ids)
    )


def _get_delivery_or_404(attempt_id: int) -> NotificationDeliveryLog:
    from flask import abort

    row = _scope_delivery_query(NotificationDeliveryLog.query).filter(NotificationDeliveryLog.id == attempt_id).first()
    if row is None:
        abort(404)
    return row


bp = Blueprint("notification_delivery_api", __name__, url_prefix="/api")


def _status_for(row: NotificationDeliveryLog) -> str:
    return "delivered" if row.success else "failed"


def _retry_count_for(row: NotificationDeliveryLog) -> int:
    if row.success:
        return 0

    previous = (
        NotificationDeliveryLog.query.filter(
            NotificationDeliveryLog.id <= row.id,
            NotificationDeliveryLog.rule_id == row.rule_id,
            NotificationDeliveryLog.vulnerability_id == row.vulnerability_id,
            NotificationDeliveryLog.event_type == row.event_type,
        )
        .order_by(NotificationDeliveryLog.id.desc())
        .all()
    )

    count = 0
    for attempt in previous:
        if attempt.success:
            break
        count += 1
    return count


def _next_retry_for(row: NotificationDeliveryLog, retry_count: int):
    if row.success or not row.created_at:
        return None
    delay_seconds = min(60 * (2 ** max(retry_count - 1, 0)), 3600)
    return row.created_at + timedelta(seconds=delay_seconds)


def _attempt_json(row: NotificationDeliveryLog):
    retry_count = _retry_count_for(row)
    next_retry_at = _next_retry_for(row, retry_count)
    return {
        "id": row.id,
        "rule_id": row.rule_id,
        "vulnerability_id": row.vulnerability_id,
        "event_type": row.event_type,
        "status": _status_for(row),
        "channel": row.delivery_adapter,
        "error": row.error_message,
        "retry_count": retry_count,
        "next_retry_at": next_retry_at.isoformat() if next_retry_at else None,
        "response_payload": row.response_payload,
        "created_at": row.created_at.isoformat() if row.created_at else None,
    }


def _audit(action: str, record_id: int, *, old_values=None, new_values=None):
    record_audit(action, "notification_delivery_logs", record_id, old_values=old_values, new_values=new_values)


@bp.get("/notification-delivery-attempts")
@role_required("Admin")
def list_delivery_attempts():
    """List notification delivery attempts.
    ---
    get:
      summary: List notification delivery attempts
      security:
        - BearerAuth: []
      parameters:
        - in: query
          name: limit
          schema:
            type: integer
            default: 100
            minimum: 1
            maximum: 500
        - in: query
          name: failed_only
          schema:
            type: boolean
            default: false
      responses:
        200:
          description: List of delivery attempts
          content:
            application/json:
              schema:
                type: array
                items:
                  type: object
                  properties:
                    id:
                      type: integer
                    rule_id:
                      type: integer
                    vulnerability_id:
                      type: integer
                    event_type:
                      type: string
                    status:
                      type: string
                      enum: [delivered, failed]
                    channel:
                      type: string
                    error:
                      type: string
                      nullable: true
                    retry_count:
                      type: integer
                    next_retry_at:
                      type: string
                      format: date-time
                      nullable: true
                    response_payload:
                      type: object
                    created_at:
                      type: string
                      format: date-time
        400:
          description: Validation error
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Error'
        403:
          description: Forbidden — Admin role required
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Error'
    """
    try:
        limit = parse_int(request.args.get("limit", 100), field="limit", minimum=1, maximum=500, required=True)
        failed_only = str(request.args.get("failed_only", "false")).strip().lower() in {"1", "true", "yes", "on"}
    except ValidationError as exc:
        return error_response(exc.error, field=exc.field, details=exc.details)

    query = _scope_delivery_query(NotificationDeliveryLog.query).order_by(NotificationDeliveryLog.id.desc())
    if failed_only:
        query = query.filter_by(success=False)
    rows = query.limit(limit).all()
    return jsonify([_attempt_json(row) for row in rows])


def _retry_or_replay(*, log_row: NotificationDeliveryLog, action: str, guard_failures_only: bool) -> dict:
    if guard_failures_only and log_row.success:
        raise ValidationError("Only failed delivery attempts can be retried", field="attempt_id", status_code=409)
    # Deliveries are about findings since v4; older attempts were about the
    # v3 vulnerability workflow, which no longer exists to deliver.
    rule = db.session.get(NotificationRule, log_row.rule_id) if log_row.rule_id else None
    finding = db.session.get(Finding, log_row.finding_id) if log_row.finding_id else None
    if rule is None or finding is None:
        raise ValidationError(
            "Only deliveries about an existing finding and rule can be sent again",
            field="attempt_id",
            status_code=409,
        )
    log = deliver_once(
        rule,
        finding,
        log_row.event_type,
        {
            "source_attempt_id": log_row.id,
            "operator_action": action,
        },
    )
    return {"ok": True, "attempts": 1, "latest_attempt_id": log.id, "delivered": bool(log.success)}


@bp.post("/notification-delivery-attempts/<int:attempt_id>/retry")
@role_required("Admin")
def retry_delivery_attempt(attempt_id: int):
    """Retry a failed notification delivery attempt.
    ---
    post:
      summary: Retry a failed delivery attempt
      security:
        - BearerAuth: []
      parameters:
        - in: path
          name: attempt_id
          required: true
          schema:
            type: integer
      responses:
        200:
          description: Retry initiated
          content:
            application/json:
              schema:
                type: object
                properties:
                  ok:
                    type: boolean
                  attempts:
                    type: integer
                  latest_attempt_id:
                    type: integer
                    nullable: true
        403:
          description: Forbidden — Admin role required
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Error'
        404:
          description: Delivery attempt not found
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Error'
        409:
          description: Only failed attempts can be retried
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Error'
    """
    row = _get_delivery_or_404(attempt_id)
    result = _retry_or_replay(log_row=row, action="retry", guard_failures_only=True)
    _audit(
        "RETRY_NOTIFICATION_DELIVERY",
        row.id,
        old_values={"attempt_id": row.id, "status": _status_for(row)},
        new_values=result,
    )
    db.session.commit()
    return jsonify(result)


@bp.post("/notification-delivery-attempts/<int:attempt_id>/replay")
@role_required("Admin")
def replay_delivery_attempt(attempt_id: int):
    """Replay a notification delivery attempt regardless of its status.
    ---
    post:
      summary: Replay a delivery attempt
      security:
        - BearerAuth: []
      parameters:
        - in: path
          name: attempt_id
          required: true
          schema:
            type: integer
      responses:
        200:
          description: Replay initiated
          content:
            application/json:
              schema:
                type: object
                properties:
                  ok:
                    type: boolean
                  attempts:
                    type: integer
                  latest_attempt_id:
                    type: integer
                    nullable: true
        403:
          description: Forbidden — Admin role required
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Error'
        404:
          description: Delivery attempt not found
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Error'
        409:
          description: Cannot replay without rule_id and vulnerability_id
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Error'
    """
    row = _get_delivery_or_404(attempt_id)
    result = _retry_or_replay(log_row=row, action="replay", guard_failures_only=False)
    _audit(
        "REPLAY_NOTIFICATION_DELIVERY",
        row.id,
        old_values={"attempt_id": row.id, "status": _status_for(row)},
        new_values=result,
    )
    db.session.commit()
    return jsonify(result)
