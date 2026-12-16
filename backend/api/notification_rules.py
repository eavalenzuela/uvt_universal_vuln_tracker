from __future__ import annotations

from flask import Blueprint, jsonify, request
from sqlalchemy import desc

from ..auth import role_required
from ..rate_limiter import rate_limit
from ..database import db
from ..models import Finding, NotificationDeliveryLog, NotificationRule
from ..services.audit import record_audit as _audit
from ..services.finding_notifications import deliver_once
from ..services.team_scope import team_scope, current_team_id
from ..serializers.notification_rule_serializers import rule_json as _rule_json
from .validation import (
    ValidationError,
    enum_value,
    error_response,
    paginate_query,
    parse_bool,
    parse_int,
    required_string,
)


def _get_rule_or_404(rule_id: int) -> NotificationRule:
    from flask import abort

    scoped = team_scope(
        NotificationRule.query,
        NotificationRule,
        getattr(request, "user", None),
    ).filter(NotificationRule.id == rule_id)
    rule = scoped.first()
    if rule is None:
        abort(404)
    return rule


bp = Blueprint("notification_rules_api", __name__, url_prefix="/api")

VALID_ADAPTERS = {"slack", "jira", "linear", "webhook", "email"}
VALID_SEVERITIES = {"None", "Low", "Medium", "High", "Critical"}


@bp.get("/notification-rules")
@role_required("Admin")
def list_rules():
    """List all notification rules.
    ---
    get:
      summary: List all notification rules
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
          description: Paginated list of notification rules
          content:
            application/json:
              schema:
                type: object
                properties:
                  items:
                    type: array
                    items:
                      $ref: '#/components/schemas/NotificationRule'
                  page:
                    type: integer
                  page_size:
                    type: integer
                  total:
                    type: integer
                  pages:
                    type: integer
        403:
          description: Forbidden — Admin role required
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Error'
    """
    query = team_scope(
        NotificationRule.query,
        NotificationRule,
        getattr(request, "user", None),
    ).order_by(NotificationRule.id.desc())
    try:
        rows, meta = paginate_query(query)
    except ValidationError as exc:
        return error_response(exc.error, field=exc.field, details=exc.details)
    return jsonify({"items": [_rule_json(row) for row in rows], **meta})


@bp.post("/notification-rules")
@role_required("Admin")
def create_rule():
    """Create a new notification rule.
    ---
    post:
      summary: Create a new notification rule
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
                is_enabled:
                  type: boolean
                  default: true
                delivery_adapter:
                  type: string
                  enum: [slack, jira, linear, webhook, email]
                  default: slack
                delivery_config:
                  type: object
                severity_threshold:
                  type: string
                  enum: [None, Low, Medium, High, Critical]
                  default: Medium
                notify_on_status_change:
                  type: boolean
                  default: true
                notify_on_assignment_change:
                  type: boolean
                  default: true
                product_scope:
                  type: array
                  items:
                    type: integer
                frequency_days:
                  type: integer
                  minimum: 1
                  default: 3
                escalation_after_days:
                  type: integer
                  minimum: 0
                  default: 7
                channels:
                  type: array
                  items:
                    type: string
                recipients:
                  type: array
                  items:
                    type: string
      responses:
        201:
          description: Notification rule created
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/NotificationRule'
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
    data = request.get_json(silent=True) or {}
    try:
        name = required_string(data, "name")
        adapter = enum_value(data.get("delivery_adapter", "slack"), field="delivery_adapter", options=VALID_ADAPTERS)
        severity_threshold = enum_value(
            data.get("severity_threshold", "Medium"), field="severity_threshold", options=VALID_SEVERITIES
        )
        frequency_days = parse_int(data.get("frequency_days", 3), field="frequency_days", minimum=1, required=True)
        escalation_after_days = parse_int(
            data.get("escalation_after_days", 7), field="escalation_after_days", minimum=0, required=True
        )
    except ValidationError as exc:
        return error_response(exc.error, field=exc.field, details=exc.details)

    rule = NotificationRule(
        name=name,
        is_enabled=bool(data.get("is_enabled", True)),
        delivery_adapter=adapter,
        delivery_config=data.get("delivery_config") or {},
        severity_threshold=severity_threshold,
        notify_on_status_change=bool(data.get("notify_on_status_change", True)),
        notify_on_assignment_change=bool(data.get("notify_on_assignment_change", True)),
        product_scope=data.get("product_scope") or [],
        frequency_days=frequency_days,
        escalation_after_days=escalation_after_days,
        channels=data.get("channels") or [],
        recipients=data.get("recipients") or [],
        created_by=request.user.id,
        team_id=current_team_id(),
        include_shared=bool(data.get("include_shared", True)),
    )
    db.session.add(rule)
    db.session.flush()

    _audit("CREATE", "notification_rules", rule.id, new_values=_rule_json(rule))
    db.session.commit()
    return jsonify(_rule_json(rule)), 201


@bp.put("/notification-rules/<int:rule_id>")
@role_required("Admin")
def update_rule(rule_id: int):
    """Update an existing notification rule.
    ---
    put:
      summary: Update an existing notification rule
      security:
        - BearerAuth: []
      parameters:
        - in: path
          name: rule_id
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
                is_enabled:
                  type: boolean
                delivery_adapter:
                  type: string
                  enum: [slack, jira, linear, webhook, email]
                delivery_config:
                  type: object
                severity_threshold:
                  type: string
                  enum: [None, Low, Medium, High, Critical]
                notify_on_status_change:
                  type: boolean
                notify_on_assignment_change:
                  type: boolean
                product_scope:
                  type: array
                  items:
                    type: integer
                frequency_days:
                  type: integer
                  minimum: 1
                escalation_after_days:
                  type: integer
                  minimum: 0
                channels:
                  type: array
                  items:
                    type: string
                recipients:
                  type: array
                  items:
                    type: string
      responses:
        200:
          description: Updated notification rule
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/NotificationRule'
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
        404:
          description: Rule not found
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Error'
    """
    rule = _get_rule_or_404(rule_id)
    data = request.get_json(silent=True) or {}
    old = _rule_json(rule)

    if "name" in data:
        name = (data.get("name") or "").strip()
        if not name:
            return error_response("name cannot be empty", field="name")
        rule.name = name

    if "delivery_adapter" in data:
        adapter = data.get("delivery_adapter")
        if adapter not in VALID_ADAPTERS:
            return error_response(
                f"delivery_adapter must be one of {sorted(VALID_ADAPTERS)}",
                field="delivery_adapter",
                details={"allowed": sorted(VALID_ADAPTERS)},
            )
        rule.delivery_adapter = adapter

    if "severity_threshold" in data:
        severity_threshold = data.get("severity_threshold")
        if severity_threshold not in VALID_SEVERITIES:
            return error_response(
                f"severity_threshold must be one of {sorted(VALID_SEVERITIES)}",
                field="severity_threshold",
                details={"allowed": sorted(VALID_SEVERITIES)},
            )
        rule.severity_threshold = severity_threshold

    for field in ["is_enabled", "notify_on_status_change", "notify_on_assignment_change"]:
        if field in data:
            setattr(rule, field, bool(data.get(field)))

    if "frequency_days" in data:
        try:
            rule.frequency_days = parse_int(
                data.get("frequency_days") or 1, field="frequency_days", minimum=1, required=True
            )
        except ValidationError as exc:
            return error_response(exc.error, field=exc.field, details=exc.details)

    if "escalation_after_days" in data:
        try:
            rule.escalation_after_days = parse_int(
                data.get("escalation_after_days") or 0, field="escalation_after_days", minimum=0, required=True
            )
        except ValidationError as exc:
            return error_response(exc.error, field=exc.field, details=exc.details)

    if "channels" in data:
        channels = data.get("channels")
        if channels is None:
            channels = []
        if not isinstance(channels, list):
            return error_response("channels must be an array", field="channels")
        rule.channels = channels

    if "recipients" in data:
        recipients = data.get("recipients")
        if recipients is None:
            recipients = []
        if not isinstance(recipients, list):
            return error_response("recipients must be an array", field="recipients")
        rule.recipients = recipients

    if "delivery_config" in data:
        cfg = data.get("delivery_config")
        if cfg is not None and not isinstance(cfg, dict):
            return error_response("delivery_config must be an object", field="delivery_config")
        rule.delivery_config = cfg or {}

    if "product_scope" in data:
        scope = data.get("product_scope")
        if scope is None:
            scope = []
        if not isinstance(scope, list):
            return error_response("product_scope must be an array of product ids", field="product_scope")
        rule.product_scope = scope

    _audit("UPDATE", "notification_rules", rule.id, old_values=old, new_values=_rule_json(rule))
    db.session.commit()
    return jsonify(_rule_json(rule))


@bp.delete("/notification-rules/<int:rule_id>")
@role_required("Admin")
def delete_rule(rule_id: int):
    """Delete a notification rule.
    ---
    delete:
      summary: Delete a notification rule
      security:
        - BearerAuth: []
      parameters:
        - in: path
          name: rule_id
          required: true
          schema:
            type: integer
      responses:
        200:
          description: Rule deleted
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Ok'
        403:
          description: Forbidden — Admin role required
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Error'
        404:
          description: Rule not found
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Error'
    """
    rule = _get_rule_or_404(rule_id)
    old = _rule_json(rule)
    _audit("DELETE", "notification_rules", rule.id, old_values=old)
    db.session.delete(rule)
    db.session.commit()
    return jsonify({"ok": True})


@bp.post("/notification-rules/<int:rule_id>/test-send")
@role_required("Admin")
@rate_limit("RATE_LIMIT_SENSITIVE_LIMIT", "RATE_LIMIT_SENSITIVE_WINDOW_SECONDS", identifier="notification_test_send")
def test_send(rule_id: int):
    """Dry-run a rule against the most recently updated finding it covers.
    ---
    post:
      summary: Send a test notification for a rule
      security:
        - BearerAuth: []
      parameters:
        - in: path
          name: rule_id
          required: true
          schema:
            type: integer
      responses:
        200:
          description: Test notification sent
          content:
            application/json:
              schema:
                type: object
                properties:
                  ok:
                    type: boolean
                  sent:
                    type: integer
        400:
          description: No findings available for the test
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
        404:
          description: Rule not found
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
    rule = _get_rule_or_404(rule_id)
    # A team's rule only ever covers that team's findings.
    q = Finding.query
    if rule.team_id is not None:
        q = q.filter(Finding.team_id == rule.team_id)
    finding = q.order_by(desc(Finding.updated_at), desc(Finding.id)).first()
    if not finding:
        return error_response("No findings to use for a test send", field="finding_id")

    deliver_once(rule, finding, "test_send", {"test_send": True}, dry_run=True)
    db.session.commit()
    return jsonify({"ok": True, "sent": 1})


@bp.get("/notification-delivery-logs")
@role_required("Admin")
def list_delivery_logs():
    """List notification delivery logs.
    ---
    get:
      summary: List notification delivery logs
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
      responses:
        200:
          description: List of delivery log entries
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
                    delivery_adapter:
                      type: string
                    success:
                      type: boolean
                    response_payload:
                      type: object
                    error_message:
                      type: string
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
    except ValidationError as exc:
        return error_response(exc.error, field=exc.field, details=exc.details)
    # Delivery logs inherit team visibility from their parent rule.
    base = NotificationDeliveryLog.query
    user = getattr(request, "user", None)
    if user is not None and user.role != "Admin":
        from ..services.team_scope import team_ids_for_user

        ids = team_ids_for_user(user)
        if ids:
            base = base.join(NotificationRule, NotificationDeliveryLog.rule_id == NotificationRule.id).filter(
                NotificationRule.team_id.in_(ids)
            )
        else:
            base = base.filter(False)
    rows = base.order_by(NotificationDeliveryLog.id.desc()).limit(limit).all()
    return jsonify(
        [
            {
                "id": row.id,
                "rule_id": row.rule_id,
                "vulnerability_id": row.vulnerability_id,
                "finding_id": row.finding_id,
                "event_type": row.event_type,
                "delivery_adapter": row.delivery_adapter,
                "success": row.success,
                "response_payload": row.response_payload,
                "error_message": row.error_message,
                "created_at": row.created_at.isoformat() if row.created_at else None,
            }
            for row in rows
        ]
    )
