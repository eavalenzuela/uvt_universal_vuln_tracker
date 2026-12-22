from datetime import UTC, datetime

from ..database import TZDateTime, db


class ReportSchedule(db.Model):
    __tablename__ = "report_schedules"

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(255), nullable=False)
    report_type = db.Column(db.String(30), nullable=False, default="vulnerabilities")
    frequency = db.Column(db.String(20), nullable=False, default="daily")
    delivery_channel = db.Column(db.String(20), nullable=False, default="email")
    recipient = db.Column(db.String(255), nullable=False)
    recipients_json = db.Column(db.JSON, default=list, nullable=False)
    timezone = db.Column(db.String(64), nullable=False, default="UTC")
    filter_preset = db.Column(db.String(120))
    filters_json = db.Column(db.JSON)
    delivery_preferences_json = db.Column(db.JSON, default=dict, nullable=False)
    report_template_id = db.Column(db.Integer, db.ForeignKey("report_templates.id", ondelete="SET NULL"), index=True)

    created_by = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    team_id = db.Column(db.Integer, db.ForeignKey("teams.id", ondelete="SET NULL"), index=True)
    last_run_at = db.Column(TZDateTime)
    last_run_status = db.Column(db.String(30), nullable=False, default="never")
    last_failure_reason = db.Column(db.Text)
    last_attempted_at = db.Column(TZDateTime)
    retry_count = db.Column(db.Integer, nullable=False, default=0)
    next_retry_at = db.Column(TZDateTime)

    created_at = db.Column(TZDateTime, default=lambda: datetime.now(UTC), nullable=False)
    updated_at = db.Column(
        TZDateTime,
        default=lambda: datetime.now(UTC),
        onupdate=lambda: datetime.now(UTC),
        nullable=False,
    )

    creator = db.relationship("User", foreign_keys=[created_by])
    report_template = db.relationship("ReportTemplate", foreign_keys=[report_template_id])


class ReportTemplate(db.Model):
    __tablename__ = "report_templates"
    __table_args__ = (
        db.CheckConstraint("visibility IN ('private', 'team')", name="ck_report_templates_visibility"),
        db.UniqueConstraint("owner_id", "name", name="unique_report_template_owner_name"),
    )

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(120), nullable=False)
    report_type = db.Column(db.String(30), nullable=False, default="vulnerabilities")
    fields_json = db.Column(db.JSON, default=list, nullable=False)
    filters_json = db.Column(db.JSON, default=dict, nullable=False)
    export_format = db.Column(db.String(10), nullable=False, default="csv")
    delivery_channel = db.Column(db.String(20), nullable=False, default="email")
    recipients_json = db.Column(db.JSON, default=list, nullable=False)
    delivery_preferences_json = db.Column(db.JSON, default=dict, nullable=False)
    visibility = db.Column(db.String(20), default="private", nullable=False, index=True)

    owner_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    owner = db.relationship("User", foreign_keys=[owner_id])
    team_id = db.Column(db.Integer, db.ForeignKey("teams.id", ondelete="SET NULL"), index=True)

    created_at = db.Column(TZDateTime, default=lambda: datetime.now(UTC), nullable=False)
    updated_at = db.Column(
        TZDateTime,
        default=lambda: datetime.now(UTC),
        onupdate=lambda: datetime.now(UTC),
        nullable=False,
    )


class ReportArtifact(db.Model):
    __tablename__ = "report_artifacts"

    id = db.Column(db.Integer, primary_key=True)
    report_type = db.Column(db.String(30), nullable=False, index=True)
    format = db.Column(db.String(10), nullable=False)
    # F17 Slice 2: storage_path is null until the async render completes.
    storage_path = db.Column(db.String(1024))
    checksum = db.Column(db.String(256))
    size = db.Column(db.BigInteger)
    content_type = db.Column(db.String(255))
    filters_json = db.Column(db.JSON)
    created_by = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    team_id = db.Column(db.Integer, db.ForeignKey("teams.id", ondelete="SET NULL"), index=True)
    created_at = db.Column(TZDateTime, default=lambda: datetime.now(UTC), nullable=False)

    # F17 Slice 2 — async PDF rendering lifecycle.
    # 'ready' covers all sync-built artifacts (csv/json + sync-mode pdf).
    status = db.Column(db.String(16), nullable=False, default="ready", index=True)
    error = db.Column(db.Text)
    celery_task_id = db.Column(db.String(64))

    creator = db.relationship("User", foreign_keys=[created_by])


class RiskSnapshot(db.Model):
    """One complete collection per UTC day, including days with no deployments."""

    __tablename__ = "risk_snapshots"
    day = db.Column(db.Date, primary_key=True)
    captured_at = db.Column(TZDateTime, nullable=False)


class ProductRisk(db.Model):
    """Historical facts and labels, independent of later edits to inventory."""

    __tablename__ = "product_risk"
    day = db.Column(db.Date, db.ForeignKey("risk_snapshots.day", ondelete="CASCADE"), primary_key=True)
    product_version_id = db.Column(db.Integer, primary_key=True)
    team_id = db.Column(db.Integer, db.ForeignKey("teams.id", ondelete="CASCADE"), primary_key=True)
    product_team_id = db.Column(db.Integer, db.ForeignKey("teams.id", ondelete="CASCADE"), nullable=False)
    product_id = db.Column(db.Integer, nullable=False)
    product_name = db.Column(db.String(255), nullable=False)
    product_version = db.Column(db.String(50), nullable=False)
    open_count = db.Column(db.Integer, nullable=False)
    open_critical_count = db.Column(db.Integer, nullable=False)
    overdue_sla_count = db.Column(db.Integer, nullable=False)
    weighted_risk_score = db.Column(db.Integer, nullable=False)
