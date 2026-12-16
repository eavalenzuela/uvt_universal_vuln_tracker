"""Notifications about findings (v4 step 2).

``finding_id`` on in-app notifications and delivery logs, and a per-rule,
per-finding checkpoint table for the scheduled scan. Foreign keys are named
explicitly: autogenerate emitted ``drop_constraint(None, ...)`` for the
downgrade, which cannot execute.

Revision ID: 0006
Revises: 0005
Create Date: 2026-12-13
"""

import sqlalchemy as sa
from alembic import op

import backend.database

FK_LOG = "fk_notification_delivery_logs_finding_id_findings"
FK_NOTIFICATION = "fk_notifications_finding_id_findings"

revision = "0006"
down_revision = "0005"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "finding_notification_checkpoints",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("rule_id", sa.Integer(), nullable=False),
        sa.Column("finding_id", sa.Integer(), nullable=False),
        sa.Column("last_notified_at", backend.database.TZDateTime(), nullable=True),
        sa.Column("last_escalation_step", sa.Integer(), nullable=False),
        sa.Column("last_event_type", sa.String(length=50), nullable=True),
        sa.Column("created_at", backend.database.TZDateTime(), nullable=False),
        sa.Column("updated_at", backend.database.TZDateTime(), nullable=False),
        sa.ForeignKeyConstraint(["finding_id"], ["findings.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["rule_id"], ["notification_rules.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("rule_id", "finding_id", name="uq_finding_notification_checkpoints_rule_finding"),
    )
    with op.batch_alter_table("finding_notification_checkpoints", schema=None) as batch_op:
        batch_op.create_index(
            batch_op.f("ix_finding_notification_checkpoints_finding_id"), ["finding_id"], unique=False
        )
        batch_op.create_index(batch_op.f("ix_finding_notification_checkpoints_rule_id"), ["rule_id"], unique=False)

    with op.batch_alter_table("notification_delivery_logs", schema=None) as batch_op:
        batch_op.add_column(sa.Column("finding_id", sa.Integer(), nullable=True))
        batch_op.create_index(batch_op.f("ix_notification_delivery_logs_finding_id"), ["finding_id"], unique=False)
        batch_op.create_foreign_key(FK_LOG, "findings", ["finding_id"], ["id"], ondelete="SET NULL")

    with op.batch_alter_table("notifications", schema=None) as batch_op:
        batch_op.add_column(sa.Column("finding_id", sa.Integer(), nullable=True))
        batch_op.create_index(batch_op.f("ix_notifications_finding_id"), ["finding_id"], unique=False)
        batch_op.create_foreign_key(FK_NOTIFICATION, "findings", ["finding_id"], ["id"], ondelete="CASCADE")


def downgrade():
    with op.batch_alter_table("notifications", schema=None) as batch_op:
        batch_op.drop_constraint(FK_NOTIFICATION, type_="foreignkey")
        batch_op.drop_index(batch_op.f("ix_notifications_finding_id"))
        batch_op.drop_column("finding_id")

    with op.batch_alter_table("notification_delivery_logs", schema=None) as batch_op:
        batch_op.drop_constraint(FK_LOG, type_="foreignkey")
        batch_op.drop_index(batch_op.f("ix_notification_delivery_logs_finding_id"))
        batch_op.drop_column("finding_id")

    with op.batch_alter_table("finding_notification_checkpoints", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_finding_notification_checkpoints_rule_id"))
        batch_op.drop_index(batch_op.f("ix_finding_notification_checkpoints_finding_id"))

    op.drop_table("finding_notification_checkpoints")
