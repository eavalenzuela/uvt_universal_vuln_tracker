"""The issue a finding has in an external tracker.

v4.12.0: ``finding_tickets`` remembers the Jira (and later Linear) issue made
for a finding, so later events update, comment on, close or reopen it rather
than opening a new issue each time.

Revision ID: 0013
Revises: 0012
Create Date: 2026-12-16
"""

from alembic import op
import sqlalchemy as sa

import backend.database

revision = "0013"
down_revision = "0012"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "finding_tickets",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("finding_id", sa.Integer(), nullable=False),
        sa.Column("tracker", sa.String(length=16), nullable=False),
        sa.Column("target", sa.String(length=255), nullable=False),
        sa.Column("issue_id", sa.String(length=100), nullable=False),
        sa.Column("issue_key", sa.String(length=100), nullable=True),
        sa.Column("url", sa.String(length=1000), nullable=True),
        sa.Column("title", sa.String(length=500), nullable=True),
        sa.Column("state", sa.String(length=16), server_default="open", nullable=False),
        sa.Column("last_error", sa.Text(), nullable=True),
        sa.Column("created_at", backend.database.TZDateTime(), nullable=False),
        sa.Column("updated_at", backend.database.TZDateTime(), nullable=False),
        sa.ForeignKeyConstraint(["finding_id"], ["findings.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("finding_id", "tracker", "target", name="uq_finding_tickets_finding_tracker_target"),
    )
    with op.batch_alter_table("finding_tickets", schema=None) as batch_op:
        batch_op.create_index(batch_op.f("ix_finding_tickets_finding_id"), ["finding_id"], unique=False)
        batch_op.create_index(batch_op.f("ix_finding_tickets_tracker"), ["tracker"], unique=False)


def downgrade():
    with op.batch_alter_table("finding_tickets", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_finding_tickets_tracker"))
        batch_op.drop_index(batch_op.f("ix_finding_tickets_finding_id"))
    op.drop_table("finding_tickets")
