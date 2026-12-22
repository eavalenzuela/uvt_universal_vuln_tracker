"""Remediation campaigns and per-decision approval requirements."""

import sqlalchemy as sa
from alembic import op

revision = "0017"
down_revision = "0016"


def upgrade():
    op.add_column(
        "findings", sa.Column("risk_approval_required", sa.Boolean(), nullable=False, server_default=sa.false())
    )
    op.create_table(
        "campaigns",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("team_id", sa.Integer, sa.ForeignKey("teams.id", ondelete="CASCADE"), nullable=False, index=True),
        sa.Column("name", sa.String(160), nullable=False),
        sa.Column("owner_id", sa.Integer, sa.ForeignKey("users.id", ondelete="SET NULL")),
        sa.Column("deadline", sa.Date, nullable=False),
    )
    op.create_table(
        "campaign_findings",
        sa.Column("campaign_id", sa.Integer, sa.ForeignKey("campaigns.id", ondelete="CASCADE"), primary_key=True),
        sa.Column(
            "finding_id", sa.Integer, sa.ForeignKey("findings.id", ondelete="CASCADE"), primary_key=True, index=True
        ),
    )


def downgrade():
    op.drop_table("campaign_findings")
    op.drop_table("campaigns")
    op.drop_column("findings", "risk_approval_required")
