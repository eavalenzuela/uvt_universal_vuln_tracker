"""Active scanner evidence and daily product risk measurements."""

import sqlalchemy as sa
from alembic import op

from backend.database import TZDateTime

revision = "0015"
down_revision = "0014"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "finding_evidence",
        sa.Column("finding_id", sa.Integer, sa.ForeignKey("findings.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("source", sa.String(120), primary_key=True),
        sa.Column("occurrence", sa.String(64), primary_key=True),
        sa.Column("source_ref", sa.String(255)),
        sa.Column("package_name", sa.String(255)),
        sa.Column("installed_version", sa.String(120)),
        sa.Column("fixed_version", sa.String(120)),
        sa.Column("location", sa.String(500)),
        sa.Column("last_seen_at", TZDateTime(), nullable=False),
    )
    # Historical observations are positive sightings only. Only the last
    # reported occurrence is known to be current on an open legacy finding.
    op.execute("""
        INSERT INTO finding_evidence
            (finding_id, source, occurrence, package_name, installed_version, fixed_version, location, last_seen_at)
        SELECT id, source, 'legacy', package_name, installed_version, fixed_version, location, last_seen_at
        FROM findings WHERE status IN ('Open', 'In Progress')
          AND (source LIKE 'scanner:%' OR source LIKE 'webhook:%' OR source LIKE 'aws:%')
    """)
    op.create_table(
        "risk_snapshots",
        sa.Column("day", sa.Date, primary_key=True),
        sa.Column("captured_at", TZDateTime(), nullable=False),
    )
    op.create_table(
        "product_risk",
        sa.Column("day", sa.Date, sa.ForeignKey("risk_snapshots.day", ondelete="CASCADE"), primary_key=True),
        sa.Column("product_version_id", sa.Integer, primary_key=True),
        sa.Column("team_id", sa.Integer, sa.ForeignKey("teams.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("product_team_id", sa.Integer, sa.ForeignKey("teams.id", ondelete="CASCADE"), nullable=False),
        sa.Column("product_id", sa.Integer, nullable=False),
        sa.Column("product_name", sa.String(255), nullable=False),
        sa.Column("product_version", sa.String(50), nullable=False),
        sa.Column("open_count", sa.Integer, nullable=False),
        sa.Column("open_critical_count", sa.Integer, nullable=False),
        sa.Column("overdue_sla_count", sa.Integer, nullable=False),
        sa.Column("weighted_risk_score", sa.Integer, nullable=False),
    )


def downgrade():
    op.drop_table("product_risk")
    op.drop_table("risk_snapshots")
    op.drop_table("finding_evidence")
