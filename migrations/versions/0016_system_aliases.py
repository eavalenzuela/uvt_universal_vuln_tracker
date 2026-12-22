"""Keep identifiers of merged systems for future imports."""

import sqlalchemy as sa
from alembic import op

revision = "0016"
down_revision = "0015"


def upgrade():
    op.create_table(
        "system_aliases",
        sa.Column("team_id", sa.Integer, sa.ForeignKey("teams.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("system_type", sa.String(32), primary_key=True),
        sa.Column("identifier", sa.String(500), primary_key=True),
        sa.Column("system_id", sa.Integer, sa.ForeignKey("systems.id", ondelete="CASCADE"), nullable=False, index=True),
    )


def downgrade():
    op.drop_table("system_aliases")
