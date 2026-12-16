"""Every product belongs to a team; CVE rows are shared.

v4.7.0 (team isolation): a product with no team was visible to Admins only
and fell outside every team's scope. Existing ones move to the Default team
(created here if it is missing), then ``products.team_id`` becomes NOT NULL.

A CVE is shared catalog knowledge, but a manual create used to stamp the
creator's team on it, hiding it from other teams with findings on it. CVE
rows lose their team; non-CVE advisories keep theirs.

The downgrade only relaxes the constraint; the data changes stay.

Revision ID: 0010
Revises: 0009
Create Date: 2026-12-14
"""

from datetime import datetime, timezone

from alembic import op
import sqlalchemy as sa

revision = "0010"
down_revision = "0009"
branch_labels = None
depends_on = None

teams = sa.table(
    "teams",
    sa.column("id", sa.Integer),
    sa.column("name", sa.String),
    sa.column("slug", sa.String),
    sa.column("description", sa.Text),
    sa.column("is_default", sa.Boolean),
    sa.column("created_at", sa.DateTime(timezone=True)),
    sa.column("updated_at", sa.DateTime(timezone=True)),
)
products = sa.table("products", sa.column("team_id", sa.Integer))
vulnerabilities = sa.table("vulnerabilities", sa.column("team_id", sa.Integer), sa.column("cve_id", sa.String))


def upgrade():
    bind = op.get_bind()
    orphans = bind.execute(
        sa.select(sa.func.count()).select_from(products).where(products.c.team_id.is_(None))
    ).scalar()
    if orphans:
        default_id = bind.execute(sa.select(teams.c.id).where(teams.c.slug == "default")).scalar()
        if default_id is None:
            now = datetime.now(timezone.utc)
            bind.execute(
                teams.insert().values(
                    name="Default",
                    slug="default",
                    is_default=True,
                    created_at=now,
                    updated_at=now,
                    description="The first team. Admins add people to teams; nobody joins one automatically.",
                )
            )
            default_id = bind.execute(sa.select(teams.c.id).where(teams.c.slug == "default")).scalar()
        bind.execute(products.update().where(products.c.team_id.is_(None)).values(team_id=default_id))

    with op.batch_alter_table("products") as batch_op:
        batch_op.alter_column("team_id", existing_type=sa.Integer(), nullable=False)

    bind.execute(vulnerabilities.update().where(vulnerabilities.c.cve_id.isnot(None)).values(team_id=None))


def downgrade():
    with op.batch_alter_table("products") as batch_op:
        batch_op.alter_column("team_id", existing_type=sa.Integer(), nullable=True)
