"""A UI skin per user.

v4.8.0: ``user_preferences.skin`` holds the chosen skin, "standard" (the
default look) or an optional skin pack such as "console". The API validates
the value, so a new skin needs no migration.

Revision ID: 0012
Revises: 0011
Create Date: 2026-12-16
"""

import sqlalchemy as sa
from alembic import op

revision = "0012"
down_revision = "0011"
branch_labels = None
depends_on = None


def upgrade():
    with op.batch_alter_table("user_preferences") as batch_op:
        batch_op.add_column(sa.Column("skin", sa.String(length=16), server_default="standard", nullable=False))


def downgrade():
    with op.batch_alter_table("user_preferences") as batch_op:
        batch_op.drop_column("skin")
