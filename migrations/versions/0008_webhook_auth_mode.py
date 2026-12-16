"""Webhook endpoints: auth_mode (hmac | api_key) for senders that cannot sign
each request, e.g. Amazon EventBridge API destinations.

Revision ID: 0008
Revises: 0007
Create Date: 2026-12-13
"""

import sqlalchemy as sa
from alembic import op

revision = "0008"
down_revision = "0007"
branch_labels = None
depends_on = None

CK_AUTH_MODE = "ck_webhook_endpoints_auth_mode"


def upgrade():
    with op.batch_alter_table("webhook_endpoints", schema=None) as batch_op:
        batch_op.add_column(sa.Column("auth_mode", sa.String(length=16), server_default="hmac", nullable=False))
        batch_op.create_check_constraint(CK_AUTH_MODE, "auth_mode IN ('hmac', 'api_key')")


def downgrade():
    # Endpoints that relied on a static key would silently start accepting
    # nothing; disable them so the change is visible.
    op.execute("UPDATE webhook_endpoints SET is_enabled = false WHERE auth_mode = 'api_key'")
    with op.batch_alter_table("webhook_endpoints", schema=None) as batch_op:
        batch_op.drop_constraint(CK_AUTH_MODE, type_="check")
        batch_op.drop_column("auth_mode")
