"""Stable OIDC identity on users (issuer + subject).

SSO logins used to be matched to local accounts by email *or* by the IdP's
preferred_username/name claim, with no email_verified check — an account
takeover path. Logins are now keyed on (oidc_issuer, oidc_subject).

Both columns are nullable (local-only accounts have neither), so the upgrade is
safe on populated tables. The unique constraint allows many NULL pairs on both
PostgreSQL and SQLite.

Revision ID: 0003
Revises: 0002
Create Date: 2026-12-13
"""

import sqlalchemy as sa
from alembic import op

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None

UQ_OIDC_IDENTITY = "uq_users_oidc_identity"


def upgrade():
    with op.batch_alter_table("users", schema=None) as batch_op:
        batch_op.add_column(sa.Column("oidc_issuer", sa.String(length=255), nullable=True))
        batch_op.add_column(sa.Column("oidc_subject", sa.String(length=255), nullable=True))
        batch_op.create_unique_constraint(UQ_OIDC_IDENTITY, ["oidc_issuer", "oidc_subject"])


def downgrade():
    with op.batch_alter_table("users", schema=None) as batch_op:
        batch_op.drop_constraint(UQ_OIDC_IDENTITY, type_="unique")
        batch_op.drop_column("oidc_subject")
        batch_op.drop_column("oidc_issuer")
