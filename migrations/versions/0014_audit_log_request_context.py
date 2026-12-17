"""Every audit row records the client IP and user agent; record-history index.

v4.19.0: ``ip_address`` and ``user_agent`` become columns, filled for every
row written during a request. Until now only logins kept them, inside
``new_values``; those rows are copied into the columns (their ``new_values``
are left as they were: an audit trail is not rewritten). Indexes for a
record's history (``table_name, record_id``), for the newest-first list and
the retention purge (``created_at``), and for searching by IP.

Revision ID: 0014
Revises: 0013
Create Date: 2026-12-17
"""

import json

import sqlalchemy as sa
from alembic import op

revision = "0014"
down_revision = "0013"
branch_labels = None
depends_on = None

_BATCH = 1000


def upgrade():
    with op.batch_alter_table("audit_logs", schema=None) as batch_op:
        batch_op.add_column(sa.Column("ip_address", sa.String(length=45), nullable=True))
        batch_op.add_column(sa.Column("user_agent", sa.String(length=300), nullable=True))
        batch_op.create_index(batch_op.f("ix_audit_logs_ip_address"), ["ip_address"], unique=False)
        batch_op.create_index("ix_audit_logs_table_record", ["table_name", "record_id"], unique=False)
        batch_op.create_index("ix_audit_logs_created_at", ["created_at"], unique=False)

    _copy_request_context_from_new_values()


def _copy_request_context_from_new_values():
    """Login (and first-run setup) rows kept ip / user_agent in new_values."""
    bind = op.get_bind()
    audit = sa.table(
        "audit_logs",
        sa.column("id", sa.Integer),
        sa.column("action", sa.String),
        sa.column("new_values", sa.JSON),
        sa.column("ip_address", sa.String),
        sa.column("user_agent", sa.String),
    )
    actions = ("LOGIN_SUCCESS", "LOGIN_FAILED", "LOGIN_LOCKED", "SETUP_CODE_REJECTED", "FIRST_ADMIN_CREATED")
    last_id = 0
    while True:
        rows = bind.execute(
            sa.select(audit.c.id, audit.c.new_values)
            .where(audit.c.action.in_(actions), audit.c.id > last_id)
            .order_by(audit.c.id)
            .limit(_BATCH)
        ).all()
        if not rows:
            return
        for row_id, values in rows:
            if isinstance(values, str):
                try:
                    values = json.loads(values)
                except ValueError:
                    values = None
            if not isinstance(values, dict):
                continue
            ip, agent = values.get("ip"), values.get("user_agent")
            if ip or agent:
                bind.execute(
                    audit.update()
                    .where(audit.c.id == row_id)
                    .values(ip_address=(str(ip)[:45] if ip else None), user_agent=(str(agent)[:300] if agent else None))
                )
        last_id = rows[-1][0]


def downgrade():
    with op.batch_alter_table("audit_logs", schema=None) as batch_op:
        batch_op.drop_index("ix_audit_logs_created_at")
        batch_op.drop_index("ix_audit_logs_table_record")
        batch_op.drop_index(batch_op.f("ix_audit_logs_ip_address"))
        batch_op.drop_column("user_agent")
        batch_op.drop_column("ip_address")
