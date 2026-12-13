"""Cloud identity on systems; webhook endpoints can target a system; AWS
source types (v4 step 3).

* ``systems``: cloud_provider, cloud_account_id, cloud_region,
  cloud_resource_type, cloud_resource_id (the ARN). AWS resources are
  first-class systems.
* ``webhook_endpoints.system_id``: findings from the endpoint go to that system.
* ``ck_webhook_endpoints_source_type`` gains aws_securityhub, aws_guardduty,
  aws_inspector and aws_ecr. Autogenerate does not compare check constraints,
  so this one is written by hand.

Revision ID: 0007
Revises: 0006
Create Date: 2026-12-13
"""
from alembic import op
import sqlalchemy as sa

revision = '0007'
down_revision = '0006'
branch_labels = None
depends_on = None

FK_WEBHOOK_SYSTEM = "fk_webhook_endpoints_system_id_systems"
CK_SOURCE_TYPE = "ck_webhook_endpoints_source_type"
OLD_SOURCES = "source_type IN ('generic', 'github', 'dependabot', 'trivy', 'nessus', 'qualys')"
NEW_SOURCES = (
    "source_type IN ('generic', 'github', 'dependabot', 'trivy', 'nessus', 'qualys', "
    "'aws_securityhub', 'aws_guardduty', 'aws_inspector', 'aws_ecr')"
)


def upgrade():
    with op.batch_alter_table('systems', schema=None) as batch_op:
        batch_op.add_column(sa.Column('cloud_provider', sa.String(length=32), nullable=True))
        batch_op.add_column(sa.Column('cloud_account_id', sa.String(length=64), nullable=True))
        batch_op.add_column(sa.Column('cloud_region', sa.String(length=32), nullable=True))
        batch_op.add_column(sa.Column('cloud_resource_type', sa.String(length=120), nullable=True))
        batch_op.add_column(sa.Column('cloud_resource_id', sa.String(length=1024), nullable=True))
        batch_op.create_index(batch_op.f('ix_systems_cloud_account_id'), ['cloud_account_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_systems_cloud_provider'), ['cloud_provider'], unique=False)

    with op.batch_alter_table('webhook_endpoints', schema=None) as batch_op:
        batch_op.add_column(sa.Column('system_id', sa.Integer(), nullable=True))
        batch_op.create_index(batch_op.f('ix_webhook_endpoints_system_id'), ['system_id'], unique=False)
        batch_op.create_foreign_key(FK_WEBHOOK_SYSTEM, 'systems', ['system_id'], ['id'], ondelete='SET NULL')
        batch_op.drop_constraint(CK_SOURCE_TYPE, type_='check')
        batch_op.create_check_constraint(CK_SOURCE_TYPE, NEW_SOURCES)


def downgrade():
    # Endpoints using an AWS source type cannot satisfy the old constraint.
    op.execute(
        "UPDATE webhook_endpoints SET source_type = 'generic', is_enabled = false "
        "WHERE source_type LIKE 'aws_%'"
    )
    with op.batch_alter_table('webhook_endpoints', schema=None) as batch_op:
        batch_op.drop_constraint(CK_SOURCE_TYPE, type_='check')
        batch_op.create_check_constraint(CK_SOURCE_TYPE, OLD_SOURCES)
        batch_op.drop_constraint(FK_WEBHOOK_SYSTEM, type_='foreignkey')
        batch_op.drop_index(batch_op.f('ix_webhook_endpoints_system_id'))
        batch_op.drop_column('system_id')

    with op.batch_alter_table('systems', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_systems_cloud_provider'))
        batch_op.drop_index(batch_op.f('ix_systems_cloud_account_id'))
        batch_op.drop_column('cloud_resource_id')
        batch_op.drop_column('cloud_resource_type')
        batch_op.drop_column('cloud_region')
        batch_op.drop_column('cloud_account_id')
        batch_op.drop_column('cloud_provider')
