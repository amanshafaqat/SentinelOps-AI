"""add_auth_rbac_and_org_isolation

Revision ID: 6fa8012345ab
Revises: 5ed7fe1259e6
Create Date: 2026-11-22 12:30:00.000000+00:00

"""
from datetime import datetime, timezone
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

# revision identifiers, used by Alembic.
revision: str = '6fa8012345ab'
down_revision: Union[str, None] = '5ed7fe1259e6'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

DEFAULT_ORG_ID = 'default-org'


def upgrade() -> None:
    conn = op.get_bind()
    inspector = sa.inspect(conn)
    tables = inspector.get_table_names()

    if 'organizations' not in tables:
        op.create_table(
            'organizations',
            sa.Column('id', sa.String(length=36), nullable=False),
            sa.Column('name', sa.String(length=128), nullable=False),
            sa.Column('slug', sa.String(length=128), nullable=False),
            sa.Column('is_active', sa.Boolean(), nullable=False, server_default=sa.true()),
            sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
            sa.PrimaryKeyConstraint('id'),
        )
        op.create_index(op.f('ix_organizations_id'), 'organizations', ['id'], unique=False)
        op.create_index(op.f('ix_organizations_slug'), 'organizations', ['slug'], unique=True)

    # Seed default fallback organization for pre-existing records
    existing_default = conn.execute(
        sa.text("SELECT id FROM organizations WHERE id = :id"),
        {"id": DEFAULT_ORG_ID},
    ).fetchone()
    if not existing_default:
        conn.execute(
            sa.text(
                "INSERT INTO organizations (id, name, slug, is_active, created_at) "
                "VALUES (:id, :name, :slug, :is_active, :created_at)"
            ),
            {
                "id": DEFAULT_ORG_ID,
                "name": "SentinelOps Core",
                "slug": "sentinelops-core",
                "is_active": True,
                "created_at": datetime.now(timezone.utc),
            },
        )

    if 'users' not in tables:
        op.create_table(
            'users',
            sa.Column('id', sa.String(length=36), nullable=False),
            sa.Column('email', sa.String(length=255), nullable=False),
            sa.Column('username', sa.String(length=128), nullable=False),
            sa.Column('password_hash', sa.String(length=255), nullable=False),
            sa.Column('role', sa.String(length=32), nullable=False, server_default='soc_analyst'),
            sa.Column('organization_id', sa.String(length=36), nullable=False),
            sa.Column('is_active', sa.Boolean(), nullable=False, server_default=sa.true()),
            sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
            sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
            sa.ForeignKeyConstraint(['organization_id'], ['organizations.id'], ondelete='CASCADE'),
            sa.PrimaryKeyConstraint('id'),
        )
        op.create_index(op.f('ix_users_id'), 'users', ['id'], unique=False)
        op.create_index(op.f('ix_users_email'), 'users', ['email'], unique=True)
        op.create_index(op.f('ix_users_role'), 'users', ['role'], unique=False)
        op.create_index(op.f('ix_users_organization_id'), 'users', ['organization_id'], unique=False)

    if 'refresh_tokens' not in tables:
        op.create_table(
            'refresh_tokens',
            sa.Column('id', sa.String(length=36), nullable=False),
            sa.Column('user_id', sa.String(length=36), nullable=False),
            sa.Column('organization_id', sa.String(length=36), nullable=False),
            sa.Column('token_hash', sa.String(length=64), nullable=False),
            sa.Column('expires_at', sa.DateTime(timezone=True), nullable=False),
            sa.Column('revoked_at', sa.DateTime(timezone=True), nullable=True),
            sa.Column('replaced_by_id', sa.String(length=36), nullable=True),
            sa.Column('client_ip', sa.String(length=64), nullable=True),
            sa.Column('user_agent', sa.String(length=255), nullable=True),
            sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
            sa.ForeignKeyConstraint(['user_id'], ['users.id'], ondelete='CASCADE'),
            sa.ForeignKeyConstraint(['organization_id'], ['organizations.id'], ondelete='CASCADE'),
            sa.PrimaryKeyConstraint('id'),
        )
        op.create_index(op.f('ix_refresh_tokens_id'), 'refresh_tokens', ['id'], unique=False)
        op.create_index(op.f('ix_refresh_tokens_user_id'), 'refresh_tokens', ['user_id'], unique=False)
        op.create_index(op.f('ix_refresh_tokens_organization_id'), 'refresh_tokens', ['organization_id'], unique=False)
        op.create_index(op.f('ix_refresh_tokens_token_hash'), 'refresh_tokens', ['token_hash'], unique=True)
        op.create_index(op.f('ix_refresh_tokens_expires_at'), 'refresh_tokens', ['expires_at'], unique=False)
        op.create_index(op.f('ix_refresh_tokens_revoked_at'), 'refresh_tokens', ['revoked_at'], unique=False)
        op.create_index('ix_refresh_tokens_user_active', 'refresh_tokens', ['user_id', 'revoked_at', 'expires_at'], unique=False)

    if 'auth_audit_logs' not in tables:
        op.create_table(
            'auth_audit_logs',
            sa.Column('id', sa.String(length=36), nullable=False),
            sa.Column('organization_id', sa.String(length=36), nullable=True),
            sa.Column('user_id', sa.String(length=36), nullable=True),
            sa.Column('actor_email', sa.String(length=255), nullable=True),
            sa.Column('action', sa.String(length=64), nullable=False),
            sa.Column('status', sa.String(length=32), nullable=False),
            sa.Column('client_ip', sa.String(length=64), nullable=True),
            sa.Column('details', sa.Text(), nullable=True),
            sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
            sa.PrimaryKeyConstraint('id'),
        )
        op.create_index(op.f('ix_auth_audit_logs_id'), 'auth_audit_logs', ['id'], unique=False)
        op.create_index(op.f('ix_auth_audit_logs_organization_id'), 'auth_audit_logs', ['organization_id'], unique=False)
        op.create_index(op.f('ix_auth_audit_logs_user_id'), 'auth_audit_logs', ['user_id'], unique=False)
        op.create_index(op.f('ix_auth_audit_logs_actor_email'), 'auth_audit_logs', ['actor_email'], unique=False)
        op.create_index(op.f('ix_auth_audit_logs_action'), 'auth_audit_logs', ['action'], unique=False)
        op.create_index(op.f('ix_auth_audit_logs_created_at'), 'auth_audit_logs', ['created_at'], unique=False)

    tenant_tables = [
        'security_events',
        'alerts',
        'incidents',
        'incident_audit_logs',
        'incident_ai_analyses',
        'case_notes',
        'investigation_reports',
    ]
    for tbl in tenant_tables:
        if tbl in tables:
            cols = {c['name'] for c in inspector.get_columns(tbl)}
            if 'organization_id' not in cols:
                op.add_column(
                    tbl,
                    sa.Column('organization_id', sa.String(length=36), nullable=True, server_default=DEFAULT_ORG_ID),
                )
                op.create_index(f'ix_{tbl}_organization_id', tbl, ['organization_id'], unique=False)


def downgrade() -> None:
    tenant_tables = [
        'investigation_reports',
        'case_notes',
        'incident_ai_analyses',
        'incident_audit_logs',
        'incidents',
        'alerts',
        'security_events',
    ]
    for tbl in tenant_tables:
        op.drop_index(f'ix_{tbl}_organization_id', table_name=tbl)
        op.drop_column(tbl, 'organization_id')

    op.drop_table('auth_audit_logs')
    op.drop_table('refresh_tokens')
    op.drop_table('users')
    op.drop_table('organizations')
