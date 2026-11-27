"""initial_schema_level3

Revision ID: 3806b138b108
Revises: 
Create Date: 2026-10-15 22:46:52.742396

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa



# revision identifiers, used by Alembic.
revision: str = '3806b138b108'
down_revision: Union[str, Sequence[str], None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema - supports both clean DB (PostgreSQL / Supabase) and existing SQLite evolution."""
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    existing_tables = inspector.get_table_names()

    # 1. Scans Table
    if 'scans' not in existing_tables:
        op.create_table(
            'scans',
            sa.Column('id', sa.String(length=50), primary_key=True),
            sa.Column('target', sa.String(length=255), nullable=False),
            sa.Column('type', sa.String(length=50), nullable=False),
            sa.Column('risk_score', sa.Integer(), nullable=False, server_default='0'),
            sa.Column('severity', sa.String(length=20), nullable=False),
            sa.Column('status', sa.String(length=30), nullable=False, server_default='Safe'),
            sa.Column('summary', sa.Text(), nullable=True),
            sa.Column('details', sa.JSON(), nullable=True),
            sa.Column('created_at', sa.DateTime(), nullable=False),
            sa.Column('completed_at', sa.DateTime(), nullable=True),
        )
        op.create_index('ix_scans_id', 'scans', ['id'])
        op.create_index('ix_scans_target', 'scans', ['target'])
        op.create_index('ix_scans_type', 'scans', ['type'])
        op.create_index('ix_scans_risk_score', 'scans', ['risk_score'])
        op.create_index('ix_scans_severity', 'scans', ['severity'])
        op.create_index('ix_scans_status', 'scans', ['status'])
        op.create_index('ix_scans_created_at', 'scans', ['created_at'])
        op.create_index('ix_scans_type_status', 'scans', ['type', 'status'])
        op.create_index('ix_scans_created_at_desc', 'scans', ['created_at'])
    else:
        existing_cols = [c['name'] for c in inspector.get_columns('scans')]
        with op.batch_alter_table('scans', schema=None) as batch_op:
            if 'summary' not in existing_cols:
                batch_op.add_column(sa.Column('summary', sa.Text(), nullable=True))
            if 'completed_at' not in existing_cols:
                batch_op.add_column(sa.Column('completed_at', sa.DateTime(), nullable=True))
            existing_indexes = [idx['name'] for idx in inspector.get_indexes('scans')]
            if 'ix_scans_created_at' not in existing_indexes:
                batch_op.create_index('ix_scans_created_at', ['created_at'], unique=False)
            if 'ix_scans_created_at_desc' not in existing_indexes:
                batch_op.create_index('ix_scans_created_at_desc', ['created_at'], unique=False)
            if 'ix_scans_risk_score' not in existing_indexes:
                batch_op.create_index('ix_scans_risk_score', ['risk_score'], unique=False)
            if 'ix_scans_type_status' not in existing_indexes:
                batch_op.create_index('ix_scans_type_status', ['type', 'status'], unique=False)

    # 2. Findings Table
    if 'findings' not in existing_tables:
        op.create_table(
            'findings',
            sa.Column('id', sa.String(length=50), primary_key=True),
            sa.Column('scan_id', sa.String(length=50), sa.ForeignKey('scans.id', ondelete='CASCADE'), nullable=False),
            sa.Column('label', sa.String(length=255), nullable=False),
            sa.Column('description', sa.Text(), nullable=True),
            sa.Column('severity', sa.String(length=20), nullable=False, server_default='safe'),
            sa.Column('passed', sa.Boolean(), nullable=False, server_default=sa.text('1' if bind.dialect.name == 'sqlite' else 'true')),
            sa.Column('is_warning', sa.Boolean(), nullable=False, server_default=sa.text('0' if bind.dialect.name == 'sqlite' else 'false')),
            sa.Column('category', sa.String(length=100), nullable=True),
            sa.Column('evidence', sa.Text(), nullable=True),
            sa.Column('remediation', sa.Text(), nullable=True),
            sa.Column('created_at', sa.DateTime(), nullable=False),
        )
        op.create_index('ix_findings_id', 'findings', ['id'])
        op.create_index('ix_findings_scan_id', 'findings', ['scan_id'])
        op.create_index('ix_findings_severity', 'findings', ['severity'])
    else:
        existing_cols = [c['name'] for c in inspector.get_columns('findings')]
        with op.batch_alter_table('findings', schema=None) as batch_op:
            if 'description' not in existing_cols:
                batch_op.add_column(sa.Column('description', sa.Text(), nullable=True))
            if 'severity' not in existing_cols:
                batch_op.add_column(sa.Column('severity', sa.String(length=20), nullable=False, server_default='safe'))
            if 'evidence' not in existing_cols:
                batch_op.add_column(sa.Column('evidence', sa.Text(), nullable=True))
            if 'remediation' not in existing_cols:
                batch_op.add_column(sa.Column('remediation', sa.Text(), nullable=True))
            if 'created_at' not in existing_cols:
                batch_op.add_column(sa.Column('created_at', sa.DateTime(), nullable=False, server_default=sa.text('CURRENT_TIMESTAMP')))
            existing_indexes = [idx['name'] for idx in inspector.get_indexes('findings')]
            if 'ix_findings_severity' not in existing_indexes:
                batch_op.create_index('ix_findings_severity', ['severity'], unique=False)

    # 3. Threat Reports Table
    if 'threat_reports' not in existing_tables:
        op.create_table(
            'threat_reports',
            sa.Column('id', sa.String(length=50), primary_key=True),
            sa.Column('scan_id', sa.String(length=50), sa.ForeignKey('scans.id', ondelete='SET NULL'), nullable=True),
            sa.Column('title', sa.String(length=255), nullable=False),
            sa.Column('risk_level', sa.String(length=20), nullable=False),
            sa.Column('risk_score', sa.Integer(), nullable=False),
            sa.Column('threat_type', sa.String(length=50), nullable=False),
            sa.Column('target', sa.String(length=255), nullable=False),
            sa.Column('detected_at', sa.String(length=50), nullable=False),
            sa.Column('status', sa.String(length=30), nullable=False, server_default='Investigating'),
            sa.Column('executive_summary', sa.Text(), nullable=False),
            sa.Column('limitations', sa.Text(), nullable=True),
            sa.Column('iocs', sa.JSON(), nullable=False),
            sa.Column('evidence', sa.JSON(), nullable=False),
            sa.Column('detection_analysis', sa.JSON(), nullable=False),
            sa.Column('ai_explanation', sa.JSON(), nullable=False),
            sa.Column('recommended_actions', sa.JSON(), nullable=False),
            sa.Column('timeline', sa.JSON(), nullable=False),
            sa.Column('created_at', sa.DateTime(), nullable=False),
        )
        op.create_index('ix_threat_reports_id', 'threat_reports', ['id'])
        op.create_index('ix_threat_reports_scan_id', 'threat_reports', ['scan_id'])
        op.create_index('ix_threat_reports_risk_level', 'threat_reports', ['risk_level'])
        op.create_index('ix_threat_reports_risk_score', 'threat_reports', ['risk_score'])
        op.create_index('ix_threat_reports_status', 'threat_reports', ['status'])
        op.create_index('ix_threat_reports_created_at', 'threat_reports', ['created_at'])
    else:
        existing_cols = [c['name'] for c in inspector.get_columns('threat_reports')]
        with op.batch_alter_table('threat_reports', schema=None) as batch_op:
            if 'limitations' not in existing_cols:
                batch_op.add_column(sa.Column('limitations', sa.Text(), nullable=True))
            existing_indexes = [idx['name'] for idx in inspector.get_indexes('threat_reports')]
            if 'ix_threat_reports_status' not in existing_indexes:
                batch_op.create_index('ix_threat_reports_status', ['status'], unique=False)
            if 'ix_threat_reports_risk_score' not in existing_indexes:
                batch_op.create_index('ix_threat_reports_risk_score', ['risk_score'], unique=False)
            if 'ix_threat_reports_created_at' not in existing_indexes:
                batch_op.create_index('ix_threat_reports_created_at', ['created_at'], unique=False)


def downgrade() -> None:
    """Downgrade schema."""
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    existing_tables = inspector.get_table_names()

    if 'threat_reports' in existing_tables:
        op.drop_table('threat_reports')
    if 'findings' in existing_tables:
        op.drop_table('findings')
    if 'scans' in existing_tables:
        op.drop_table('scans')

