import os
import tempfile
import pytest
from alembic.config import Config
from alembic import command
from sqlalchemy import create_engine, inspect


def test_alembic_migration_upgrade_and_downgrade():
    """Verify that Alembic migrations run cleanly to head and can downgrade cleanly."""
    temp_dir = tempfile.mkdtemp()
    temp_db_path = os.path.join(temp_dir, "migration_test.db").replace("\\", "/")
    test_db_url = f"sqlite:///{temp_db_path}"

    backend_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    ini_path = os.path.join(backend_dir, "alembic.ini")

    alembic_cfg = Config(ini_path)
    alembic_cfg.set_main_option("script_location", os.path.join(backend_dir, "alembic"))
    alembic_cfg.set_main_option("sqlalchemy.url", test_db_url)

    # 1. Run upgrade to head
    command.upgrade(alembic_cfg, "head")

    engine = create_engine(test_db_url)
    inspector = inspect(engine)
    tables = inspector.get_table_names()

    # Verify tables created
    assert "scans" in tables
    assert "findings" in tables
    assert "threat_reports" in tables
    assert "alembic_version" in tables

    # Verify Level 3 columns exist
    scan_columns = [c["name"] for c in inspector.get_columns("scans")]
    assert "summary" in scan_columns
    assert "completed_at" in scan_columns
    assert "risk_score" in scan_columns

    finding_columns = [c["name"] for c in inspector.get_columns("findings")]
    assert "evidence" in finding_columns
    assert "remediation" in finding_columns
    assert "severity" in finding_columns

    # Verify indexes exist
    scan_indexes = [idx["name"] for idx in inspector.get_indexes("scans")]
    assert "ix_scans_type_status" in scan_indexes
    assert "ix_scans_created_at_desc" in scan_indexes

    # 2. Run downgrade to base
    command.downgrade(alembic_cfg, "base")

    inspector_after = inspect(engine)
    tables_after = inspector_after.get_table_names()
    assert "threat_reports" not in tables_after
    assert "findings" not in tables_after
    assert "scans" not in tables_after

    engine.dispose()
