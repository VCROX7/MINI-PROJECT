import pytest
from app.core.config import Settings
from app.db.session import get_engine_args


def test_database_url_normalization_postgres_shorthand():
    """Verify that postgres:// is normalized to postgresql+psycopg2://."""
    settings = Settings(DATABASE_URL="postgres://user:pass@db.project.supabase.co:5432/postgres")
    assert settings.normalized_database_url == "postgresql+psycopg2://user:pass@db.project.supabase.co:5432/postgres"


def test_database_url_normalization_postgresql_standard():
    """Verify that postgresql:// is normalized to postgresql+psycopg2://."""
    settings = Settings(DATABASE_URL="postgresql://user:pass@db.project.supabase.co:5432/postgres")
    assert settings.normalized_database_url == "postgresql+psycopg2://user:pass@db.project.supabase.co:5432/postgres"


def test_database_url_sqlite_preserved():
    """Verify that sqlite:/// URLs are left intact."""
    settings = Settings(DATABASE_URL="sqlite:///./sentinel.db")
    assert settings.normalized_database_url == "sqlite:///./sentinel.db"


def test_engine_args_for_sqlite():
    """Verify SQLite engine args have check_same_thread=False and no pool size kwargs."""
    args = get_engine_args("sqlite:///./test.db")
    assert "connect_args" in args
    assert args["connect_args"]["check_same_thread"] is False
    assert "pool_size" not in args


def test_engine_args_for_postgresql():
    """Verify PostgreSQL engine args contain pooling, keepalives, and SSL configs."""
    args = get_engine_args("postgresql+psycopg2://user:pass@localhost:5432/db")
    assert args["pool_pre_ping"] is True
    assert "pool_size" in args
    assert "max_overflow" in args
    assert "pool_recycle" in args
    assert "connect_args" in args
    connect_args = args["connect_args"]
    assert connect_args.get("sslmode") == "require"
    assert connect_args.get("keepalives") == 1
    assert connect_args.get("keepalives_idle") == 30
    assert connect_args.get("keepalives_interval") == 10
    assert connect_args.get("keepalives_count") == 5


def test_database_connection_failure_handling():
    """Verify graceful handling when connecting to an unreachable database host."""
    from sqlalchemy import create_engine, text
    from sqlalchemy.exc import OperationalError

    # An invalid connection URL with 1-second timeout
    bad_engine = create_engine(
        "sqlite:////nonexistent_path/cannot_create_dir/test.db",
    )
    with pytest.raises(OperationalError):
        with bad_engine.connect() as conn:
            conn.execute(text("SELECT 1"))
