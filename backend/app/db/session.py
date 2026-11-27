from typing import Generator
from contextlib import contextmanager
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker, Session
from app.core.config import settings
from app.core.logging import logger

database_url = settings.normalized_database_url
is_postgres = settings.is_postgres

def get_engine_args(db_url: str = None) -> dict:
    """Computes engine_kwargs and connect_args based on database dialect."""
    url = db_url or settings.normalized_database_url
    is_pg = url.startswith("postgres")

    connect_args = {}
    engine_kwargs = {
        "echo": False,
        "pool_pre_ping": True,
    }

    if is_pg:
        engine_kwargs.update({
            "pool_size": settings.DB_POOL_SIZE,
            "max_overflow": settings.DB_MAX_OVERFLOW,
            "pool_timeout": settings.DB_POOL_TIMEOUT,
            "pool_recycle": settings.DB_POOL_RECYCLE,
        })
        if "sslmode=" not in url.lower():
            connect_args["sslmode"] = settings.DB_SSL_MODE

        connect_args.update({
            "keepalives": 1,
            "keepalives_idle": 30,
            "keepalives_interval": 10,
            "keepalives_count": 5,
        })
    else:
        connect_args["check_same_thread"] = False

    engine_kwargs["connect_args"] = connect_args
    return engine_kwargs


_engine_kwargs = get_engine_args(database_url)
_connect_args = _engine_kwargs.pop("connect_args")

engine = create_engine(
    database_url,
    connect_args=_connect_args,
    **_engine_kwargs,
)

# Enable foreign key support on SQLite
if not is_postgres:
    @event.listens_for(engine, "connect")
    def set_sqlite_pragma(dbapi_connection, connection_record):
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


def get_db() -> Generator[Session, None, None]:
    """FastAPI request-scoped dependency providing isolated database session."""
    db = SessionLocal()
    try:
        yield db
    except Exception as exc:
        db.rollback()
        logger.warning(f"Database transaction rolled back due to error: {str(exc)}")
        raise
    finally:
        db.close()


@contextmanager
def session_scope() -> Generator[Session, None, None]:
    """Context manager for transactional multi-record operations outside request handlers."""
    session = SessionLocal()
    try:
        yield session
        session.commit()
    except Exception as exc:
        session.rollback()
        logger.error(f"Transaction failed and rolled back in session_scope: {str(exc)}")
        raise
    finally:
        session.close()
