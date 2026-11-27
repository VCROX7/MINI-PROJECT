import datetime
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from sqlalchemy import text
from app.db.session import get_db
from app.core.config import settings

router = APIRouter()


@router.get("/health", tags=["Health"])
def get_health(db: Session = Depends(get_db)):
    db_status = "healthy"
    try:
        db.execute(text("SELECT 1"))
    except Exception:
        db_status = "unhealthy"

    groq_configured = bool(settings.groq_api_key_decrypted)
    phishtank_configured = bool(settings.phishtank_api_key_decrypted)
    urlhaus_configured = bool(settings.urlhaus_api_key_decrypted)

    return {
        "status": "healthy" if db_status == "healthy" else "degraded",
        "service": settings.PROJECT_NAME,
        "version": settings.VERSION,
        "environment": settings.ENVIRONMENT,
        "database": db_status,
        "databaseEngine": "postgresql" if settings.is_postgres else "sqlite",
        "dependencies": {
            "database": db_status,
            "aiProvider": settings.AI_PROVIDER,
            "aiConfigured": groq_configured if settings.AI_PROVIDER == "groq" else bool(settings.ai_api_key_decrypted),
            "aiModel": settings.GROQ_MODEL if settings.AI_PROVIDER == "groq" else settings.AI_MODEL,
            "phishtankConfigured": phishtank_configured,
            "urlhausConfigured": urlhaus_configured,
        },
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    }
