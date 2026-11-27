from fastapi import APIRouter
from app.api.routes import (
    health,
    dashboard,
    files,
    urls,
    passwords,
    scans,
    reports,
    investigations,
    messages,
    auth_anomalies,
    copilot,
    analytics,
)

api_router = APIRouter()

api_router.include_router(health.router)
api_router.include_router(dashboard.router)
api_router.include_router(files.router)
api_router.include_router(urls.router)
api_router.include_router(passwords.router)
api_router.include_router(messages.router)
api_router.include_router(scans.router)
api_router.include_router(reports.router)
api_router.include_router(investigations.router)
api_router.include_router(auth_anomalies.router)
api_router.include_router(copilot.router)
api_router.include_router(analytics.router)


