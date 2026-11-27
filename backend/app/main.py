import time
import uuid
from contextlib import asynccontextmanager
from fastapi import FastAPI, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.exceptions import RequestValidationError

from app.core.config import settings
from app.core.logging import logger, correlation_id_ctx
from app.core.exceptions import (
    AppException,
    app_exception_handler,
    validation_exception_handler,
    generic_exception_handler,
)
from app.db.base import Base
from app.db.session import engine, SessionLocal
from app.db.seed import seed_database
from app.core.rate_limit import rate_limiter
from app.api.router import api_router


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup: Ensure database schema is created and seed development data if empty
    logger.info("Initializing SentinelIQ Database Schema...")
    Base.metadata.create_all(bind=engine)
    
    if settings.ENVIRONMENT == "development":
        logger.info("Running development database seeder...")
        db = SessionLocal()
        try:
            seed_database(db)
        finally:
            db.close()
            
    logger.info("SentinelIQ Backend API successfully initialized and ready.")
    yield
    # Shutdown
    logger.info("SentinelIQ Backend shutting down safely.")


app = FastAPI(
    title=settings.PROJECT_NAME,
    version=settings.VERSION,
    description="Production-minded autonomous Cybersecurity Copilot Backend API for file analysis, URL phishing triage, and credential security.",
    lifespan=lifespan,
    docs_url="/docs",
    redoc_url="/redoc",
    openapi_url="/openapi.json",
)

# Request ID Correlation & Timing Middleware
@app.middleware("http")
async def correlation_and_timing_middleware(request: Request, call_next):
    request_id = request.headers.get("X-Request-ID") or str(uuid.uuid4())
    token = correlation_id_ctx.set(request_id)
    start_time = time.time()

    logger.debug(f"Request started: {request.method} {request.url.path}")
    try:
        rate_limiter.check(request)
        response = await call_next(request)
        duration = round((time.time() - start_time) * 1000, 2)
        response.headers["X-Request-ID"] = request_id
        response.headers["X-Response-Time-MS"] = str(duration)
        logger.info(f"{request.method} {request.url.path} -> {response.status_code} ({duration}ms)")
        return response
    except Exception as exc:
        duration = round((time.time() - start_time) * 1000, 2)
        logger.exception(f"{request.method} {request.url.path} -> Error ({duration}ms): {str(exc)}")
        raise
    finally:
        correlation_id_ctx.reset(token)


# CORS Middleware Configuration
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["*"],
    expose_headers=["X-Request-ID", "X-Response-Time-MS"],
)

# Exception Handlers
app.add_exception_handler(AppException, app_exception_handler)
app.add_exception_handler(RequestValidationError, validation_exception_handler)
app.add_exception_handler(Exception, generic_exception_handler)


# Unversioned Root Health Check
@app.get("/health", tags=["Health"])
def root_health():
    """Unversioned health check endpoint for monitoring probes."""
    import datetime
    return {
        "status": "healthy",
        "service": settings.PROJECT_NAME,
        "version": settings.VERSION,
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    }


# Include Versioned API Router under /api/v1
app.include_router(api_router, prefix=settings.API_V1_STR)
