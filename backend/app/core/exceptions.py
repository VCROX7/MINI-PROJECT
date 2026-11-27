from typing import Any, Dict, Optional
from fastapi import Request, status
from fastapi.responses import JSONResponse
from fastapi.exceptions import RequestValidationError
from app.core.logging import logger, correlation_id_ctx


class AppException(Exception):
    def __init__(self, message: str, status_code: int = status.HTTP_500_INTERNAL_SERVER_ERROR, details: Optional[Dict[str, Any]] = None):
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.details = details or {}


class ResourceNotFoundError(AppException):
    def __init__(self, resource_type: str, resource_id: str):
        super().__init__(
            message=f"{resource_type} with ID '{resource_id}' was not found.",
            status_code=status.HTTP_404_NOT_FOUND,
            details={"resource_type": resource_type, "resource_id": resource_id},
        )


ResourceNotFoundException = ResourceNotFoundError


class SSRFSecurityError(AppException):
    def __init__(self, reason: str, target: str):
        super().__init__(
            message=f"SSRF Security Violation: {reason}",
            status_code=status.HTTP_400_BAD_REQUEST,
            details={"target": target, "security_violation": "SSRF_DISALLOWED_TARGET"},
        )


class ScannerError(AppException):
    def __init__(self, message: str, scanner_name: str, target: Optional[str] = None):
        super().__init__(
            message=f"Scanner [{scanner_name}] encountered an issue: {message}",
            status_code=status.HTTP_502_BAD_GATEWAY,
            details={"scanner": scanner_name, "target": target},
        )


class AIProviderError(AppException):
    def __init__(self, message: str, provider: str = "groq", status_code: int = status.HTTP_502_BAD_GATEWAY, details: Optional[Dict[str, Any]] = None):
        super().__init__(
            message=f"AI Provider [{provider}] error: {message}",
            status_code=status_code,
            details={"provider": provider, **(details or {})},
        )


class AIProviderUnavailableError(AppException):
    def __init__(self, provider: str = "groq", reason: str = "Provider credentials or service unavailable"):
        super().__init__(
            message=f"AI Provider [{provider}] is currently unavailable: {reason}",
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            details={"provider": provider, "reason": reason},
        )


async def app_exception_handler(request: Request, exc: AppException) -> JSONResponse:
    request_id = correlation_id_ctx.get()
    logger.warning(f"AppException handled: {exc.message} (status: {exc.status_code})")
    return JSONResponse(
        status_code=exc.status_code,
        content={
            "success": False,
            "error": {
                "message": exc.message,
                "status_code": exc.status_code,
                "details": exc.details,
                "request_id": request_id,
            },
        },
    )


async def validation_exception_handler(request: Request, exc: RequestValidationError) -> JSONResponse:
    request_id = correlation_id_ctx.get()
    errors = []
    for err in exc.errors():
        loc = " -> ".join(str(p) for p in err.get("loc", []))
        errors.append({"location": loc, "message": err.get("msg")})

    logger.info(f"Validation error on {request.method} {request.url.path}: {errors}")
    return JSONResponse(
        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        content={
            "success": False,
            "error": {
                "message": "Input validation failed.",
                "status_code": 422,
                "details": errors,
                "request_id": request_id,
            },
        },
    )


async def generic_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    request_id = correlation_id_ctx.get()
    logger.exception(f"Unhandled exception during {request.method} {request.url.path}: {str(exc)}")
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={
            "success": False,
            "error": {
                "message": "An internal server error occurred. Please contact security operations.",
                "status_code": 500,
                "request_id": request_id,
            },
        },
    )
