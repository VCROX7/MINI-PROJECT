import time
from typing import Dict, List, Optional
from fastapi import Request, status
from app.core.exceptions import AppException
from app.core.logging import logger


class RateLimitExceededError(AppException):
    def __init__(self, retry_after: int = 60):
        super().__init__(
            message=f"Rate limit exceeded. Please retry in {retry_after} seconds.",
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            details={"retry_after_seconds": retry_after, "error": "RATE_LIMIT_EXCEEDED"},
        )


class InMemoryRateLimiter:
    """
    Sliding-window in-memory rate limiter per client IP address.
    Protects compute-intensive endpoints (AI Copilot, File Scanner, Threat Intel)
    from abuse and denial-of-service.
    """
    def __init__(self, default_rpm: int = 120):
        self.default_rpm = default_rpm
        self.window_seconds = 60
        self._history: Dict[str, List[float]] = {}

        # Path-specific limits
        self.path_limits = {
            "/api/v1/copilot": 30,             # 30 LLM requests per minute
            "/api/v1/investigations": 45,      # 45 unified investigations per minute
            "/api/v1/scans/files": 30,          # 30 file uploads per minute
            "/api/v1/analytics/evaluation": 15, # 15 benchmark runs per minute
        }

    def get_client_ip(self, request: Request) -> str:
        forwarded = request.headers.get("X-Forwarded-For")
        if forwarded:
            return forwarded.split(",")[0].strip()
        return request.client.host if request.client else "127.0.0.1"

    def get_limit_for_path(self, path: str) -> int:
        for prefix, limit in self.path_limits.items():
            if path.startswith(prefix):
                return limit
        return self.default_rpm

    def check(self, request: Request) -> None:
        # Exclude liveness health check and docs from rate limiting
        if request.url.path in ["/health", "/docs", "/redoc", "/openapi.json"]:
            return

        limit = self.get_limit_for_path(request.url.path)
        ip = self.get_client_ip(request)
        now = time.time()
        window_start = now - self.window_seconds

        timestamps = self._history.get(ip, [])
        valid_timestamps = [t for t in timestamps if t > window_start]

        if len(valid_timestamps) >= limit:
            oldest = valid_timestamps[0]
            retry_after = max(1, int(self.window_seconds - (now - oldest)))
            logger.warning(
                f"Rate limit exceeded for client {ip} on {request.method} {request.url.path} (Limit: {limit}/min)"
            )
            raise RateLimitExceededError(retry_after=retry_after)

        valid_timestamps.append(now)
        self._history[ip] = valid_timestamps

    def reset(self) -> None:
        """Clear all rate limit tracking (useful for test suites)."""
        self._history.clear()


rate_limiter = InMemoryRateLimiter(default_rpm=120)
