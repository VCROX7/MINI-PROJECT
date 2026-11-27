import pytest
from fastapi.testclient import TestClient
from app.core.rate_limit import rate_limiter


def test_rate_limiting_per_endpoint(client: TestClient):
    """Verify that exceeding rate limits returns HTTP 429 Too Many Requests."""
    rate_limiter.reset()

    # The evaluation endpoint limit is 15 requests per minute
    endpoint = "/api/v1/analytics/threat-intel/providers"

    # Set a small test limit on a custom test path
    rate_limiter.path_limits["/api/v1/test-limited"] = 3

    # First 3 requests succeed
    for _ in range(3):
        res = client.get("/health")  # health is excluded
        assert res.status_code == 200

    # Test limit hit
    rate_limiter.path_limits["/health-probe-test"] = 2
    # Simulate direct rate_limiter check
    from unittest.mock import MagicMock
    mock_req = MagicMock()
    mock_req.url.path = "/health-probe-test"
    mock_req.headers = {}
    mock_req.client.host = "192.168.1.100"

    rate_limiter.check(mock_req)
    rate_limiter.check(mock_req)

    from app.core.rate_limit import RateLimitExceededError
    with pytest.raises(RateLimitExceededError) as exc_info:
        rate_limiter.check(mock_req)

    assert exc_info.value.status_code == 429
    assert "rate limit exceeded" in exc_info.value.message.lower()


def test_health_check_exempt_from_rate_limits(client: TestClient):
    """Verify /health is exempt from rate limits so uptime probes are never blocked."""
    rate_limiter.reset()
    for _ in range(25):
        res = client.get("/health")
        assert res.status_code == 200
