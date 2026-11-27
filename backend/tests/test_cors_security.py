def test_cors_headers(client):
    response = client.options(
        "/api/v1/scans",
        headers={
            "Origin": "http://localhost:3000",
            "Access-Control-Request-Method": "GET",
        },
    )
    assert response.status_code == 200
    assert response.headers.get("access-control-allow-origin") == "http://localhost:3000"
    assert "GET" in response.headers.get("access-control-allow-methods", "")


def test_request_id_and_timing_headers(client):
    response = client.get("/health", headers={"X-Request-ID": "custom-trace-id-12345"})
    assert response.status_code == 200
    assert response.headers.get("X-Request-ID") == "custom-trace-id-12345"
    assert "X-Response-Time-MS" in response.headers


def test_resource_not_found_404(client):
    response = client.get("/api/v1/scans/NONEXISTENT_ID")
    assert response.status_code == 404
    data = response.json()
    assert data["success"] is False
    assert "error" in data
    assert data["error"]["status_code"] == 404
    assert "not found" in data["error"]["message"].lower()


def test_validation_error_422(client):
    # Invalid request body (missing required field)
    response = client.post("/api/v1/scans/urls", json={})
    assert response.status_code == 422
    data = response.json()
    assert data["success"] is False
    assert data["error"]["status_code"] == 422
    assert "validation" in data["error"]["message"].lower()
