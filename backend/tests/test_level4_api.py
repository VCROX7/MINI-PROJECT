import pytest
from fastapi.testclient import TestClient


def test_api_unified_investigation_analyze(client: TestClient):
    payload = {
        "target": "https://suspicious-login-test.xyz/verify",
        "targetType": "url",
        "metadata": {"notes": "Automated triage"},
    }
    response = client.post("/api/v1/investigations/analyze", json=payload)
    assert response.status_code == 200
    data = response.json()
    assert "id" in data
    assert data["target"] == payload["target"]
    assert "riskScore" in data
    assert "evidence" in data
    assert "scoring" in data

    # Retrieve by ID
    inv_id = data["id"]
    get_res = client.get(f"/api/v1/investigations/{inv_id}")
    assert get_res.status_code == 200
    get_data = get_res.json()
    assert get_data["id"] == inv_id

    # Retrieve AI Context
    ai_res = client.get(f"/api/v1/investigations/{inv_id}/ai-context")
    assert ai_res.status_code == 200
    ai_data = ai_res.json()
    assert ai_data["investigation_id"] == inv_id
    assert "grounded_evidence" in ai_data


def test_api_investigation_not_found_returns_404(client: TestClient):
    response = client.get("/api/v1/investigations/INV-NONEXISTENT-999")
    assert response.status_code == 404
    err = response.json()
    assert "not found" in err.get("error", {}).get("message", "").lower()


def test_api_message_scan(client: TestClient):
    payload = {
        "text": "URGENT: Your bank account will be suspended within 24 hours. Click here to confirm credentials.",
        "subject": "Security Warning",
        "sender": "Security Alert <alert@gmail.com>",
    }
    response = client.post("/api/v1/scans/messages", json=payload)
    assert response.status_code == 200
    data = response.json()
    assert data["urgencyDetected"] is True
    assert data["credentialHarvestingLure"] is True
    assert data["riskScore"] >= 50
    assert len(data["findings"]) > 0


def test_api_auth_anomalies(client: TestClient):
    import datetime
    base_ts = datetime.datetime.now(datetime.timezone.utc)
    events = [
        {
            "eventId": f"e-{i}",
            "timestamp": (base_ts - datetime.timedelta(minutes=10 - i)).isoformat(),
            "username": "victim_user",
            "ipAddress": "192.0.2.1",
            "success": False,
        }
        for i in range(6)
    ]
    payload = {
        "events": events,
        "timeWindowMinutes": 15,
        "failedLoginThreshold": 5,
    }
    response = client.post("/api/v1/detections/auth-anomalies", json=payload)
    assert response.status_code == 200
    data = response.json()
    assert data["anomaliesDetected"] >= 1
    assert data["simulated"] is True
    assert len(data["alerts"]) >= 1


def test_api_validation_error_on_empty_target(client: TestClient):
    payload = {
        "target": "",  # Min length is 1
        "targetType": "url",
    }
    response = client.post("/api/v1/investigations/analyze", json=payload)
    assert response.status_code == 422
