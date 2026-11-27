import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session
from app.main import app
from app.models.scan import Scan


def test_copilot_api_endpoint_investigations_path(client: TestClient, db_session: Session):
    """Test POST /api/v1/investigations/{id}/copilot endpoint."""
    scan = Scan(
        id="INV-API-001",
        target="https://suspicious-login-test.xyz",
        type="url",
        risk_score=80,
        severity="critical",
        status="Critical",
        details={
            "evidence": [
                {
                    "id": "EVD-API-01",
                    "ruleId": "R-URL-BRAND-IMPERSONATION",
                    "category": "heuristic",
                    "severity": "critical",
                    "observation": "Target impersonates enterprise portal",
                }
            ],
            "recommendedActions": ["Block host at network border"],
        },
    )
    db_session.add(scan)
    db_session.commit()

    response = client.post(
        f"/api/v1/investigations/{scan.id}/copilot",
        json={"question": "Why is this URL flagged and what should I do?", "mode": "analyst"},
    )
    assert response.status_code == 200
    data = response.json()
    assert data["investigationId"] == "INV-API-001"
    assert data["riskScore"] == 80
    assert data["severity"] == "critical"
    assert data["mode"] == "analyst"
    assert len(data["answer"]) > 20
    assert "EVD-API-01" in data["referencedEvidenceIds"]
    assert len(data["recommendedActions"]) > 0


def test_copilot_api_endpoint_copilot_path(client: TestClient, db_session: Session):
    """Test POST /api/v1/copilot/{id} endpoint with user mode."""
    scan = Scan(
        id="INV-API-002",
        target="invoice.pdf.exe",
        type="file",
        risk_score=88,
        severity="critical",
        status="Critical",
        details={
            "evidence": [
                {
                    "id": "EVD-API-02",
                    "ruleId": "R-FILE-DOUBLE-EXT",
                    "category": "heuristic",
                    "severity": "high",
                    "observation": "Double file extension deception detected",
                }
            ],
            "recommendedActions": ["Do not open or execute this file"],
        },
    )
    db_session.add(scan)
    db_session.commit()

    response = client.post(
        f"/api/v1/copilot/{scan.id}",
        json={"question": "Is this file safe?", "mode": "user"},
    )
    assert response.status_code == 200
    data = response.json()
    assert data["investigationId"] == "INV-API-002"
    assert data["mode"] == "user"
    assert "risky" in data["answer"].lower() or "not safe" in data["answer"].lower() or "flagged" in data["answer"].lower()
    assert "EVD-API-02" in data["referencedEvidenceIds"]


def test_copilot_api_404_not_found(client: TestClient):
    """Test 404 behavior when an unrecorded investigation ID is queried."""
    response = client.post(
        "/api/v1/copilot/INV-NONEXISTENT-999",
        json={"question": "Explain this investigation"},
    )
    assert response.status_code == 404
    data = response.json()
    assert "error" in data
    assert "not found" in data["error"]["message"].lower()


def test_copilot_api_validation_error_empty_question(client: TestClient):
    """Test 422 error on invalid empty question string."""
    response = client.post(
        "/api/v1/copilot/INV-ANY",
        json={"question": ""},
    )
    assert response.status_code == 422


def test_copilot_api_threat_report_resolution(client: TestClient):
    """Test resolving seeded threat reports via copilot (e.g. THR-2026-0148)."""
    response = client.post(
        "/api/v1/copilot/THR-2026-0148",
        json={"question": "Explain the attack vector and IoCs", "mode": "analyst"},
    )
    assert response.status_code == 200
    data = response.json()
    assert data["investigationId"] == "THR-2026-0148"
    assert data["riskScore"] > 0
    assert len(data["referencedEvidenceIds"]) > 0
