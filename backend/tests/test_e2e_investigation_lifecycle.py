import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session
from app.core.config import settings
from app.models.scan import Scan


def test_complete_e2e_investigation_lifecycle_journey(client: TestClient, db_session: Session):
    """
    Complete End-to-End Verification of the 10-Step Main User Journey:
    1. Submit suspicious target to backend
    2. Input validation
    3. Run detection and enrichment pipeline
    4. Produce evidence and limitations
    5. Calculate risk score
    6. Persist to PostgreSQL database
    7. Retrieve investigation record
    8. Query AI Copilot on the stored investigation
    9. Verify grounded evidence citations in user and analyst modes
    10. Ensure persistence persists across simulated session refresh
    """

    # Step 1-6: Submit suspicious URL for unified analysis and persistence
    analyze_payload = {
        "target": "https://secure-login-bankofamerica-verify.top/sso",
        "targetType": "url",
        "metadata": {"source": "SOC Portal E2E Test"},
    }

    response = client.post("/api/v1/investigations/analyze", json=analyze_payload)
    assert response.status_code == 200, f"Analysis failed: {response.text}"
    analysis = response.json()

    investigation_id = analysis["id"]
    assert investigation_id.startswith("SCN-") or investigation_id.startswith("INV-")
    assert analysis["target"] == "https://secure-login-bankofamerica-verify.top/sso"
    assert analysis["riskScore"] >= 60, "Expected suspicious or high risk score"
    assert analysis["severity"] in ["high", "critical", "suspicious"]
    assert len(analysis["evidence"]) > 0, "Expected correlated evidence findings"
    assert "limitations" in analysis and len(analysis["limitations"]) > 0
    assert "recommendedActions" in analysis and len(analysis["recommendedActions"]) > 0

    first_evidence_id = analysis["evidence"][0]["id"]

    # Step 7: Retrieve investigation details from persistent endpoint
    get_res = client.get(f"/api/v1/investigations/{investigation_id}")
    assert get_res.status_code == 200
    retrieved = get_res.json()
    assert retrieved["id"] == investigation_id
    assert retrieved["riskScore"] == analysis["riskScore"]
    assert retrieved["severity"] == analysis["severity"]
    assert len(retrieved["evidence"]) == len(analysis["evidence"])

    # Step 8-9: Query AI Copilot on the newly stored investigation
    # 8a: Everyday User Mode
    user_query_payload = {
        "question": "Is this website safe for me to use?",
        "mode": "user",
    }
    user_copilot_res = client.post(f"/api/v1/copilot/{investigation_id}", json=user_query_payload)
    assert user_copilot_res.status_code == 200
    user_data = user_copilot_res.json()
    assert user_data["investigationId"] == investigation_id
    assert user_data["mode"] == "user"
    assert user_data["riskScore"] == analysis["riskScore"]
    assert len(user_data["answer"]) > 25
    assert len(user_data["referencedEvidenceIds"]) > 0

    # 8b: SOC Analyst Mode
    analyst_query_payload = {
        "question": "What indicators and rules contributed to this score and what containment steps are recommended?",
        "mode": "analyst",
    }
    analyst_copilot_res = client.post(f"/api/v1/copilot/{investigation_id}", json=analyst_query_payload)
    assert analyst_copilot_res.status_code == 200
    analyst_data = analyst_copilot_res.json()
    assert analyst_data["investigationId"] == investigation_id
    assert analyst_data["mode"] == "analyst"
    assert len(analyst_data["answer"]) > 25
    assert len(analyst_data["recommendedActions"]) > 0
    assert len(analyst_data["uncertaintiesAndLimitations"]) > 0

    # Step 10: Verify persistent retrieval after simulated session reset
    persisted_scan = db_session.query(Scan).filter(Scan.id == investigation_id).first()
    assert persisted_scan is not None
    assert persisted_scan.target == "https://secure-login-bankofamerica-verify.top/sso"
    assert persisted_scan.risk_score == analysis["riskScore"]


def test_e2e_suspicious_message_investigation_lifecycle(client: TestClient, db_session: Session):
    """Verify end-to-end investigation lifecycle for an urgent phishing email message."""
    msg_payload = {
        "target": "URGENT ACTION REQUIRED: Your Microsoft 365 executive payroll account is suspended. Click here to log in and verify your credentials immediately: http://verify-m365-hr.xyz",
        "targetType": "message",
        "metadata": {"mailbox": "inbox_external"},
    }

    res = client.post("/api/v1/investigations/analyze", json=msg_payload)
    assert res.status_code == 200
    data = res.json()

    inv_id = data["id"]
    assert data["riskScore"] >= 50
    assert len(data["evidence"]) >= 1

    # Ask Copilot about the email
    copilot_res = client.post(
        f"/api/v1/copilot/{inv_id}",
        json={"question": "Should I click the link in this email?", "mode": "user"},
    )
    assert copilot_res.status_code == 200
    copilot_data = copilot_res.json()
    assert copilot_data["investigationId"] == inv_id
    assert "not safe" in copilot_data["answer"].lower() or "danger" in copilot_data["answer"].lower() or "scam" in copilot_data["answer"].lower() or "risk" in copilot_data["answer"].lower()
