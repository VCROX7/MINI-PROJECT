import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session
from sqlalchemy import text
from app.models.scan import Scan, Finding, ThreatReportModel


def test_password_never_persisted_in_database(client: TestClient, db_session: Session):
    """CRITICAL SECURITY TEST: Ensure raw plaintext passwords are never stored in the database."""
    secret_test_password = "SuperSecretP@ssw0rd!2026#Unbreakable"

    response = client.post(
        "/api/v1/scans/passwords",
        json={"password": secret_test_password},
    )
    assert response.status_code == 200
    data = response.json()
    assert "score" in data
    assert "checks" in data
    assert "aiRecommendation" in data

    # 1. Check scans table
    scans = db_session.query(Scan).all()
    for s in scans:
        assert secret_test_password not in s.target
        assert secret_test_password not in (s.summary or "")
        if s.details:
            assert secret_test_password not in str(s.details)

    # 2. Check findings table
    findings = db_session.query(Finding).all()
    for f in findings:
        assert secret_test_password not in f.label
        assert secret_test_password not in (f.description or "")
        assert secret_test_password not in (f.evidence or "")
        assert secret_test_password not in (f.remediation or "")

    # 3. Check threat reports table
    reports = db_session.query(ThreatReportModel).all()
    for r in reports:
        assert secret_test_password not in r.executive_summary
        assert secret_test_password not in str(r.evidence)
        assert secret_test_password not in str(r.ai_explanation)


def test_sql_injection_resistance_on_scans_filter(client: TestClient, db_session: Session):
    """Verify that malicious SQL payloads in query parameters do not cause SQL injection."""
    malicious_inputs = [
        "' OR '1'='1",
        "'; DROP TABLE scans; --",
        "1 UNION SELECT 1, 'hacked', 'hacked', 0, 'safe', 'Safe', NULL, NULL, CURRENT_TIMESTAMP, NULL --",
    ]

    for payload in malicious_inputs:
        response = client.get(f"/api/v1/scans?type={payload}&status={payload}")
        # The API should either return 200 with an empty list or validation error, never 500 or execute injection
        assert response.status_code in [200, 422]
        if response.status_code == 200:
            data = response.json()
            assert isinstance(data.get("items"), list)

    # Verify scans table still exists and is not dropped
    count = db_session.query(Scan).count()
    assert count > 0


def test_missing_record_returns_404(client: TestClient):
    """Verify that requesting nonexistent scan IDs or reports returns standard 404."""
    resp1 = client.get("/api/v1/scans/nonexistent-uuid-99999")
    assert resp1.status_code == 404
    body1 = resp1.json()
    err_msg1 = body1.get("error", {}).get("message", "") or body1.get("detail", "")
    assert "not found" in err_msg1.lower()

    resp2 = client.get("/api/v1/reports/nonexistent-report-uuid-99999")
    assert resp2.status_code == 404
    body2 = resp2.json()
    err_msg2 = body2.get("error", {}).get("message", "") or body2.get("detail", "")
    assert "not found" in err_msg2.lower()
