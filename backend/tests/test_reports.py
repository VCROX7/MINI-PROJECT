def test_list_threat_reports(client):
    response = client.get("/api/v1/reports")
    assert response.status_code == 200
    data = response.json()
    assert "reports" in data
    assert data["total"] >= 2
    first = data["reports"][0]
    assert "id" in first
    assert "title" in first
    assert "riskLevel" in first


def test_get_threat_report_details(client):
    response = client.get("/api/v1/reports/THR-2026-0148")
    assert response.status_code == 200
    data = response.json()
    assert data["id"] == "THR-2026-0148"
    assert data["riskLevel"] == "CRITICAL"
    assert data["riskScore"] == 94
    assert len(data["iocs"]) > 0
    assert len(data["evidence"]) > 0
    assert len(data["detectionAnalysis"]) > 0
    assert "what" in data["aiExplanation"]
    assert "why" in data["aiExplanation"]
    assert len(data["recommendedActions"]) > 0
    assert len(data["timeline"]) > 0


def test_resolve_threat_report(client):
    response = client.patch("/api/v1/reports/THR-2026-0148/resolve")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "Resolved"

    # Verify report is marked resolved in subsequent queries
    res_check = client.get("/api/v1/reports/THR-2026-0148")
    assert res_check.json()["status"] == "Resolved"
