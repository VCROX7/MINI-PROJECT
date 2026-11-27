def test_get_dashboard_stats(client):
    response = client.get("/api/v1/dashboard/stats")
    assert response.status_code == 200
    data = response.json()

    # Validate structure
    assert "kpis" in data
    assert "threatActivity" in data
    assert "recentThreats" in data
    assert "totalPersistedScans" in data

    kpis = data["kpis"]
    assert kpis["totalScans"]["value"] >= 8
    assert kpis["threatsDetected"]["value"] >= 1
    assert kpis["criticalThreats"]["value"] >= 1
    assert 0 <= kpis["securityScore"]["value"] <= 100

    # Threat activity contains 7 days
    assert len(data["threatActivity"]) == 7

    # Recent threats contain records from database
    assert len(data["recentThreats"]) > 0
    first_threat = data["recentThreats"][0]
    assert "target" in first_threat
    assert "riskScore" in first_threat
    assert first_threat["riskScore"] >= 50
