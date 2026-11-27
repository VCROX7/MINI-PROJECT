def test_weak_password_evaluation(client):
    secret = "password123"
    response = client.post(
        "/api/v1/scans/passwords",
        json={"password": secret, "record_audit": False},
    )
    assert response.status_code == 200
    data = response.json()
    assert data["label"] == "WEAK" or data["label"] == "MODERATE"
    assert data["score"] <= 50
    assert data["severity"] in ["suspicious", "critical"]
    assert len(data["checks"]) == 6

    # Privacy guarantee: Raw password must NEVER appear in response body!
    assert secret not in str(data)


def test_strong_password_evaluation(client):
    secret = "Sentinel-Shield-2026#Secure"
    response = client.post(
        "/api/v1/scans/passwords",
        json={"password": secret, "record_audit": False},
    )
    assert response.status_code == 200
    data = response.json()
    assert data["label"] in ["STRONG", "VERY STRONG"]
    assert data["score"] >= 70
    assert data["entropyBits"] >= 60
    assert "Years" in data["crackTime"] or "Million" in data["crackTime"]

    # Privacy guarantee
    assert secret not in str(data)


def test_anonymized_audit_record(client):
    secret = "SuperSecretPassphrase#2026!"
    response = client.post(
        "/api/v1/scans/passwords",
        json={"password": secret, "record_audit": True},
    )
    assert response.status_code == 200
    data = response.json()
    assert data["auditRecorded"] is True
    assert data["scanId"] is not None

    # Verify masked target (e.g. MaskedCredential***6!)
    assert "MaskedCredential***" in data["maskedTarget"]
    assert secret not in data["maskedTarget"]

    # Verify history persistence does not contain raw password
    scan_id = data["scanId"]
    history_res = client.get(f"/api/v1/scans/{scan_id}")
    assert history_res.status_code == 200
    history_data = history_res.json()
    assert secret not in str(history_data)
    assert "MaskedCredential" in history_data["target"]
