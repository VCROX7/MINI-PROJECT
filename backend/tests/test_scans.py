def test_list_scans_default(client):
    response = client.get("/api/v1/scans")
    assert response.status_code == 200
    data = response.json()
    assert "items" in data
    assert data["total"] >= 8
    assert len(data["items"]) <= 20


def test_list_scans_pagination(client):
    res1 = client.get("/api/v1/scans?skip=0&limit=3")
    assert res1.status_code == 200
    data1 = res1.json()
    assert len(data1["items"]) == 3

    res2 = client.get("/api/v1/scans?skip=3&limit=3")
    assert res2.status_code == 200
    data2 = res2.json()
    assert len(data2["items"]) == 3

    # Items between page 1 and page 2 must be different
    ids1 = [item["id"] for item in data1["items"]]
    ids2 = [item["id"] for item in data2["items"]]
    assert set(ids1).isdisjoint(set(ids2))


def test_list_scans_filtering(client):
    # Filter by type: file
    res_file = client.get("/api/v1/scans?type=file")
    assert res_file.status_code == 200
    for item in res_file.json()["items"]:
        assert item["type"] == "file"

    # Filter by type: url
    res_url = client.get("/api/v1/scans?type=url")
    assert res_url.status_code == 200
    for item in res_url.json()["items"]:
        assert item["type"] == "url"

    # Filter by status: Critical
    res_crit = client.get("/api/v1/scans?status=Critical")
    assert res_crit.status_code == 200
    for item in res_crit.json()["items"]:
        assert item["status"] == "Critical"


def test_get_scan_by_id(client):
    response = client.get("/api/v1/scans/SCN-2026-0891")
    assert response.status_code == 200
    data = response.json()
    assert data["id"] == "SCN-2026-0891"
    assert data["target"] == "login-verification.xyz"
    assert data["riskScore"] == 94
    assert data["severity"] == "critical"


def test_update_scan_status(client):
    response = client.patch(
        "/api/v1/scans/SCN-2026-0891/status",
        json={"status": "Resolved"},
    )
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "Resolved"

    # Verify updated via get
    res_check = client.get("/api/v1/scans/SCN-2026-0891")
    assert res_check.json()["status"] == "Resolved"


def test_get_scan_report(client):
    response = client.get("/api/v1/scans/SCN-2026-0891/report")
    assert response.status_code == 200
    data = response.json()
    assert data["id"] == "THR-2026-0148"
    assert "login-verification.xyz" in data["target"]
