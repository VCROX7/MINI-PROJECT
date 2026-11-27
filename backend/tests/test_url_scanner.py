def test_scan_legitimate_url(client):
    response = client.post("/api/v1/scans/urls", json={"url": "https://github.com/security"})
    assert response.status_code == 200
    data = response.json()
    assert data["verdict"] == "SAFE"
    assert data["riskScore"] < 30
    assert len(data["breakdown"]) == 5
    assert "github.com" in data["telemetry"]["domain"]


def test_scan_phishing_url(client):
    response = client.post("/api/v1/scans/urls", json={"url": "https://login-verification.xyz/auth"})
    assert response.status_code == 200
    data = response.json()
    assert data["verdict"] in ["CRITICAL", "HIGH"]
    assert data["riskScore"] >= 80
    assert len(data["indicators"]) > 0
    assert "login-verification.xyz" in data["telemetry"]["domain"]


def test_scan_brand_impersonation(client):
    response = client.post("/api/v1/scans/urls", json={"url": "https://secure-paypal-login.com/webscr"})
    assert response.status_code == 200
    data = response.json()
    assert data["riskScore"] >= 65
    assert any("PayPal" in ind or "Brand impersonation" in ind for ind in data["indicators"])


def test_ssrf_protection_loopback(client):
    # Loopback IP
    response = client.post("/api/v1/scans/urls", json={"url": "http://127.0.0.1:8000/admin"})
    assert response.status_code == 400
    assert "SSRF" in response.json()["error"]["message"]


def test_ssrf_protection_localhost_alias(client):
    # Localhost alias
    response = client.post("/api/v1/scans/urls", json={"url": "http://localhost/secret"})
    assert response.status_code == 400
    assert "SSRF" in response.json()["error"]["message"]


def test_ssrf_protection_private_network(client):
    # Private 10.x.x.x
    response = client.post("/api/v1/scans/urls", json={"url": "http://10.0.0.1/console"})
    assert response.status_code == 400
    assert "SSRF" in response.json()["error"]["message"]

    # Private 192.168.x.x
    response2 = client.post("/api/v1/scans/urls", json={"url": "http://192.168.1.254/router"})
    assert response2.status_code == 400
    assert "SSRF" in response2.json()["error"]["message"]


def test_ssrf_protection_aws_metadata(client):
    # AWS Link-Local metadata endpoint 169.254.169.254
    response = client.post("/api/v1/scans/urls", json={"url": "http://169.254.169.254/latest/meta-data"})
    assert response.status_code == 400
    assert "SSRF" in response.json()["error"]["message"]


def test_disallowed_schemes(client):
    # File scheme
    res1 = client.post("/api/v1/scans/urls", json={"url": "file:///etc/passwd"})
    assert res1.status_code == 400

    # Gopher scheme
    res2 = client.post("/api/v1/scans/urls", json={"url": "gopher://evil.com/1"})
    assert res2.status_code == 400
