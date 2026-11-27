import io


def test_scan_clean_text_file(client):
    file_bytes = b"Hello, this is a clean research document with zero active macro content."
    response = client.post(
        "/api/v1/scans/files",
        files={"file": ("clean_doc.txt", io.BytesIO(file_bytes), "text/plain")},
    )
    assert response.status_code == 200
    data = response.json()
    assert data["name"] == "clean_doc.txt"
    assert data["threatDetected"] is False
    assert data["riskScore"] < 50
    assert data["severity"] in ["safe", "suspicious"]
    assert len(data["sha256"]) == 64
    assert len(data["indicators"]) > 0
    assert len(data["actions"]) > 0


def test_scan_suspicious_pe_executable(client):
    # Simulated PE header with VirtualAlloc and WriteProcessMemory imports
    pe_bytes = (
        b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff\x00\x00"
        b"VirtualAlloc\x00WriteProcessMemory\x00CreateRemoteThread\x00cmd.exe\x00"
        + (b"\x90\xcc\xaa\xbb\x01\xef" * 100)
    )
    response = client.post(
        "/api/v1/scans/files",
        files={"file": ("invoice_payload.exe", io.BytesIO(pe_bytes), "application/x-dosexec")},
    )
    assert response.status_code == 200
    data = response.json()
    assert data["threatDetected"] is True
    assert data["riskScore"] >= 65
    assert data["type"] == "Windows Executable (PE32+)"
    assert data["threatName"] is not None
    assert any(not ind["passed"] for ind in data["indicators"])


def test_scan_suspicious_pdf(client):
    pdf_bytes = (
        b"%PDF-1.7\n"
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R /OpenAction 3 0 R >>\nendobj\n"
        b"3 0 obj\n<< /Type /Action /S /JavaScript /JS (app.alert('PWNED');) >>\nendobj\n"
        b"%%EOF"
    )
    response = client.post(
        "/api/v1/scans/files",
        files={"file": ("quarterly_update.pdf", io.BytesIO(pdf_bytes), "application/pdf")},
    )
    assert response.status_code == 200
    data = response.json()
    assert data["threatDetected"] is True
    assert data["type"] == "Adobe Acrobat PDF Document"
    assert "JavaScript" in str(data["indicators"]) or "OpenAction" in str(data["indicators"]) or "Exploit" in str(data["threatName"])


def test_retrieve_file_scan_by_id(client):
    # First upload a file
    file_bytes = b"Benign sample verification"
    res1 = client.post(
        "/api/v1/scans/files",
        files={"file": ("sample.txt", io.BytesIO(file_bytes), "text/plain")},
    )
    assert res1.status_code == 200
    scan_id = res1.json()["scanId"]

    # Now retrieve via GET /api/v1/scans/files/{scan_id}
    res2 = client.get(f"/api/v1/scans/files/{scan_id}")
    assert res2.status_code == 200
    data = res2.json()
    assert data["id"] == scan_id
    assert data["target"] == "sample.txt"
    assert data["type"] == "file"
