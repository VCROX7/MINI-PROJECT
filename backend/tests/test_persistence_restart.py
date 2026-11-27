import os
import tempfile
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from app.db.base import Base
from app.models.scan import Scan, Finding
from app.repositories.scan_repository import ScanRepository


def test_persistence_across_restarts():
    """Verify that records persist to disk and can be retrieved after reopening the database engine."""
    temp_dir = tempfile.mkdtemp()
    db_file = os.path.join(temp_dir, "restart_test.db").replace("\\", "/")
    db_url = f"sqlite:///{db_file}"

    # First session: create schema and insert a scan with findings
    engine1 = create_engine(db_url)
    Base.metadata.create_all(bind=engine1)
    Session1 = sessionmaker(bind=engine1)
    sess1 = Session1()

    repo1 = ScanRepository(sess1)
    scan_data = {
        "id": "persist-scan-01",
        "target": "persistent-target.org",
        "type": "url",
        "risk_score": 75,
        "severity": "high",
        "status": "Investigating",
        "summary": "Suspicious URL with invalid certificate",
        "findings": [
            {
                "id": "f-persist-1",
                "label": "Invalid SSL",
                "description": "Self-signed certificate detected",
                "severity": "high",
                "passed": False,
                "is_warning": False,
                "category": "SSL",
            }
        ],
    }
    repo1.create_scan(scan_data)
    sess1.close()
    engine1.dispose()

    # Simulate application restart: create a completely new engine and session to the same file
    engine2 = create_engine(db_url)
    Session2 = sessionmaker(bind=engine2)
    sess2 = Session2()
    repo2 = ScanRepository(sess2)

    retrieved = repo2.get_scan_by_id("persist-scan-01")
    assert retrieved is not None
    assert retrieved.target == "persistent-target.org"
    assert retrieved.risk_score == 75
    assert len(retrieved.findings) == 1
    assert retrieved.findings[0].label == "Invalid SSL"
    assert retrieved.findings[0].severity == "high"

    # Verify repository stats calculation
    stats = repo2.get_dashboard_stats()
    assert stats["totalScans"] == 1
    assert stats["activeThreats"] == 1
    assert stats["severity_counts"]["high"] == 1

    sess2.close()
    engine2.dispose()


def test_pagination_and_filtering(db_session):
    """Verify that pagination limit and offset work properly without loading all rows into memory."""
    repo = ScanRepository(db_session)

    # Insert 15 items
    for i in range(15):
        repo.create_scan(
            {
                "id": f"page-scan-{i:02d}",
                "target": f"target-{i}.com",
                "type": "url" if i % 2 == 0 else "file",
                "risk_score": i * 5,
                "severity": "safe" if i < 5 else "high",
                "status": "Safe" if i < 5 else "Critical",
            }
        )

    # Test limit = 5, offset = 0
    page1 = repo.get_all_scans(limit=5, skip=0)
    assert len(page1) == 5

    # Test limit = 5, offset = 5
    page2 = repo.get_all_scans(limit=5, skip=5)
    assert len(page2) == 5
    assert page1[0].id != page2[0].id

    # Test filter by scan type
    url_scans = repo.get_all_scans(scan_type="url")
    assert all(s.type == "url" for s in url_scans)

    # Test filter by status
    critical_scans = repo.get_all_scans(status="Critical")
    assert all(s.status == "Critical" for s in critical_scans)
