import pytest
from sqlalchemy.orm import Session
from app.models.scan import Scan, Finding, ThreatReportModel


def test_cascade_delete_findings_when_scan_deleted(db_session: Session):
    """Verify that deleting a Scan cascades and deletes all associated Finding records."""
    scan_id = "cascade-test-scan-01"
    scan = Scan(
        id=scan_id,
        target="malicious-download.iso",
        type="file",
        risk_score=95,
        severity="critical",
        status="Critical",
    )
    f1 = Finding(id="casc-f1", scan_id=scan_id, label="Trojan Signature", severity="critical")
    f2 = Finding(id="casc-f2", scan_id=scan_id, label="Obfuscated Payload", severity="high")

    db_session.add(scan)
    db_session.add(f1)
    db_session.add(f2)
    db_session.commit()

    # Verify both findings exist
    findings_before = db_session.query(Finding).filter(Finding.scan_id == scan_id).all()
    assert len(findings_before) == 2

    # Delete the scan
    db_session.delete(scan)
    db_session.commit()

    # Verify findings were deleted via cascade
    findings_after = db_session.query(Finding).filter(Finding.scan_id == scan_id).all()
    assert len(findings_after) == 0


def test_threat_report_persists_when_scan_deleted(db_session: Session):
    """Verify that deleting a Scan disassociates (SET NULL) but does not delete the ThreatReport."""
    scan_id = "report-link-scan-01"
    report_id = "rep-cascade-test-01"

    scan = Scan(
        id=scan_id,
        target="phish-bank.com",
        type="url",
        risk_score=88,
        severity="high",
        status="Investigating",
    )
    report = ThreatReportModel(
        id=report_id,
        scan_id=scan_id,
        title="Phishing Investigation Report",
        risk_level="HIGH",
        risk_score=88,
        threat_type="Phishing",
        target="phish-bank.com",
        detected_at="2026-10-15T12:00:00Z",
        status="Investigating",
        executive_summary="Target host identified as impersonating banking portal.",
    )

    db_session.add(scan)
    db_session.add(report)
    db_session.commit()

    # Delete the scan
    db_session.delete(scan)
    db_session.commit()

    # Report must still exist, with scan_id set to None
    persisted_report = db_session.query(ThreatReportModel).filter(ThreatReportModel.id == report_id).first()
    assert persisted_report is not None
    assert persisted_report.scan_id is None
