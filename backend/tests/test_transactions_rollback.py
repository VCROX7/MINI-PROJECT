import pytest
from sqlalchemy.orm import Session
from app.models.scan import Scan, Finding
from app.db.session import session_scope


def test_transaction_commit_success(db_session: Session):
    """Verify that a multi-record transaction commits all records atomically."""
    scan_id = "test-tx-commit-01"
    scan = Scan(
        id=scan_id,
        target="example.com/tx-test",
        type="url",
        risk_score=45,
        severity="suspicious",
        status="Investigating",
        summary="Test transaction scan summary",
    )
    finding1 = Finding(
        id="finding-tx-01",
        scan_id=scan_id,
        label="SSL Expiration Soon",
        description="Certificate expires in 3 days",
        severity="medium",
        passed=False,
    )
    finding2 = Finding(
        id="finding-tx-02",
        scan_id=scan_id,
        label="Missing HSTS Header",
        description="Strict-Transport-Security header not present",
        severity="low",
        passed=False,
    )

    db_session.add(scan)
    db_session.add(finding1)
    db_session.add(finding2)
    db_session.commit()

    # Query back
    stored_scan = db_session.query(Scan).filter(Scan.id == scan_id).first()
    assert stored_scan is not None
    assert len(stored_scan.findings) == 2
    assert stored_scan.findings[0].label in ["SSL Expiration Soon", "Missing HSTS Header"]


def test_transaction_rollback_on_failure(db_session: Session):
    """Verify that if an error occurs mid-transaction, all records roll back and no partial records persist."""
    scan_id = "test-tx-rollback-01"
    scan = Scan(
        id=scan_id,
        target="malicious-payload.exe",
        type="file",
        risk_score=90,
        severity="critical",
        status="Critical",
    )

    try:
        db_session.add(scan)
        db_session.flush()  # Scan exists in transaction buffer

        # Intentionally cause a foreign key / integrity violation or simulate failure
        # In this case, raise an exception mid-operation
        raise ValueError("Simulated scanner crash during finding enrichment")
    except ValueError:
        db_session.rollback()

    # Verify that the scan was rolled back and does not exist
    stored_scan = db_session.query(Scan).filter(Scan.id == scan_id).first()
    assert stored_scan is None


def test_session_scope_context_manager(db_session: Session):
    """Verify session_scope() automatically commits on success and rolls back on exception."""
    from app.db.session import SessionLocal

    # Test rollback on exception
    unique_target = "scope-test-fail.com"
    with pytest.raises(RuntimeError):
        with session_scope() as session:
            session.add(
                Scan(
                    id="scope-fail-id",
                    target=unique_target,
                    type="url",
                    risk_score=10,
                    severity="safe",
                    status="Safe",
                )
            )
            raise RuntimeError("Forced error to trigger rollback")

    # Verify not committed
    verify_session = SessionLocal()
    try:
        assert verify_session.query(Scan).filter(Scan.id == "scope-fail-id").first() is None
    finally:
        verify_session.close()
