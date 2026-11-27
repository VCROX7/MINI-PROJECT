from typing import Optional
from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session
from app.db.session import get_db
from app.schemas.scan import ScanRecord, ScanListResponse, ScanCreateRequest, ScanStatusUpdate
from app.schemas.report import ThreatReportSchema
from app.repositories.scan_repository import scan_repository
from app.repositories.report_repository import report_repository
from app.core.exceptions import ResourceNotFoundError

router = APIRouter()


@router.get("/scans", response_model=ScanListResponse, tags=["Scans"])
def list_scans(
    skip: int = Query(0, ge=0, description="Offset for pagination"),
    limit: int = Query(20, ge=1, le=100, description="Number of items to retrieve"),
    type: Optional[str] = Query(None, description="Filter by scan type: file, url, password"),
    status: Optional[str] = Query(None, description="Filter by status: Investigating, Critical, Resolved, Safe"),
    severity: Optional[str] = Query(None, description="Filter by severity: safe, suspicious, high, critical"),
    search: Optional[str] = Query(None, description="Text search by target, ID, or status"),
    db: Session = Depends(get_db),
):
    """List historical security scans with pagination and multi-attribute filters."""
    items, total = scan_repository.get_multi(
        db=db,
        skip=skip,
        limit=limit,
        scan_type=type,
        status=status,
        severity=severity,
        search=search,
    )
    records = [scan_repository.to_schema(m) for m in items]
    return ScanListResponse(items=records, total=total, skip=skip, limit=limit)


@router.post("/scans", response_model=ScanRecord, tags=["Scans"])
def create_scan_record(
    payload: ScanCreateRequest,
    db: Session = Depends(get_db),
):
    """Record an audit scan directly into the database."""
    import datetime
    scan_id = f"SCN-2026-0{int(datetime.datetime.utcnow().timestamp()) % 1000:03d}"
    status = payload.status or ("Critical" if payload.riskScore >= 80 else "Investigating" if payload.riskScore >= 60 else "Safe")

    details_dict = payload.details.model_dump() if payload.details else None
    findings = []
    if payload.details and payload.details.indicators:
        findings = [{"label": ind, "passed": payload.riskScore < 50, "is_warning": payload.riskScore >= 50} for ind in payload.details.indicators]

    scan = scan_repository.create(
        db=db,
        id=scan_id,
        target=payload.target,
        scan_type=payload.type,
        risk_score=payload.riskScore,
        severity=payload.severity,
        status=status,
        details=details_dict,
        findings=findings,
    )
    return scan_repository.to_schema(scan)


@router.get("/scans/{scan_id}", response_model=ScanRecord, tags=["Scans"])
def get_scan(scan_id: str, db: Session = Depends(get_db)):
    """Retrieve details and findings of a specific scan record."""
    scan = scan_repository.get_by_id(db, scan_id)
    if not scan:
        raise ResourceNotFoundError(resource_type="Scan", resource_id=scan_id)
    return scan_repository.to_schema(scan)


@router.patch("/scans/{scan_id}/status", response_model=ScanRecord, tags=["Scans"])
def update_scan_status(
    scan_id: str,
    payload: ScanStatusUpdate,
    db: Session = Depends(get_db),
):
    """Update SOC status of a scan record (e.g. mark as Resolved)."""
    scan = scan_repository.update_status(db, scan_id, payload.status)
    if not scan:
        raise ResourceNotFoundError(resource_type="Scan", resource_id=scan_id)
    return scan_repository.to_schema(scan)


@router.get("/scans/{scan_id}/report", response_model=ThreatReportSchema, tags=["Scans"])
def get_report_for_scan(scan_id: str, db: Session = Depends(get_db)):
    """Retrieve forensic threat dossier associated with a scan ID or target."""
    scan = scan_repository.get_by_id(db, scan_id)
    if not scan:
        raise ResourceNotFoundError(resource_type="Scan", resource_id=scan_id)

    report = report_repository.get_by_target_or_scan(db, scan.id)
    if not report and scan.target:
        report = report_repository.get_by_target_or_scan(db, scan.target)

    if not report:
        raise ResourceNotFoundError(resource_type="ThreatReportForScan", resource_id=scan_id)

    return report_repository.to_schema(report)
