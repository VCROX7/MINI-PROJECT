from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from app.db.session import get_db
from app.schemas.url_scan import UrlScanRequest, UrlAnalysisResult
from app.schemas.scan import ScanRecord
from app.services.url_scanner import url_scanner_service
from app.repositories.scan_repository import scan_repository
from app.core.exceptions import ResourceNotFoundError

router = APIRouter()


@router.post("/scans/urls", response_model=UrlAnalysisResult, tags=["URL Scanner"])
def scan_target_url(
    payload: UrlScanRequest,
    db: Session = Depends(get_db),
):
    """
    Analyze a submitted URL or domain for phishing, brand impersonation, and structural hazards.
    Applies strict SSRF controls, rejects loopback/private/internal addresses, and uses explainable heuristics.
    """
    return url_scanner_service.scan_url(payload.url, db)


@router.get("/scans/urls/{scan_id}", response_model=ScanRecord, tags=["URL Scanner"])
def get_url_scan_result(scan_id: str, db: Session = Depends(get_db)):
    """Retrieve URL scan status and stored metadata."""
    scan = scan_repository.get_by_id(db, scan_id)
    if not scan or scan.type != "url":
        raise ResourceNotFoundError(resource_type="UrlScan", resource_id=scan_id)
    return scan_repository.to_schema(scan)
