from fastapi import APIRouter, Depends, UploadFile, File
from sqlalchemy.orm import Session
from app.db.session import get_db
from app.schemas.file_scan import FileScanResponse
from app.schemas.scan import ScanRecord
from app.services.file_scanner import file_scanner_service
from app.repositories.scan_repository import scan_repository
from app.core.exceptions import ResourceNotFoundError

router = APIRouter()


@router.post("/scans/files", response_model=FileScanResponse, tags=["File Scanner"])
async def scan_file_upload(
    file: UploadFile = File(..., description="Artifact binary, executable, or document to inspect"),
    db: Session = Depends(get_db),
):
    """
    Submit a file for static security analysis.
    Performs SHA-256 fingerprinting, Shannon entropy analysis, PE/PDF structural inspection,
    and heuristic indicator verification without executing the file.
    """
    return await file_scanner_service.scan_upload(file, db)


@router.get("/scans/files/{scan_id}", response_model=ScanRecord, tags=["File Scanner"])
def get_file_scan_result(scan_id: str, db: Session = Depends(get_db)):
    """Retrieve file scan status and stored metadata."""
    scan = scan_repository.get_by_id(db, scan_id)
    if not scan or scan.type != "file":
        raise ResourceNotFoundError(resource_type="FileScan", resource_id=scan_id)
    return scan_repository.to_schema(scan)
