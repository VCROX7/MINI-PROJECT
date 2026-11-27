from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from app.db.session import get_db
from app.schemas.password_scan import PasswordScanRequest, PasswordAnalysisResult
from app.services.password_analyzer import password_analyzer_service

router = APIRouter()


@router.post("/scans/passwords", response_model=PasswordAnalysisResult, tags=["Password Analyzer"])
def evaluate_password_strength(
    payload: PasswordScanRequest,
    db: Session = Depends(get_db),
):
    """
    Evaluate password strength, entropy bits, and crack time resistance.
    Strict privacy guarantee: Passwords are evaluated in-memory and are NEVER stored, logged, or retained.
    """
    return password_analyzer_service.analyze(
        raw_password=payload.password,
        record_audit=payload.record_audit,
        db=db,
    )
