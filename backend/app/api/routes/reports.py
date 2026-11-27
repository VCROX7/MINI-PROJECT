from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from app.db.session import get_db
from app.schemas.report import ThreatReportSchema, ReportListResponse
from app.services.report_service import report_service

router = APIRouter()


@router.get("/reports", response_model=ReportListResponse, tags=["Threat Reports"])
def list_reports(db: Session = Depends(get_db)):
    """List all available forensic threat intelligence reports."""
    return report_service.list_reports(db)


@router.get("/reports/{report_id}", response_model=ThreatReportSchema, tags=["Threat Reports"])
def get_report_by_id(report_id: str, db: Session = Depends(get_db)):
    """Retrieve complete forensic dossier, IoCs, evidence, and AI mitigation guidance."""
    return report_service.get_report(report_id, db)


@router.patch("/reports/{report_id}/resolve", response_model=ThreatReportSchema, tags=["Threat Reports"])
def resolve_threat_report(report_id: str, db: Session = Depends(get_db)):
    """Mark a threat report and its matching scan artifacts as Resolved."""
    return report_service.resolve_threat(report_id, db)
