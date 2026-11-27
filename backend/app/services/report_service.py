from typing import List, Optional
from sqlalchemy.orm import Session
from app.core.exceptions import ResourceNotFoundError
from app.schemas.report import ThreatReportSchema, ReportSummary, ReportListResponse
from app.repositories.report_repository import report_repository
from app.repositories.scan_repository import scan_repository


class ReportService:
    def get_report(self, report_id: str, db: Session) -> ThreatReportSchema:
        report = report_repository.get_by_id(db, report_id)
        if not report:
            # Check by target
            report = report_repository.get_by_target_or_scan(db, report_id)
        if not report:
            raise ResourceNotFoundError(resource_type="ThreatReport", resource_id=report_id)
        return report_repository.to_schema(report)

    def list_reports(self, db: Session) -> ReportListResponse:
        models = report_repository.get_all(db)
        summaries = [report_repository.to_summary(m) for m in models]
        return ReportListResponse(reports=summaries, total=len(summaries))

    def resolve_threat(self, report_id: str, db: Session) -> ThreatReportSchema:
        report = report_repository.get_by_id(db, report_id)
        if not report:
            report = report_repository.get_by_target_or_scan(db, report_id)
        if not report:
            raise ResourceNotFoundError(resource_type="ThreatReport", resource_id=report_id)

        report_repository.update_status(db, report.id, "Resolved")

        # Also sync associated scan status if present
        if report.target:
            # Update matching scans
            scans, _ = scan_repository.get_multi(db, limit=50, search=report.target)
            for s in scans:
                if s.target == report.target or s.id == report.scan_id:
                    scan_repository.update_status(db, s.id, "Resolved")

        db.refresh(report)
        return report_repository.to_schema(report)


report_service = ReportService()
