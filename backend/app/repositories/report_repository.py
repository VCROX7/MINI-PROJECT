from typing import Optional, List, Dict, Any
from sqlalchemy import select, desc
from sqlalchemy.orm import Session
from app.models.scan import ThreatReportModel
from app.schemas.report import ThreatReportSchema, ReportSummary


class ReportRepository:
    @staticmethod
    def to_schema(model: ThreatReportModel) -> ThreatReportSchema:
        return ThreatReportSchema(
            id=model.id,
            title=model.title,
            riskLevel=model.risk_level,  # type: ignore
            riskScore=model.risk_score,
            threatType=model.threat_type,
            target=model.target,
            detectedAt=model.detected_at,
            status=model.status,  # type: ignore
            executiveSummary=model.executive_summary,
            iocs=model.iocs,  # type: ignore
            evidence=model.evidence,  # type: ignore
            detectionAnalysis=model.detection_analysis,  # type: ignore
            aiExplanation=model.ai_explanation,  # type: ignore
            recommendedActions=model.recommended_actions,  # type: ignore
            timeline=model.timeline,  # type: ignore
        )

    @staticmethod
    def to_summary(model: ThreatReportModel) -> ReportSummary:
        return ReportSummary(
            id=model.id,
            title=model.title,
            riskLevel=model.risk_level,  # type: ignore
            riskScore=model.risk_score,
            threatType=model.threat_type,
            target=model.target,
            detectedAt=model.detected_at,
            status=model.status,  # type: ignore
        )

    def create(
        self,
        db: Session,
        id: str,
        title: str,
        risk_level: str,
        risk_score: int,
        threat_type: str,
        target: str,
        detected_at: str,
        status: str,
        executive_summary: str,
        iocs: List[Dict[str, Any]],
        evidence: List[Dict[str, Any]],
        detection_analysis: List[Dict[str, Any]],
        ai_explanation: Dict[str, Any],
        recommended_actions: List[Dict[str, Any]],
        timeline: List[Dict[str, Any]],
        scan_id: Optional[str] = None,
    ) -> ThreatReportModel:
        report = ThreatReportModel(
            id=id,
            scan_id=scan_id,
            title=title,
            risk_level=risk_level,
            risk_score=risk_score,
            threat_type=threat_type,
            target=target,
            detected_at=detected_at,
            status=status,
            executive_summary=executive_summary,
            iocs=iocs,
            evidence=evidence,
            detection_analysis=detection_analysis,
            ai_explanation=ai_explanation,
            recommended_actions=recommended_actions,
            timeline=timeline,
        )
        db.add(report)
        db.commit()
        db.refresh(report)
        return report

    def get_by_id(self, db: Session, report_id: str) -> Optional[ThreatReportModel]:
        return db.scalar(select(ThreatReportModel).where(ThreatReportModel.id == report_id))

    def get_by_target_or_scan(self, db: Session, identifier: str) -> Optional[ThreatReportModel]:
        stmt = select(ThreatReportModel).where(
            (ThreatReportModel.id == identifier) |
            (ThreatReportModel.target == identifier) |
            (ThreatReportModel.scan_id == identifier)
        )
        return db.scalar(stmt)

    def get_all(self, db: Session) -> List[ThreatReportModel]:
        stmt = select(ThreatReportModel).order_by(desc(ThreatReportModel.created_at))
        return list(db.scalars(stmt).all())

    def update_status(self, db: Session, report_id: str, new_status: str) -> Optional[ThreatReportModel]:
        report = self.get_by_id(db, report_id)
        if report:
            report.status = new_status
            db.commit()
            db.refresh(report)
        return report


report_repository = ReportRepository()
