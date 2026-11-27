from typing import List, Optional
from pydantic import BaseModel, Field
from app.schemas.common import (
    RiskLevel,
    ScanStatus,
    IndicatorOfCompromise,
    ForensicEvidence,
    DetectionCategory,
    AIExplanation,
    RecommendedAction,
    TimelineEvent,
)


class ThreatReportSchema(BaseModel):
    id: str
    title: str
    riskLevel: RiskLevel
    riskScore: int = Field(ge=0, le=100)
    threatType: str
    target: str
    detectedAt: str
    status: ScanStatus
    executiveSummary: str
    iocs: List[IndicatorOfCompromise]
    evidence: List[ForensicEvidence]
    detectionAnalysis: List[DetectionCategory]
    aiExplanation: AIExplanation
    recommendedActions: List[RecommendedAction]
    timeline: List[TimelineEvent]


class ReportSummary(BaseModel):
    id: str
    title: str
    riskLevel: RiskLevel
    riskScore: int
    threatType: str
    target: str
    detectedAt: str
    status: ScanStatus


class ReportListResponse(BaseModel):
    reports: List[ReportSummary]
    total: int
