from typing import Literal, Optional, List
from pydantic import BaseModel, Field

RiskSeverity = Literal["safe", "suspicious", "high", "critical"]
ScanType = Literal["file", "url", "password"]
ScanStatus = Literal["Investigating", "Critical", "Resolved", "Safe"]
RiskLevel = Literal["CRITICAL", "HIGH", "SUSPICIOUS", "SAFE"]


class IndicatorOfCompromise(BaseModel):
    type: Literal["Domain", "IPv4", "SHA-256", "URL", "Registry Key", "Filename"]
    value: str
    confidence: Literal["High", "Medium", "Confirmed"]
    description: str


class TimelineEvent(BaseModel):
    time: str
    event: str
    detail: Optional[str] = None
    completed: Optional[bool] = None


class ForensicEvidence(BaseModel):
    title: str
    description: str
    severity: RiskSeverity
    technicalDetails: Optional[str] = None


class DetectionCategory(BaseModel):
    category: str
    score: int = Field(ge=0, le=100)
    description: str


class AIExplanation(BaseModel):
    what: str
    why: str
    evidenceSummary: str
    severityExplanation: str


class RecommendedAction(BaseModel):
    action: str
    urgency: Literal["Immediate", "High", "Standard"]
    completed: Optional[bool] = False
