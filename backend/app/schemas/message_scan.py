from typing import List, Optional, Dict, Any
from pydantic import BaseModel, Field
from app.schemas.common import RiskSeverity
from app.schemas.investigation import EvidenceItemSchema, ScoringExplanation


class MessageScanRequest(BaseModel):
    text: str = Field(..., min_length=5, max_length=100000, description="Email or message text content to analyze")
    sender: Optional[str] = Field(default=None, max_length=255, description="Sender display name or email address header if available")
    subject: Optional[str] = Field(default=None, max_length=500, description="Message subject line if available")
    record_audit: bool = Field(default=True, description="Whether to persist investigation results in database")


class MessageFinding(BaseModel):
    label: str
    description: str
    severity: RiskSeverity
    passed: bool
    warning: bool = False
    evidence: Optional[str] = None
    remediation: Optional[str] = None


class MessageScanResponse(BaseModel):
    scanId: str
    riskScore: int = Field(ge=0, le=100)
    severity: RiskSeverity
    status: str
    verdict: str
    urgencyDetected: bool = False
    financialLureDetected: bool = False
    credentialHarvestingLure: bool = False
    impersonatedEntity: Optional[str] = None
    extractedUrls: List[str] = Field(default_factory=list)
    findings: List[MessageFinding] = Field(default_factory=list)
    evidence: List[EvidenceItemSchema] = Field(default_factory=list)
    scoring: ScoringExplanation
    aiSummary: str
    limitations: List[str] = Field(default_factory=list)
    actions: List[str] = Field(default_factory=list)
