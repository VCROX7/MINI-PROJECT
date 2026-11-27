from typing import List, Optional
from pydantic import BaseModel, Field
from app.schemas.common import RiskSeverity


class PasswordScanRequest(BaseModel):
    password: str = Field(..., min_length=1, max_length=256, description="Password to evaluate")
    record_audit: bool = Field(default=False, description="Whether to record an anonymized audit record in history")


class PasswordCheckItem(BaseModel):
    label: str
    passed: bool
    warning: Optional[bool] = False


class PasswordAnalysisResult(BaseModel):
    score: int = Field(ge=0, le=100)
    riskScore: int = Field(ge=0, le=100)
    severity: RiskSeverity
    label: str
    color: str
    entropyBits: int
    crackTime: str
    checks: List[PasswordCheckItem]
    aiRecommendation: str
    maskedTarget: str
    auditRecorded: bool = False
    scanId: Optional[str] = None
