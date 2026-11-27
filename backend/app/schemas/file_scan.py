from typing import Optional, List
from pydantic import BaseModel, Field
from app.schemas.common import RiskSeverity


class FileIndicator(BaseModel):
    label: str
    passed: bool
    warning: Optional[bool] = False


class FileScanResponse(BaseModel):
    scanId: str
    name: str
    size: str
    sizeBytes: int
    type: str
    sha256: str
    riskScore: int = Field(ge=0, le=100)
    severity: RiskSeverity
    threatDetected: bool
    threatName: Optional[str] = None
    aiExplanation: str
    indicators: List[FileIndicator]
    actions: List[str]
    entropy: float
    staticFindings: List[str]
