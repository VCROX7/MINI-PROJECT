from typing import Optional, List, Dict, Any
from pydantic import BaseModel, Field
from app.schemas.common import RiskSeverity, ScanType, ScanStatus


class ScanDetails(BaseModel):
    fileSize: Optional[str] = None
    sha256: Optional[str] = None
    fileType: Optional[str] = None
    domain: Optional[str] = None
    ipAddress: Optional[str] = None
    indicators: Optional[List[str]] = None


class ScanRecord(BaseModel):
    id: str
    target: str
    type: ScanType
    riskScore: int = Field(ge=0, le=100)
    severity: RiskSeverity
    status: ScanStatus
    timeAgo: str
    timestamp: str
    details: Optional[ScanDetails] = None


class ScanListResponse(BaseModel):
    items: List[ScanRecord]
    total: int
    skip: int
    limit: int


class ScanCreateRequest(BaseModel):
    target: str
    type: ScanType
    riskScore: int = Field(ge=0, le=100)
    severity: RiskSeverity
    status: Optional[ScanStatus] = None
    details: Optional[ScanDetails] = None


class ScanStatusUpdate(BaseModel):
    status: ScanStatus
