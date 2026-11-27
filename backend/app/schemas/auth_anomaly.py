import datetime
import uuid
from typing import List, Optional
from pydantic import BaseModel, Field
from app.schemas.common import RiskSeverity


class AuthEvent(BaseModel):
    eventId: str = Field(default_factory=lambda: f"EVT-{uuid.uuid4().hex[:8]}", description="Unique event identifier")
    timestamp: datetime.datetime = Field(..., description="UTC timestamp of the authentication event")
    username: str = Field(..., description="Target username or account identifier")
    ipAddress: Optional[str] = Field(default=None, description="Source IP address if available")
    success: bool = Field(..., description="True if authentication succeeded, False if failed")
    authMethod: Optional[str] = Field(default="password", description="Authentication factor (password, mfa, sso)")
    userAgent: Optional[str] = Field(default=None, description="Client user-agent string if available")


class AuthAnomalyRequest(BaseModel):
    events: List[AuthEvent] = Field(..., min_length=1, description="List of structured authentication events to analyze")
    timeWindowMinutes: int = Field(default=15, ge=1, le=1440, description="Sliding time window for anomaly evaluation")
    failedLoginThreshold: int = Field(default=5, ge=2, le=100, description="Failed attempts threshold on a single account")
    sprayAccountThreshold: int = Field(default=3, ge=2, le=50, description="Distinct accounts targeted from a single source")


class AnomalyAlert(BaseModel):
    id: str
    anomalyType: str = Field(..., description="brute_force, password_spray, or excessive_failures")
    severity: RiskSeverity
    targetUser: Optional[str] = None
    sourceIP: Optional[str] = None
    failedCount: int
    timeWindowMinutes: int
    description: str
    evidence: List[str]
    recommendedAction: str


class AuthAnomalyResponse(BaseModel):
    totalEventsAnalyzed: int
    anomaliesDetected: int
    alerts: List[AnomalyAlert]
    highestSeverity: RiskSeverity
    riskScore: int = Field(ge=0, le=100)
    summary: str
    simulated: bool = Field(default=True, description="Indicates simulated synthetic event pipeline")
