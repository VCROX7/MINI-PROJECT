from typing import List, Optional, Dict, Any
from pydantic import BaseModel, Field
from app.schemas.common import RiskSeverity


class EvidenceItemSchema(BaseModel):
    id: str = Field(..., description="Unique evidence identifier, e.g. EVD-2026-001")
    category: str = Field(..., description="Evidence category (structural, reputation, heuristic, content, network)")
    source: str = Field(..., description="Detection component or provider that generated observation")
    observation: str = Field(..., description="Objective description of the observed finding")
    severity: RiskSeverity = Field(..., description="Severity level: safe, suspicious, high, critical")
    confidence: str = Field(default="Medium", description="Confidence level: High, Medium, Low")
    reliability: float = Field(default=0.8, ge=0.0, le=1.0, description="Provider reliability weight")
    indicator: Optional[str] = Field(default=None, description="Related artifact indicator (URL, domain, hash, text)")
    ruleId: str = Field(..., description="Deterministic detection rule identifier")
    limitations: Optional[str] = Field(default=None, description="Known analytical constraints or blind spots")
    timestamp: str = Field(..., description="ISO 8601 UTC timestamp of observation")


class RuleContribution(BaseModel):
    ruleId: str
    name: str
    category: str
    points: int
    rationale: str


class ScoringExplanation(BaseModel):
    score: int = Field(ge=0, le=100, description="Computed explainable risk score (0-100)")
    severity: RiskSeverity
    confidence: str = Field(description="High, Medium, Low, or Inconclusive")
    contributingRules: List[RuleContribution] = Field(default_factory=list)
    mitigatingFactors: List[str] = Field(default_factory=list)
    contradictions: List[str] = Field(default_factory=list)
    limitations: List[str] = Field(default_factory=list)


class ThreatIntelResult(BaseModel):
    provider: str
    queriedAt: str
    indicator: str
    status: str = Field(description="positive, clean, not_found, timeout, error")
    threatType: Optional[str] = None
    confidence: Optional[str] = None
    cached: bool = False
    details: Optional[Dict[str, Any]] = None


class UnifiedInvestigationRequest(BaseModel):
    target: str = Field(..., min_length=1, max_length=2048, description="Target artifact (URL, filename, message body)")
    targetType: str = Field(..., description="Type of artifact: 'url', 'file', 'message', 'auth_event'")
    metadata: Optional[Dict[str, Any]] = Field(default_factory=dict, description="Non-sensitive metadata context")


class UnifiedInvestigationResponse(BaseModel):
    id: str
    target: str
    targetType: str
    riskScore: int = Field(ge=0, le=100)
    severity: RiskSeverity
    status: str
    summary: str
    evidence: List[EvidenceItemSchema]
    scoring: ScoringExplanation
    threatIntel: List[ThreatIntelResult] = Field(default_factory=list)
    recommendedActions: List[str] = Field(default_factory=list)
    limitations: List[str] = Field(default_factory=list)
    createdAt: str
    completedAt: str
