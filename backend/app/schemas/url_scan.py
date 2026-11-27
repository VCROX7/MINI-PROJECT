from typing import List, Optional
from pydantic import BaseModel, Field
from app.schemas.common import RiskLevel


class UrlScanRequest(BaseModel):
    url: str = Field(..., min_length=3, max_length=2048, description="URL or domain to scan")


class CategoryScore(BaseModel):
    category: str
    score: int = Field(ge=0, le=100)
    hazard: bool = False


class UrlTelemetry(BaseModel):
    domain: str
    ip: str
    ssl: str
    registration: str
    redirects: str


class UrlAnalysisResult(BaseModel):
    scanId: str
    url: str
    riskScore: int = Field(ge=0, le=100)
    verdict: RiskLevel
    breakdown: List[CategoryScore]
    indicators: List[str]
    aiAnalysis: str
    telemetry: UrlTelemetry
