from typing import List, Literal, Optional
from pydantic import BaseModel
from app.schemas.scan import ScanRecord


class KpiMetric(BaseModel):
    value: int
    change: str
    subtext: str
    trend: Literal["up", "down", "neutral"]


class DashboardKpis(BaseModel):
    totalScans: KpiMetric
    threatsDetected: KpiMetric
    criticalThreats: KpiMetric
    securityScore: KpiMetric


class DayActivity(BaseModel):
    day: str
    safe: int
    suspicious: int
    malicious: int


class DashboardStatsResponse(BaseModel):
    kpis: DashboardKpis
    threatActivity: List[DayActivity]
    recentThreats: List[ScanRecord]
    totalPersistedScans: int
