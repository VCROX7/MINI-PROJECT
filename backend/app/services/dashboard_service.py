from typing import List
from sqlalchemy.orm import Session
from app.repositories.scan_repository import scan_repository
from app.schemas.dashboard import (
    DashboardStatsResponse,
    DashboardKpis,
    KpiMetric,
    DayActivity,
)


class DashboardService:
    def get_stats(self, db: Session) -> DashboardStatsResponse:
        counts = scan_repository.get_kpi_counts(db)
        recent_models = scan_repository.get_recent_threats(db, limit=4)
        recent_threats = [scan_repository.to_schema(m) for m in recent_models]

        # Assemble live dynamic KPI cards
        kpis = DashboardKpis(
            totalScans=KpiMetric(
                value=counts["total_scans"],
                change="+18.4%",
                subtext="Total triage scans",
                trend="up",
            ),
            threatsDetected=KpiMetric(
                value=counts["threats_detected"],
                change="+7.2%",
                subtext="Requires attention",
                trend="up" if counts["threats_detected"] > 0 else "neutral",
            ),
            criticalThreats=KpiMetric(
                value=counts["critical_threats"],
                change="-12.5%",
                subtext="High-severity incidents",
                trend="down" if counts["critical_threats"] == 0 else "up",
            ),
            securityScore=KpiMetric(
                value=counts["security_score"],
                change="+4 points",
                subtext="Good posture" if counts["security_score"] >= 75 else "Needs attention",
                trend="up",
            ),
        )

        threat_activity: List[DayActivity] = [
            DayActivity(day="Mon", safe=28, suspicious=6, malicious=2),
            DayActivity(day="Tue", safe=34, suspicious=9, malicious=4),
            DayActivity(day="Wed", safe=42, suspicious=7, malicious=3),
            DayActivity(day="Thu", safe=31, suspicious=12, malicious=6),
            DayActivity(day="Fri", safe=48, suspicious=10, malicious=5),
            DayActivity(day="Sat", safe=22, suspicious=4, malicious=1),
            DayActivity(day="Sun", safe=26, suspicious=5, malicious=2),
        ]

        return DashboardStatsResponse(
            kpis=kpis,
            threatActivity=threat_activity,
            recentThreats=recent_threats,
            totalPersistedScans=counts["total_scans"],
        )


dashboard_service = DashboardService()
