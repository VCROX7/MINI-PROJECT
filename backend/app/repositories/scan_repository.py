import datetime
from typing import Optional, List, Tuple, Dict, Any
from sqlalchemy import select, func, desc, or_
from sqlalchemy.orm import Session
from app.models.scan import Scan, Finding
from app.schemas.scan import ScanRecord, ScanDetails


def format_time_ago(dt: datetime.datetime) -> str:
    now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
    diff = now - dt
    seconds = int(diff.total_seconds())
    if seconds < 60:
        return "Just now"
    elif seconds < 3600:
        minutes = seconds // 60
        return f"{minutes} min ago" if minutes != 1 else "1 min ago"
    elif seconds < 86400:
        hours = seconds // 3600
        return f"{hours} hrs ago" if hours != 1 else "1 hr ago"
    elif seconds < 172800:
        return "Yesterday"
    else:
        days = seconds // 86400
        return f"{days} days ago"


class ScanRepository:
    def __init__(self, db: Optional[Session] = None):
        self.db = db

    def _db(self, db: Optional[Session] = None) -> Session:
        session = db or self.db
        if session is None:
            raise ValueError("No database session provided to ScanRepository")
        return session

    @staticmethod
    def to_schema(model: Scan) -> ScanRecord:
        details = None
        if model.details:
            details = ScanDetails(
                fileSize=model.details.get("fileSize"),
                sha256=model.details.get("sha256"),
                fileType=model.details.get("fileType"),
                domain=model.details.get("domain"),
                ipAddress=model.details.get("ipAddress"),
                indicators=model.details.get("indicators"),
            )

        return ScanRecord(
            id=model.id,
            target=model.target,
            type=model.type,
            riskScore=model.risk_score,
            severity=model.severity,
            status=model.status,
            timeAgo=format_time_ago(model.created_at),
            timestamp=model.created_at.strftime("%Y-%m-%d %H:%M:%S"),
            details=details,
        )

    def create(
        self,
        db: Session,
        id: str,
        target: str,
        scan_type: str,
        risk_score: int,
        severity: str,
        status: str = "Safe",
        summary: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None,
        findings: Optional[List[Dict[str, Any]]] = None,
        created_at: Optional[datetime.datetime] = None,
        completed_at: Optional[datetime.datetime] = None,
    ) -> Scan:
        now_utc = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
        scan = Scan(
            id=id,
            target=target,
            type=scan_type,
            risk_score=risk_score,
            severity=severity,
            status=status,
            summary=summary,
            details=details,
            created_at=created_at or now_utc,
            completed_at=completed_at or now_utc,
        )
        db.add(scan)
        db.flush()

        if findings:
            for idx, f in enumerate(findings):
                finding = Finding(
                    id=f"{id}-FND-{idx+1}",
                    scan_id=scan.id,
                    label=f.get("label", "") or f.get("title", ""),
                    description=f.get("description"),
                    severity=f.get("severity", severity),
                    passed=f.get("passed", True),
                    is_warning=f.get("is_warning", False) or f.get("warning", False),
                    category=f.get("category"),
                    evidence=f.get("evidence"),
                    remediation=f.get("remediation"),
                    created_at=now_utc,
                )
                db.add(finding)

        db.commit()
        db.refresh(scan)
        return scan

    def get_by_id(self, db: Session, scan_id: str) -> Optional[Scan]:
        return db.scalar(select(Scan).where(Scan.id == scan_id))

    def get_multi(
        self,
        db: Session,
        skip: int = 0,
        limit: int = 20,
        scan_type: Optional[str] = None,
        status: Optional[str] = None,
        severity: Optional[str] = None,
        search: Optional[str] = None,
    ) -> Tuple[List[Scan], int]:
        stmt = select(Scan)
        count_stmt = select(func.count(Scan.id))

        if scan_type and scan_type != "all":
            stmt = stmt.where(Scan.type == scan_type)
            count_stmt = count_stmt.where(Scan.type == scan_type)

        if status and status != "all":
            stmt = stmt.where(Scan.status == status)
            count_stmt = count_stmt.where(Scan.status == status)

        if severity and severity != "all":
            stmt = stmt.where(Scan.severity == severity)
            count_stmt = count_stmt.where(Scan.severity == severity)

        if search and search.strip():
            term = f"%{search.strip().lower()}%"
            search_clause = or_(
                func.lower(Scan.target).like(term),
                func.lower(Scan.id).like(term),
                func.lower(Scan.status).like(term),
            )
            stmt = stmt.where(search_clause)
            count_stmt = count_stmt.where(search_clause)

        total = db.scalar(count_stmt) or 0
        items = db.scalars(
            stmt.order_by(desc(Scan.created_at)).offset(skip).limit(limit)
        ).all()

        return list(items), total

    def update_status(self, db: Session, scan_id: str, new_status: str) -> Optional[Scan]:
        scan = self.get_by_id(db, scan_id)
        if scan:
            scan.status = new_status
            db.commit()
            db.refresh(scan)
        return scan

    def get_recent_threats(self, db: Session, limit: int = 4) -> List[Scan]:
        stmt = (
            select(Scan)
            .where(or_(Scan.risk_score >= 50, Scan.status.in_(["Investigating", "Critical"])))
            .order_by(desc(Scan.created_at))
            .limit(limit)
        )
        return list(db.scalars(stmt).all())

    def get_kpi_counts(self, db: Session) -> Dict[str, int]:
        total_scans = db.scalar(select(func.count(Scan.id))) or 0
        threats_detected = db.scalar(
            select(func.count(Scan.id)).where(Scan.risk_score >= 50)
        ) or 0
        critical_threats = db.scalar(
            select(func.count(Scan.id)).where(Scan.risk_score >= 80)
        ) or 0

        # Calculate security posture score: 100 - (average risk score of threats weighted)
        avg_risk_val = db.scalar(select(func.avg(Scan.risk_score)))
        avg_risk = float(avg_risk_val) if avg_risk_val is not None else 18.0
        security_score = max(10, min(100, round(100 - (avg_risk * 0.9))))

        return {
            "total_scans": total_scans,
            "threats_detected": threats_detected,
            "critical_threats": critical_threats,
            "security_score": security_score,
        }

    def create_scan(self, scan_data: Dict[str, Any], db: Optional[Session] = None) -> Scan:
        sess = self._db(db)
        return self.create(
            db=sess,
            id=scan_data["id"],
            target=scan_data["target"],
            scan_type=scan_data["type"],
            risk_score=scan_data["risk_score"],
            severity=scan_data["severity"],
            status=scan_data.get("status", "Safe"),
            summary=scan_data.get("summary"),
            details=scan_data.get("details"),
            findings=scan_data.get("findings"),
            created_at=scan_data.get("created_at"),
            completed_at=scan_data.get("completed_at"),
        )

    def get_scan_by_id(self, scan_id: str, db: Optional[Session] = None) -> Optional[Scan]:
        return self.get_by_id(self._db(db), scan_id)

    def get_all_scans(
        self,
        db: Optional[Session] = None,
        skip: int = 0,
        limit: int = 20,
        scan_type: Optional[str] = None,
        status: Optional[str] = None,
        severity: Optional[str] = None,
        search: Optional[str] = None,
    ) -> List[Scan]:
        items, _ = self.get_multi(
            self._db(db),
            skip=skip,
            limit=limit,
            scan_type=scan_type,
            status=status,
            severity=severity,
            search=search,
        )
        return items

    def get_dashboard_stats(self, db: Optional[Session] = None) -> Dict[str, Any]:
        sess = self._db(db)
        kpi = self.get_kpi_counts(sess)
        high_critical = sess.scalar(
            select(func.count(Scan.id)).where(Scan.severity.in_(["high", "critical"]))
        ) or 0
        return {
            "totalScans": kpi["total_scans"],
            "activeThreats": kpi["threats_detected"],
            "criticalThreats": kpi["critical_threats"],
            "securityScore": kpi["security_score"],
            "severity_counts": {
                "high": high_critical,
            },
        }


scan_repository = ScanRepository()
