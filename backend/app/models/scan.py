import datetime
from typing import Optional, List, Dict, Any
from sqlalchemy import String, Integer, DateTime, Text, JSON, ForeignKey, Boolean, Index
from sqlalchemy.orm import Mapped, mapped_column, relationship
from app.db.base import Base


def get_utc_now() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)


class Scan(Base):
    __tablename__ = "scans"

    id: Mapped[str] = mapped_column(String(50), primary_key=True, index=True)
    target: Mapped[str] = mapped_column(String(255), index=True, nullable=False)
    type: Mapped[str] = mapped_column(String(50), index=True, nullable=False)  # "file", "url", "password"
    risk_score: Mapped[int] = mapped_column(Integer, nullable=False, default=0, index=True)
    severity: Mapped[str] = mapped_column(String(20), index=True, nullable=False)  # "safe", "suspicious", "high", "critical"
    status: Mapped[str] = mapped_column(String(30), index=True, nullable=False, default="Safe")  # "Investigating", "Critical", "Resolved", "Safe", "completed", "failed", "inconclusive"
    summary: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    details: Mapped[Optional[Dict[str, Any]]] = mapped_column(JSON, nullable=True)
    created_at: Mapped[datetime.datetime] = mapped_column(DateTime, default=get_utc_now, nullable=False, index=True)
    completed_at: Mapped[Optional[datetime.datetime]] = mapped_column(DateTime, nullable=True)

    # Relationships
    findings: Mapped[List["Finding"]] = relationship(
        "Finding", back_populates="scan", cascade="all, delete-orphan", passive_deletes=True
    )
    reports: Mapped[List["ThreatReportModel"]] = relationship(
        "ThreatReportModel", back_populates="scan"
    )

    __table_args__ = (
        Index("ix_scans_type_status", "type", "status"),
        Index("ix_scans_created_at_desc", "created_at"),
    )


class Finding(Base):
    __tablename__ = "findings"

    id: Mapped[str] = mapped_column(String(50), primary_key=True, index=True)
    scan_id: Mapped[str] = mapped_column(
        String(50), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True
    )
    label: Mapped[str] = mapped_column(String(255), nullable=False)  # finding title / label
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    severity: Mapped[str] = mapped_column(String(20), default="safe", nullable=False, index=True)
    passed: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    is_warning: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    category: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    evidence: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    remediation: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime.datetime] = mapped_column(DateTime, default=get_utc_now, nullable=False)

    scan: Mapped["Scan"] = relationship("Scan", back_populates="findings")

    @property
    def title(self) -> str:
        return self.label


class ThreatReportModel(Base):
    __tablename__ = "threat_reports"

    id: Mapped[str] = mapped_column(String(50), primary_key=True, index=True)
    scan_id: Mapped[Optional[str]] = mapped_column(
        String(50), ForeignKey("scans.id", ondelete="SET NULL"), nullable=True, index=True
    )
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    risk_level: Mapped[str] = mapped_column(String(20), index=True, nullable=False)  # "CRITICAL", "HIGH", "SUSPICIOUS", "SAFE"
    risk_score: Mapped[int] = mapped_column(Integer, nullable=False, index=True)
    threat_type: Mapped[str] = mapped_column(String(50), nullable=False)
    target: Mapped[str] = mapped_column(String(255), nullable=False)
    detected_at: Mapped[str] = mapped_column(String(50), nullable=False)
    status: Mapped[str] = mapped_column(String(30), nullable=False, default="Investigating", index=True)
    executive_summary: Mapped[str] = mapped_column(Text, nullable=False)
    limitations: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    # Complex structured payload fields stored as JSON
    iocs: Mapped[List[Dict[str, Any]]] = mapped_column(JSON, default=list, nullable=False)
    evidence: Mapped[List[Dict[str, Any]]] = mapped_column(JSON, default=list, nullable=False)
    detection_analysis: Mapped[List[Dict[str, Any]]] = mapped_column(JSON, default=list, nullable=False)
    ai_explanation: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    recommended_actions: Mapped[List[Dict[str, Any]]] = mapped_column(JSON, default=list, nullable=False)
    timeline: Mapped[List[Dict[str, Any]]] = mapped_column(JSON, default=list, nullable=False)
    created_at: Mapped[datetime.datetime] = mapped_column(DateTime, default=get_utc_now, nullable=False, index=True)

    scan: Mapped[Optional["Scan"]] = relationship("Scan", back_populates="reports")
