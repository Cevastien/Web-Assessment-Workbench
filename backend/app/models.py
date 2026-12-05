from datetime import datetime, timezone
from sqlalchemy import Boolean, DateTime, ForeignKey, JSON, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column
from .database import Base

def now_utc():
    return datetime.now(timezone.utc)

class Target(Base):
    __tablename__ = "targets"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    name: Mapped[str] = mapped_column(String(100), nullable=False)
    url: Mapped[str] = mapped_column(String(2048), nullable=False)
    application_description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    owner_contact: Mapped[str] = mapped_column(String(200), nullable=False)
    in_scope: Mapped[list] = mapped_column(JSON, nullable=False)
    out_of_scope: Mapped[list] = mapped_column(JSON, nullable=False)
    authorization_confirmed: Mapped[bool] = mapped_column(default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc, nullable=False)

class Scan(Base):
    __tablename__ = "scans"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    target_id: Mapped[str] = mapped_column(ForeignKey("targets.id"), nullable=False)
    source: Mapped[str] = mapped_column(String(40), default="OWASP ZAP JSON import", nullable=False)
    status: Mapped[str] = mapped_column(String(30), default="complete", nullable=False)
    configuration: Mapped[dict] = mapped_column(JSON, nullable=False)
    raw_output: Mapped[dict] = mapped_column(JSON, nullable=False)
    uploaded_by_email: Mapped[str] = mapped_column(String(320), default="", nullable=False)
    uploaded_by_surname: Mapped[str] = mapped_column(String(100), default="", nullable=False)
    pentest_completed_by_email: Mapped[str | None] = mapped_column(String(320), nullable=True)
    pentest_completed_by_surname: Mapped[str | None] = mapped_column(String(100), nullable=True)
    pentest_completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc, nullable=False)

class ActivityEvent(Base):
    __tablename__ = "activity_events"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    user_email: Mapped[str] = mapped_column(String(320), nullable=False)
    user_surname: Mapped[str] = mapped_column(String(100), nullable=False)
    action: Mapped[str] = mapped_column(String(40), nullable=False)
    scan_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    finding_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    finding_title: Mapped[str] = mapped_column(String(500), default="", nullable=False)
    target_name: Mapped[str] = mapped_column(String(100), default="", nullable=False)
    target_url: Mapped[str] = mapped_column(String(2048), default="", nullable=False)
    details: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc, nullable=False)

class PracticeAssignment(Base):
    __tablename__ = "practice_assignments"
    __table_args__ = (UniqueConstraint("scan_id", "vulnerability_type", name="uq_practice_scan_vulnerability"),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scans.id"), nullable=False)
    vulnerability_type: Mapped[str] = mapped_column(String(500), nullable=False)
    presenter_email: Mapped[str] = mapped_column(String(320), nullable=False)
    presenter_surname: Mapped[str] = mapped_column(String(100), nullable=False)
    assigned_by_email: Mapped[str] = mapped_column(String(320), nullable=False)
    assigned_by_surname: Mapped[str] = mapped_column(String(100), nullable=False)
    scheduled_for: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    conducted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    conducted_by_email: Mapped[str | None] = mapped_column(String(320), nullable=True)
    conducted_by_surname: Mapped[str | None] = mapped_column(String(100), nullable=True)
    final_candidate: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc, nullable=False)

class Finding(Base):
    __tablename__ = "findings"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scans.id"), nullable=False)
    title: Mapped[str] = mapped_column(String(500), nullable=False)
    url: Mapped[str] = mapped_column(String(2048), nullable=False)
    category: Mapped[str] = mapped_column(String(120), nullable=False)
    scanner_severity: Mapped[str] = mapped_column(String(40), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    remediation: Mapped[str] = mapped_column(Text, default="", nullable=False)
    evidence: Mapped[str] = mapped_column(Text, default="", nullable=False)
    classification: Mapped[dict] = mapped_column(JSON, nullable=False)
    scanner_observation: Mapped[dict] = mapped_column(JSON, nullable=False)
    ai_analysis: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    verification: Mapped[str] = mapped_column(String(30), default="needs_review", nullable=False)
    assessor_severity: Mapped[str | None] = mapped_column(String(30), nullable=True)
    assessor_comment: Mapped[str] = mapped_column(Text, default="", nullable=False)
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc, nullable=False)
    # Stable report/import fields retained alongside the richer assessment fields above.
    target_url: Mapped[str] = mapped_column(String(2048), default="", nullable=False)
    vuln_name: Mapped[str] = mapped_column(String(500), default="", nullable=False)
    risk_level: Mapped[str] = mapped_column(String(40), default="informational", nullable=False)
    raw_description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    evidence_url: Mapped[str] = mapped_column(String(2048), default="", nullable=False)
    ai_explanation: Mapped[str | None] = mapped_column(Text, nullable=True)
    ai_remediation: Mapped[str | None] = mapped_column(Text, nullable=True)
    status: Mapped[str] = mapped_column(String(30), default="Needs Review", nullable=False)
    severity_override: Mapped[str | None] = mapped_column(String(30), nullable=True)
