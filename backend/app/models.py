from datetime import datetime, timezone
from sqlalchemy import DateTime, ForeignKey, JSON, LargeBinary, String, Text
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
    ai_review_sections: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    verification: Mapped[str] = mapped_column(String(30), default="needs_review", nullable=False)
    assessor_severity: Mapped[str | None] = mapped_column(String(30), nullable=True)
    assessor_comment: Mapped[str] = mapped_column(Text, default="", nullable=False)
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    duplicate_fingerprint: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    repository_status: Mapped[str] = mapped_column(String(40), default="UNVERIFIED", nullable=False)
    repository_context_status: Mapped[str] = mapped_column(String(40), default="UNVERIFIED", nullable=False)
    repository_commit: Mapped[str] = mapped_column(String(80), default="", nullable=False)
    repository_branch: Mapped[str] = mapped_column(String(100), default="", nullable=False)
    repository_context: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    security_category: Mapped[str] = mapped_column(String(120), default="", nullable=False)
    human_difficulty: Mapped[str] = mapped_column(String(30), default="UNVERIFIED", nullable=False)
    estimated_fix_minutes: Mapped[int | None] = mapped_column(nullable=True)
    lifecycle_status: Mapped[str] = mapped_column(String(40), default="Detected", nullable=False)
    verified_by_email: Mapped[str | None] = mapped_column(String(320), nullable=True)
    verified_by_surname: Mapped[str | None] = mapped_column(String(100), nullable=True)
    fix_implemented_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    fix_implemented_by_email: Mapped[str | None] = mapped_column(String(320), nullable=True)
    fix_implemented_by_surname: Mapped[str | None] = mapped_column(String(100), nullable=True)
    retested_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    retested_by_email: Mapped[str | None] = mapped_column(String(320), nullable=True)
    retested_by_surname: Mapped[str | None] = mapped_column(String(100), nullable=True)
    retest_status: Mapped[str] = mapped_column(String(30), default="not_retested", nullable=False)
    retest_notes: Mapped[str] = mapped_column(Text, default="", nullable=False)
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

class EvidenceArtifact(Base):
    __tablename__ = "evidence_artifacts"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    finding_id: Mapped[str] = mapped_column(ForeignKey("findings.id", ondelete="CASCADE"), nullable=False, index=True)
    uploader_email: Mapped[str] = mapped_column(String(320), nullable=False)
    uploader_surname: Mapped[str] = mapped_column(String(100), nullable=False)
    filename: Mapped[str] = mapped_column(String(255), nullable=False)
    content_type: Mapped[str] = mapped_column(String(100), nullable=False)
    note: Mapped[str] = mapped_column(Text, default="", nullable=False)
    content: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc, nullable=False)

class GithubConnection(Base):
    __tablename__ = "github_connections"
    user_email: Mapped[str] = mapped_column(String(320), primary_key=True)
    github_login: Mapped[str] = mapped_column(String(100), nullable=False)
    repository_identity: Mapped[str] = mapped_column(String(300), nullable=False)
    branch: Mapped[str] = mapped_column(String(100), nullable=False)
    commit_sha: Mapped[str] = mapped_column(String(80), nullable=False)
    encrypted_access_token: Mapped[str] = mapped_column(Text, nullable=False)
    connection_status: Mapped[str] = mapped_column(String(40), default="connected", nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc, nullable=False)


class TrafficEvent(Base):
    __tablename__ = "traffic_events"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    source: Mapped[str] = mapped_column(String(30), index=True)
    site: Mapped[str] = mapped_column(String(250))
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    event_type: Mapped[str] = mapped_column(String(30))
    source_ip: Mapped[str] = mapped_column(String(60), index=True)
    address_trust: Mapped[str] = mapped_column(String(40))
    method: Mapped[str] = mapped_column(String(12))
    path: Mapped[str] = mapped_column(String(512))
    status_code: Mapped[int] = mapped_column(default=0)
    user_agent: Mapped[str] = mapped_column(String(200), default="")


class SecurityAlert(Base):
    __tablename__ = "security_alerts"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    source: Mapped[str] = mapped_column(String(30), index=True)
    site: Mapped[str] = mapped_column(String(250))
    source_ip: Mapped[str] = mapped_column(String(60))
    rule: Mapped[str] = mapped_column(String(80))
    severity: Mapped[str] = mapped_column(String(20))
    title: Mapped[str] = mapped_column(String(200))
    status: Mapped[str] = mapped_column(String(30), default="open")
    event_count: Mapped[int] = mapped_column(default=1)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    details: Mapped[dict] = mapped_column(JSON, default=dict)
    reviewer_notes: Mapped[str] = mapped_column(Text, default="")
