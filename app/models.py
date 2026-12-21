"""SQLite tables used by the foundation and later security phases."""

from datetime import date, datetime, timezone
from decimal import Decimal

from sqlalchemy import Boolean, Date, DateTime, ForeignKey, JSON, Numeric, String, Text, UniqueConstraint
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    pass


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(80), unique=True, nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    totp_secret: Mapped[str | None] = mapped_column(String(64))
    role: Mapped[str] = mapped_column(String(32), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class AccountSessionState(Base):
    __tablename__ = "account_session_states"

    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), primary_key=True)
    generation: Mapped[str] = mapped_column(String(48), nullable=False)


class Client(Base):
    __tablename__ = "clients"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    synthetic_code: Mapped[str] = mapped_column(String(32), unique=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class IndependenceReview(Base):
    __tablename__ = "independence_reviews"

    id: Mapped[int] = mapped_column(primary_key=True)
    client_id: Mapped[int] = mapped_column(ForeignKey("clients.id"), nullable=False)
    partner_user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False)
    review_text: Mapped[str] = mapped_column(Text, nullable=False)
    decision: Mapped[str] = mapped_column(String(24), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class Engagement(Base):
    __tablename__ = "engagements"
    __table_args__ = (UniqueConstraint("user_id", "client_id", "service_line"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False)
    client_id: Mapped[int] = mapped_column(ForeignKey("clients.id"), nullable=False)
    service_line: Mapped[str] = mapped_column(String(40), nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="active")
    review_partner_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"), index=True)
    assigned_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class Document(Base):
    __tablename__ = "documents"

    id: Mapped[int] = mapped_column(primary_key=True)
    client_id: Mapped[int] = mapped_column(ForeignKey("clients.id"), nullable=False)
    service_line: Mapped[str] = mapped_column(String(40), nullable=False)
    filename: Mapped[str] = mapped_column(String(255), nullable=False)
    classification: Mapped[str] = mapped_column(String(24), nullable=False)
    storage_path: Mapped[str] = mapped_column(String(512), nullable=False)
    content_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    ingestion_status: Mapped[str] = mapped_column(String(24), nullable=False, default="pending")
    created_by: Mapped[int | None] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class DbmsEvidence(Base):
    __tablename__ = "dbms_evidence"
    __table_args__ = (UniqueConstraint("document_id"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    document_id: Mapped[int] = mapped_column(ForeignKey("documents.id"), nullable=False)
    client_id: Mapped[int] = mapped_column(ForeignKey("clients.id"), nullable=False, index=True)
    evidence_category: Mapped[str] = mapped_column(String(40), nullable=False)
    upload_status: Mapped[str] = mapped_column(String(24), nullable=False, default="accepted")
    record_count: Mapped[int] = mapped_column(nullable=False, default=0)
    duplicate_count: Mapped[int] = mapped_column(nullable=False, default=0)
    invalid_row_count: Mapped[int] = mapped_column(nullable=False, default=0)
    missing_columns: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_by: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class HrAuditPlan(Base):
    __tablename__ = "hr_audit_plans"
    __table_args__ = (UniqueConstraint("engagement_id"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    engagement_id: Mapped[int] = mapped_column(ForeignKey("engagements.id"), nullable=False, index=True)
    client_id: Mapped[int] = mapped_column(ForeignKey("clients.id"), nullable=False, index=True)
    audit_period_start: Mapped[date] = mapped_column(Date, nullable=False)
    audit_period_end: Mapped[date] = mapped_column(Date, nullable=False)
    objectives: Mapped[str] = mapped_column(Text, nullable=False)
    scope: Mapped[str] = mapped_column(Text, nullable=False)
    criteria: Mapped[str] = mapped_column(Text, nullable=False)
    risks_json: Mapped[str] = mapped_column(Text, nullable=False)
    audit_programme_json: Mapped[str] = mapped_column(Text, nullable=False)
    prepared_by: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, onupdate=utc_now)


class HrAuditException(Base):
    __tablename__ = "hr_audit_exceptions"
    __table_args__ = (UniqueConstraint("engagement_id", "exception_id"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    exception_id: Mapped[str] = mapped_column(String(24), nullable=False)
    engagement_id: Mapped[int] = mapped_column(ForeignKey("engagements.id"), nullable=False, index=True)
    client_id: Mapped[int] = mapped_column(ForeignKey("clients.id"), nullable=False, index=True)
    rule: Mapped[str] = mapped_column(String(80), nullable=False)
    title: Mapped[str] = mapped_column(String(240), nullable=False)
    risk_level: Mapped[str] = mapped_column(String(24), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    recommendation: Mapped[str] = mapped_column(Text, nullable=False)
    evidence_category: Mapped[str] = mapped_column(String(40), nullable=False)
    source_document_id: Mapped[int | None] = mapped_column(ForeignKey("documents.id"))
    employee_reference: Mapped[str] = mapped_column(String(120), nullable=False, default="")
    classification: Mapped[str | None] = mapped_column(String(40))
    investigation_notes: Mapped[str] = mapped_column(Text, nullable=False, default="")
    management_explanation: Mapped[str] = mapped_column(Text, nullable=False, default="")
    corroborating_document_id: Mapped[int | None] = mapped_column(ForeignKey("documents.id"))
    investigated_by: Mapped[int | None] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, onupdate=utc_now)


class HrWorkingPaper(Base):
    __tablename__ = "hr_working_papers"
    __table_args__ = (UniqueConstraint("engagement_id", "working_paper_id"), UniqueConstraint("engagement_id", "exception_record_id"))

    id: Mapped[int] = mapped_column(primary_key=True)
    working_paper_id: Mapped[str] = mapped_column(String(32), nullable=False)
    engagement_id: Mapped[int] = mapped_column(ForeignKey("engagements.id"), nullable=False, index=True)
    client_id: Mapped[int] = mapped_column(ForeignKey("clients.id"), nullable=False, index=True)
    plan_id: Mapped[int] = mapped_column(ForeignKey("hr_audit_plans.id"), nullable=False)
    exception_record_id: Mapped[int] = mapped_column(ForeignKey("hr_audit_exceptions.id"), nullable=False, index=True)
    exception_id: Mapped[str] = mapped_column(String(24), nullable=False, index=True)
    audit_area: Mapped[str] = mapped_column(String(80), nullable=False)
    audit_objective: Mapped[str] = mapped_column(Text, nullable=False)
    identified_risk: Mapped[str] = mapped_column(Text, nullable=False)
    expected_control: Mapped[str] = mapped_column(Text, nullable=False)
    procedure_performed: Mapped[str] = mapped_column(Text, nullable=False)
    evidence_references_json: Mapped[str] = mapped_column(Text, nullable=False)
    population_details: Mapped[str] = mapped_column(Text, nullable=False, default="")
    sample_details: Mapped[str] = mapped_column(Text, nullable=False, default="")
    test_results: Mapped[str] = mapped_column(Text, nullable=False, default="")
    auditor_observations: Mapped[str] = mapped_column(Text, nullable=False, default="")
    investigation_details: Mapped[str] = mapped_column(Text, nullable=False, default="")
    conclusion: Mapped[str] = mapped_column(Text, nullable=False, default="")
    conclusion_type: Mapped[str] = mapped_column(String(40), nullable=False, default="pending")
    prepared_by: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False)
    prepared_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    reviewer_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"))
    review_status: Mapped[str] = mapped_column(String(24), nullable=False, default="draft")
    review_comments: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, onupdate=utc_now)


class HrAuditFinding(Base):
    __tablename__ = "hr_audit_findings"
    __table_args__ = (UniqueConstraint("engagement_id", "working_paper_id"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    finding_id: Mapped[str] = mapped_column(String(32), nullable=False, unique=True)
    engagement_id: Mapped[int] = mapped_column(ForeignKey("engagements.id"), nullable=False, index=True)
    client_id: Mapped[int] = mapped_column(ForeignKey("clients.id"), nullable=False, index=True)
    exception_record_id: Mapped[int] = mapped_column(ForeignKey("hr_audit_exceptions.id"), nullable=False, index=True)
    exception_id: Mapped[str] = mapped_column(String(24), nullable=False)
    working_paper_id: Mapped[int] = mapped_column(ForeignKey("hr_working_papers.id"), nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(240), nullable=False)
    audit_area: Mapped[str] = mapped_column(String(80), nullable=False)
    criteria: Mapped[str] = mapped_column(Text, nullable=False, default="")
    condition: Mapped[str] = mapped_column(Text, nullable=False, default="")
    cause: Mapped[str] = mapped_column(Text, nullable=False, default="")
    effect: Mapped[str] = mapped_column(Text, nullable=False, default="")
    risk_rating: Mapped[str] = mapped_column(String(16), nullable=False, default="Medium")
    recommendation: Mapped[str] = mapped_column(Text, nullable=False, default="")
    management_response: Mapped[str] = mapped_column(Text, nullable=False, default="")
    responsible_person: Mapped[str] = mapped_column(String(120), nullable=False, default="")
    target_completion_date: Mapped[date | None] = mapped_column(Date)
    supporting_evidence_json: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="draft")
    report_draft_id: Mapped[int | None] = mapped_column(ForeignKey("drafts.id"))
    prepared_by: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, onupdate=utc_now)


class SalesAuditPlan(Base):
    __tablename__ = "sales_audit_plans"
    __table_args__ = (UniqueConstraint("engagement_id"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    engagement_id: Mapped[int] = mapped_column(ForeignKey("engagements.id"), nullable=False, index=True)
    client_id: Mapped[int] = mapped_column(ForeignKey("clients.id"), nullable=False, index=True)
    audit_period_start: Mapped[date] = mapped_column(Date, nullable=False)
    audit_period_end: Mapped[date] = mapped_column(Date, nullable=False)
    objectives: Mapped[str] = mapped_column(Text, nullable=False)
    scope: Mapped[str] = mapped_column(Text, nullable=False)
    criteria: Mapped[str] = mapped_column(Text, nullable=False)
    risks_json: Mapped[str] = mapped_column(Text, nullable=False)
    audit_programme_json: Mapped[str] = mapped_column(Text, nullable=False)
    prepared_by: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, onupdate=utc_now)


class PurchaseAuditPlan(Base):
    __tablename__ = "purchase_audit_plans"
    __table_args__ = (UniqueConstraint("engagement_id"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    engagement_id: Mapped[int] = mapped_column(ForeignKey("engagements.id"), nullable=False, index=True)
    client_id: Mapped[int] = mapped_column(ForeignKey("clients.id"), nullable=False, index=True)
    audit_period_start: Mapped[date] = mapped_column(Date, nullable=False)
    audit_period_end: Mapped[date] = mapped_column(Date, nullable=False)
    objectives: Mapped[str] = mapped_column(Text, nullable=False)
    scope: Mapped[str] = mapped_column(Text, nullable=False)
    criteria: Mapped[str] = mapped_column(Text, nullable=False)
    risks_json: Mapped[str] = mapped_column(Text, nullable=False)
    audit_programme_json: Mapped[str] = mapped_column(Text, nullable=False)
    evidence_requirements_json: Mapped[str] = mapped_column(Text, nullable=False)
    prepared_by: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, onupdate=utc_now)


class PurchaseAuditException(Base):
    __tablename__ = "purchase_audit_exceptions"
    __table_args__ = (UniqueConstraint("engagement_id", "exception_id"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    exception_id: Mapped[str] = mapped_column(String(40), nullable=False)
    engagement_id: Mapped[int] = mapped_column(ForeignKey("engagements.id"), nullable=False, index=True)
    client_id: Mapped[int] = mapped_column(ForeignKey("clients.id"), nullable=False, index=True)
    rule: Mapped[str] = mapped_column(String(80), nullable=False)
    title: Mapped[str] = mapped_column(String(240), nullable=False)
    risk_level: Mapped[str] = mapped_column(String(24), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    recommendation: Mapped[str] = mapped_column(Text, nullable=False)
    evidence_category: Mapped[str] = mapped_column(String(40), nullable=False)
    source_document_id: Mapped[int | None] = mapped_column(ForeignKey("documents.id"))
    subject_reference: Mapped[str] = mapped_column(String(240), nullable=False, default="")
    classification: Mapped[str | None] = mapped_column(String(40))
    investigation_notes: Mapped[str] = mapped_column(Text, nullable=False, default="")
    management_explanation: Mapped[str] = mapped_column(Text, nullable=False, default="")
    corroborating_document_id: Mapped[int | None] = mapped_column(ForeignKey("documents.id"))
    investigated_by: Mapped[int | None] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, onupdate=utc_now)


class PurchaseWorkingPaper(Base):
    __tablename__ = "purchase_working_papers"
    __table_args__ = (UniqueConstraint("engagement_id", "working_paper_id"),
                      UniqueConstraint("engagement_id", "exception_record_id"))

    id: Mapped[int] = mapped_column(primary_key=True)
    working_paper_id: Mapped[str] = mapped_column(String(40), nullable=False)
    engagement_id: Mapped[int] = mapped_column(ForeignKey("engagements.id"), nullable=False, index=True)
    client_id: Mapped[int] = mapped_column(ForeignKey("clients.id"), nullable=False, index=True)
    plan_id: Mapped[int] = mapped_column(ForeignKey("purchase_audit_plans.id"), nullable=False, index=True)
    exception_record_id: Mapped[int] = mapped_column(ForeignKey("purchase_audit_exceptions.id"), nullable=False, index=True)
    exception_id: Mapped[str] = mapped_column(String(40), nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(240), nullable=False)
    audit_objective: Mapped[str] = mapped_column(Text, nullable=False)
    identified_risk: Mapped[str] = mapped_column(Text, nullable=False)
    procedure_performed: Mapped[str] = mapped_column(Text, nullable=False)
    source_document_id: Mapped[int | None] = mapped_column(ForeignKey("documents.id"))
    corroborating_document_id: Mapped[int | None] = mapped_column(ForeignKey("documents.id"))
    evidence_references_json: Mapped[str] = mapped_column(Text, nullable=False)
    population_details: Mapped[str] = mapped_column(Text, nullable=False, default="")
    sample_details: Mapped[str] = mapped_column(Text, nullable=False, default="")
    test_results: Mapped[str] = mapped_column(Text, nullable=False)
    auditor_observations: Mapped[str] = mapped_column(Text, nullable=False)
    conclusion: Mapped[str] = mapped_column(Text, nullable=False)
    conclusion_type: Mapped[str] = mapped_column(String(40), nullable=False)
    prepared_by: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False)
    prepared_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    reviewer_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"))
    review_status: Mapped[str] = mapped_column(String(24), nullable=False, default="draft")
    review_comments: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, onupdate=utc_now)


class PurchaseAuditFinding(Base):
    __tablename__ = "purchase_audit_findings"
    __table_args__ = (UniqueConstraint("engagement_id", "exception_record_id"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    finding_id: Mapped[str] = mapped_column(String(32), nullable=False, unique=True)
    engagement_id: Mapped[int] = mapped_column(ForeignKey("engagements.id"), nullable=False, index=True)
    client_id: Mapped[int] = mapped_column(ForeignKey("clients.id"), nullable=False, index=True)
    plan_id: Mapped[int] = mapped_column(ForeignKey("purchase_audit_plans.id"), nullable=False, index=True)
    exception_record_id: Mapped[int] = mapped_column(ForeignKey("purchase_audit_exceptions.id"), nullable=False, index=True)
    exception_id: Mapped[str] = mapped_column(String(40), nullable=False, index=True)
    working_paper_id: Mapped[int] = mapped_column(ForeignKey("purchase_working_papers.id"), nullable=False, index=True)
    audit_area: Mapped[str] = mapped_column(String(80), nullable=False)
    title: Mapped[str] = mapped_column(String(240), nullable=False)
    criteria: Mapped[str] = mapped_column(Text, nullable=False)
    condition: Mapped[str] = mapped_column(Text, nullable=False)
    cause: Mapped[str] = mapped_column(Text, nullable=False)
    effect: Mapped[str] = mapped_column(Text, nullable=False)
    risk_rating: Mapped[str] = mapped_column(String(16), nullable=False)
    recommendation: Mapped[str] = mapped_column(Text, nullable=False)
    management_response: Mapped[str] = mapped_column(Text, nullable=False)
    responsible_person: Mapped[str] = mapped_column(String(120), nullable=False)
    target_completion_date: Mapped[date] = mapped_column(Date, nullable=False)
    supporting_evidence_json: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="draft")
    report_draft_id: Mapped[int | None] = mapped_column(ForeignKey("drafts.id"))
    prepared_by: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, onupdate=utc_now)


class PurchaseAuditReport(Base):
    __tablename__ = "purchase_audit_reports"
    __table_args__ = (UniqueConstraint("draft_id"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    draft_id: Mapped[int] = mapped_column(ForeignKey("drafts.id"), nullable=False, index=True)
    engagement_id: Mapped[int] = mapped_column(ForeignKey("engagements.id"), nullable=False, index=True)
    client_id: Mapped[int] = mapped_column(ForeignKey("clients.id"), nullable=False, index=True)
    finding_ids_json: Mapped[str] = mapped_column(Text, nullable=False)
    prepared_by: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class SalesAuditException(Base):
    __tablename__ = "sales_audit_exceptions"
    __table_args__ = (UniqueConstraint("engagement_id", "exception_id"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    exception_id: Mapped[str] = mapped_column(String(24), nullable=False)
    engagement_id: Mapped[int] = mapped_column(ForeignKey("engagements.id"), nullable=False, index=True)
    client_id: Mapped[int] = mapped_column(ForeignKey("clients.id"), nullable=False, index=True)
    rule: Mapped[str] = mapped_column(String(80), nullable=False)
    title: Mapped[str] = mapped_column(String(240), nullable=False)
    risk_level: Mapped[str] = mapped_column(String(24), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    recommendation: Mapped[str] = mapped_column(Text, nullable=False)
    evidence_category: Mapped[str] = mapped_column(String(40), nullable=False)
    source_document_id: Mapped[int | None] = mapped_column(ForeignKey("documents.id"))
    transaction_reference: Mapped[str] = mapped_column(String(120), nullable=False, default="")
    classification: Mapped[str | None] = mapped_column(String(40))
    investigation_notes: Mapped[str] = mapped_column(Text, nullable=False, default="")
    management_explanation: Mapped[str] = mapped_column(Text, nullable=False, default="")
    corroborating_document_id: Mapped[int | None] = mapped_column(ForeignKey("documents.id"))
    investigated_by: Mapped[int | None] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, onupdate=utc_now)


class SalesWorkingPaper(Base):
    __tablename__ = "sales_working_papers"
    __table_args__ = (UniqueConstraint("engagement_id", "working_paper_id"), UniqueConstraint("engagement_id", "exception_record_id"))

    id: Mapped[int] = mapped_column(primary_key=True)
    working_paper_id: Mapped[str] = mapped_column(String(32), nullable=False)
    engagement_id: Mapped[int] = mapped_column(ForeignKey("engagements.id"), nullable=False, index=True)
    client_id: Mapped[int] = mapped_column(ForeignKey("clients.id"), nullable=False, index=True)
    plan_id: Mapped[int] = mapped_column(ForeignKey("sales_audit_plans.id"), nullable=False)
    exception_record_id: Mapped[int] = mapped_column(ForeignKey("sales_audit_exceptions.id"), nullable=False, index=True)
    exception_id: Mapped[str] = mapped_column(String(24), nullable=False, index=True)
    audit_area: Mapped[str] = mapped_column(String(80), nullable=False)
    audit_objective: Mapped[str] = mapped_column(Text, nullable=False)
    identified_risk: Mapped[str] = mapped_column(Text, nullable=False)
    expected_control: Mapped[str] = mapped_column(Text, nullable=False)
    procedure_performed: Mapped[str] = mapped_column(Text, nullable=False)
    evidence_references_json: Mapped[str] = mapped_column(Text, nullable=False)
    population_details: Mapped[str] = mapped_column(Text, nullable=False, default="")
    sample_details: Mapped[str] = mapped_column(Text, nullable=False, default="")
    test_results: Mapped[str] = mapped_column(Text, nullable=False, default="")
    auditor_observations: Mapped[str] = mapped_column(Text, nullable=False, default="")
    investigation_details: Mapped[str] = mapped_column(Text, nullable=False, default="")
    conclusion: Mapped[str] = mapped_column(Text, nullable=False, default="")
    conclusion_type: Mapped[str] = mapped_column(String(40), nullable=False, default="pending")
    prepared_by: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False)
    prepared_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    reviewer_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"))
    review_status: Mapped[str] = mapped_column(String(24), nullable=False, default="draft")
    review_comments: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, onupdate=utc_now)


class SalesAuditFinding(Base):
    __tablename__ = "sales_audit_findings"
    __table_args__ = (UniqueConstraint("engagement_id", "working_paper_id"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    finding_id: Mapped[str] = mapped_column(String(32), nullable=False, unique=True)
    engagement_id: Mapped[int] = mapped_column(ForeignKey("engagements.id"), nullable=False, index=True)
    client_id: Mapped[int] = mapped_column(ForeignKey("clients.id"), nullable=False, index=True)
    exception_record_id: Mapped[int] = mapped_column(ForeignKey("sales_audit_exceptions.id"), nullable=False, index=True)
    exception_id: Mapped[str] = mapped_column(String(24), nullable=False)
    working_paper_id: Mapped[int] = mapped_column(ForeignKey("sales_working_papers.id"), nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(240), nullable=False)
    audit_area: Mapped[str] = mapped_column(String(80), nullable=False)
    criteria: Mapped[str] = mapped_column(Text, nullable=False, default="")
    condition: Mapped[str] = mapped_column(Text, nullable=False, default="")
    cause: Mapped[str] = mapped_column(Text, nullable=False, default="")
    effect: Mapped[str] = mapped_column(Text, nullable=False, default="")
    risk_rating: Mapped[str] = mapped_column(String(16), nullable=False, default="Medium")
    recommendation: Mapped[str] = mapped_column(Text, nullable=False, default="")
    management_response: Mapped[str] = mapped_column(Text, nullable=False, default="")
    responsible_person: Mapped[str] = mapped_column(String(120), nullable=False, default="")
    target_completion_date: Mapped[date | None] = mapped_column(Date)
    supporting_evidence_json: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="draft")
    report_draft_id: Mapped[int | None] = mapped_column(ForeignKey("drafts.id"))
    prepared_by: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, onupdate=utc_now)

class CorporateDocumentProfile(Base):
    __tablename__ = "corporate_document_profiles"

    document_id: Mapped[int] = mapped_column(ForeignKey("documents.id"), primary_key=True)
    kind: Mapped[str] = mapped_column(String(80), nullable=False)


class ComplianceTask(Base):
    __tablename__ = "compliance_tasks"

    id: Mapped[int] = mapped_column(primary_key=True)
    engagement_id: Mapped[int] = mapped_column(ForeignKey("engagements.id"), nullable=False, index=True)
    created_by: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False)
    title: Mapped[str] = mapped_column(String(160), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    due_date: Mapped[date] = mapped_column(Date, nullable=False)
    source_kind: Mapped[str] = mapped_column(String(24), nullable=False)
    source_reference: Mapped[str] = mapped_column(Text, nullable=False)
    source_document_id: Mapped[int | None] = mapped_column(ForeignKey("documents.id"))
    evidence: Mapped[str | None] = mapped_column(Text)
    evidence_document_id: Mapped[int | None] = mapped_column(ForeignKey("documents.id"))
    completed_date: Mapped[date | None] = mapped_column(Date)
    completed_by: Mapped[int | None] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class DeletionRequest(Base):
    __tablename__ = "deletion_requests"
    __table_args__ = (UniqueConstraint("client_id"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    client_id: Mapped[int] = mapped_column(ForeignKey("clients.id"), nullable=False)
    authorized_by: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False)
    authorized_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="authorized")
    executed_by: Mapped[int | None] = mapped_column(ForeignKey("users.id"))
    attempted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class Draft(Base):
    __tablename__ = "drafts"

    id: Mapped[int] = mapped_column(primary_key=True)
    client_id: Mapped[int] = mapped_column(ForeignKey("clients.id"), nullable=False)
    service_line: Mapped[str] = mapped_column(String(40), nullable=False)
    draft_type: Mapped[str] = mapped_column(String(40), nullable=False)
    content: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="draft")
    prepared_by: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, onupdate=utc_now)


class AuditFeeProposal(Base):
    __tablename__ = "audit_fee_proposals"
    __table_args__ = (UniqueConstraint("draft_id"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    draft_id: Mapped[int] = mapped_column(ForeignKey("drafts.id"), nullable=False)
    prepared_by: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False)
    version: Mapped[int] = mapped_column(nullable=False, default=1)
    planning_hours: Mapped[Decimal] = mapped_column(Numeric(8, 2), nullable=False)
    fieldwork_hours: Mapped[Decimal] = mapped_column(Numeric(8, 2), nullable=False)
    review_hours: Mapped[Decimal] = mapped_column(Numeric(8, 2), nullable=False)
    reporting_hours: Mapped[Decimal] = mapped_column(Numeric(8, 2), nullable=False)
    hourly_rate: Mapped[Decimal] = mapped_column(Numeric(10, 2), nullable=False)
    direct_costs: Mapped[Decimal] = mapped_column(Numeric(10, 2), nullable=False, default=0)
    total_hours: Mapped[Decimal] = mapped_column(Numeric(9, 2), nullable=False)
    total_fee: Mapped[Decimal] = mapped_column(Numeric(12, 2), nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="draft")
    reviewer_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"))
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    review_comments: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, onupdate=utc_now)


class AuditTaskReminder(Base):
    __tablename__ = "audit_task_reminders"
    __table_args__ = (UniqueConstraint("draft_id"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    draft_id: Mapped[int] = mapped_column(ForeignKey("drafts.id"), nullable=False)
    set_by: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False)
    due_date: Mapped[date] = mapped_column(Date, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, onupdate=utc_now)


class AuditGenerationJob(Base):
    __tablename__ = "audit_generation_jobs"

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False, index=True)
    document_id: Mapped[int] = mapped_column(ForeignKey("documents.id"), nullable=False)
    client_id: Mapped[int] = mapped_column(ForeignKey("clients.id"), nullable=False)
    service_line: Mapped[str] = mapped_column(String(40), nullable=False)
    audit_focus: Mapped[str] = mapped_column(String(24), nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="queued", index=True)
    draft_id: Mapped[int | None] = mapped_column(ForeignKey("drafts.id"))
    error_message: Mapped[str] = mapped_column(String(240), nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, onupdate=utc_now)


class DraftCitation(Base):
    __tablename__ = "draft_citations"

    id: Mapped[int] = mapped_column(primary_key=True)
    draft_id: Mapped[int] = mapped_column(ForeignKey("drafts.id"), nullable=False)
    document_id: Mapped[int] = mapped_column(ForeignKey("documents.id"), nullable=False)
    chunk_id: Mapped[str] = mapped_column(String(120), nullable=False)
    source_excerpt: Mapped[str] = mapped_column(Text, nullable=False)


class Approval(Base):
    __tablename__ = "approvals"

    id: Mapped[int] = mapped_column(primary_key=True)
    draft_id: Mapped[int] = mapped_column(ForeignKey("drafts.id"), nullable=False)
    reviewer_id: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False)
    decision: Mapped[str] = mapped_column(String(24), nullable=False)
    comments: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class ReportVersion(Base):
    __tablename__ = "report_versions"
    __table_args__ = (UniqueConstraint("draft_id", "number"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    draft_id: Mapped[int] = mapped_column(ForeignKey("drafts.id"), nullable=False)
    number: Mapped[int] = mapped_column(nullable=False)
    content: Mapped[str] = mapped_column(Text, nullable=False)
    citations: Mapped[list[dict]] = mapped_column(JSON, nullable=False)
    submitted_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class ReportReviewVersion(Base):
    __tablename__ = "report_review_versions"

    approval_id: Mapped[int] = mapped_column(ForeignKey("approvals.id"), primary_key=True)
    version_id: Mapped[int] = mapped_column(ForeignKey("report_versions.id"), nullable=False, index=True)


class AuditLog(Base):
    __tablename__ = "audit_log"

    id: Mapped[int] = mapped_column(primary_key=True)
    actor_user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"))
    event_type: Mapped[str] = mapped_column(String(80), nullable=False)
    metadata_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    previous_hash: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    entry_hash: Mapped[str] = mapped_column(String(64), nullable=False, default="")
