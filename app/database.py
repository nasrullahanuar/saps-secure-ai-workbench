"""Database engine and schema initialization helpers."""

from pathlib import Path

from sqlalchemy import create_engine, inspect
from sqlalchemy.orm import Session, sessionmaker

from app.audit_chain import initialize_audit_chain
from app.config import get_settings
from app.models import AccountSessionState, Base, ComplianceTask, CorporateDocumentProfile, DbmsEvidence, DeletionRequest, Draft, HrAuditPlan, ReportReviewVersion, ReportVersion


def _migrate_hr_evidence_columns(engine) -> None:
    """Add HR evidence quality columns in place, preserving all existing rows."""
    inspector = inspect(engine)
    if not inspector.has_table(DbmsEvidence.__tablename__):
        return
    existing = {column["name"] for column in inspector.get_columns(DbmsEvidence.__tablename__)}
    additions = {
        "upload_status": "VARCHAR(24) NOT NULL DEFAULT 'accepted'",
        "record_count": "INTEGER NOT NULL DEFAULT 0",
        "duplicate_count": "INTEGER NOT NULL DEFAULT 0",
        "invalid_row_count": "INTEGER NOT NULL DEFAULT 0",
        "missing_columns": "TEXT NOT NULL DEFAULT ''",
    }
    with engine.begin() as connection:
        for name, definition in additions.items():
            if name not in existing:
                connection.exec_driver_sql(f'ALTER TABLE dbms_evidence ADD COLUMN "{name}" {definition}')


def _ensure_hr_plan_table(engine) -> None:
    HrAuditPlan.__table__.create(engine, checkfirst=True)


def _migrate_engagement_review_partner(engine) -> None:
    """Add an optional reviewer link and safely infer only unambiguous legacy assignments."""
    inspector = inspect(engine)
    if not inspector.has_table("engagements"):
        return
    existing = {column["name"] for column in inspector.get_columns("engagements")}
    with engine.begin() as connection:
        if "review_partner_id" not in existing:
            connection.exec_driver_sql(
                'ALTER TABLE engagements ADD COLUMN "review_partner_id" INTEGER REFERENCES users(id)'
            )
        connection.exec_driver_sql(
            """UPDATE engagements
               SET review_partner_id = (
                 SELECT partner_engagement.user_id
                 FROM engagements AS partner_engagement
                 JOIN users AS partner ON partner.id = partner_engagement.user_id
                 WHERE partner_engagement.client_id = engagements.client_id
                   AND partner_engagement.service_line = 'audit'
                   AND partner_engagement.status = 'active'
                   AND partner.role = 'partner'
                   AND (SELECT COUNT(*) FROM engagements AS candidates
                        JOIN users AS candidate_user ON candidate_user.id = candidates.user_id
                        WHERE candidates.client_id = engagements.client_id
                          AND candidates.service_line = 'audit'
                          AND candidates.status = 'active'
                          AND candidate_user.role = 'partner') = 1
               )
               WHERE engagements.service_line = 'audit'
                 AND engagements.status = 'active'
                 AND engagements.review_partner_id IS NULL
                 AND EXISTS (
                   SELECT 1 FROM users AS staff
                   WHERE staff.id = engagements.user_id AND staff.role = 'audit_staff'
                 )
                 AND (SELECT COUNT(*) FROM engagements AS candidates
                      JOIN users AS candidate_user ON candidate_user.id = candidates.user_id
                      WHERE candidates.client_id = engagements.client_id
                        AND candidates.service_line = 'audit'
                        AND candidates.status = 'active'
                        AND candidate_user.role = 'partner') = 1"""
        )


def make_engine(database_url: str | None = None):
    url = database_url or get_settings().database_url
    if url.startswith("sqlite:///") and url != "sqlite:///:memory:":
        db_path = Path(url.removeprefix("sqlite:///"))
        if not db_path.is_absolute():
            db_path = Path.cwd() / db_path
        db_path.parent.mkdir(parents=True, exist_ok=True)
    connect_args = {"check_same_thread": False} if url.startswith("sqlite") else {}
    return create_engine(url, connect_args=connect_args)


def initialize_database(database_url: str | None = None) -> sessionmaker[Session]:
    engine = make_engine(database_url)
    if inspect(engine).has_table(Draft.__tablename__):
        migration_tables = {
            ReportVersion.__table__, ReportReviewVersion.__table__,
            AccountSessionState.__table__, DeletionRequest.__table__,
            ComplianceTask.__table__, CorporateDocumentProfile.__table__,
        }
        Base.metadata.create_all(engine, tables=[
            table for table in Base.metadata.sorted_tables if table not in migration_tables
        ])
    else:
        Base.metadata.create_all(engine)
    _migrate_hr_evidence_columns(engine)
    _ensure_hr_plan_table(engine)
    _migrate_engagement_review_partner(engine)
    initialize_audit_chain(engine)
    return sessionmaker(bind=engine, expire_on_commit=False)


def begin_write(session: Session) -> None:
    """Take SQLite's write reservation before checking and changing a workspace."""
    connection = session.connection()
    if not connection.connection.driver_connection.in_transaction:
        connection.exec_driver_sql("BEGIN IMMEDIATE")
