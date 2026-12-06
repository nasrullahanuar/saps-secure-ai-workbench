"""Database engine and schema initialization helpers."""

from pathlib import Path

from sqlalchemy import create_engine, inspect
from sqlalchemy.orm import Session, sessionmaker

from app.audit_chain import initialize_audit_chain
from app.config import get_settings
from app.models import AccountSessionState, Base, ComplianceTask, CorporateDocumentProfile, DeletionRequest, Draft, ReportReviewVersion, ReportVersion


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
    initialize_audit_chain(engine)
    return sessionmaker(bind=engine, expire_on_commit=False)


def begin_write(session: Session) -> None:
    """Take SQLite's write reservation before checking and changing a workspace."""
    connection = session.connection()
    if not connection.connection.driver_connection.in_transaction:
        connection.exec_driver_sql("BEGIN IMMEDIATE")
