"""Explicitly add report submission history to an existing SQLite database."""

import argparse
from pathlib import Path

from sqlalchemy import create_engine, inspect
from sqlalchemy.engine import URL
from sqlalchemy.orm import Session

from app.audit_chain import verify_audit_chain
from app.models import AccountSessionState, AuditGenerationJob, AuditTaskReminder, ComplianceTask, CorporateDocumentProfile, DeletionRequest, ReportReviewVersion, ReportVersion


def migrate(path: Path, *, administration: bool = False, cosec: bool = False) -> None:
    if not path.is_file():
        raise FileNotFoundError(path)
    engine = create_engine(URL.create("sqlite", database=str(path.resolve())))
    try:
        with engine.begin() as connection:
            connection.exec_driver_sql("BEGIN IMMEDIATE")
            schema = inspect(connection)
            required = {"drafts", "approvals", "draft_citations", "audit_log"}
            if not required.issubset(schema.get_table_names()):
                raise ValueError("The selected file does not contain the workbench schema.")
            if connection.exec_driver_sql("PRAGMA foreign_key_check").first() is not None:
                raise ValueError("The database contains foreign-key violations.")
            with Session(bind=connection) as session:
                valid, message = verify_audit_chain(session)
                if not valid:
                    raise ValueError(message)
            ReportVersion.__table__.create(connection, checkfirst=True)
            ReportReviewVersion.__table__.create(connection, checkfirst=True)
            AuditTaskReminder.__table__.create(connection, checkfirst=True)
            AuditGenerationJob.__table__.create(connection, checkfirst=True)
            if administration or cosec:
                AccountSessionState.__table__.create(connection, checkfirst=True)
                DeletionRequest.__table__.create(connection, checkfirst=True)
            if cosec:
                CorporateDocumentProfile.__table__.create(connection, checkfirst=True)
                ComplianceTask.__table__.create(connection, checkfirst=True)
    finally:
        engine.dispose()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("database", type=Path)
    args = parser.parse_args()
    migrate(args.database)
    print("Report workflow schema verified.")
