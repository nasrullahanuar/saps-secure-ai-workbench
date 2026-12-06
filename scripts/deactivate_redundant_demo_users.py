"""Suspend the two superseded demo accounts while retaining their history."""

import argparse
import json
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.engine import URL
from sqlalchemy.orm import Session

from app.audit_chain import verify_audit_chain
from app.auth import revoke_sessions
from app.database import begin_write, make_engine
from app.models import AuditLog, User

REDUNDANT_ACCOUNTS = {"demo_system_audit_97a73e", "demo_partner_a832b5"}


def deactivate(path: Path) -> list[str]:
    if not path.is_file():
        raise FileNotFoundError(path)
    engine = make_engine(URL.create("sqlite", database=str(path.resolve())).render_as_string(hide_password=False))
    changed = []
    try:
        with Session(engine) as session, session.begin():
            begin_write(session)
            valid, message = verify_audit_chain(session)
            if not valid:
                raise ValueError(message)
            accounts = session.scalars(select(User).where(
                User.username.in_(REDUNDANT_ACCOUNTS),
            ).order_by(User.id)).all()
            if {account.username for account in accounts} != REDUNDANT_ACCOUNTS:
                raise ValueError("The two expected redundant demo accounts were not found.")
            for account in accounts:
                if account.is_active:
                    account.is_active = False
                    revoke_sessions(session, account.id)
                    session.add(AuditLog(
                        event_type="user_status_changed",
                        metadata_json=json.dumps({
                            "user_id": account.id, "is_active": False, "reason": "demo_account_consolidation",
                        }, sort_keys=True),
                    ))
                    changed.append(account.username)
    finally:
        engine.dispose()
    return changed


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("database", type=Path)
    args = parser.parse_args()
    changed = deactivate(args.database)
    print("Deactivated: " + ", ".join(changed) if changed else "Both redundant demo accounts are already inactive.")
