"""Authenticate an active IT operator for offline local maintenance."""

from getpass import getpass
import json

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.auth import verify_credentials
from app.config import get_settings
from app.database import begin_write, make_engine
from app.models import AuditLog, User


def authenticate_it(database_url: str, action: str) -> tuple[int, str]:
    username = input("IT administrator username: ").strip()
    password = getpass("Password: ")
    require_mfa = get_settings().mfa_required
    code = getpass("One-time MFA code: ") if require_mfa else ""
    engine = make_engine(database_url)
    try:
        with Session(engine) as session:
            begin_write(session)
            account = session.scalar(select(User).where(
                User.username == username, User.role == "it_admin", User.is_active.is_(True),
            ))
            allowed = account and verify_credentials(account, password, code, mfa_required=require_mfa)
            session.add(AuditLog(
                actor_user_id=account.id if allowed else None,
                event_type="maintenance_authorized" if allowed else "maintenance_denied",
                metadata_json=json.dumps({"action": action, "method": "password_totp" if require_mfa else "password_only_demo"}, sort_keys=True),
            ))
            session.commit()
            if not allowed:
                raise PermissionError("Active IT administrator authentication is required.")
            return account.id, account.username
    finally:
        engine.dispose()
