"""Password and time-based one-time password verification."""

import secrets

from sqlalchemy.dialects.sqlite import insert
from sqlalchemy.orm import Session

from app.models import AccountSessionState, User

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError
import pyotp

password_hasher = PasswordHasher()


def hash_password(password: str) -> str:
    return password_hasher.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    try:
        return password_hasher.verify(password_hash, password)
    except (InvalidHashError, VerifyMismatchError):
        return False


def verify_totp(secret: str | None, code: str) -> bool:
    if not secret or not code.isdigit() or len(code) != 6:
        return False
    return pyotp.TOTP(secret).verify(code, valid_window=1)


def verify_credentials(user: User, password: str, code: str, *, mfa_required: bool) -> bool:
    return verify_password(user.password_hash, password) and (
        not mfa_required or verify_totp(user.totp_secret, code)
    )


def session_generation(session: Session, user_id: int) -> str:
    state = session.get(AccountSessionState, user_id)
    return state.generation if state else ""


def revoke_sessions(session: Session, user_id: int) -> None:
    generation = secrets.token_urlsafe(24)
    session.execute(
        insert(AccountSessionState).values(user_id=user_id, generation=generation)
        .on_conflict_do_update(index_elements=["user_id"], set_={"generation": generation})
    )
