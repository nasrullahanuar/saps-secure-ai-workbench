"""Password and time-based one-time password verification."""

import secrets
import time

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError
import pyotp

password_hasher = PasswordHasher()
# Checked when a username is unknown, so response time does not reveal which accounts exist.
UNKNOWN_USER_HASH = password_hasher.hash(secrets.token_urlsafe(24))


def hash_password(password: str) -> str:
    return password_hasher.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    try:
        return password_hasher.verify(password_hash, password)
    except (InvalidHashError, VerifyMismatchError):
        return False


def matching_totp_step(secret: str | None, code: str) -> int | None:
    """Return the 30-second step this code belongs to (allowing one step of clock drift), or None."""
    if not secret or not code.isascii() or not code.isdigit() or len(code) != 6:
        return None
    totp = pyotp.TOTP(secret)
    now = int(time.time()) // totp.interval
    return next((step for step in (now, now - 1, now + 1)
                 if secrets.compare_digest(totp.generate_otp(step), code)), None)
