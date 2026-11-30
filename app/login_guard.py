"""Slow password guessing and reject reused one-time codes (in memory, single process)."""

import time

MAX_FAILURES = 5
LOCK_SECONDS = 300


class LoginGuard:
    def __init__(self):
        self._failures: dict[str, list[float]] = {}
        self._last_totp_step: dict[int, int] = {}

    def is_locked(self, username: str) -> bool:
        self._drop_expired()
        return len(self._failures.get(username.casefold(), [])) >= MAX_FAILURES

    def record_failure(self, username: str) -> None:
        self._failures.setdefault(username.casefold(), []).append(time.time())

    def record_success(self, username: str) -> None:
        self._failures.pop(username.casefold(), None)

    def claim_totp_step(self, user_id: int, step: int) -> bool:
        """Accept each 30-second code once; an older or repeated code is refused."""
        if step <= self._last_totp_step.get(user_id, -1):
            return False
        self._last_totp_step[user_id] = step
        return True

    def _drop_expired(self) -> None:
        cutoff = time.time() - LOCK_SECONDS
        recent = {name: [t for t in times if t > cutoff] for name, times in self._failures.items()}
        self._failures = {name: times for name, times in recent.items() if times}
