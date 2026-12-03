"""Authentication logic for the local failed-login lockout demonstration."""

import hashlib
import hmac
import secrets
import threading
import time
from dataclasses import dataclass
from math import ceil
from typing import Callable


DEMO_USERNAME = "demo"
DEMO_PASSWORD = "demo-pass-123"
MAX_FAILURES = 3
LOCKOUT_SECONDS = 30
PBKDF2_ITERATIONS = 310_000


@dataclass(frozen=True)
class LoginResult:
    status: str
    remaining_attempts: int = 0
    retry_after: int = 0


@dataclass
class _AttemptRecord:
    failures: int = 0
    locked_until: float = 0


class LoginGuard:
    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._salt = secrets.token_bytes(16)
        self._password_hash = self._hash_password(DEMO_PASSWORD)
        self._attempts: dict[str, _AttemptRecord] = {}
        self._lock = threading.Lock()

    def _hash_password(self, password: str) -> bytes:
        return hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), self._salt, PBKDF2_ITERATIONS
        )

    def authenticate(self, username: str, password: str) -> LoginResult:
        account = username.strip().casefold()
        now = self._clock()

        with self._lock:
            record = self._attempts.get(account)
            if record and record.locked_until > now:
                return LoginResult("locked", retry_after=ceil(record.locked_until - now))
            if record and record.locked_until:
                del self._attempts[account]

        password_hash = self._hash_password(password)
        password_matches = hmac.compare_digest(password_hash, self._password_hash)
        credentials_match = account == DEMO_USERNAME and password_matches

        with self._lock:
            now = self._clock()
            record = self._attempts.get(account)
            if record and record.locked_until > now:
                return LoginResult("locked", retry_after=ceil(record.locked_until - now))
            if record and record.locked_until:
                del self._attempts[account]
                record = None

            if credentials_match:
                self._attempts.pop(account, None)
                return LoginResult("success")

            if record is None:
                record = _AttemptRecord()
                self._attempts[account] = record
            record.failures += 1

            if record.failures >= MAX_FAILURES:
                record.locked_until = now + LOCKOUT_SECONDS
                return LoginResult("locked", retry_after=LOCKOUT_SECONDS)

            return LoginResult(
                "invalid", remaining_attempts=MAX_FAILURES - record.failures
            )
