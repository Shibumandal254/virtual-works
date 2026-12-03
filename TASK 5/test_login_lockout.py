import unittest

from login_lockout import (
    DEMO_PASSWORD,
    DEMO_USERNAME,
    LOCKOUT_SECONDS,
    MAX_FAILURES,
    LoginGuard,
)


class LoginGuardTests(unittest.TestCase):
    def setUp(self) -> None:
        self.now = 100.0
        self.guard = LoginGuard(clock=lambda: self.now)

    def test_locks_after_fixed_failures_and_expires(self) -> None:
        for remaining in range(MAX_FAILURES - 1, 0, -1):
            result = self.guard.authenticate(DEMO_USERNAME, "wrong")
            self.assertEqual(result.status, "invalid")
            self.assertEqual(result.remaining_attempts, remaining)

        locked = self.guard.authenticate(DEMO_USERNAME, "wrong")
        self.assertEqual(locked.status, "locked")
        self.assertEqual(locked.retry_after, LOCKOUT_SECONDS)
        self.assertEqual(
            self.guard.authenticate(DEMO_USERNAME, DEMO_PASSWORD).status, "locked"
        )

        self.now += LOCKOUT_SECONDS
        self.assertEqual(
            self.guard.authenticate(DEMO_USERNAME, DEMO_PASSWORD).status, "success"
        )

    def test_success_clears_prior_failures(self) -> None:
        self.guard.authenticate(DEMO_USERNAME, "wrong")
        self.assertEqual(
            self.guard.authenticate(DEMO_USERNAME, DEMO_PASSWORD).status, "success"
        )
        result = self.guard.authenticate(DEMO_USERNAME, "wrong")
        self.assertEqual(result.status, "invalid")
        self.assertEqual(result.remaining_attempts, MAX_FAILURES - 1)

    def test_attempts_are_tracked_per_username(self) -> None:
        for _ in range(MAX_FAILURES):
            self.guard.authenticate("unknown", "wrong")

        self.assertEqual(
            self.guard.authenticate(DEMO_USERNAME, DEMO_PASSWORD).status, "success"
        )


if __name__ == "__main__":
    unittest.main()
