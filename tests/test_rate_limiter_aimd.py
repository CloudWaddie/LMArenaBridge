"""AIMD behaviour of the per-account upstream rate limiter."""

import time
from unittest.mock import patch

from src.rate_limiter import AccountRateLimiter
from tests._stream_test_utils import BaseBridgeTest

SETTINGS = {
    "enabled": True,
    "per_account": True,
    "initial": 3,
    "min": 1,
    "max": 6,
    "window": 60.0,
    "increase_after": 10,
    "decrease_factor": 0.5,
}


class TestRateLimiterAIMD(BaseBridgeTest):
    def _limiter(self) -> AccountRateLimiter:
        return AccountRateLimiter()

    async def test_429_halves_the_limit(self) -> None:
        limiter = self._limiter()
        with (
            patch.object(AccountRateLimiter, "_settings", staticmethod(lambda: dict(SETTINGS))),
            patch("src.rate_limiter._log"),
        ):
            self.assertEqual(limiter.current_limit("acc"), 3)
            limiter.note_429("acc", retry_after=57)
            self.assertEqual(limiter.current_limit("acc"), 1)  # floor(3 * 0.5)

    async def test_429_floors_at_min(self) -> None:
        limiter = self._limiter()
        with (
            patch.object(AccountRateLimiter, "_settings", staticmethod(lambda: dict(SETTINGS))),
            patch("src.rate_limiter._log"),
        ):
            limiter.note_429("acc", retry_after=3)
            limiter.note_429("acc", retry_after=3)
            self.assertEqual(limiter.current_limit("acc"), 1)
            self.assertGreaterEqual(limiter.current_limit("acc"), SETTINGS["min"])

    async def test_429_sets_retry_after_cooldown(self) -> None:
        limiter = self._limiter()
        with (
            patch.object(AccountRateLimiter, "_settings", staticmethod(lambda: dict(SETTINGS))),
            patch("src.rate_limiter._log"),
        ):
            wait = limiter.note_429("acc", retry_after="57")
            self.assertEqual(wait, 57.0)
            self.assertGreater(limiter._blocked_until["acc"], time.monotonic())
            # A second, shorter 429 never shortens an active cooldown.
            limiter.note_429("acc", retry_after="3")
            self.assertGreaterEqual(limiter._blocked_until["acc"] - time.monotonic(), 50)

    async def test_successes_grow_the_limit(self) -> None:
        limiter = self._limiter()
        with (
            patch.object(AccountRateLimiter, "_settings", staticmethod(lambda: dict(SETTINGS))),
            patch("src.rate_limiter._log"),
        ):
            limiter.note_429("acc", retry_after=1)  # 3 -> 1
            for _ in range(SETTINGS["increase_after"]):
                limiter.note_success("acc")
            self.assertEqual(limiter.current_limit("acc"), 2)

    async def test_success_growth_caps_at_max(self) -> None:
        limiter = self._limiter()
        with (
            patch.object(AccountRateLimiter, "_settings", staticmethod(lambda: dict(SETTINGS))),
            patch("src.rate_limiter._log"),
        ):
            for _ in range(50):
                for _ in range(SETTINGS["increase_after"]):
                    limiter.note_success("acc")
            self.assertEqual(limiter.current_limit("acc"), SETTINGS["max"])

    async def test_idle_resets_adaptation(self) -> None:
        limiter = self._limiter()
        with (
            patch.object(AccountRateLimiter, "_settings", staticmethod(lambda: dict(SETTINGS))),
            patch("src.rate_limiter._log"),
        ):
            limiter.note_429("acc", retry_after=1)
            self.assertEqual(limiter.current_limit("acc"), 1)
            # Pretend the account has been idle for a long time.
            limiter._last_activity["acc"] = time.monotonic() - SETTINGS["window"] * 10
            self.assertEqual(limiter.current_limit("acc"), SETTINGS["initial"])

    async def test_global_mode_shares_one_bucket(self) -> None:
        limiter = self._limiter()
        settings = dict(SETTINGS, per_account=False)
        with (
            patch.object(AccountRateLimiter, "_settings", staticmethod(lambda: dict(settings))),
            patch("src.rate_limiter._log"),
        ):
            limiter.note_429("acc-a", retry_after=1)
            self.assertEqual(limiter.current_limit("acc-b"), 1)
