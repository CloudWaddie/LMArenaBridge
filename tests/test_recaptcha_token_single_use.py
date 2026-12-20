"""Race test: reCAPTCHA v3 tokens are single-use and must never be shared.

Several parallel requests used to receive the same cached token, so all but one
upstream request failed with ``403 recaptcha validation failed``.
"""

import asyncio
import os
import time
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from src import main, recaptcha


class RecaptchaTokenSingleUseTest(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        # The production backoff/caching path is skipped while pytest runs, so
        # hide the marker for the duration of this test.
        self._pytest_env = os.environ.pop("PYTEST_CURRENT_TEST", None)
        recaptcha._claimed_recaptcha_tokens.clear()
        recaptcha._recaptcha_consecutive_failures = 0
        recaptcha._recaptcha_retry_not_before = 0.0
        recaptcha._recaptcha_minted_at = time.monotonic()
        main.RECAPTCHA_TOKEN = "shared-token"
        main.RECAPTCHA_EXPIRY = datetime.now(timezone.utc) + timedelta(seconds=120)

    def tearDown(self) -> None:
        main.RECAPTCHA_TOKEN = None
        recaptcha._claimed_recaptcha_tokens.clear()
        recaptcha._recaptcha_consecutive_failures = 0
        recaptcha._recaptcha_retry_not_before = 0.0
        if self._pytest_env is not None:
            os.environ["PYTEST_CURRENT_TEST"] = self._pytest_env

    async def test_parallel_refresh_never_shares_one_token(self) -> None:
        mint_count = 0

        async def fake_mint() -> str:
            nonlocal mint_count
            mint_count += 1
            return f"minted-{mint_count}"

        with patch.object(recaptcha, "get_recaptcha_v3_token", fake_mint):
            results = await asyncio.gather(
                recaptcha.refresh_recaptcha_token(),
                recaptcha.refresh_recaptcha_token(),
                recaptcha.refresh_recaptcha_token(),
            )

        # The cached token goes to exactly one request; the others mint their own.
        self.assertEqual(len(set(results)), 3, results)
        self.assertIn("shared-token", results)
        self.assertEqual(mint_count, 2, results)

    async def test_force_new_does_not_hand_out_a_claimed_token(self) -> None:
        mint_count = 0

        async def fake_mint() -> str:
            nonlocal mint_count
            mint_count += 1
            return f"forced-{mint_count}"

        with patch.object(recaptcha, "get_recaptcha_v3_token", fake_mint):
            first = await recaptcha.refresh_recaptcha_token(force_new=True)
            second = await recaptcha.refresh_recaptcha_token(force_new=True)

        self.assertNotEqual(first, second)
        self.assertEqual(mint_count, 1)


if __name__ == "__main__":
    unittest.main()
