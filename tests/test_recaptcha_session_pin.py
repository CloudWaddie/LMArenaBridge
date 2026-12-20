"""The reCAPTCHA token must be tied to the arena session that minted it.

A token minted in session X and sent with session Y is rejected upstream
(``403 recaptcha validation failed`` / ``401``), so the mint/send session is
tracked per token and the request re-mints when they differ.
"""

import os
import time
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock, patch

from src import main, recaptcha


class RecaptchaSessionPinTest(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self._pytest_env = os.environ.pop("PYTEST_CURRENT_TEST", None)
        recaptcha._claimed_recaptcha_tokens.clear()
        recaptcha._TOKEN_SESSION_FP.clear()
        recaptcha._recaptcha_consecutive_failures = 0
        recaptcha._recaptcha_retry_not_before = 0.0
        recaptcha._recaptcha_minted_at = 0.0
        main.RECAPTCHA_TOKEN = None
        main.RECAPTCHA_EXPIRY = datetime.now(timezone.utc) - timedelta(days=1)

    def tearDown(self) -> None:
        main.RECAPTCHA_TOKEN = None
        recaptcha._claimed_recaptcha_tokens.clear()
        recaptcha._TOKEN_SESSION_FP.clear()
        recaptcha._REQUEST_SESSION_TOKEN.set("")
        if self._pytest_env is not None:
            os.environ["PYTEST_CURRENT_TEST"] = self._pytest_env

    async def test_token_is_attributed_to_the_pinned_session(self) -> None:
        recaptcha.bind_recaptcha_session_token("session-alpha")
        with patch.object(
            recaptcha, "get_recaptcha_v3_token", AsyncMock(return_value="token-alpha")
        ) as mint:
            token = await recaptcha.refresh_recaptcha_token(force_new=True)

        self.assertEqual(token, "token-alpha")
        mint.assert_awaited_once()
        self.assertEqual(
            recaptcha.token_session_fingerprint("token-alpha"),
            recaptcha.session_fingerprint("session-alpha"),
        )
        # A different request session must not consider that token its own.
        self.assertNotEqual(
            recaptcha.token_session_fingerprint("token-alpha"),
            recaptcha.session_fingerprint("session-beta"),
        )

    async def test_parallel_sessions_get_distinct_attributed_tokens(self) -> None:
        counter = {"n": 0}

        async def fake_mint() -> str:
            counter["n"] += 1
            return f"token-{counter['n']}"

        async def mint_for(session: str) -> str | None:
            recaptcha.bind_recaptcha_session_token(session)
            return await recaptcha.refresh_recaptcha_token(force_new=True)

        with patch.object(recaptcha, "get_recaptcha_v3_token", fake_mint):
            first, second = await mint_for("session-1"), await mint_for("session-2")

        self.assertNotEqual(first, second)
        self.assertEqual(
            recaptcha.token_session_fingerprint(first),
            recaptcha.session_fingerprint("session-1"),
        )
        self.assertEqual(
            recaptcha.token_session_fingerprint(second),
            recaptcha.session_fingerprint("session-2"),
        )


if __name__ == "__main__":
    unittest.main()
