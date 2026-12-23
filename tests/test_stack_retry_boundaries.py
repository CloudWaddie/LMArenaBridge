import asyncio
from unittest.mock import AsyncMock, patch

from src import auth, recaptcha
from src.chrome_pool import ChromePool
from tests import test_session_turns
from tests._stream_test_utils import BaseBridgeTest


class TestRetryBoundaries(BaseBridgeTest):
    _complete = test_session_turns.TestSessionTurns._complete

    async def test_repeat_initial_history_reuses_original_evaluation(self):
        self.setup_config({"bid_dodge_turns": 0, "upstream_rate_limit": {"enabled": False}})
        messages = [
            {"role": "system", "content": "policy"},
            {"role": "user", "content": "first"},
            {"role": "assistant", "content": "answer"},
            {"role": "user", "content": "continue"},
        ]
        for stream in (False, True):
            self.main.chat_sessions.clear()
            reply = 'a0:"done"\nad:{"finishReason":"stop"}\n'
            first = await self._complete(messages, reply, stream=stream)
            retry = await self._complete(messages, reply, stream=stream)
            self.assertIn("policy", first[0][2]["userMessage"]["content"])
            self.assertEqual(retry[0][0], "PUT")
            self.assertIn(first[0][2]["id"], retry[0][1])

    async def test_cancel_during_setup_closes_unpublished_resources(self):
        driver = AsyncMock()
        context = AsyncMock()
        context.pages = []
        context.new_page.side_effect = asyncio.CancelledError()
        pool = ChromePool()
        with (
            patch("playwright.async_api.async_playwright", return_value=driver),
            patch.object(self.main, "find_chrome_executable", return_value="/chrome"),
            patch("src.chrome_pool.launch_persistent_context_with_retry", return_value=context),
            self.assertRaises(asyncio.CancelledError),
        ):
            await pool.acquire("fetch")
        context.close.assert_awaited_once()
        driver.__aexit__.assert_awaited_once()
        self.assertIsNone(pool._context)
        self.assertFalse(pool._locks()[1].locked())

    def test_queue_age_includes_time_before_wait(self):
        with patch.object(recaptcha, "_TOKEN_SESSION_FP", []):
            with patch("src.recaptcha.time.monotonic", return_value=10):
                recaptcha._remember_token_session("test", "session")
            with patch("src.recaptcha.time.monotonic", return_value=130):
                self.assertTrue(recaptcha.token_expired_in_queue("test", 110))
                self.assertTrue(recaptcha.token_expired_in_queue("unknown", 10))
                self.assertFalse(recaptcha.token_expired_in_queue("unknown", 120))

    async def test_refresh_only_does_not_trigger_early_relogin(self):
        with patch.object(auth, "relogin_arena_account", AsyncMock()) as login:
            self.assertIsNone(
                await auth.try_refresh_arena_auth_token("opaque", allow_relogin=False)
            )
            login.assert_not_awaited()
