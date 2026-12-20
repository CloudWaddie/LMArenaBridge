import time
from unittest.mock import AsyncMock, Mock, call, patch

import httpx

from tests._stream_test_utils import BaseBridgeTest, FakeStreamResponse
from tests.test_email_signin_chunked_auth_and_debug import _make_long_session_token
from tests.test_non_stream_401_token_refresh import (
    _make_base64_session_token,
    _make_requests_response,
)


class TestNonStreamFallbackAuth(BaseBridgeTest):
    async def asyncSetUp(self):
        await super().asyncSetUp()
        self.token = _make_long_session_token(int(time.time()) + 300)
        self.renewed = _make_long_session_token(int(time.time()) + 3600)
        self.setup_config({"auth_tokens": [self.token], "bid_dodge_turns": 0})
        self.direct = Mock(
            return_value=_make_requests_response(403, '{"error":"recaptcha validation failed"}')
        )
        self.challenge = AsyncMock(return_value="test-challenge")
        self.browser = AsyncMock()
        self.renew = AsyncMock(return_value=None)
        self.sign_in = AsyncMock(return_value=None)
        self.unauthorized = FakeStreamResponse(401, text='{"message":"User not found"}')

    async def _post(self):
        model = {
            "id": "m-1",
            "publicName": "test-model",
            "organization": "test-org",
            "capabilities": {
                "inputCapabilities": {"text": True},
                "outputCapabilities": {"text": True},
            },
        }
        with (
            patch.object(self.main, "get_models", return_value=[model]),
            patch.object(self.main, "EPHEMERAL_ARENA_AUTH_TOKEN", None),
            patch.object(self.main, "RECAPTCHA_TOKEN", "test-challenge"),
            patch.object(self.main, "refresh_recaptcha_token", self.challenge),
            patch.object(self.main, "_cloudscraper_request", self.direct),
            patch.object(self.main, "fetch_lmarena_stream_via_chrome", self.browser),
            patch.object(self.main, "refresh_arena_auth_token_via_lmarena_http", self.renew),
            patch.object(self.main, "refresh_arena_auth_token_via_supabase", return_value=None),
            patch.object(self.main, "sign_in_arena_email_via_http", self.sign_in),
            patch("src.account_recovery.recover_arena_auth_session") as recovery,
            patch("asyncio.sleep", new=AsyncMock()),
        ):
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=self.main.app), base_url="http://test"
            ) as client:
                result = await client.post(
                    "/api/v1/chat/completions",
                    headers={"Authorization": "Bearer test-key"},
                    json={"model": "test-model", "messages": [{"role": "user", "content": "hi"}]},
                )
            recovery.assert_not_awaited()
            self.assertEqual(self.direct.call_count, 3)
            self.assertEqual(
                self.challenge.await_args_list,
                [call(force_new=False), call(force_new=True), call(force_new=True)],
            )
            self.assertIsNone(self.main.RECAPTCHA_TOKEN)
            return result.json()

    async def test_fallback_401_renews_session_once(self):
        self.browser.side_effect = [
            self.unauthorized,
            FakeStreamResponse(200, text='a0:"OK"\nad:{"finishReason":"stop"}\n'),
        ]
        self.setup_config({"arena_email": "secret-user@example.com", "arena_password": "test"})
        self.sign_in.return_value = self.renewed
        result = await self._post()
        self.assertEqual(result["choices"][0]["message"]["content"], "OK")
        self.sign_in.assert_awaited_once()
        self.assertEqual(
            [c.kwargs["auth_token"] for c in self.browser.await_args_list],
            [self.token, self.renewed],
        )
        self.assertEqual(self.main.get_config()["auth_tokens"], [self.renewed])

    async def test_repeated_401_stops_and_reports_both_failures(self):
        self.browser.return_value = self.unauthorized
        self.renew.return_value = self.renewed
        error = (await self._post())["error"]
        self.assertEqual(error["code"], "http_401")
        self.assertIn("User not found", error["message"])
        self.assertIn("reCAPTCHA", error["message"])
        self.assertNotIn("combine", error["message"].lower())
        self.renew.assert_awaited_once()
        self.assertEqual(self.browser.await_count, 2)

    async def test_fallback_does_not_switch_accounts(self):
        self.token = _make_base64_session_token(int(time.time()) + 300, tag="original")
        self.setup_config(
            {
                "auth_tokens": [self.token],
                "arena_email": "other@example.com",
                "arena_password": "test",
            }
        )
        self.renew.return_value = _make_base64_session_token(int(time.time()) + 3600, tag="other")
        self.browser.return_value = self.unauthorized
        error = (await self._post())["error"]
        self.assertEqual(error["code"], "http_401")
        self.assertEqual(self.main.get_config()["auth_tokens"], [self.token])
        self.sign_in.assert_not_awaited()
        self.browser.assert_awaited_once()

    async def test_no_retry_with_unchanged_session(self):
        self.renew.return_value = self.token
        self.setup_config({"arena_email": "other@example.com", "arena_password": "test"})
        self.browser.return_value = self.unauthorized
        error = (await self._post())["error"]
        self.assertEqual(error["code"], "http_401")
        self.sign_in.assert_not_awaited()
        self.browser.assert_awaited_once()

    async def test_missing_retry_response_preserves_browser_error(self):
        self.browser.side_effect = [self.unauthorized, None]
        self.renew.return_value = self.renewed
        error = (await self._post())["error"]
        self.assertEqual(error["code"], "http_401")
        self.assertIn("User not found", error["message"])
        self.assertEqual(self.browser.await_count, 2)

    async def test_rejection_does_not_clear_another_requests_cache(self):
        with patch.object(self.main, "RECAPTCHA_TOKEN", "newer"):
            self.main.discard_rejected_recaptcha_token("older")
            self.assertEqual(self.main.RECAPTCHA_TOKEN, "newer")

    async def test_browser_403_is_not_an_auth_failure(self):
        self.browser.return_value = FakeStreamResponse(
            403, text='{"error":"recaptcha validation failed"}'
        )
        error = (await self._post())["error"]
        self.assertEqual(error["code"], "http_403")
        self.renew.assert_not_awaited()
        self.browser.assert_awaited_once()
