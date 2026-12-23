import time
from unittest.mock import AsyncMock, patch

from src.auth import arena_account_session_config, refresh_configured_arena_accounts
from src.transport import _persist_browser_identity
from tests import test_session_turns
from tests._stream_test_utils import BaseBridgeTest
from tests.test_email_signin_chunked_auth_and_debug import _make_long_session_token


class TestManagedAccountIsolation(BaseBridgeTest):
    _complete = test_session_turns.TestSessionTurns._complete

    async def asyncSetUp(self):
        await super().asyncSetUp()
        self.email = "sample@example.invalid"
        self.token = _make_long_session_token(int(time.time()) + 3600, email=self.email)
        self.setup_config(
            {
                "bid_dodge_turns": 0,
                "auth_tokens": [],
                "arena_accounts": [
                    {
                        "email": self.email,
                        "password": "fixture",
                        "auth_token": self.token,
                        "user_agent": "previous",
                    },
                    {"email": "second@example.invalid", "password": "fixture"},
                ],
                "user_agent": "global",
            }
        )

    async def test_browser_identity_is_local_to_the_observed_owner(self):
        cookies = [
            {"name": "arena-auth-prod-v1.0", "value": self.token[:3180]},
            {"name": "arena-auth-prod-v1.1", "value": self.token[3180:]},
            {"name": "cf_clearance", "value": "updated"},
        ]
        _persist_browser_identity(cookies, "wrong", requested_token="unrelated")
        self.assertEqual(self.main.get_config()["arena_accounts"][0]["user_agent"], "previous")
        _persist_browser_identity(cookies, "current", requested_token=self.token)
        config = self.main.get_config()
        owner = arena_account_session_config(config, token=self.token)
        self.assertEqual(owner["user_agent"], "current")
        self.assertEqual(owner["browser_cookies"], {"cf_clearance": "updated"})
        self.assertEqual(owner["cf_clearance"], "updated")
        self.assertEqual(config["user_agent"], "global")
        self.assertNotIn("browser_cookies", config["arena_accounts"][1])

    def test_anonymous_identity_is_separate_from_managed_accounts(self):
        accounts = self.main.get_config()["arena_accounts"]
        cookies = [{"name": "provisional_user_id", "value": "anonymous"}]
        _persist_browser_identity(cookies, "unknown", requested_token=self.token)
        self.assertEqual(self.main.get_config()["user_agent"], "global")
        _persist_browser_identity(cookies, "anonymous-agent")
        config = self.main.get_config()
        self.assertEqual(config["user_agent"], "anonymous-agent")
        self.assertEqual(config["browser_cookies"]["provisional_user_id"], "anonymous")
        self.assertEqual(config["arena_accounts"], accounts)

    async def test_healthy_first_turn_and_followup_do_not_wait_for_unrelated_signin(self):
        with (
            patch.object(self.main, "refresh_configured_arena_accounts", AsyncMock()) as refresh,
            patch.object(self.main, "sign_in_arena_email_via_http", AsyncMock()) as signin,
        ):
            first = [{"role": "user", "content": "first"}]
            reply = 'a0:"done"\nad:{"finishReason":"stop"}\n'
            await self._complete(first, reply, stream=False)
            await self._complete(
                [
                    *first,
                    {"role": "assistant", "content": "done"},
                    {"role": "user", "content": "next"},
                ],
                reply,
                stream=True,
            )
            await refresh_configured_arena_accounts(only_email=self.email)
            refresh.assert_not_awaited()
            signin.assert_not_awaited()
