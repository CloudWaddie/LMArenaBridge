"""Auto re-login: when refresh/rotation is dead, sign in again and retry once."""

import base64
import json
import time
from unittest.mock import AsyncMock, patch

import cloudscraper
import httpx
import requests

from src import auth as auth_module
from tests._stream_test_utils import BaseBridgeTest, FakeStreamContext, FakeStreamResponse


def _make_session_token(
    expires_at: int,
    *,
    tag: str = "a",
    user_id: str | None = None,
    refresh_token: bool = True,
) -> str:
    header = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').decode().rstrip("=")
    payload = (
        base64.urlsafe_b64encode(
            json.dumps(
                {"exp": expires_at, "iss": "https://example.supabase.co/auth/v1", "sub": tag}
            ).encode()
        )
        .decode()
        .rstrip("=")
    )
    session = {
        "access_token": f"{header}.{payload}.sig_{tag}",
        "expires_at": expires_at,
        "user": {"id": user_id or f"user-{tag}"},
    }
    if refresh_token:
        session["refresh_token"] = f"rt-{tag}"
    raw = json.dumps(session, separators=(",", ":")).encode("utf-8")
    return "base64-" + base64.b64encode(raw).decode("utf-8").rstrip("=")


def _make_requests_response(status_code: int, body: str) -> requests.Response:
    resp = requests.Response()
    resp.status_code = status_code
    resp._content = body.encode("utf-8")
    resp.url = "https://arena.ai/nextjs-api/stream/create-evaluation"
    return resp


class TestAutoRelogin(BaseBridgeTest):
    async def asyncSetUp(self) -> None:
        await super().asyncSetUp()
        auth_module._AUTO_RELOGIN_LAST_FAILED_AT = 0.0
        self._orig_ephemeral = self.main.EPHEMERAL_ARENA_AUTH_TOKEN
        self.main.EPHEMERAL_ARENA_AUTH_TOKEN = None

    async def asyncTearDown(self) -> None:
        auth_module._AUTO_RELOGIN_LAST_FAILED_AT = 0.0
        self.main.EPHEMERAL_ARENA_AUTH_TOKEN = self._orig_ephemeral
        await super().asyncTearDown()

    def _models(self, model: str = "test-model") -> list[dict]:
        return [
            {
                "id": "m-1",
                "publicName": model,
                "organization": "test-org",
                "capabilities": {
                    "inputCapabilities": {"text": True},
                    "outputCapabilities": {"text": True},
                },
            }
        ]

    async def test_non_stream_401_refresh_fails_then_relogin_and_retry_succeeds(self) -> None:
        now = int(time.time())
        old_tok = _make_session_token(now + 3600, tag="old")
        new_tok = _make_session_token(now + 3600, tag="relogin")

        self.setup_config(
            {
                "password": "admin",
                "cf_clearance": "",
                "auth_tokens": [old_tok],
                "arena_email": "auto@example.com",
                "arena_password": "auto-password",
                "api_keys": [{"name": "Test Key", "key": "test-key", "rpm": 999}],
            }
        )

        seen_cookies: list[str] = []

        class FakeScraper:
            def post(self, url, json=None, headers=None, timeout=None):  # noqa: A002
                cookie = (headers or {}).get("Cookie", "")
                seen_cookies.append(cookie)
                if new_tok in cookie:
                    return _make_requests_response(
                        200, 'a0:"Hello after relogin!"\nad:{"finishReason":"stop"}\n'
                    )
                return _make_requests_response(401, '{"error":"Unauthorized"}')

        signin = AsyncMock(return_value=new_tok)
        with (
            patch.object(self.main, "get_models", return_value=self._models()),
            patch.object(
                self.main, "refresh_recaptcha_token", new=AsyncMock(return_value="rc-tok")
            ),
            patch.object(self.main, "get_cached_recaptcha_token", return_value="rc-tok"),
            patch.object(
                self.main,
                "refresh_arena_auth_token_via_lmarena_http",
                new=AsyncMock(return_value=None),
            ),
            patch.object(
                self.main,
                "refresh_arena_auth_token_via_supabase",
                new=AsyncMock(return_value=None),
            ),
            patch.object(self.main, "sign_in_arena_email_via_http", signin),
            patch.object(cloudscraper, "create_scraper", return_value=FakeScraper()),
        ):
            transport = httpx.ASGITransport(app=self.main.app)
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
                res = await client.post(
                    "/api/v1/chat/completions",
                    headers={"Authorization": "Bearer test-key"},
                    json={
                        "model": "test-model",
                        "messages": [{"role": "user", "content": "hi"}],
                        "stream": False,
                    },
                )

        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.json()["choices"][0]["message"]["content"], "Hello after relogin!")
        signin.assert_awaited_once()
        saved = self.main.get_config()
        self.assertIn(new_tok, saved["auth_tokens"])
        self.assertNotIn(old_tok, saved["auth_tokens"])

    async def test_stream_401_refresh_fails_then_relogin_and_retry_succeeds(self) -> None:
        now = int(time.time())
        old_tok = _make_session_token(now + 3600, tag="old-stream")
        new_tok = _make_session_token(now + 3600, tag="relogin-stream")
        self.setup_config(
            {
                "password": "admin",
                "cf_clearance": "",
                "auth_tokens": [old_tok],
                "arena_email": "auto@example.com",
                "arena_password": "auto-password",
                "api_keys": [{"name": "Test Key", "key": "test-key", "rpm": 999}],
            }
        )

        cookies_seen: list[str] = []

        def fake_stream(self, method, url, json=None, headers=None, timeout=None):  # noqa: ARG001
            cookie = (headers or {}).get("Cookie", "")
            cookies_seen.append(cookie)
            if new_tok in cookie:
                return FakeStreamContext(
                    FakeStreamResponse(
                        200, text='a0:"Hello stream after relogin"\nad:{"finishReason":"stop"}\n'
                    )
                )
            return FakeStreamContext(
                FakeStreamResponse(401, text='{"error":"Unauthorized"}')
            )

        signin = AsyncMock(return_value=new_tok)
        with (
            patch.object(self.main, "get_models", return_value=self._models()),
            patch.object(
                self.main, "refresh_recaptcha_token", new=AsyncMock(return_value="rc-tok")
            ),
            patch.object(self.main, "get_cached_recaptcha_token", return_value="rc-tok"),
            patch.object(
                self.main,
                "refresh_arena_auth_token_via_lmarena_http",
                new=AsyncMock(return_value=None),
            ),
            patch.object(
                self.main,
                "refresh_arena_auth_token_via_supabase",
                new=AsyncMock(return_value=None),
            ),
            patch.object(self.main, "sign_in_arena_email_via_http", signin),
            patch.object(httpx.AsyncClient, "stream", new=fake_stream),
            patch("src.main.print"),
        ):
            transport = httpx.ASGITransport(app=self.main.app, raise_app_exceptions=False)
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
                res = await client.post(
                    "/api/v1/chat/completions",
                    headers={"Authorization": "Bearer test-key"},
                    json={
                        "model": "test-model",
                        "messages": [{"role": "user", "content": "hi"}],
                        "stream": True,
                    },
                    timeout=30.0,
                )

        self.assertEqual(res.status_code, 200)
        self.assertIn("Hello stream after relogin", res.text)
        self.assertIn("[DONE]", res.text)
        signin.assert_awaited_once()
        self.assertGreaterEqual(len(cookies_seen), 2)

    async def test_relogin_without_credentials_logs_a_clear_reason_and_skips_signin(self) -> None:
        self.setup_config({"auth_tokens": ["opaque-token"]})
        signin = AsyncMock(return_value="should-not-be-used")
        with (
            patch.object(self.main, "sign_in_arena_email_via_http", signin),
            patch.object(self.main, "debug_print") as debug,
        ):
            got = await auth_module.relogin_arena_account(old_token="opaque-token")

        self.assertIsNone(got)
        signin.assert_not_awaited()
        messages = " ".join(str(c.args[0]) for c in debug.call_args_list if c.args)
        self.assertIn("no Arena email/password configured", messages)

    async def test_relogin_attempts_are_bounded_by_the_failure_cooldown(self) -> None:
        self.setup_config(
            {
                "auth_tokens": ["opaque-token"],
                "arena_email": "auto@example.com",
                "arena_password": "auto-password",
            }
        )
        signin = AsyncMock(return_value=None)
        browser = AsyncMock(return_value=None)
        with (
            patch.object(self.main, "sign_in_arena_email_via_http", signin),
            patch("src.account_recovery.login_arena_email_account", browser),
        ):
            first = await auth_module.relogin_arena_account(old_token="opaque-token")
            second = await auth_module.relogin_arena_account(old_token="opaque-token")

        self.assertIsNone(first)
        self.assertIsNone(second)
        self.assertEqual(signin.await_count, 1)
        self.assertEqual(browser.await_count, 1)

    async def test_auto_relogin_false_disables_the_fallback(self) -> None:
        self.setup_config(
            {
                "auth_tokens": ["opaque-token"],
                "arena_email": "auto@example.com",
                "arena_password": "auto-password",
                "auto_relogin": False,
            }
        )
        signin = AsyncMock(return_value="new-token")
        with patch.object(self.main, "sign_in_arena_email_via_http", signin):
            got = await auth_module.relogin_arena_account(old_token="opaque-token")

        self.assertIsNone(got)
        signin.assert_not_awaited()


if __name__ == "__main__":
    import unittest

    unittest.main()
