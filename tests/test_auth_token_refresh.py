import asyncio
import base64
import json
import time
from unittest.mock import AsyncMock, patch

import cloudscraper
import httpx
import requests

from src import auth as auth_module
from tests._stream_test_utils import BaseBridgeTest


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


class TestProactiveAuthTokenRefresh(BaseBridgeTest):
    async def asyncSetUp(self) -> None:
        await super().asyncSetUp()
        auth_module._AUTH_TOKENS_WITHOUT_REFRESH.clear()
        self._orig_ephemeral = self.main.EPHEMERAL_ARENA_AUTH_TOKEN
        self.main.EPHEMERAL_ARENA_AUTH_TOKEN = None

    async def asyncTearDown(self) -> None:
        auth_module._AUTH_TOKENS_WITHOUT_REFRESH.clear()
        self.main.EPHEMERAL_ARENA_AUTH_TOKEN = self._orig_ephemeral
        await super().asyncTearDown()

    async def test_refreshes_all_expiring_sessions_and_keeps_legacy_token_in_sync(self) -> None:
        now = int(time.time())
        expired = _make_session_token(now - 60, tag="expired")
        expiring = _make_session_token(now + 300, tag="expiring")
        valid = _make_session_token(now + 7200, tag="valid")
        new_expired = _make_session_token(now + 3600, tag="expired-new")
        new_expiring = _make_session_token(now + 3600, tag="expiring-new")
        replacements = {expired: new_expired, expiring: new_expiring}

        self.setup_config({"auth_tokens": [expired, expiring, valid], "auth_token": expired})

        async def fake_supabase(old_token: str, **_kwargs):
            return replacements.get(old_token)

        with (
            patch.object(
                self.main, "refresh_arena_auth_token_via_supabase", side_effect=fake_supabase
            ) as m_supabase,
            patch.object(
                self.main,
                "refresh_arena_auth_token_via_lmarena_http",
                new=AsyncMock(return_value=None),
            ),
        ):
            refreshed = await self.main.refresh_expiring_auth_tokens()

        self.assertEqual(sorted(refreshed), sorted([new_expired, new_expiring]))
        self.assertEqual(m_supabase.await_count, 2)
        saved = self.main.get_config()
        self.assertIn(new_expired, saved["auth_tokens"])
        self.assertIn(new_expiring, saved["auth_tokens"])
        self.assertIn(valid, saved["auth_tokens"])
        self.assertNotIn(expired, saved["auth_tokens"])
        self.assertNotIn(expiring, saved["auth_tokens"])
        self.assertEqual(saved["auth_token"], new_expired)

    async def test_token_without_refresh_token_is_skipped_and_remembered(self) -> None:
        now = int(time.time())
        no_refresh = _make_session_token(now - 60, tag="no-rt", refresh_token=False)
        self.setup_config({"auth_tokens": [no_refresh]})

        m_supabase = AsyncMock(return_value=None)
        m_http = AsyncMock(return_value=None)
        with (
            patch.object(self.main, "refresh_arena_auth_token_via_supabase", new=m_supabase),
            patch.object(self.main, "refresh_arena_auth_token_via_lmarena_http", new=m_http),
        ):
            first = await self.main.refresh_expiring_auth_tokens()
            second = await self.main.refresh_expiring_auth_tokens()

        self.assertEqual(first, [])
        self.assertEqual(second, [])
        m_supabase.assert_not_awaited()
        m_http.assert_not_awaited()
        self.assertIn(
            auth_module._auth_token_fingerprint(no_refresh),
            auth_module._AUTH_TOKENS_WITHOUT_REFRESH,
        )

    async def test_falls_back_to_lmarena_http_when_supabase_unavailable(self) -> None:
        now = int(time.time())
        expired = _make_session_token(now - 60, tag="http-old")
        new_token = _make_session_token(now + 3600, tag="http-new")
        self.setup_config({"auth_tokens": [expired]})

        with (
            patch.object(
                self.main,
                "refresh_arena_auth_token_via_supabase",
                new=AsyncMock(return_value=None),
            ),
            patch.object(
                self.main,
                "refresh_arena_auth_token_via_lmarena_http",
                new=AsyncMock(return_value=new_token),
            ) as m_http,
        ):
            refreshed = await self.main.refresh_expiring_auth_tokens()

        self.assertEqual(refreshed, [new_token])
        m_http.assert_awaited_once()
        saved = self.main.get_config()
        self.assertIn(new_token, saved["auth_tokens"])
        self.assertNotIn(expired, saved["auth_tokens"])

    async def test_prefers_newest_session_per_account(self) -> None:
        now = int(time.time())
        older = _make_session_token(now - 3600, tag="older", user_id="acct-1")
        newer = _make_session_token(now + 300, tag="newer", user_id="acct-1")
        new_token = _make_session_token(now + 3600, tag="newer-new", user_id="acct-1")
        self.setup_config({"auth_tokens": [older, newer]})

        async def fake_supabase(old_token: str, **_kwargs):
            return new_token if old_token == newer else None

        with (
            patch.object(
                self.main, "refresh_arena_auth_token_via_supabase", side_effect=fake_supabase
            ) as m_supabase,
            patch.object(
                self.main,
                "refresh_arena_auth_token_via_lmarena_http",
                new=AsyncMock(return_value=None),
            ),
        ):
            refreshed = await self.main.refresh_expiring_auth_tokens()

        self.assertEqual(refreshed, [new_token])
        self.assertEqual(m_supabase.await_count, 1)
        self.assertEqual(m_supabase.await_args.args[0], newer)
        saved = self.main.get_config()
        self.assertIn(older, saved["auth_tokens"])
        self.assertIn(new_token, saved["auth_tokens"])

    async def test_falls_back_to_older_session_when_all_expired_and_newest_fails(self) -> None:
        now = int(time.time())
        older = _make_session_token(now - 3600, tag="older2", user_id="acct-2")
        newer = _make_session_token(now - 600, tag="newer2", user_id="acct-2")
        new_token = _make_session_token(now + 3600, tag="older2-new", user_id="acct-2")
        self.setup_config({"auth_tokens": [older, newer]})

        async def fake_supabase(old_token: str, **_kwargs):
            return new_token if old_token == older else None

        with (
            patch.object(
                self.main, "refresh_arena_auth_token_via_supabase", side_effect=fake_supabase
            ) as m_supabase,
            patch.object(
                self.main,
                "refresh_arena_auth_token_via_lmarena_http",
                new=AsyncMock(return_value=None),
            ),
        ):
            refreshed = await self.main.refresh_expiring_auth_tokens()

        self.assertEqual(refreshed, [new_token])
        self.assertEqual(m_supabase.await_count, 2)
        attempted = [call.args[0] for call in m_supabase.await_args_list]
        self.assertEqual(attempted, [newer, older])

    async def test_live_session_blocks_older_session_even_when_refresh_fails(self) -> None:
        now = int(time.time())
        older = _make_session_token(now - 3600, tag="older3", user_id="acct-3")
        newer = _make_session_token(now + 300, tag="newer3", user_id="acct-3")
        self.setup_config({"auth_tokens": [older, newer]})

        m_supabase = AsyncMock(return_value=None)
        with (
            patch.object(self.main, "refresh_arena_auth_token_via_supabase", new=m_supabase),
            patch.object(
                self.main,
                "refresh_arena_auth_token_via_lmarena_http",
                new=AsyncMock(return_value=None),
            ),
        ):
            refreshed = await self.main.refresh_expiring_auth_tokens()

        self.assertEqual(refreshed, [])
        self.assertEqual(m_supabase.await_count, 1)
        self.assertEqual(m_supabase.await_args.args[0], newer)

    async def test_single_legacy_auth_token_is_refreshed(self) -> None:
        now = int(time.time())
        expired = _make_session_token(now - 60, tag="legacy")
        new_token = _make_session_token(now + 3600, tag="legacy-new")
        self.setup_config({"auth_tokens": [], "auth_token": expired})

        with (
            patch.object(
                self.main,
                "refresh_arena_auth_token_via_supabase",
                new=AsyncMock(return_value=new_token),
            ),
            patch.object(
                self.main,
                "refresh_arena_auth_token_via_lmarena_http",
                new=AsyncMock(return_value=None),
            ),
        ):
            refreshed = await self.main.refresh_expiring_auth_tokens()

        self.assertEqual(refreshed, [new_token])
        saved = self.main.get_config()
        self.assertEqual(saved["auth_token"], new_token)
        self.assertIn(new_token, saved["auth_tokens"])

    async def test_timeout_budget_stops_the_pass(self) -> None:
        now = int(time.time())
        expired = _make_session_token(now - 60, tag="budget")
        self.setup_config({"auth_tokens": [expired]})

        m_supabase = AsyncMock(return_value=None)
        with (
            patch.object(self.main, "refresh_arena_auth_token_via_supabase", new=m_supabase),
            patch.object(
                self.main,
                "refresh_arena_auth_token_via_lmarena_http",
                new=AsyncMock(return_value=None),
            ),
        ):
            refreshed = await self.main.refresh_expiring_auth_tokens(timeout_seconds=0)

        self.assertEqual(refreshed, [])
        m_supabase.assert_not_awaited()

    async def test_get_request_headers_prefers_live_pool_token(self) -> None:
        now = int(time.time())
        expired = _make_session_token(now - 60, tag="hdr-expired")
        valid = _make_session_token(now + 3600, tag="hdr-valid")
        self.setup_config({"auth_tokens": [expired, valid]})

        headers = self.main.get_request_headers()

        self.assertIn(valid, headers["Cookie"])
        self.assertNotIn(expired, headers["Cookie"])

    async def test_background_task_refreshes_periodically(self) -> None:
        interval = self.main.AUTH_TOKEN_REFRESH_INTERVAL_SECONDS
        self.main.AUTH_TOKEN_REFRESH_INTERVAL_SECONDS = 0
        m_refresh = AsyncMock(return_value=[])
        try:
            with patch.object(self.main, "refresh_expiring_auth_tokens", new=m_refresh):
                task = asyncio.create_task(self.main.auth_token_refresh_task())
                for _ in range(5):
                    await asyncio.sleep(0)
                task.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await task
        finally:
            self.main.AUTH_TOKEN_REFRESH_INTERVAL_SECONDS = interval
        self.assertGreaterEqual(m_refresh.await_count, 1)

    async def test_401_refreshes_another_expired_pool_session_before_rotation(self) -> None:
        now = int(time.time())
        rejected = _make_session_token(now + 3600, tag="rejected")
        expired_peer = _make_session_token(now - 60, tag="peer")
        refreshed_peer = _make_session_token(now + 3600, tag="peer-new")

        self.setup_config(
            {
                "auth_tokens": [rejected, expired_peer],
                "api_keys": [{"name": "Test Key", "key": "test-key", "rpm": 999}],
            }
        )
        models = [
            {
                "id": "m-1",
                "publicName": "test-model",
                "organization": "test-org",
                "capabilities": {
                    "inputCapabilities": {"text": True},
                    "outputCapabilities": {"text": True},
                },
            }
        ]

        class FakeScraper:
            def post(self, url, json=None, headers=None, timeout=None):  # noqa: A002
                if refreshed_peer in (headers or {}).get("Cookie", ""):
                    return _make_requests_response(
                        200, 'a0:"Peer session refreshed"\nad:{"finishReason":"stop"}\n'
                    )
                return _make_requests_response(401, '{"error":"Unauthorized"}')

        async def fake_supabase(old_token: str, **_kwargs):
            return refreshed_peer if old_token == expired_peer else None

        with (
            patch.object(self.main, "get_models", return_value=models),
            patch.object(
                self.main, "refresh_recaptcha_token", new=AsyncMock(return_value="rc-tok")
            ),
            patch.object(self.main, "get_cached_recaptcha_token", return_value="rc-tok"),
            patch.object(
                self.main, "refresh_arena_auth_token_via_supabase", side_effect=fake_supabase
            ),
            patch.object(
                self.main,
                "refresh_arena_auth_token_via_lmarena_http",
                new=AsyncMock(return_value=None),
            ),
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
        self.assertEqual(res.json()["choices"][0]["message"]["content"], "Peer session refreshed")
        saved = self.main.get_config()
        self.assertIn(refreshed_peer, saved["auth_tokens"])
        self.assertNotIn(expired_peer, saved["auth_tokens"])
