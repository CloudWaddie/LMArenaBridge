"""Dead token pool + failed refresh -> one vault login -> retry of the request."""

import base64
import json
import time
from unittest.mock import AsyncMock, patch

import cloudscraper
import httpx
import requests

from src import auth as auth_module
from tests._stream_test_utils import BaseBridgeTest


def _make_session_token(expires_at: int, *, tag: str = "a") -> str:
    header = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').decode().rstrip("=")
    payload = (
        base64.urlsafe_b64encode(json.dumps({"exp": expires_at, "sub": tag}).encode())
        .decode()
        .rstrip("=")
    )
    session = {
        "access_token": f"{header}.{payload}.sig_{tag}",
        "expires_at": expires_at,
        "refresh_token": f"rt-{tag}",
        "user": {"id": f"user-{tag}"},
    }
    raw = json.dumps(session, separators=(",", ":")).encode()
    return "base64-" + base64.b64encode(raw).decode().rstrip("=")


def _make_requests_response(status_code: int, body: str) -> requests.Response:
    resp = requests.Response()
    resp.status_code = status_code
    resp._content = body.encode("utf-8")
    resp.url = "https://arena.ai/nextjs-api/stream/create-evaluation"
    return resp


class TestVaultReloginOnRequest(BaseBridgeTest):
    async def asyncSetUp(self) -> None:
        await super().asyncSetUp()
        auth_module._AUTO_RELOGIN_LAST_FAILED_AT = 0.0
        self._orig_ephemeral = self.main.EPHEMERAL_ARENA_AUTH_TOKEN
        self.main.EPHEMERAL_ARENA_AUTH_TOKEN = None

    async def asyncTearDown(self) -> None:
        auth_module._AUTO_RELOGIN_LAST_FAILED_AT = 0.0
        self.main.EPHEMERAL_ARENA_AUTH_TOKEN = self._orig_ephemeral
        await super().asyncTearDown()

    def _models(self) -> list[dict]:
        return [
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

    async def _post(self, client: httpx.AsyncClient):
        return await client.post(
            "/api/v1/chat/completions",
            headers={"Authorization": "Bearer test-key"},
            json={
                "model": "test-model",
                "messages": [{"role": "user", "content": "hi"}],
                "stream": False,
            },
        )

    async def _run_with(self, login: AsyncMock, accepted_token: str = ""):
        now = int(time.time())
        old_tok = _make_session_token(now + 3600, tag="old")
        self.setup_config(
            {
                "password": "admin",
                "cf_clearance": "",
                "auth_tokens": [old_tok],
                "api_keys": [{"name": "Test Key", "key": "test-key", "rpm": 999}],
                "auto_relogin": True,
            }
        )

        class FakeScraper:
            def post(self, url, json=None, headers=None, timeout=None):  # noqa: A002
                cookie = (headers or {}).get("Cookie", "")
                if accepted_token and accepted_token in cookie:
                    return _make_requests_response(
                        200, 'a0:"Hello after vault login"\nad:{"finishReason":"stop"}\n'
                    )
                return _make_requests_response(401, '{"error":"Unauthorized"}')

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
            patch("src.arena_vault.vault_available", return_value=True),
            patch("src.arena_vault.login_via_vault", login),
            patch.object(cloudscraper, "create_scraper", return_value=FakeScraper()),
        ):
            transport = httpx.ASGITransport(app=self.main.app)
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
                return await self._post(client)

    async def test_dead_pool_triggers_one_vault_login_and_the_request_is_retried(self) -> None:
        now = int(time.time())
        new_tok = _make_session_token(now + 3600, tag="vault")
        login = AsyncMock(return_value=new_tok)

        res = await self._run_with(login, accepted_token=new_tok)

        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.json()["choices"][0]["message"]["content"], "Hello after vault login")
        login.assert_awaited_once()
        saved = self.main.get_config()
        self.assertIn(new_tok, saved["auth_tokens"])

    async def test_failed_vault_login_is_attempted_once_per_cooldown_window(self) -> None:
        login = AsyncMock(return_value=None)

        res = await self._run_with(login)

        # The bridge reports an exhausted upstream as HTTP 200 with an error body.
        self.assertEqual(res.json()["error"]["code"], "http_401")
        login.assert_awaited_once()


if __name__ == "__main__":
    import unittest

    unittest.main()
