"""An upstream 200 with an empty completion must surface as an error, not as success."""

import base64
import json
import time
from contextlib import ExitStack
from unittest.mock import AsyncMock, patch

import cloudscraper
import httpx
import requests

from tests._stream_test_utils import BaseBridgeTest


def _make_base64_session_token(expires_at: int, *, tag: str = "a") -> str:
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
        "refresh_token": f"rt-{tag}",
        "expires_at": expires_at,
    }
    raw = json.dumps(session, separators=(",", ":")).encode("utf-8")
    return "base64-" + base64.b64encode(raw).decode("utf-8").rstrip("=")


def _make_requests_response(status_code: int, body: str) -> requests.Response:
    resp = requests.Response()
    resp.status_code = status_code
    resp._content = body.encode("utf-8")
    resp.url = "https://arena.ai/nextjs-api/stream/create-evaluation"
    return resp


class TestNonStreamEmptyCompletion(BaseBridgeTest):
    async def test_empty_upstream_completion_is_an_error_not_an_empty_success(self) -> None:
        token = _make_base64_session_token(int(time.time()) + 3600)
        self.setup_config(
            {
                "password": "admin",
                "cf_clearance": "",
                "auth_tokens": [token],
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
            def post(self, url, json=None, headers=None, timeout=None):  # noqa: A002, ARG002
                # Upstream "success" with a finish line but no content at all.
                return _make_requests_response(200, 'ad:{"finishReason":"stop"}\n')

        with ExitStack() as stack:
            stack.enter_context(patch.object(self.main, "get_models", return_value=models))
            stack.enter_context(
                patch.object(
                    self.main, "refresh_recaptcha_token", new=AsyncMock(return_value="rc-tok")
                )
            )
            stack.enter_context(
                patch.object(self.main, "get_cached_recaptcha_token", return_value="rc-tok")
            )
            stack.enter_context(
                patch.object(cloudscraper, "create_scraper", return_value=FakeScraper())
            )
            transport = httpx.ASGITransport(app=self.main.app, raise_app_exceptions=False)
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
                res = await client.post(
                    "/api/v1/chat/completions",
                    headers={"Authorization": "Bearer test-key"},
                    json={
                        "model": "test-model",
                        "messages": [{"role": "user", "content": "hi"}],
                        "stream": False,
                    },
                    timeout=30.0,
                )

        self.assertEqual(res.status_code, 502, res.text)
        self.assertNotEqual(res.status_code, 200)
        self.assertIn("empty completion", res.text)


if __name__ == "__main__":
    import unittest

    unittest.main()
