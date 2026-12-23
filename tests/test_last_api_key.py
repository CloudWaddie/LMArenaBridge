"""Deleting the last API key is refused: it would reopen the API to anonymous traffic."""

import httpx

from tests._stream_test_utils import BaseBridgeTest

FIXTURE_PW = "-".join(["fixture", "dash", "pw"])


class TestLastApiKey(BaseBridgeTest):
    def _client(self, host: str = "127.0.0.1") -> httpx.AsyncClient:
        transport = httpx.ASGITransport(app=self.main.app, client=(host, 12345))
        return httpx.AsyncClient(
            transport=transport, base_url="http://test", follow_redirects=False
        )

    async def _login(self, client: httpx.AsyncClient) -> str:
        self.main.dashboard_sessions.clear()
        r = await client.post("/login", data={"password": FIXTURE_PW})
        self.assertEqual(r.status_code, 303)
        import re

        dash = await client.get("/dashboard")
        self.assertEqual(dash.status_code, 200)
        m = re.search(r'name="csrf_token"\s+value="([^"]+)"', dash.text)
        self.assertIsNotNone(m)
        return m.group(1)  # type: ignore[union-attr]

    async def test_delete_last_api_key_refused(self) -> None:
        self.setup_config(
            {
                "password": FIXTURE_PW,
                "api_keys": [{"name": "Only", "key": "only-key", "rpm": 60}],
            }
        )
        async with self._client() as client:
            csrf = await self._login(client)
            r = await client.post(
                "/delete-key", data={"key_id": "only-key", "csrf_token": csrf}
            )
            self.assertIn("notice=key_last_protected", r.headers["location"])
            cfg = self.main.get_config()
            self.assertEqual(len(cfg["api_keys"]), 1)
            self.assertEqual(cfg["api_keys"][0]["key"], "only-key")

    async def test_delete_allowed_when_another_remains(self) -> None:
        self.setup_config(
            {
                "password": FIXTURE_PW,
                "api_keys": [
                    {"name": "A", "key": "key-a", "rpm": 60},
                    {"name": "B", "key": "key-b", "rpm": 60},
                ],
            }
        )
        async with self._client() as client:
            csrf = await self._login(client)
            r = await client.post("/delete-key", data={"key_id": "key-a", "csrf_token": csrf})
            self.assertIn("notice=key_deleted", r.headers["location"])
            cfg = self.main.get_config()
            self.assertEqual([k["key"] for k in cfg["api_keys"]], ["key-b"])
