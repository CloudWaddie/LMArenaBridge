import re

import httpx

from tests._stream_test_utils import BaseBridgeTest


class TestAccountPreference(BaseBridgeTest):
    async def test_disable_relogin_without_editing_credentials(self):
        accounts = [
            {"email": "sample@example.invalid", "password": "not-a-real-password", "auth_token": ""}
        ]
        self.setup_config({"password": "dashboard-fixture", "arena_accounts": accounts})
        self.main.dashboard_sessions.clear()
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=self.main.app), base_url="http://test"
        ) as client:
            await client.post("/login", data={"password": "dashboard-fixture"})
            page = await client.get("/dashboard")
            self.assertNotIn(accounts[0]["password"], page.text)
            csrf = re.search(r'name="csrf_token"\s+value="([^"]+)"', page.text).group(1)
            data = {"action": "save_preference", "auto_relogin": "0"}
            rejected = await client.post("/save-arena-account", data=data)
            self.assertEqual(rejected.status_code, 403)
            saved = await client.post("/save-arena-account", data={**data, "csrf_token": csrf})
            self.assertEqual(saved.status_code, 303)
        config = self.main.get_config()
        self.assertFalse(config["auto_relogin"])
        self.assertEqual(config["arena_accounts"], accounts)
