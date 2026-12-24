"""Dashboard sessions expire; /login throttles repeated failures."""

import time

import httpx

from tests._stream_test_utils import BaseBridgeTest

FIXTURE_PW = "-".join(["fixture", "dash", "pw"])


class TestDashboardSessionTtlAndLoginThrottle(BaseBridgeTest):
    def _client(self, host: str = "127.0.0.1") -> httpx.AsyncClient:
        transport = httpx.ASGITransport(app=self.main.app, client=(host, 12345))
        return httpx.AsyncClient(
            transport=transport, base_url="http://test", follow_redirects=False
        )

    async def asyncSetUp(self) -> None:
        await super().asyncSetUp()
        self.main._LOGIN_FAILURES.clear()
        self.main.dashboard_sessions.clear()

    async def asyncTearDown(self) -> None:
        self.main._LOGIN_FAILURES.clear()
        await super().asyncTearDown()

    async def test_expired_dashboard_session_is_rejected(self) -> None:
        stale_id = "stale-session-id"
        ttl = self.main.constants.DASHBOARD_SESSION_TTL_SECONDS
        self.main.dashboard_sessions[stale_id] = {
            "user": "admin",
            "csrf": "x",
            "created": time.time() - (ttl + 60),
        }
        async with self._client() as client:
            r = await client.get("/dashboard", cookies={"session_id": stale_id})
        self.assertEqual(r.status_code, 307)
        self.assertEqual(r.headers["location"], "/login")
        self.assertNotIn(stale_id, self.main.dashboard_sessions)

    async def test_fresh_session_is_kept(self) -> None:
        fresh_id = "fresh-session-id"
        self.main.dashboard_sessions[fresh_id] = {
            "user": "admin",
            "csrf": "x",
            "created": time.time(),
        }
        async with self._client() as client:
            r = await client.get("/dashboard", cookies={"session_id": fresh_id})
        self.assertEqual(r.status_code, 200)
        self.assertIn(fresh_id, self.main.dashboard_sessions)

    async def test_login_throttles_after_repeated_failures(self) -> None:
        self.setup_config({"password": FIXTURE_PW})
        async with self._client() as client:
            for _ in range(self.main.constants.LOGIN_MAX_FAILURES):
                r = await client.post("/login", data={"password": "wrong"})
                self.assertIn("error=1", r.headers["location"])
            # Even the correct password is rejected while throttled.
            r = await client.post("/login", data={"password": FIXTURE_PW})
            self.assertIn("error=1", r.headers["location"])
            self.assertFalse(self.main.dashboard_sessions)

    async def test_login_success_clears_failure_history(self) -> None:
        self.setup_config({"password": FIXTURE_PW})
        async with self._client() as client:
            for _ in range(self.main.constants.LOGIN_MAX_FAILURES - 1):
                await client.post("/login", data={"password": "wrong"})
            r = await client.post("/login", data={"password": FIXTURE_PW})
            self.assertEqual(r.status_code, 303)
            self.assertIn("/dashboard", r.headers["location"])
            self.assertTrue(self.main.dashboard_sessions)
