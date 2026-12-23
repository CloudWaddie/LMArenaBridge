import asyncio
import base64
import re
import time
from unittest.mock import AsyncMock, patch

import httpx

from tests._stream_test_utils import BaseBridgeTest
from tests.test_email_signin_chunked_auth_and_debug import _make_long_session_token

FIXTURE_PW = "-".join(["fixture", "dash", "pw"])
ARENA_PW = "-".join(["fixture", "arena", "pw"])


class TestPr202ReviewFixes(BaseBridgeTest):
    async def asyncTearDown(self) -> None:
        self.main.EPHEMERAL_ARENA_AUTH_TOKEN = None
        await super().asyncTearDown()

    async def _login(self, client: httpx.AsyncClient) -> str:
        self.main.dashboard_sessions.clear()
        r = await client.post("/login", data={"password": FIXTURE_PW})
        self.assertEqual(r.status_code, 303)
        dash = await client.get("/dashboard")
        self.assertEqual(dash.status_code, 200)
        m = re.search(r'name="csrf_token"\s+value="([^"]+)"', dash.text)
        self.assertIsNotNone(m)
        return m.group(1)  # type: ignore[union-attr]

    def _client(self, host: str = "127.0.0.1") -> httpx.AsyncClient:
        transport = httpx.ASGITransport(app=self.main.app, client=(host, 12345))
        return httpx.AsyncClient(
            transport=transport, base_url="http://test", follow_redirects=False
        )

    def test_socks_proxy_clients_construct(self) -> None:
        cfg = {"proxy_url": "socks5h://user:pass@proxy.example.com:1080"}
        httpx.AsyncClient(**self.main.get_httpx_proxy_kwargs(cfg))
        import cloudscraper

        scraper = cloudscraper.create_scraper()
        scraper.proxies.update(self.main.get_requests_proxies(cfg))
        adapter = scraper.get_adapter("https://arena.ai/")
        adapter.proxy_manager_for(self.main.get_requests_proxies(cfg)["https"])

    async def test_playwright_proxy_translation(self) -> None:
        self.assertEqual(
            await self.main.get_playwright_proxy({"proxy_url": "socks5h://proxy.example.com:1080"}),
            {"server": "socks5://proxy.example.com:1080"},
        )
        self.assertEqual(
            await self.main.get_playwright_proxy(
                {"proxy_url": "http://us%40er:" + "p%3Ass" + "@proxy.example.com"}
            ),
            {
                "server": "http://proxy.example.com:80",
                "username": "us@er",
                "password": ":".join(["p", "ss"]),
            },
        )
        self.assertEqual(
            await self.main.get_playwright_proxy({"proxy_url": "https://[::1]"}),
            {"server": "https://[::1]:443"},
        )
        self.assertEqual(await self.main.browser_proxy_kwargs({"proxy_url": ""}), {})
        with self.assertRaises(ValueError):
            await self.main.browser_proxy_kwargs({"proxy_url": "http://[::1"})

    async def test_authenticated_socks_proxy_goes_through_local_bridge(self) -> None:
        from tests._socks_test_utils import FakeHttpOrigin, FakeSocks5Server

        user, secret = "bridge-user", "-".join(["bridge", "fixture"])
        async with FakeSocks5Server(user, secret) as socks, FakeHttpOrigin() as origin:
            upstream = f"socks5h://{user}:{secret}@127.0.0.1:{socks.port}"
            proxy = await self.main.get_playwright_proxy({"proxy_url": upstream})
            self.assertTrue(proxy["server"].startswith("http://127.0.0.1:"))
            self.assertNotIn(secret, str(proxy))
            self.assertEqual(await self.main.get_playwright_proxy({"proxy_url": upstream}), proxy)

            bridge = proxy["server"].replace(
                "http://", f"http://{proxy['username']}:{proxy['password']}@"
            )
            async with httpx.AsyncClient(proxy=bridge) as client:
                r = await client.get(f"http://origin.test:{origin.port}/hello?x=1")
            self.assertEqual(r.status_code, 200)
            self.assertEqual(r.text, "GET /hello?x=1")
            self.assertEqual(socks.connections, [("origin.test", origin.port)])

            # CONNECT tunnel (what browsers use for https)
            reader, writer = await asyncio.open_connection(
                "127.0.0.1", int(proxy["server"].rsplit(":", 1)[1])
            )
            auth = base64.b64encode(f"{proxy['username']}:{proxy['password']}".encode()).decode()
            writer.write(
                f"CONNECT origin.test:{origin.port} HTTP/1.1\r\nProxy-Authorization: Basic {auth}\r\n\r\n".encode()
            )
            self.assertIn(b" 200 ", await reader.readuntil(b"\r\n\r\n"))
            writer.write(b"GET /tunnel HTTP/1.1\r\nHost: origin.test\r\nConnection: close\r\n\r\n")
            self.assertTrue((await reader.read()).endswith(b"GET /tunnel"))
            writer.close()

            # Bridge refuses unauthenticated local clients and reports bad upstream credentials.
            async with httpx.AsyncClient(proxy=proxy["server"]) as client:
                self.assertEqual(
                    (await client.get(f"http://origin.test:{origin.port}/")).status_code, 407
                )
            bad = await self.main.get_playwright_proxy(
                {"proxy_url": f"socks5h://{user}:wrong@127.0.0.1:{socks.port}"}
            )
            bad_url = bad["server"].replace(
                "http://", f"http://{bad['username']}:{bad['password']}@"
            )
            async with httpx.AsyncClient(proxy=bad_url) as client:
                self.assertEqual(
                    (await client.get(f"http://origin.test:{origin.port}/")).status_code, 502
                )
            # A launch for another proxy setting must not disable a browser still using the first bridge.
            async with httpx.AsyncClient(proxy=bridge) as client:
                self.assertEqual(
                    (await client.get(f"http://origin.test:{origin.port}/still")).text, "GET /still"
                )

    def test_split_tokens_canonicalized_for_refresh_and_uploads(self) -> None:
        tok = _make_long_session_token(int(time.time()) - 60)
        self.setup_config({"password": FIXTURE_PW, "auth_tokens": [tok[:3180], tok[3180:]]})
        cfg = self.main.get_config()
        self.assertEqual(cfg["auth_tokens"], [tok])
        cookie = self.main.get_request_headers()["Cookie"]
        self.assertIn(f"arena-auth-prod-v1.0={tok[:3180]}", cookie)
        self.assertIn(f"arena-auth-prod-v1.1={tok[3180:]}", cookie)

    async def test_split_token_refresh_replaces_instead_of_appending(self) -> None:
        old = _make_long_session_token(int(time.time()) - 60)
        new = _make_long_session_token(int(time.time()) + 3600)
        self.setup_config({"password": FIXTURE_PW, "auth_tokens": [old[:3180], old[3180:]]})
        with (
            patch.object(
                self.main, "refresh_arena_auth_token_via_lmarena_http", AsyncMock(return_value=None)
            ),
            patch.object(
                self.main, "refresh_arena_auth_token_via_supabase", AsyncMock(return_value=new)
            ) as sb,
        ):
            got = await self.main.maybe_refresh_expired_auth_tokens()
        self.assertEqual(got, new)
        sb.assert_awaited_once_with(old)
        self.assertEqual(self.main.get_config()["auth_tokens"], [new])

    async def test_deleted_token_is_not_revived_from_browser_cookies(self) -> None:
        old = _make_long_session_token(int(time.time()) - 60)
        new = _make_long_session_token(int(time.time()) + 3600)
        self.setup_config(
            {"password": FIXTURE_PW, "auth_tokens": [old], "persist_arena_auth_cookie": True}
        )
        from src import auth

        auth._persist_refreshed_auth_token(self.main.get_config(), old, new)
        cfg = self.main.get_config()
        self.assertEqual(cfg["auth_tokens"], [new])
        self.assertNotIn("arena-auth-prod-v1", cfg.get("browser_cookies") or {})

        async with self._client() as client:
            csrf = await self._login(client)
            r = await client.post(
                "/delete-auth-token", data={"token_index": "0", "csrf_token": csrf}
            )
            self.assertEqual(r.status_code, 303)
        cfg = self.main.get_config()
        self.assertEqual(cfg["auth_tokens"], [])
        with self.assertRaises(Exception):
            self.main.get_request_headers()

    def test_email_credentials_never_mix_sources(self) -> None:
        with patch.dict(
            "os.environ", {"LM_ARENA_EMAIL": "env@example.com", "LM_ARENA_PASSWORD": ARENA_PW}
        ):
            self.assertEqual(
                self.main.get_arena_email_credentials({"arena_email": "dash@example.com"}),
                ("env@example.com", ARENA_PW),
            )
            self.assertEqual(
                self.main.get_arena_email_credentials(
                    {
                        "managed_account": {"address": "m@example.com", "password": FIXTURE_PW},
                        "arena_password": ARENA_PW,
                    }
                ),
                ("m@example.com", FIXTURE_PW),
            )
        with patch.dict("os.environ", {"LM_ARENA_EMAIL": "", "LM_ARENA_PASSWORD": ARENA_PW}):
            self.assertEqual(
                self.main.get_arena_email_credentials({"arena_email": "dash@example.com"}), ("", "")
            )

    async def test_healthy_session_skips_email_sign_in(self) -> None:
        good = _make_long_session_token(int(time.time()) + 3600)
        self.setup_config(
            {
                "password": FIXTURE_PW,
                "auth_tokens": [good],
                "arena_email": "a@example.com",
                "arena_password": ARENA_PW,
            }
        )
        with patch.object(
            self.main, "sign_in_arena_email_via_http", AsyncMock(return_value="x")
        ) as signin:
            self.assertIsNone(await self.main.maybe_refresh_expired_auth_tokens())
        signin.assert_not_awaited()

    async def test_debug_requires_dashboard_login(self) -> None:
        self.setup_config({"password": FIXTURE_PW, "auth_tokens": []})
        async with self._client() as client:
            self.assertEqual((await client.get("/debug")).status_code, 401)
            await self._login(client)
            self.assertEqual((await client.get("/debug")).status_code, 200)

    async def test_save_bid_dodge_validates_csrf_and_renders_current_value(self) -> None:
        self.setup_config({"password": FIXTURE_PW, "auth_tokens": [], "bid_dodge_turns": 23})
        async with self._client() as client:
            csrf = await self._login(client)
            missing_csrf = await client.post("/save-bid-dodge", data={"bid_dodge_turns": "37"})
            wrong_csrf = await client.post(
                "/save-bid-dodge", data={"bid_dodge_turns": "37", "csrf_token": "wrong-token"}
            )
            self.assertEqual(missing_csrf.status_code, 403)
            self.assertEqual(wrong_csrf.status_code, 403)

            saved = await client.post(
                "/save-bid-dodge", data={"bid_dodge_turns": "37", "csrf_token": csrf}
            )
            self.assertEqual(saved.status_code, 303)
            self.assertIn("notice=bid_dodge_saved", saved.headers["location"])
            self.assertEqual(self.main.get_config()["bid_dodge_turns"], 37)

            dashboard = await client.get("/dashboard")
            self.assertIn('name="bid_dodge_turns" min="0" max="150" value="37"', dashboard.text)
            debug = await client.get("/debug")
            self.assertIn("bid_dodge_turns: 37", debug.text)

            for invalid in ("151", "-1", "abc"):
                response = await client.post(
                    "/save-bid-dodge",
                    data={"bid_dodge_turns": invalid, "csrf_token": csrf},
                )
                self.assertEqual(response.status_code, 303)
                self.assertIn("notice=bid_dodge_invalid", response.headers["location"])
                self.assertEqual(self.main.get_config()["bid_dodge_turns"], 37)

    async def test_invalid_proxy_rejected_and_existing_bad_value_tolerated(self) -> None:
        self.setup_config({"password": FIXTURE_PW, "auth_tokens": [], "proxy_url": "http://[::1"})
        async with self._client() as client:
            csrf = await self._login(client)
            dbg = await client.get("/debug")
            self.assertIn("proxy_scheme: invalid", dbg.text)
            for bad in ("http://[::1", "ftp://proxy.example.com:21", "socks5://proxy.example.com"):
                r = await client.post("/save-proxy", data={"proxy_url": bad, "csrf_token": csrf})
                self.assertIn("notice=proxy_invalid", r.headers["location"], bad)
        self.assertEqual(self.main.get_config()["proxy_url"], "http://[::1")

    async def test_arena_password_rejected_over_remote_plain_http(self) -> None:
        self.setup_config({"password": FIXTURE_PW, "auth_tokens": []})
        data = {"arena_email": "a@example.com", "arena_password": ARENA_PW, "action": "save"}
        async with self._client("203.0.113.7") as client:
            csrf = await self._login(client)
            r = await client.post("/save-arena-account", data={**data, "csrf_token": csrf})
            self.assertIn("notice=account_insecure", r.headers["location"])
            self.assertFalse(self.main.get_config().get("arena_password"))
            r = await client.post(
                "/save-arena-account",
                data={**data, "csrf_token": csrf},
                headers={"x-forwarded-proto": "https"},
            )
            self.assertNotIn("account_insecure", r.headers["location"])
        self.assertEqual(self.main.get_config()["arena_password"], ARENA_PW)

    async def test_dashboard_saves_and_removes_accounts_individually(self) -> None:
        self.setup_config(
            {
                "password": FIXTURE_PW,
                "arena_email": "first@example.com",
                "arena_password": ARENA_PW,
                "auth_tokens": [],
            }
        )
        async with self._client() as client:
            csrf = await self._login(client)
            added = await client.post(
                "/save-arena-account",
                data={
                    "arena_email": "second@example.com",
                    "arena_password": "second-password",
                    "action": "save",
                    "csrf_token": csrf,
                },
            )
            self.assertIn("notice=account_saved", added.headers["location"])
            saved = self.main.get_config()["arena_accounts"]
            self.assertEqual(
                [a["email"] for a in saved], ["first@example.com", "second@example.com"]
            )
            self.assertEqual(saved[0]["password"], ARENA_PW)
            dashboard = await client.get("/dashboard")
            self.assertIn("first@example.com", dashboard.text)
            self.assertIn("second@example.com", dashboard.text)
            self.assertNotIn("second-password", dashboard.text)
            removed = await client.post(
                "/save-arena-account",
                data={
                    "arena_email": "first@example.com",
                    "action": "clear",
                    "csrf_token": csrf,
                },
            )
            self.assertIn("notice=account_cleared", removed.headers["location"])
        self.assertEqual(
            [a["email"] for a in self.main.get_config()["arena_accounts"]],
            ["second@example.com"],
        )

    async def test_stored_password_not_paired_with_new_email(self) -> None:
        self.setup_config(
            {
                "password": FIXTURE_PW,
                "auth_tokens": [],
                "arena_email": "old@example.com",
                "arena_password": ARENA_PW,
            }
        )
        async with self._client() as client:
            csrf = await self._login(client)
            r = await client.post(
                "/save-arena-account",
                data={
                    "arena_email": "new@example.com",
                    "arena_password": "",
                    "action": "save",
                    "csrf_token": csrf,
                },
            )
            self.assertIn("notice=account_incomplete", r.headers["location"])
        self.assertEqual(self.main.get_config()["arena_email"], "old@example.com")
