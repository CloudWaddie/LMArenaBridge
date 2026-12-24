import base64
import json
import re
import time
from unittest.mock import AsyncMock, patch

import cloudscraper
import httpx
import requests
from urllib3.response import HTTPHeaderDict

from tests._stream_test_utils import BaseBridgeTest


def _make_long_session_token(
    expires_at: int,
    *,
    pad_len: int = 3400,
    is_anonymous: bool = False,
    email: str = "secret-user@example.com",
) -> str:
    header = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').decode().rstrip("=")
    payload = (
        base64.urlsafe_b64encode(
            json.dumps({"exp": expires_at, "iss": "https://example.supabase.co/auth/v1"}).encode()
        )
        .decode()
        .rstrip("=")
    )
    session = {
        "access_token": f"{header}.{payload}.sig",
        "refresh_token": "rt-super-secret-value",
        "expires_at": expires_at,
        "user": {
            "is_anonymous": is_anonymous,
            "email": email,
            "pad": "x" * pad_len,
        },
    }
    raw = json.dumps(session, separators=(",", ":")).encode("utf-8")
    return "base64-" + base64.b64encode(raw).decode("utf-8").rstrip("=")


def _make_response_with_set_cookies(
    status_code: int, body: dict, set_cookies: list[str]
) -> requests.Response:
    resp = requests.Response()
    resp.status_code = status_code
    resp._content = json.dumps(body).encode("utf-8")
    resp.url = "https://arena.ai/nextjs-api/sign-in/email"

    raw_headers = HTTPHeaderDict()
    for sc in set_cookies:
        raw_headers.add("Set-Cookie", sc)

    class _Raw:
        headers = raw_headers

    resp.raw = _Raw()  # type: ignore[assignment]
    return resp


class TestEmailSigninChunkedAuthAndDebug(BaseBridgeTest):
    async def test_each_saved_account_gets_and_refreshes_its_own_token(self) -> None:
        from src.auth import refresh_configured_arena_accounts
        from src.transport import (
            _browser_auth_token,
            _browser_matches_managed_account,
            _managed_account_browser_session_issue,
        )

        emails = ("first@example.com", "second@example.com")
        tokens = {
            email: _make_long_session_token(int(time.time()) + 3600, email=email)
            for email in emails
        }
        self.setup_config(
            {
                "auth_tokens": [],
                "arena_accounts": [
                    {"email": email, "password": f"pw-{i}"} for i, email in enumerate(emails)
                ],
            }
        )

        async def sign_in(email, password, cfg):
            self.assertEqual(password, f"pw-{emails.index(email)}")
            cfg["cf_bm"] = f"bm-{emails.index(email)}"
            cfg["browser_cookies"] = {"__cf_bm": cfg["cf_bm"]}
            return tokens[email]

        with patch.object(self.main, "sign_in_arena_email_via_http", side_effect=sign_in) as login:
            await refresh_configured_arena_accounts()
            self.assertEqual(login.await_count, 2)
            await refresh_configured_arena_accounts()
            self.assertEqual(login.await_count, 2)

        cfg = self.main.get_config()
        self.assertEqual(set(cfg["auth_tokens"]), set(tokens.values()))
        self.assertEqual([a["auth_token"] for a in cfg["arena_accounts"]], list(tokens.values()))
        self.assertIn(
            "__cf_bm=bm-0", self.main.get_request_headers_with_token(tokens[emails[0]])["Cookie"]
        )
        self.assertIn(
            "__cf_bm=bm-1", self.main.get_request_headers_with_token(tokens[emails[1]])["Cookie"]
        )
        self.assertTrue(_browser_matches_managed_account(cfg, tokens[emails[0]], tokens[emails[0]]))
        self.assertFalse(
            _browser_matches_managed_account(cfg, tokens[emails[0]], tokens[emails[1]])
        )
        self.assertEqual(
            _managed_account_browser_session_issue(cfg, tokens[emails[0]], ""),
            "browser returned no Arena auth cookie",
        )
        self.assertEqual(
            _managed_account_browser_session_issue(
                cfg, tokens[emails[0]], tokens[emails[1]]
            ),
            "browser auth cookie belongs to a different Arena account",
        )
        self.assertIsNone(
            _managed_account_browser_session_issue(
                cfg, tokens[emails[0]], tokens[emails[0]]
            )
        )
        self.assertEqual(
            _browser_auth_token(
                [
                    {"name": "arena-auth-prod-v1", "value": tokens[emails[0]]},
                ]
            ),
            tokens[emails[0]],
        )

        fresh = _make_long_session_token(int(time.time()) + 7200, email=emails[1])
        with (
            patch.object(
                self.main, "refresh_arena_auth_token_via_lmarena_http", AsyncMock(return_value=None)
            ),
            patch.object(
                self.main, "refresh_arena_auth_token_via_supabase", AsyncMock(return_value=None)
            ),
            patch.object(
                self.main, "sign_in_arena_email_via_http", AsyncMock(return_value=fresh)
            ) as login,
        ):
            self.assertEqual(await self.main.try_refresh_arena_auth_token(tokens[emails[1]]), fresh)
            self.assertEqual(login.await_args.args[:2], (emails[1], "pw-1"))
        saved = self.main.get_config()
        self.assertEqual(set(saved["auth_tokens"]), {tokens[emails[0]], fresh})
        self.assertEqual(saved["arena_accounts"][0]["auth_token"], tokens[emails[0]])
        self.assertEqual(saved["arena_accounts"][1]["auth_token"], fresh)

    async def test_new_conversations_rotate_accounts_and_followups_keep_the_same_account(self):
        emails = ("first@example.com", "second@example.com")
        tokens = [
            _make_long_session_token(int(time.time()) + 3600, pad_len=100, email=email)
            for email in emails
        ]
        self.setup_config(
            {
                "arena_accounts": [
                    {"email": email, "password": "pw", "auth_token": tok}
                    for email, tok in zip(emails, tokens, strict=True)
                ],
                "auth_tokens": [],
            }
        )
        captured = []

        class FakeScraper:
            def post(self, url, json=None, headers=None, **kwargs):
                captured.append(headers["Cookie"])
                resp = requests.Response()
                resp.status_code = 200
                resp._content = b'a0:"ok"\nad:{"finishReason":"stop"}\n'
                resp.url = url
                return resp

        models = [
            {
                "publicName": "test-model",
                "id": "m-1",
                "organization": "test",
                "capabilities": {
                    "inputCapabilities": {"text": True},
                    "outputCapabilities": {"text": True},
                },
            }
        ]
        with (
            patch.object(self.main, "get_models", return_value=models),
            patch.object(self.main, "refresh_recaptcha_token", AsyncMock(return_value="rc")),
            patch.object(self.main, "get_cached_recaptcha_token", return_value="rc"),
            patch.object(cloudscraper, "create_scraper", return_value=FakeScraper()),
        ):
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=self.main.app), base_url="http://test"
            ) as client:
                for messages in (
                    [{"role": "user", "content": "first conversation"}],
                    [{"role": "user", "content": "second conversation"}],
                    [
                        {"role": "user", "content": "first conversation"},
                        {"role": "assistant", "content": "ok"},
                        {"role": "user", "content": "followup"},
                    ],
                ):
                    response = await client.post(
                        "/api/v1/chat/completions",
                        headers={"Authorization": "Bearer test-key"},
                        json={"model": "test-model", "messages": messages},
                    )
                    self.assertEqual(response.status_code, 200)
        self.assertEqual(len(captured), 3)
        self.assertIn(tokens[0], captured[0])
        self.assertIn(tokens[1], captured[1])
        self.assertIn(tokens[0], captured[2])

    async def test_sign_in_arena_email_via_http_combines_chunks_and_saves_all_cookies(self) -> None:
        tok = _make_long_session_token(int(time.time()) + 3600)
        self.assertGreater(len(tok), 3180)
        c0, c1 = tok[:3180], tok[3180:]
        fake_resp = _make_response_with_set_cookies(
            200,
            {"success": True, "message": "Sign in successful", "user": {"emailConfirmed": True}},
            [
                f"arena-auth-prod-v1.0={c0}; Path=/; HttpOnly; Secure",
                f"arena-auth-prod-v1.1={c1}; Path=/; HttpOnly; Secure",
                "__cf_bm=fresh-cf-bm-val; Path=/; HttpOnly",
                "_vcrr_test=dpl_12345; Path=/; Secure",
            ],
        )

        class FakeScraper:
            def post(
                self, url, json=None, headers=None, cookies=None, timeout=None, allow_redirects=True
            ):  # noqa: A002
                assert url == "https://arena.ai/nextjs-api/sign-in/email"
                assert json == {
                    "email": "u@example.com",
                    "password": "pw",
                    "shouldLinkHistory": True,
                }
                return fake_resp

        cfg: dict = {}
        with patch.object(cloudscraper, "create_scraper", return_value=FakeScraper()):
            got = await self.main.sign_in_arena_email_via_http("u@example.com", "pw", cfg)

        self.assertEqual(got, tok)
        self.assertEqual(cfg["browser_cookies"]["arena-auth-prod-v1"], tok)
        self.assertEqual(cfg["browser_cookies"]["__cf_bm"], "fresh-cf-bm-val")
        self.assertEqual(cfg["browser_cookies"]["_vcrr_test"], "dpl_12345")
        self.assertEqual(cfg["cf_bm"], "fresh-cf-bm-val")

    async def test_sign_in_arena_email_via_http_returns_none_on_failure_or_unconfirmed(
        self,
    ) -> None:
        for status_code, body in (
            (401, {"success": False, "error": "Invalid credentials"}),
            (200, {"success": True, "user": {"emailConfirmed": False}}),
            (403, {"success": False, "requiresVerification": True}),
        ):
            fake_resp = _make_response_with_set_cookies(status_code, body, [])

            class FakeScraper:
                def post(self, *args, _resp=fake_resp, **kwargs):
                    return _resp

            with patch.object(cloudscraper, "create_scraper", return_value=FakeScraper()):
                got = await self.main.sign_in_arena_email_via_http("u@example.com", "pw", {})
            self.assertIsNone(got)

    async def test_try_refresh_and_maybe_refresh_use_email_http_signin_and_persist_cookies(
        self,
    ) -> None:
        fresh_tok = _make_long_session_token(int(time.time()) + 3600)
        self.setup_config(
            {
                "password": "admin",
                "auth_tokens": [],
                "arena_email": "auto@example.com",
                "arena_password": "auto-password",
                "api_keys": [],
            }
        )

        async def fake_signin(email, password, cfg=None):
            assert email == "auto@example.com"
            assert password == "auto-password"
            if isinstance(cfg, dict):
                cfg.setdefault("browser_cookies", {})["__cf_bm"] = "saved-cf-bm"
                cfg["cf_bm"] = "saved-cf-bm"
            return fresh_tok

        with patch.object(self.main, "sign_in_arena_email_via_http", side_effect=fake_signin):
            got = await self.main.maybe_refresh_expired_auth_tokens()

        self.assertEqual(got, fresh_tok)
        saved = self.main.get_config()
        self.assertIn(fresh_tok, saved["auth_tokens"])
        self.assertEqual(saved["cf_bm"], "saved-cf-bm")
        self.assertEqual(saved["browser_cookies"]["__cf_bm"], "saved-cf-bm")

    def test_chunked_cookie_formatting_and_input_normalization(self) -> None:
        tok = _make_long_session_token(int(time.time()) + 3600)
        c0, c1 = tok[:3180], tok[3180:]

        # Truncated .0 detection
        self.assertTrue(self.main.is_truncated_arena_auth_token(c0))
        self.assertFalse(self.main.is_truncated_arena_auth_token(tok))

        # Request headers split >3180 into .0 and .1
        self.setup_config({"password": "admin", "auth_tokens": [tok]})
        headers = self.main.get_request_headers_with_token(tok)
        self.assertIn(f"arena-auth-prod-v1.0={c0}", headers["Cookie"])
        self.assertIn(f"arena-auth-prod-v1.1={c1}", headers["Cookie"])
        self.assertNotIn(f"arena-auth-prod-v1={tok}", headers["Cookie"])

        # Normalize raw Cookie header, JSON cookie export, and newline-separated chunks
        self.assertEqual(
            self.main.normalize_arena_auth_token_input(
                f"foo=bar; arena-auth-prod-v1.1={c1}; arena-auth-prod-v1.0={c0}; baz=1"
            ),
            tok,
        )
        self.assertEqual(
            self.main.normalize_arena_auth_token_input(
                json.dumps(
                    [
                        {"name": "arena-auth-prod-v1.1", "value": c1},
                        {"name": "arena-auth-prod-v1.0", "value": c0},
                    ]
                )
            ),
            tok,
        )
        self.assertEqual(self.main.normalize_arena_auth_token_input(f"{c0}\n{c1}"), tok)

        # Separate .0 and .1 entries in auth_tokens are auto-merged by get_next_auth_token
        self.setup_config({"password": "admin", "auth_tokens": [c0, c1]})
        self.assertEqual(self.main.get_next_auth_token(), tok)

    async def test_truncated_token_401_includes_upstream_message_and_chunk_hint(self) -> None:
        tok = _make_long_session_token(int(time.time()) + 3600)
        truncated_c0 = tok[:3180]
        self.setup_config(
            {
                "password": "admin",
                "auth_tokens": [truncated_c0],
                "api_keys": [{"name": "Test", "key": "test-key", "rpm": 999}],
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
            def post(self, *args, **kwargs):
                resp = requests.Response()
                resp.status_code = 401
                resp._content = b'{"message":"User not found"}'
                resp.url = "https://arena.ai/nextjs-api/stream/create-evaluation"
                return resp

        with (
            patch.object(self.main, "get_models", return_value=models),
            patch.object(
                self.main, "refresh_recaptcha_token", new=AsyncMock(return_value="rc-tok")
            ),
            patch.object(self.main, "get_cached_recaptcha_token", return_value="rc-tok"),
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

        self.assertEqual(res.status_code, 401)
        msg = res.json()["error"]["message"]
        self.assertIn("User not found", msg)
        self.assertIn("arena-auth-prod-v1.0", msg)
        self.assertIn("arena-auth-prod-v1.1", msg)

    async def test_debug_endpoint_has_rich_info_and_leaks_no_secrets(self) -> None:
        valid_tok = _make_long_session_token(int(time.time()) + 3600)
        trunc_tok = valid_tok[:3180]
        self.setup_config(
            {
                "password": "super-secret-dashboard-pw",
                "auth_tokens": [valid_tok, trunc_tok],
                "arena_email": "private-account@example.com",
                "arena_password": "super-secret-arena-pw",
                "cf_clearance": "super-secret-cf-clearance",
                "browser_cookies": {
                    "cf_clearance": "super-secret-cf-clearance",
                    "__cf_bm": "secret-bm",
                },
                "api_keys": [{"name": "Prod", "key": "sk-lmab-super-secret-key", "rpm": 60}],
            }
        )
        self.main.dashboard_sessions.clear()
        transport = httpx.ASGITransport(app=self.main.app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            anon = await client.get("/debug")
            self.assertEqual(anon.status_code, 401)
            self.assertNotIn("auth_tokens_total", anon.text)
            await client.post("/login", data={"password": "super-secret-dashboard-pw"})
            res = await client.get("/debug")

        self.assertEqual(res.status_code, 200)
        self.assertTrue(res.headers["content-type"].startswith("text/plain"))
        body = res.text
        self.assertIn("LMArenaBridge Debug Report", body)
        self.assertIn("git_commit:", body)
        self.assertIn("uptime:", body)
        self.assertIn("auth_tokens_total: 2", body)
        self.assertIn("auth_tokens_valid: 1", body)
        self.assertIn("auth_tokens_truncated: 1", body)
        self.assertIn("email_auto_refresh_enabled: True", body)
        self.assertIn("browser_cookies_count: 2", body)
        for secret in (
            "super-secret-dashboard-pw",
            "private-account@example.com",
            "super-secret-arena-pw",
            "super-secret-cf-clearance",
            "secret-bm",
            "sk-lmab-super-secret-key",
            "rt-super-secret-value",
            valid_tok[:40],
        ):
            self.assertNotIn(secret, body)

    async def test_dashboard_security_csrf_xss_and_token_add(self) -> None:
        fixture_pw = "-".join(["test", "fixture", "pw"])
        self.setup_config(
            {
                "password": fixture_pw,
                "auth_tokens": [],
                "api_keys": [
                    {
                        "name": "<script>alert(1)</script>",
                        "key": "sk-lmab-1234567890abcdef",
                        "rpm": 60,
                    }
                ],
            }
        )
        self.main.dashboard_sessions.clear()
        transport = httpx.ASGITransport(app=self.main.app)
        async with httpx.AsyncClient(
            transport=transport, base_url="http://test", follow_redirects=False
        ) as client:
            # Login
            r_login = await client.post("/login", data={"password": fixture_pw})
            self.assertEqual(r_login.status_code, 303)
            set_cookie = r_login.headers.get("set-cookie", "").lower()
            self.assertIn("httponly", set_cookie)
            self.assertIn("samesite=lax", set_cookie)

            # Dashboard renders escaped XSS payload & includes CSRF token
            r_dash = await client.get("/dashboard")
            self.assertEqual(r_dash.status_code, 200)
            self.assertNotIn("<script>alert(1)</script>", r_dash.text)
            self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", r_dash.text)
            self.assertEqual(r_dash.headers.get("x-frame-options"), "DENY")

            m = re.search(r'name="csrf_token"\s+value="([^"]+)"', r_dash.text)
            self.assertIsNotNone(m)
            csrf = m.group(1)  # type: ignore[union-attr]

            # Missing CSRF -> 403
            r_no_csrf = await client.post("/add-auth-token", data={"new_auth_token": "abc"})
            self.assertEqual(r_no_csrf.status_code, 403)

            # Valid CSRF + truncated token -> warning redirect
            tok = _make_long_session_token(int(time.time()) + 3600)
            r_trunc = await client.post(
                "/add-auth-token",
                data={"new_auth_token": tok[:3180], "csrf_token": csrf},
            )
            self.assertEqual(r_trunc.status_code, 303)
            self.assertIn("notice=token_truncated", r_trunc.headers["location"])

            # Proxy settings save + masked rendering + no leak in /debug
            r_proxy = await client.post(
                "/save-proxy",
                data={
                    "proxy_url": "proxy.example.com:1080:myuser:mysecretpass",
                    "action": "save",
                    "csrf_token": csrf,
                },
            )
            self.assertEqual(r_proxy.status_code, 303)
            self.assertIn("notice=proxy_saved", r_proxy.headers["location"])
            self.assertEqual(
                self.main.get_config()["proxy_url"],
                "socks5h://myuser:mysecretpass@proxy.example.com:1080",
            )
            r_dash2 = await client.get("/dashboard")
            self.assertIn("socks5h://***:***@proxy.example.com:1080", r_dash2.text)
            self.assertNotIn("mysecretpass", r_dash2.text)
            r_dbg = await client.get("/debug")
            self.assertIn("proxy_configured: True", r_dbg.text)
            self.assertIn("proxy_scheme: socks5h", r_dbg.text)
            self.assertNotIn("mysecretpass", r_dbg.text)
            self.assertNotIn("proxy.example.com", r_dbg.text)
