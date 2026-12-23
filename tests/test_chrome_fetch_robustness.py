import os
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import AsyncMock, patch


class TestChromeFetchRobustness(unittest.IsolatedAsyncioTestCase):
    async def test_native_firefox_refreshes_managed_profile(self):
        from src.browser_utils import playwright_persistent_context
        from src.firefox_profile import SYNC_MARKER, firefox_profile_lock, sync_firefox_profile

        with tempfile.TemporaryDirectory() as root:
            source = Path(root) / "regular"
            profile = Path(root) / "bridge"
            source.mkdir()
            (source / "lock").write_text("regular Firefox lock")
            (source / "key4.db").write_text("private")
            (source / "logins.json").write_text("private")
            config = {
                "playwright_browser": "firefox",
                "firefox_profile_dir": str(profile),
                "firefox_profile_source_dir": str(source),
                "firefox_profile_sync_interval_seconds": 1800,
            }
            playwright = AsyncMock()
            with closing(sqlite3.connect(source / "cookies.sqlite")) as db:
                db.execute("PRAGMA journal_mode=WAL")
                db.execute("CREATE TABLE moz_cookies (host TEXT, value TEXT)")
                db.execute("INSERT INTO moz_cookies VALUES ('.arena.ai', 'initial')")
                db.execute("INSERT INTO moz_cookies VALUES ('notarena.ai', 'unrelated')")
                db.commit()

                async with playwright_persistent_context(
                    playwright, config, "config.json", headless=True
                ):
                    self.assertFalse((profile / "lock").exists())
                    self.assertFalse((profile / "key4.db").exists())
                    self.assertFalse((profile / "logins.json").exists())
                    with self.assertRaises(RuntimeError), firefox_profile_lock(profile):
                        self.fail("Profile lock should be held while the browser is open")

                with closing(sqlite3.connect(profile / "cookies.sqlite")) as copy:
                    self.assertEqual(
                        copy.execute("SELECT value FROM moz_cookies").fetchall(), [("initial",)]
                    )

                db.execute("UPDATE moz_cookies SET value = 'updated' WHERE host = '.arena.ai'")
                db.commit()
                with firefox_profile_lock(profile):
                    self.assertFalse(sync_firefox_profile(config, profile))

                os.utime(profile / SYNC_MARKER, (1, 1))
                async with playwright_persistent_context(
                    playwright, config, "config.json", headless=True
                ):
                    pass

                with closing(sqlite3.connect(profile / "cookies.sqlite")) as copy:
                    self.assertEqual(
                        copy.execute("SELECT value FROM moz_cookies").fetchall(), [("updated",)]
                    )
                self.assertTrue((source / "lock").exists())

    async def test_native_firefox_uses_configured_profile(self):
        from src.browser_utils import playwright_persistent_context

        playwright = AsyncMock()
        context = AsyncMock()
        playwright.firefox.launch_persistent_context.return_value = context
        config = {
            "playwright_browser": "firefox",
            "firefox_executable_path": "/usr/bin/firefox",
            "firefox_profile_dir": "/home/test/.mozilla/firefox/profile",
            "firefox_window_class": "lmarenabridge",
        }

        with patch.dict(os.environ, {"WAYLAND_DISPLAY": "wayland-test"}, clear=True):
            async with playwright_persistent_context(
                playwright, config, "config.json", headless=True, user_agent="old-user-agent"
            ) as result:
                self.assertIs(result, context)

        playwright.firefox.launch_persistent_context.assert_awaited_once_with(
            user_data_dir="/home/test/.mozilla/firefox/profile",
            channel="moz-firefox",
            executable_path="/usr/bin/firefox",
            args=["--no-remote"],
            env={"WAYLAND_DISPLAY": "wayland-test", "MOZ_APP_REMOTINGNAME": "lmarenabridge"},
            headless=True,
        )
        playwright.chromium.launch_persistent_context.assert_not_awaited()
        context.close.assert_awaited_once()

    async def test_fetch_via_chrome_retries_cloudflare(self):
        from src import main

        # Mock playwright
        mock_page = AsyncMock()
        mock_page.title.side_effect = ["Just a moment...", "Just a moment...", "LMArena"]
        # Mock fetch result
        mock_page.evaluate.side_effect = [
            "user-agent",  # for UA check (initial)
            "recaptcha-token",  # for _mint_recaptcha_v3_token
            {"status": 200, "headers": {}, "text": "success"},  # for fetch script
        ]

        mock_context = AsyncMock()
        mock_context.new_page.return_value = mock_page
        mock_context.cookies.return_value = []

        mock_playwright = AsyncMock()
        mock_playwright.chromium.launch_persistent_context.return_value = mock_context
        mock_playwright.__aenter__.return_value = mock_playwright

        with (
            patch("playwright.async_api.async_playwright", return_value=mock_playwright),
            patch("src.main.find_chrome_executable", return_value="/path/to/chrome"),
            patch("src.main.get_config", return_value={}),
            patch("src.main.get_recaptcha_settings", return_value=("key", "action")),
            patch("src.main.click_turnstile", AsyncMock(return_value=True)) as mock_click,
            patch("src.main.asyncio.sleep", AsyncMock()),
        ):
            resp = await main.fetch_lmarena_stream_via_chrome(
                "POST", "https://arena.ai/api", {"p": 1}, "token"
            )

            self.assertIsNotNone(resp)
            self.assertEqual(resp.status_code, 200)
            self.assertEqual(resp._text, "success")

            # Should have called title multiple times
            self.assertGreaterEqual(mock_page.title.call_count, 3)
            # Should have called click_turnstile
            self.assertGreaterEqual(mock_click.call_count, 2)

    async def test_fetch_via_chrome_sends_payload_recaptcha_token_in_headers(self):
        from src import main

        mock_page = AsyncMock()
        mock_page.title.return_value = "LMArena"

        async def eval_side_effect(script, arg=None):
            if script == "() => navigator.userAgent":
                return "user-agent"
            if isinstance(script, str) and script.lstrip().startswith(
                "async ({url, method, body, extraHeaders"
            ):
                extra = (arg or {}).get("extraHeaders") or {}
                # X-Recaptcha-* headers are rejected by arena.ai with
                # 429 {"error": "prompt failed"} — the token must stay in the payload.
                self.assertNotIn("X-Recaptcha-Token", extra)
                self.assertNotIn("X-Recaptcha-Action", extra)
                return {"status": 200, "headers": {}, "text": "success"}
            raise AssertionError(f"Unexpected evaluate script: {str(script)[:80]}")

        mock_page.evaluate.side_effect = eval_side_effect

        mock_context = AsyncMock()
        mock_context.new_page.return_value = mock_page
        mock_context.cookies.return_value = []

        mock_playwright = AsyncMock()
        mock_playwright.chromium.launch_persistent_context.return_value = mock_context
        mock_playwright.__aenter__.return_value = mock_playwright

        with (
            patch("playwright.async_api.async_playwright", return_value=mock_playwright),
            patch("src.main.find_chrome_executable", return_value="/path/to/chrome"),
            patch("src.main.get_config", return_value={}),
            patch("src.main.get_recaptcha_settings", return_value=("key", "action")),
            patch("src.main.click_turnstile", AsyncMock(return_value=True)),
            patch("src.main.asyncio.sleep", AsyncMock()),
        ):
            resp = await main.fetch_lmarena_stream_via_chrome(
                "POST",
                "https://arena.ai/api",
                {"p": 1, "recaptchaV3Token": "payload-token"},
                "token",
            )

            self.assertIsNotNone(resp)
            self.assertEqual(resp.status_code, 200)
            # If we already have a token in payload, we shouldn't try to mint a new one.
            mock_page.wait_for_function.assert_not_awaited()


if __name__ == "__main__":
    unittest.main()
