from unittest.mock import AsyncMock, MagicMock, patch

from src.browser_utils import chrome_window_launch_args
from tests._stream_test_utils import BaseBridgeTest


class TestChromeWindowLaunchArgs(BaseBridgeTest):
    async def test_non_windows_hide_moves_window_offscreen(self) -> None:
        with patch("src.browser_utils._is_windows", return_value=False):
            args = chrome_window_launch_args({"chrome_fetch_window_mode": "hide"})
        self.assertIn("--window-position=-10000,-10000", args)
        self.assertIn("--window-size=800,600", args)

    async def test_headless_has_no_offscreen_args(self) -> None:
        with patch("src.browser_utils._is_windows", return_value=False):
            args = chrome_window_launch_args({"chrome_fetch_window_mode": "hide"}, headless=True)
        self.assertEqual([], args)

    async def test_visible_mode_has_no_offscreen_args(self) -> None:
        with patch("src.browser_utils._is_windows", return_value=False):
            args = chrome_window_launch_args({"chrome_fetch_window_mode": "visible"})
        self.assertEqual([], args)

    async def test_windows_keeps_win32_hiding(self) -> None:
        with patch("src.browser_utils._is_windows", return_value=True):
            args = chrome_window_launch_args({"chrome_fetch_window_mode": "hide"})
        self.assertEqual([], args)

    async def test_mint_launches_chrome_offscreen(self) -> None:
        mock_context = AsyncMock()
        mock_page = AsyncMock()
        mock_page.title.return_value = "Arena"
        mock_page.evaluate.side_effect = ["user-agent", "recaptcha-token"]
        mock_context.new_page.return_value = mock_page

        mock_playwright = AsyncMock()
        mock_playwright.__aenter__.return_value = mock_playwright

        launch_mock = AsyncMock(return_value=mock_context)
        hide_mock = AsyncMock(return_value=True)

        with (
            patch("playwright.async_api.async_playwright", return_value=mock_playwright),
            patch("src.chrome_pool.launch_persistent_context_with_retry", launch_mock),
            patch("src.chrome_pool.hide_chrome_window_if_needed", hide_mock),
            patch("src.recaptcha.find_chrome_executable", return_value="/chrome"),
            patch.object(self.main, "find_chrome_executable", return_value="/chrome"),
            patch("src.recaptcha.asyncio.sleep", AsyncMock()),
            patch("src.browser_utils._is_windows", return_value=False),
            patch.object(self.main, "get_recaptcha_settings", return_value=("key", "action")),
            patch("src.recaptcha._mint_browser_cookies", AsyncMock(return_value=[])),
            patch.object(self.main, "_maybe_apply_camoufox_window_mode", AsyncMock()),
            patch.object(self.main, "_get_arena_context_cookies", AsyncMock(return_value=[])),
            patch.object(self.main, "_upsert_browser_session_into_config", return_value=False),
            patch.object(
                self.main,
                "get_config",
                return_value={"chrome_fetch_window_mode": "hide"},
            ),
        ):
            token = await self.main.get_recaptcha_v3_token_with_chrome(
                {"chrome_fetch_window_mode": "hide"}
            )

        self.assertEqual(token, "recaptcha-token")
        launch_kwargs = launch_mock.await_args.kwargs
        self.assertFalse(launch_kwargs["headless"])
        self.assertIn("--window-position=-10000,-10000", launch_kwargs["args"])
        self.assertIn("--window-size=800,600", launch_kwargs["args"])
        hide_mock.assert_awaited()

    async def test_mint_retries_on_same_tab_after_timeout(self) -> None:
        mock_context = AsyncMock()
        mock_page = AsyncMock()
        mock_page.title.return_value = "Arena"
        mock_page.is_closed = MagicMock(return_value=False)
        mock_page.wait_for_function.side_effect = [
            TimeoutError("Timeout 60000ms exceeded."),
            None,
        ]
        mock_page.evaluate.side_effect = [
            "user-agent",  # attempt 1: persist UA
            "user-agent",  # attempt 2: persist UA
            "recaptcha-token",  # attempt 2: token
        ]
        mock_context.new_page.return_value = mock_page

        mock_playwright = AsyncMock()
        mock_playwright.__aenter__.return_value = mock_playwright

        launch_mock = AsyncMock(return_value=mock_context)

        with (
            patch("playwright.async_api.async_playwright", return_value=mock_playwright),
            patch("src.chrome_pool.launch_persistent_context_with_retry", launch_mock),
            patch("src.chrome_pool.hide_chrome_window_if_needed", AsyncMock(return_value=True)),
            patch("src.recaptcha.find_chrome_executable", return_value="/chrome"),
            patch.object(self.main, "find_chrome_executable", return_value="/chrome"),
            patch("src.recaptcha.asyncio.sleep", AsyncMock()),
            patch.object(self.main, "get_recaptcha_settings", return_value=("key", "action")),
            patch("src.recaptcha._mint_browser_cookies", AsyncMock(return_value=[])),
            patch.object(self.main, "_maybe_apply_camoufox_window_mode", AsyncMock()),
            patch.object(self.main, "_get_arena_context_cookies", AsyncMock(return_value=[])),
            patch.object(self.main, "_upsert_browser_session_into_config", return_value=False),
            patch.object(
                self.main,
                "get_config",
                return_value={"chrome_fetch_window_mode": "hide"},
            ),
        ):
            token = await self.main.get_recaptcha_v3_token_with_chrome(
                {"chrome_fetch_window_mode": "hide"}
            )

        self.assertEqual(token, "recaptcha-token")
        # Timeout is retried on the same tab: the browser is not relaunched.
        self.assertEqual(launch_mock.await_count, 1)
        mock_page.reload.assert_awaited_once()

    async def test_hide_minimizes_window_on_darwin(self) -> None:
        cdp = AsyncMock()
        cdp.send.side_effect = [
            {"windowId": 7},
            {},
            {"windowId": 7, "bounds": {"windowState": "minimized"}},
        ]
        context = AsyncMock()
        context.pages = [AsyncMock()]
        context.new_cdp_session = AsyncMock(return_value=cdp)

        with (
            patch("src.browser_utils.sys.platform", "darwin"),
            patch("src.browser_utils._is_windows", return_value=False),
        ):
            hidden = await self.main.hide_chrome_window_if_needed(
                context, {"chrome_fetch_window_mode": "hide"}
            )

        self.assertTrue(hidden)
        cdp.send.assert_any_call(
            "Browser.setWindowBounds", {"windowId": 7, "bounds": {"windowState": "minimized"}}
        )

    async def test_hide_skips_when_headless_or_visible(self) -> None:
        context = AsyncMock()
        context.pages = [AsyncMock()]
        with patch("src.browser_utils._is_windows", return_value=False):
            self.assertFalse(
                await self.main.hide_chrome_window_if_needed(
                    context, {"chrome_fetch_window_mode": "hide"}, headless=True
                )
            )
            self.assertFalse(
                await self.main.hide_chrome_window_if_needed(
                    context, {"chrome_fetch_window_mode": "visible"}
                )
            )
        context.new_cdp_session.assert_not_awaited()

    async def test_hide_returns_false_without_pages(self) -> None:
        context = AsyncMock()
        context.pages = []
        with patch("src.browser_utils._is_windows", return_value=False):
            hidden = await self.main.hide_chrome_window_if_needed(
                context, {"chrome_fetch_window_mode": "hide"}
            )
        self.assertFalse(hidden)


if __name__ == "__main__":
    import unittest

    unittest.main()
