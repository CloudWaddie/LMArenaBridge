import asyncio
import time
from unittest.mock import AsyncMock, MagicMock, patch

from tests._stream_test_utils import BaseBridgeTest


def _page():
    page = AsyncMock()
    # is_closed() is synchronous in Playwright.
    page.is_closed = MagicMock(return_value=False)
    return page


def _context():
    context = AsyncMock()
    context.new_page.side_effect = lambda: _page()
    cdp = AsyncMock()
    cdp.send.return_value = {"product": "Chrome"}
    context.new_cdp_session = AsyncMock(return_value=cdp)
    return context


class TestChromePool(BaseBridgeTest):
    async def test_reuses_one_chrome_across_roles(self) -> None:
        context = _context()
        playwright = AsyncMock()
        playwright.__aenter__.return_value = playwright
        launch = AsyncMock(return_value=context)
        hide = AsyncMock(return_value=True)

        with (
            patch("playwright.async_api.async_playwright", return_value=playwright),
            patch("src.chrome_pool.launch_persistent_context_with_retry", launch),
            patch("src.chrome_pool.hide_chrome_window_if_needed", hide),
            patch.object(self.main, "find_chrome_executable", return_value="/chrome"),
        ):
            async with self.main.chrome_pool.page("mint") as (mint_page, mint_ctx):
                pass
            async with self.main.chrome_pool.page("fetch") as (fetch_page, fetch_ctx):
                pass

        self.assertEqual(launch.await_count, 1)
        self.assertIs(mint_ctx, fetch_ctx)
        self.assertIsNot(mint_page, fetch_page)
        self.assertEqual(hide.await_count, 2)

    async def test_closed_tab_is_recreated_without_relaunch(self) -> None:
        context = _context()
        playwright = AsyncMock()
        playwright.__aenter__.return_value = playwright
        launch = AsyncMock(return_value=context)

        with (
            patch("playwright.async_api.async_playwright", return_value=playwright),
            patch("src.chrome_pool.launch_persistent_context_with_retry", launch),
            patch("src.chrome_pool.hide_chrome_window_if_needed", AsyncMock(return_value=True)),
            patch.object(self.main, "find_chrome_executable", return_value="/chrome"),
        ):
            async with self.main.chrome_pool.page("mint") as (page, _):
                pass
            page.is_closed.return_value = True
            async with self.main.chrome_pool.page("mint") as (page2, _):
                pass

        # The tab is recreated, but the browser (CDP is alive) is kept.
        self.assertEqual(launch.await_count, 1)
        self.assertIsNot(page, page2)

    async def test_relaunches_when_cdp_is_dead(self) -> None:
        context = _context()
        context.new_cdp_session.side_effect = Exception("Target closed")
        playwright = AsyncMock()
        playwright.__aenter__.return_value = playwright
        launch = AsyncMock(return_value=context)

        with (
            patch("playwright.async_api.async_playwright", return_value=playwright),
            patch("src.chrome_pool.launch_persistent_context_with_retry", launch),
            patch("src.chrome_pool.hide_chrome_window_if_needed", AsyncMock(return_value=True)),
            patch.object(self.main, "find_chrome_executable", return_value="/chrome"),
        ):
            async with self.main.chrome_pool.page("mint"):
                pass
            async with self.main.chrome_pool.page("mint"):
                pass

        self.assertEqual(launch.await_count, 2)

    async def test_recycle_reason_names_failed_check(self) -> None:
        context = _context()
        context.new_cdp_session.side_effect = Exception("Target closed")
        pool = self.main.chrome_pool
        pool._context = context
        pool._pages = {"mint": _page(), "fetch": _page()}
        pool._launched_at = time.monotonic()
        reason = await pool._recycle_reason({}, "")
        self.assertIn("health check failed", reason)
        self.assertIn("new_cdp_session failed", reason)
        self.assertIn("Target closed", reason)

    async def test_invalidate_reason_is_logged_and_cleared(self) -> None:
        context = _context()
        pool = self.main.chrome_pool
        pool._context = context
        pool._pages = {"mint": _page(), "fetch": _page()}
        pool._launched_at = time.monotonic()
        pool.invalidate("CDP Browser.getVersion timed out (5s)")
        reason = await pool._recycle_reason({}, "")
        self.assertEqual(reason, "invalidated: CDP Browser.getVersion timed out (5s)")
        self.assertIsNone(await pool._recycle_reason({}, ""))

    async def test_stream_response_releases_lease_when_done(self) -> None:
        from src.transport import BrowserFetchStreamResponse, _attach_pool_lease

        lease = AsyncMock()
        done = asyncio.Event()
        resp = BrowserFetchStreamResponse(200, {}, lines_queue=asyncio.Queue(), done_event=done)
        await _attach_pool_lease(resp, lease)
        lease.release.assert_not_awaited()
        done.set()
        await resp._pool_release_task
        lease.release.assert_awaited()

    async def test_buffered_response_releases_lease_immediately(self) -> None:
        from src.transport import BrowserFetchStreamResponse, _attach_pool_lease

        lease = AsyncMock()
        resp = BrowserFetchStreamResponse(200, {}, text="ok")
        await _attach_pool_lease(resp, lease)
        lease.release.assert_awaited()

    async def test_aclose_releases_lease(self) -> None:
        from src.transport import BrowserFetchStreamResponse, _attach_pool_lease

        lease = AsyncMock()
        resp = BrowserFetchStreamResponse(
            200, {}, lines_queue=asyncio.Queue(), done_event=asyncio.Event()
        )
        await _attach_pool_lease(resp, lease)
        await resp.aclose()
        lease.release.assert_awaited()

    async def test_lease_release_is_idempotent(self) -> None:
        context = _context()
        playwright = AsyncMock()
        playwright.__aenter__.return_value = playwright
        with (
            patch("playwright.async_api.async_playwright", return_value=playwright),
            patch(
                "src.chrome_pool.launch_persistent_context_with_retry",
                AsyncMock(return_value=context),
            ),
            patch("src.chrome_pool.hide_chrome_window_if_needed", AsyncMock(return_value=True)),
            patch.object(self.main, "find_chrome_executable", return_value="/chrome"),
        ):
            lease = await self.main.chrome_pool.acquire("mint")
        self.assertTrue(self.main.chrome_pool._op_lock.locked())
        await lease.release()
        await lease.release()
        self.assertFalse(self.main.chrome_pool._op_lock.locked())

    async def test_operations_are_serialized(self) -> None:
        context = _context()
        playwright = AsyncMock()
        playwright.__aenter__.return_value = playwright
        launch = AsyncMock(return_value=context)
        order: list[str] = []

        async def _use(role: str) -> None:
            async with self.main.chrome_pool.page(role):
                order.append(f"{role}-in")
                await asyncio.sleep(0.05)
                order.append(f"{role}-out")

        with (
            patch("playwright.async_api.async_playwright", return_value=playwright),
            patch("src.chrome_pool.launch_persistent_context_with_retry", launch),
            patch("src.chrome_pool.hide_chrome_window_if_needed", AsyncMock(return_value=True)),
            patch.object(self.main, "find_chrome_executable", return_value="/chrome"),
        ):
            first = asyncio.create_task(_use("mint"))
            await asyncio.sleep(0)
            second = asyncio.create_task(_use("fetch"))
            await asyncio.gather(first, second)

        self.assertEqual(order, ["mint-in", "mint-out", "fetch-in", "fetch-out"])

    async def test_window_hidden_after_each_tab(self) -> None:
        context = _context()
        playwright = AsyncMock()
        playwright.__aenter__.return_value = playwright
        hides: list[int] = []

        async def _hide(*args, **kwargs):
            hides.append(context.new_page.await_count)
            return True

        with (
            patch("playwright.async_api.async_playwright", return_value=playwright),
            patch(
                "src.chrome_pool.launch_persistent_context_with_retry",
                AsyncMock(return_value=context),
            ),
            patch("src.chrome_pool.hide_chrome_window_if_needed", _hide),
            patch.object(self.main, "find_chrome_executable", return_value="/chrome"),
        ):
            async with self.main.chrome_pool.page("mint"):
                pass

        self.assertEqual(hides, [1, 2])
