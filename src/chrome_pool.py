"""One long-lived hidden Chrome shared by reCAPTCHA minting and chrome fetch.

Launching a fresh headful Chrome per request flashed a window on screen: macOS
ignores ``--window-position`` and the window exists for a moment before CDP can
minimize it. Parallel mint/fetch also raced on the persistent profile's
SingletonLock. This module keeps a single Chrome alive, minimized once at
launch, with long-lived tabs:

- ``mint`` tab: reCAPTCHA minting (``get_recaptcha_v3_token_with_chrome``)
- ``fetch`` tab: in-browser fetch (``fetch_lmarena_stream_via_chrome``)

Both tabs are created *before* the window is hidden: opening a tab un-minimizes
the window (verified on macOS), so later operations only navigate existing
tabs and never create windows.

All operations run under one operation lock (``ChromeLease``): the tabs share
a profile/cookie jar, and mint/fetch both rewrite Arena auth cookies. A lease
is held until the operation really finishes - for chrome fetch that includes
consuming the streamed response, which keeps running in the page after
``fetch_lmarena_stream_via_chrome`` returns. Chrome is only health-checked and
(if needed) relaunched between leases, never while one is active.
"""

from __future__ import annotations

import asyncio
import contextlib
import time
from pathlib import Path
from typing import Any

from .browser_utils import (
    chrome_window_launch_args,
    hide_chrome_window_if_needed,
    launch_persistent_context_with_retry,
)

ROLES = ("mint", "fetch")
DEFAULT_MAX_LIFETIME_SECONDS = 3600.0
PROBE_TIMEOUT_SECONDS = 5.0
MINT_QUEUE_TIMEOUT_SECONDS = 3.0


class ChromePoolBusyError(RuntimeError):
    """A live operation still owns the shared browser profile."""


def _max_lifetime_seconds(config: dict | None) -> float:
    raw = (config or {}).get("chrome_pool_max_lifetime_seconds", DEFAULT_MAX_LIFETIME_SECONDS)
    try:
        value = float(raw)
    except (TypeError, ValueError):
        return DEFAULT_MAX_LIFETIME_SECONDS
    if value != value or value < 0:  # NaN / negative -> default
        return DEFAULT_MAX_LIFETIME_SECONDS
    return min(value, 86400.0)


def _page_closed(page: Any) -> bool:
    try:
        return bool(page.is_closed())
    except Exception:
        return True


class ChromeLease:
    """Exclusive use of the pooled Chrome for one operation.

    ``release()`` is idempotent and must be awaited when the operation is
    really over (for streams: after the response body is consumed/closed).
    """

    def __init__(self, pool: ChromePool, page: Any, context: Any) -> None:
        self._pool = pool
        self.page = page
        self.context = context
        self._released = False

    @property
    def released(self) -> bool:
        return self._released

    async def release(self) -> None:
        if self._released:
            return
        self._released = True
        self._pool._release_op()


class ChromePool:
    def __init__(self) -> None:
        self._init_lock: asyncio.Lock | None = None
        self._op_lock: asyncio.Lock | None = None
        self._playwright_cm: Any = None
        self._playwright: Any = None
        self._context: Any = None
        self._pages: dict[str, Any] = {}
        self._launched_at = 0.0
        self._proxy_url = ""
        self._needs_restart_reason = ""

    # -- lifecycle ---------------------------------------------------------
    def _locks(self) -> tuple[asyncio.Lock, asyncio.Lock]:
        if self._init_lock is None:
            self._init_lock = asyncio.Lock()
        if self._op_lock is None:
            self._op_lock = asyncio.Lock()
        return self._init_lock, self._op_lock

    def _release_op(self) -> None:
        lock = self._op_lock
        if lock is not None and lock.locked():
            lock.release()

    def reset(self) -> None:
        """Forget the pool without closing anything (tests, new event loop)."""
        self._init_lock = None
        self._op_lock = None
        self._playwright_cm = None
        self._playwright = None
        self._context = None
        self._pages = {}
        self._launched_at = 0.0
        self._proxy_url = ""
        self._needs_restart_reason = ""

    def invalidate(self, reason: str) -> None:
        """Ask for a relaunch at the next acquisition, with a logged reason."""
        self._needs_restart_reason = str(reason or "invalidated")

    async def close(self, timeout: float = 10.0) -> None:
        """Close the pool, waiting (bounded) for an active operation to finish."""
        op_lock = self._locks()[1]
        acquired = False
        try:
            await asyncio.wait_for(op_lock.acquire(), timeout=timeout)
            acquired = True
        except Exception:
            # Shutdown must not hang on a stuck stream: close anyway.
            pass
        try:
            async with self._locks()[0]:
                await self._stop()
        finally:
            if acquired:
                op_lock.release()

    async def _stop(self) -> None:
        context = self._context
        self._context = None
        self._pages = {}
        self._launched_at = 0.0
        self._proxy_url = ""
        if context is not None:
            with contextlib.suppress(Exception):
                await asyncio.wait_for(context.close(), timeout=15)
        playwright_cm = self._playwright_cm
        self._playwright_cm = None
        self._playwright = None
        if playwright_cm is not None:
            with contextlib.suppress(Exception):
                await playwright_cm.__aexit__(None, None, None)

    # -- health / launch ---------------------------------------------------
    async def probe(self) -> tuple[bool, str]:
        """Cheap CDP liveness check of the current context: (ok, reason)."""
        context = self._context
        if context is None:
            return False, "no context"
        if not self._pages:
            return False, "no pooled pages"
        alive = [page for page in self._pages.values() if not _page_closed(page)]
        if not alive:
            return False, "all pooled pages closed"
        try:
            cdp = await asyncio.wait_for(
                context.new_cdp_session(alive[0]), timeout=PROBE_TIMEOUT_SECONDS
            )
        except asyncio.TimeoutError:
            return False, f"new_cdp_session timed out ({PROBE_TIMEOUT_SECONDS:.0f}s)"
        except Exception as e:
            return False, f"new_cdp_session failed: {type(e).__name__}: {e}"
        try:
            await asyncio.wait_for(cdp.send("Browser.getVersion"), timeout=PROBE_TIMEOUT_SECONDS)
        except asyncio.TimeoutError:
            return False, f"CDP Browser.getVersion timed out ({PROBE_TIMEOUT_SECONDS:.0f}s)"
        except Exception as e:
            return False, f"CDP Browser.getVersion failed: {type(e).__name__}: {e}"
        finally:
            with contextlib.suppress(Exception):
                await cdp.detach()
        return True, "ok"

    async def _recycle_reason(self, config: dict, proxy_url: str) -> str | None:
        if self._needs_restart_reason:
            reason, self._needs_restart_reason = self._needs_restart_reason, ""
            return f"invalidated: {reason}"
        lifetime = _max_lifetime_seconds(config)
        age = time.monotonic() - self._launched_at
        if lifetime > 0 and age >= lifetime:
            return f"lifetime: {age:.0f}s >= {lifetime:.0f}s"
        if proxy_url != self._proxy_url:
            return f"proxy changed: {self._proxy_url!r} -> {proxy_url!r}"
        ok, reason = await self.probe()
        if not ok:
            return f"health check failed: {reason}"
        return None

    async def _ensure_context(self):
        """Return a live context; only called while the operation lock is held."""
        from . import main as _main

        async with self._locks()[0]:
            config = _main.get_config() or {}
            proxy_url = ""
            with contextlib.suppress(Exception):
                proxy_url = str(_main.get_proxy_url(config) or "")
            if self._context is not None:
                reason = await self._recycle_reason(config, proxy_url)
                if reason is None:
                    return self._context
                _main.debug_print(f"♻️ Chrome pool: recycling hidden Chrome ({reason})...")
                await self._stop()
            await self._launch(config, proxy_url)
            return self._context

    async def _launch(self, config: dict, proxy_url: str) -> None:
        from playwright.async_api import async_playwright

        from . import main as _main

        chrome_path = _main.find_chrome_executable()
        if not chrome_path:
            raise RuntimeError("Chrome executable not found")

        profile_dir = Path(_main.CONFIG_FILE).with_name("chrome_grecaptcha")
        user_agent = _main.normalize_user_agent_value(config.get("user_agent"))

        _main.debug_print("🌐 Chrome pool: launching hidden Chrome (headful, minimized)...")
        self._playwright_cm = async_playwright()
        context = None
        try:
            self._playwright = await self._playwright_cm.__aenter__()
            context = await launch_persistent_context_with_retry(
                self._playwright,
                user_data_dir=str(profile_dir),
                executable_path=chrome_path,
                headless=False,  # headful: reCAPTCHA v3 scores are much worse in headless
                user_agent=user_agent or None,
                **(await _main.browser_proxy_kwargs(config)),
                args=[
                    "--disable-blink-features=AutomationControlled",
                    "--no-first-run",
                    "--no-default-browser-check",
                    # After a bridge restart the previous Chrome was killed, and
                    # Chrome would show a visible "Restore pages?" bubble.
                    "--hide-crash-restore-bubble",
                    *chrome_window_launch_args(
                        config, mode_key="chrome_fetch_window_mode", headless=False
                    ),
                ],
            )
            with contextlib.suppress(Exception):
                await context.add_init_script(
                    "Object.defineProperty(navigator, 'webdriver', {get: () => undefined});"
                )
            # Create the tabs and hide the window as early as possible: new_page()
            # un-minimizes it, so hide after each tab instead of after all of them.
            try:
                base = list(context.pages)
            except Exception:
                base = []
            pages: dict[str, Any] = {}
            pages["mint"] = base[0] if base else await context.new_page()
            await hide_chrome_window_if_needed(
                context, config, mode_key="chrome_fetch_window_mode", headless=False
            )
            pages["fetch"] = await context.new_page()
            await hide_chrome_window_if_needed(
                context, config, mode_key="chrome_fetch_window_mode", headless=False
            )
        except (Exception, asyncio.CancelledError) as e:
            _main.debug_print(f"Chrome pool: launch failed: {type(e).__name__}")
            if context is not None:
                with contextlib.suppress(Exception):
                    await context.close()
            with contextlib.suppress(Exception):
                await self._playwright_cm.__aexit__(None, None, None)
            self._playwright_cm = None
            self._playwright = None
            raise

        self._context = context
        self._pages = pages
        self._launched_at = time.monotonic()
        self._proxy_url = proxy_url
        self._needs_restart_reason = ""

    # -- public API --------------------------------------------------------
    async def acquire(self, role: str) -> ChromeLease:
        """Take the exclusive pool lease and return it with a live tab."""
        if role not in ROLES:
            raise ValueError(f"unknown Chrome pool role: {role!r}")
        op_lock = self._locks()[1]
        if role == "mint":
            try:
                await asyncio.wait_for(op_lock.acquire(), MINT_QUEUE_TIMEOUT_SECONDS)
            except asyncio.TimeoutError as exc:
                raise ChromePoolBusyError("Browser profile in use") from exc
        else:
            await op_lock.acquire()
        try:
            context = await self._ensure_context()
            page = self._pages.get(role)
            if page is None or _page_closed(page):
                page = await context.new_page()
                self._pages[role] = page
                with contextlib.suppress(Exception):
                    await hide_chrome_window_if_needed(
                        context,
                        _pool_config(),
                        mode_key="chrome_fetch_window_mode",
                        headless=False,
                    )
            return ChromeLease(self, page, context)
        except BaseException:
            op_lock.release()
            raise

    @contextlib.asynccontextmanager
    async def page(self, role: str):
        """Yield ``(page, context)`` for a long-lived tab, serialized.

        The tab is never closed: closing it would force a new tab (and a window
        flash) next time. A dead browser is detected on acquisition and relaunched.
        """
        lease = await self.acquire(role)
        try:
            yield lease.page, lease.context
        finally:
            await lease.release()

    async def recover_page(self, role: str) -> Any:
        """Recreate a dead tab inside an active lease (the op lock is held).

        Only recreates the tab when CDP is alive; when the browser itself is
        dead the pool is invalidated and the *next* acquisition relaunches it.
        """
        if role not in ROLES:
            raise ValueError(f"unknown Chrome pool role: {role!r}")
        context = self._context
        if context is None:
            raise RuntimeError("Chrome pool has no context")
        ok, reason = await self.probe()
        if not ok:
            self.invalidate(reason)
            raise RuntimeError(f"Chrome pool context is dead: {reason}")
        page = await context.new_page()
        self._pages[role] = page
        with contextlib.suppress(Exception):
            await hide_chrome_window_if_needed(
                context,
                _pool_config(),
                mode_key="chrome_fetch_window_mode",
                headless=False,
            )
        return page


def _pool_config() -> dict:
    from . import main as _main

    try:
        return _main.get_config() or {}
    except Exception:
        return {}


chrome_pool = ChromePool()
