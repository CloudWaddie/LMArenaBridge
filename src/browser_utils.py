"""
Browser and OS window utility functions for LMArenaBridge.

Handles:
- Windows OS window hiding/minimizing (ctypes, no extra deps)
- Camoufox/Playwright page window mode application
- Cloudflare Turnstile clicking
- Safe page evaluation with retry logic
- Async task lifecycle helpers
"""

import asyncio
import contextlib
import logging
import os
import sys
from pathlib import Path
from typing import Optional

from .config import get_playwright_browser_name
from .firefox_profile import firefox_profile_lock, is_synced_profile, sync_firefox_profile

_FIREFOX_PROFILE_LOCK = asyncio.Lock()


@contextlib.asynccontextmanager
async def firefox_page(config: dict, *, headless: bool, user_agent: str):
    """Keep the Firefox profile and Playwright alive for the entire page operation."""
    from playwright.async_api import async_playwright

    from . import main

    async with (
        async_playwright() as playwright,
        playwright_persistent_context(
            playwright,
            config,
            main.CONFIG_FILE,
            headless=headless,
            user_agent=user_agent or None,
            **(await main.browser_proxy_kwargs(config)),
        ) as context,
    ):
        yield await context.new_page(), context


def firefox_window_options(config: dict | None) -> dict:
    """Set a distinct Firefox application ID for window-manager rules."""
    window_class = str((config or {}).get("firefox_window_class") or "").strip()
    if not window_class:
        return {}
    return {"env": {**os.environ, "MOZ_APP_REMOTINGNAME": window_class}}


def firefox_launch_options(config: dict | None) -> dict:
    """Use native Firefox through the BiDi channel when an executable is configured."""
    executable = (config or {}).get("firefox_executable_path")
    if not executable:
        return firefox_window_options(config)
    return {
        "channel": "moz-firefox",
        "executable_path": str(Path(executable).expanduser()),
        "args": ["--no-remote"],
        **firefox_window_options(config),
    }


@contextlib.asynccontextmanager
async def playwright_persistent_context(playwright, config: dict, config_file: str, **kwargs):
    """Launch the configured engine with its persistent browser profile."""
    if get_playwright_browser_name(config) == "firefox":
        profile_dir = config.get("firefox_profile_dir") or Path(config_file).with_name(
            "firefox_grecaptcha"
        )
        native_options = firefox_launch_options(config)
        if native_options.get("channel") == "moz-firefox":
            # Keep the actual user agent of the installed browser and profile.
            kwargs.pop("user_agent", None)
        async with _FIREFOX_PROFILE_LOCK:
            profile_dir = Path(profile_dir).expanduser()
            source = config.get("firefox_profile_source_dir")
            with firefox_profile_lock(profile_dir) if source else contextlib.nullcontext():
                if source:
                    sync_task = asyncio.create_task(
                        asyncio.to_thread(sync_firefox_profile, config, profile_dir)
                    )
                    try:
                        await asyncio.shield(sync_task)
                    except asyncio.CancelledError:
                        # The worker must finish before the profile lock is released.
                        with contextlib.suppress(Exception):
                            await sync_task
                        raise
                    except ValueError:
                        raise
                    except Exception as exc:
                        if not is_synced_profile(profile_dir, Path(source).expanduser()):
                            raise
                        logging.getLogger(__name__).warning("Firefox profile sync failed: %s", exc)
                context = await playwright.firefox.launch_persistent_context(
                    user_data_dir=str(profile_dir), **native_options, **kwargs
                )
                try:
                    yield context
                finally:
                    await context.close()
    else:
        context = await playwright.chromium.launch_persistent_context(
            user_data_dir=str(Path(config_file).with_name("chrome_grecaptcha")),
            args=[
                "--disable-blink-features=AutomationControlled",
                "--no-first-run",
                "--no-default-browser-check",
            ],
            **kwargs,
        )
        try:
            yield context
        finally:
            await context.close()


def _is_windows() -> bool:
    return os.name == "nt" or sys.platform == "win32"


def _normalize_camoufox_window_mode(value: object) -> str:
    mode = str(value or "").strip().lower()
    if mode in ("hide", "hidden"):
        return "hide"
    if mode in ("minimize", "minimized"):
        return "minimize"
    if mode in ("offscreen", "off-screen", "moveoffscreen", "move-offscreen"):
        return "offscreen"
    return "visible"


def chrome_window_launch_args(
    config: dict,
    *,
    mode_key: str = "chrome_fetch_window_mode",
    headless: bool = False,
) -> list[str]:
    """Chrome flags that keep a headful window off the visible screen.

    Headful Chrome is kept on purpose (reCAPTCHA v3 scores are much worse in
    headless), but on macOS/Linux there is no Win32 window-hiding helper, so the
    window used to pop up on screen. Position it far outside every display
    instead. Windows keeps the existing hide/minimize/offscreen path in
    ``_maybe_apply_camoufox_window_mode``.
    """
    if headless or _is_windows():
        return []
    mode = _normalize_camoufox_window_mode((config or {}).get(mode_key))
    if mode == "visible":
        return []
    return ["--window-position=-10000,-10000", "--window-size=800,600"]


def _windows_apply_window_mode_by_title_substring(title_substring: str, mode: str) -> bool:
    """
    Best-effort: hide/minimize/move-offscreen top-level windows whose title contains `title_substring`.

    Intended for Windows only. Avoids new dependencies (pywin32/psutil) by using ctypes.
    """
    if not _is_windows():
        return False
    if not isinstance(title_substring, str) or not title_substring.strip():
        return False
    normalized_mode = _normalize_camoufox_window_mode(mode)
    if normalized_mode == "visible":
        return False

    try:
        import ctypes
        from ctypes import wintypes
    except Exception:
        return False

    try:
        user32 = ctypes.WinDLL("user32", use_last_error=True)
    except Exception:
        return False

    WNDENUMPROC = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)

    EnumWindows = user32.EnumWindows
    EnumWindows.argtypes = [WNDENUMPROC, wintypes.LPARAM]
    EnumWindows.restype = wintypes.BOOL

    IsWindowVisible = user32.IsWindowVisible
    IsWindowVisible.argtypes = [wintypes.HWND]
    IsWindowVisible.restype = wintypes.BOOL

    GetWindowTextLengthW = user32.GetWindowTextLengthW
    GetWindowTextLengthW.argtypes = [wintypes.HWND]
    GetWindowTextLengthW.restype = ctypes.c_int

    GetWindowTextW = user32.GetWindowTextW
    GetWindowTextW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
    GetWindowTextW.restype = ctypes.c_int

    ShowWindow = user32.ShowWindow
    ShowWindow.argtypes = [wintypes.HWND, ctypes.c_int]
    ShowWindow.restype = wintypes.BOOL

    long_ptr_t = ctypes.c_ssize_t
    if hasattr(user32, "GetWindowLongPtrW") and hasattr(user32, "SetWindowLongPtrW"):
        GetWindowLongPtr = user32.GetWindowLongPtrW
        SetWindowLongPtr = user32.SetWindowLongPtrW
    else:
        GetWindowLongPtr = user32.GetWindowLongW
        SetWindowLongPtr = user32.SetWindowLongW
        long_ptr_t = ctypes.c_long

    GetWindowLongPtr.argtypes = [wintypes.HWND, ctypes.c_int]
    GetWindowLongPtr.restype = long_ptr_t

    SetWindowLongPtr.argtypes = [wintypes.HWND, ctypes.c_int, long_ptr_t]
    SetWindowLongPtr.restype = long_ptr_t

    SetWindowPos = user32.SetWindowPos
    SetWindowPos.argtypes = [
        wintypes.HWND,
        wintypes.HWND,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_uint,
    ]
    SetWindowPos.restype = wintypes.BOOL

    SW_MINIMIZE = 6
    GWL_EXSTYLE = -20
    WS_EX_TOOLWINDOW = 0x00000080
    WS_EX_APPWINDOW = 0x00040000
    SWP_NOSIZE = 0x0001
    SWP_NOZORDER = 0x0004
    SWP_NOACTIVATE = 0x0010
    SWP_FRAMECHANGED = 0x0020

    needle = title_substring.casefold()
    matched = {"any": False}

    @WNDENUMPROC
    def _cb(hwnd, lparam):  # noqa: ANN001
        try:
            if not IsWindowVisible(hwnd):
                return True
            length = int(GetWindowTextLengthW(hwnd) or 0)
            if length <= 0:
                return True
            buf = ctypes.create_unicode_buffer(length + 1)
            if GetWindowTextW(hwnd, buf, length + 1) <= 0:
                return True
            title = str(buf.value or "")
            if needle not in title.casefold():
                return True
            matched["any"] = True

            if normalized_mode == "hide":
                # Avoid SW_HIDE: it can trigger occlusion/throttling behavior that breaks anti-bot challenges.
                # Remove taskbar/Alt-Tab presence (tool window, not app window), while keeping it headful.
                try:
                    current_exstyle = int(GetWindowLongPtr(hwnd, GWL_EXSTYLE) or 0)
                    desired_exstyle = (current_exstyle | WS_EX_TOOLWINDOW) & ~WS_EX_APPWINDOW
                    if desired_exstyle != current_exstyle:
                        SetWindowLongPtr(hwnd, GWL_EXSTYLE, long_ptr_t(desired_exstyle))
                except Exception as ex:
                    from . import main as _main  # late import to avoid circularity

                    with contextlib.suppress(Exception):
                        _main.debug_print(f"Windows hide mode exstyle update failed: {ex}")
                SetWindowPos(
                    hwnd,
                    0,
                    -32000,
                    -32000,
                    0,
                    0,
                    SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED,
                )
            elif normalized_mode == "minimize":
                ShowWindow(hwnd, SW_MINIMIZE)
            elif normalized_mode == "offscreen":
                SetWindowPos(
                    hwnd, 0, -32000, -32000, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE
                )
        except Exception:
            return True
        return True

    try:
        EnumWindows(_cb, 0)
    except Exception:
        return False
    return bool(matched["any"])


async def _maybe_apply_camoufox_window_mode(
    page,
    config: dict,
    *,
    mode_key: str,
    marker: str,
    headless: bool,
) -> None:
    """
    Best-effort: keep browser headed (for bot-score reliability) while hiding the actual OS window on Windows.

    Calls _is_windows and _windows_apply_window_mode_by_title_substring via main module so that
    tests patching main.X still work correctly.
    """
    # Late import so tests can patch main._is_windows / main._windows_apply_window_mode_by_title_substring
    from . import main as _main

    if headless:
        return
    if not _main._is_windows():
        return
    cfg = config or {}
    mode = _normalize_camoufox_window_mode(cfg.get(mode_key))
    if mode == "visible":
        return

    marker_str = str(marker)

    # The OS window title reflects the *active tab*. In persistent contexts, a new page may not
    # become active immediately; set the title marker across all known pages best-effort.
    pages_to_mark: list = []
    try:
        pages_to_mark.append(page)
    except Exception:
        pages_to_mark = []
    try:
        ctx = getattr(page, "context", None)
        if callable(ctx):
            ctx = ctx()
        ctx_pages = getattr(ctx, "pages", None) if ctx is not None else None
        if callable(ctx_pages):
            ctx_pages = ctx_pages()
        if isinstance(ctx_pages, list) and ctx_pages:
            pages_to_mark.extend(ctx_pages)
    except Exception:
        pass

    seen: set[int] = set()
    unique_pages: list = []
    for p in pages_to_mark:
        try:
            pid = id(p)
        except Exception:
            continue
        if pid in seen:
            continue
        seen.add(pid)
        unique_pages.append(p)

    for p in unique_pages:
        try:
            await p.evaluate("t => { document.title = t; }", marker_str)
        except Exception:
            continue

    # Try a short synchronous window-scan first; if it races window creation, continue in background.
    for _ in range(20):  # ~2s worst-case
        if _main._windows_apply_window_mode_by_title_substring(marker_str, mode):
            return
        await asyncio.sleep(0.1)

    async def _late_apply() -> None:
        for _ in range(180):  # ~18s best-effort
            if _main._windows_apply_window_mode_by_title_substring(marker_str, mode):
                return
            await asyncio.sleep(0.1)

    try:
        asyncio.create_task(_late_apply())
    except Exception:
        return


async def hide_chrome_window_if_needed(
    context,
    config: dict,
    *,
    mode_key: str = "chrome_fetch_window_mode",
    headless: bool = False,
) -> bool:
    """Hide the headful Chrome window without disabling headful mode.

    macOS ignores ``--window-position`` (the window still opens on screen) and
    there is no Win32-style window hiding, so the window is minimized over CDP.
    Linux moves the window off-screen instead (minimizing when requested).
    Windows keeps the existing ``_maybe_apply_camoufox_window_mode`` path.

    Returns True when a window was actually hidden.
    """
    if headless or _is_windows():
        return False
    mode = _normalize_camoufox_window_mode((config or {}).get(mode_key))
    if mode == "visible":
        return False
    try:
        pages = list(getattr(context, "pages", []) or [])
    except Exception:
        pages = []
    if not pages:
        return False
    try:
        cdp = await context.new_cdp_session(pages[0])
        try:
            info = await cdp.send("Browser.getWindowForTarget")
            window_id = info.get("windowId") if isinstance(info, dict) else None
            if window_id is None:
                return False
            if sys.platform != "darwin":
                await cdp.send(
                    "Browser.setWindowBounds",
                    {
                        "windowId": window_id,
                        "bounds": {
                            "left": -10000,
                            "top": -10000,
                            "width": 800,
                            "height": 600,
                            "windowState": "normal",
                        },
                    },
                )
            if sys.platform == "darwin" or mode == "minimize":
                await cdp.send(
                    "Browser.setWindowBounds",
                    {"windowId": window_id, "bounds": {"windowState": "minimized"}},
                )
                final = await cdp.send("Browser.getWindowForTarget")
                state = ((final or {}).get("bounds") or {}).get("windowState")
                return state == "minimized"
            return True
        finally:
            with contextlib.suppress(Exception):
                await cdp.detach()
    except Exception:
        return False


async def click_turnstile(page) -> bool:
    """
    Attempts to locate and click the Cloudflare Turnstile widget.
    Based on gpt4free logic.
    """
    from . import main as _main  # late import to avoid circularity

    _main.debug_print("  🖱️  Attempting to click Cloudflare Turnstile...")
    try:
        # Common selectors used by LMArena's Turnstile implementation
        selectors = [
            "#lm-bridge-turnstile",
            "#lm-bridge-turnstile iframe",
            "#cf-turnstile",
            'iframe[src*="challenges.cloudflare.com"]',
            '[style*="display: grid"] iframe',  # The grid style often wraps the checkbox
        ]

        for selector in selectors:
            try:
                # Playwright pages support `query_selector_all`, but our unit-test stubs may only implement
                # `query_selector`. Support both for robustness.
                query_all = getattr(page, "query_selector_all", None)
                if callable(query_all):
                    elements = await query_all(selector)
                else:
                    one = await page.query_selector(selector)
                    elements = [one] if one else []
            except Exception:
                try:
                    one = await page.query_selector(selector)
                    elements = [one] if one else []
                except Exception:
                    elements = []
            for element in elements or []:
                # If this is a Turnstile iframe, try clicking within the frame first.
                try:
                    frame = await element.content_frame()
                except Exception:
                    frame = None

                if frame is not None:
                    inner_selectors = [
                        "input[type='checkbox']",
                        "div[role='checkbox']",
                        "label",
                    ]
                    for inner_sel in inner_selectors:
                        try:
                            inner = await frame.query_selector(inner_sel)
                            if inner:
                                try:
                                    await inner.click(force=True)
                                except TypeError:
                                    await inner.click()
                                await asyncio.sleep(2)
                                return True
                        except Exception:
                            continue

                # If the OS window is hidden/occluded, Playwright may return no bounding box even when the element is
                # present. Try a direct element click first (force) before relying on geometry.
                try:
                    try:
                        await element.click(force=True)
                    except TypeError:
                        await element.click()
                    await asyncio.sleep(2)
                    return True
                except Exception:
                    pass

                # Get bounding box to click specific coordinates if needed
                try:
                    box = await element.bounding_box()
                except Exception:
                    box = None
                if box:
                    x = box["x"] + (box["width"] / 2)
                    y = box["y"] + (box["height"] / 2)
                    _main.debug_print(f"  🎯 Found widget at {x},{y}. Clicking...")
                    await page.mouse.click(x, y)
                    await asyncio.sleep(2)
                    return True
        return False
    except Exception as e:
        _main.debug_print(f"  ⚠️ Error clicking turnstile: {e}")
        return False


def is_execution_context_destroyed_error(exc: BaseException) -> bool:
    message = str(exc)
    return "Execution context was destroyed" in message


_UNSET = object()


async def safe_page_evaluate(page, script: str, arg=_UNSET, retries: int = 3):
    retries = max(1, min(int(retries), 5))
    last_exc: Exception | None = None
    for attempt in range(retries):
        try:
            if arg is _UNSET:
                return await page.evaluate(script)
            return await page.evaluate(script, arg)
        except Exception as e:
            last_exc = e
            if is_execution_context_destroyed_error(e) and attempt < retries - 1:
                with contextlib.suppress(Exception):
                    await page.wait_for_load_state("domcontentloaded")
                await asyncio.sleep(0.25)
                continue
            raise
    if last_exc is not None:
        raise last_exc
    raise RuntimeError("Page.evaluate failed")


def _consume_background_task_exception(task: "asyncio.Task") -> None:
    try:
        task.exception()
    except asyncio.CancelledError:
        pass
    except Exception:
        pass


async def _cancel_background_task(
    task: Optional["asyncio.Task"], *, timeout_seconds: float = 1.0
) -> None:
    if task is None:
        return
    if task.done():
        _consume_background_task_exception(task)
        return

    task.cancel()
    try:
        await asyncio.wait_for(task, timeout=float(timeout_seconds))
    except asyncio.CancelledError:
        current = asyncio.current_task()
        if current is not None and getattr(current, "cancelling", lambda: 0)():
            raise
    except Exception:
        pass

    if task.done():
        _consume_background_task_exception(task)
    else:
        with contextlib.suppress(Exception):
            task.add_done_callback(_consume_background_task_exception)


async def close_camoufox_cm(camoufox_cm) -> None:
    """Tear down a Camoufox context manager even when the caller is cancelled.

    A plain ``async with`` runs its ``__aexit__`` inside an already-cancelled
    task, so the first await of the teardown can be interrupted and leave the
    Camoufox browser plus its Playwright node driver running. Running the
    teardown as its own shielded task guarantees it completes (or fails)
    independently of the caller.
    """
    if camoufox_cm is None:
        return
    cleanup = asyncio.ensure_future(camoufox_cm.__aexit__(None, None, None))
    try:
        await asyncio.shield(cleanup)
    except asyncio.CancelledError:
        # Keep the teardown running in the background, then propagate cancellation.
        cleanup.add_done_callback(lambda t: t.cancelled() or t.exception())
        raise
    except Exception:
        pass


@contextlib.asynccontextmanager
async def bounded_camoufox(camoufox_cm):
    """Yield one Camoufox browser under the shared launch limit, closing it reliably.

    Each Camoufox instance is a full Firefox process tree, so concurrent
    launches are capped by ``state.camoufox_launch_semaphore`` and teardown is
    guaranteed even if the surrounding request is cancelled.
    """
    from .state import camoufox_launch_semaphore

    await camoufox_launch_semaphore.acquire()
    try:
        browser = await camoufox_cm.__aenter__()
    except BaseException:
        try:
            await close_camoufox_cm(camoufox_cm)
        finally:
            camoufox_launch_semaphore.release()
        raise
    try:
        yield browser
    finally:
        try:
            await close_camoufox_cm(camoufox_cm)
        finally:
            camoufox_launch_semaphore.release()


async def launch_persistent_context_with_retry(
    playwright, *, attempts: int = 3, delay_seconds: float = 3.0, **kwargs
):
    """Launch a persistent Chrome context, retrying while another instance holds the profile.

    Two concurrent launches on the same user-data-dir fail with
    "Target page, context or browser has been closed" (SingletonLock). Waiting
    for the other Chrome to finish is much better than dropping the transport.
    """
    last_exc = None
    for attempt in range(max(1, int(attempts))):
        try:
            return await playwright.chromium.launch_persistent_context(**kwargs)
        except Exception as e:
            last_exc = e
            message = str(e)
            retryable = (
                ("closed" in message) or ("in use" in message.lower()) or ("Singleton" in message)
            )
            if attempt == max(1, int(attempts)) - 1 or not retryable:
                raise
            await asyncio.sleep(float(delay_seconds))
    raise last_exc  # pragma: no cover
