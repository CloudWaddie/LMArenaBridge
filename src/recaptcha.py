"""
reCAPTCHA and browser challenge handling for LMArenaBridge.

Handles:
- reCAPTCHA v3 token minting via Chrome (Playwright) and Camoufox
- reCAPTCHA v3 token caching and refresh
- Camoufox anonymous user signup (Turnstile)
- Finding Chrome/Edge executable
- Provisional user ID injection into browser context
- LMArena auth cookie recovery from localStorage

Cross-module globals (_m().RECAPTCHA_TOKEN, _m().RECAPTCHA_EXPIRY, _m().SUPABASE_ANON_KEY) are
accessed via _m() late-import of main so test patches remain effective.
"""

import asyncio
import contextlib
import contextvars
import hashlib
import os
import re
import shutil
import time
from collections import deque
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .browser_utils import bounded_camoufox, firefox_page, firefox_window_options
from .chrome_pool import ChromePoolBusyError
from .config import get_playwright_browser_name


def _m():
    """Late import of main module so tests can patch main.X and it is reflected here."""
    from . import main

    return main


def extract_recaptcha_params_from_text(text: str) -> tuple[str | None, str | None]:
    if not isinstance(text, str) or not text:
        return None, None

    discovered_sitekey: str | None = None
    discovered_action: str | None = None

    # 1) Prefer direct matches from execute(sitekey,{action:"..."}) when present.
    if "execute" in text and "action" in text:
        patterns = [
            r'grecaptcha\.enterprise\.execute\(\s*["\'](?P<sitekey>[0-9A-Za-z_-]{8,200})["\']\s*,\s*\{\s*(?:action|["\']action["\'])\s*:\s*["\'](?P<action>[^"\']{1,80})["\']',
            r'grecaptcha\.execute\(\s*["\'](?P<sitekey>[0-9A-Za-z_-]{8,200})["\']\s*,\s*\{\s*(?:action|["\']action["\'])\s*:\s*["\'](?P<action>[^"\']{1,80})["\']',
            # Fallback for minified code that aliases grecaptcha to another identifier.
            r'\.execute\(\s*["\'](?P<sitekey>6[0-9A-Za-z_-]{8,200})["\']\s*,\s*\{\s*(?:action|["\']action["\'])\s*:\s*["\'](?P<action>[^"\']{1,80})["\']',
        ]
        for pattern in patterns:
            try:
                match = re.search(pattern, text)
            except re.error:
                continue
            if not match:
                continue
            sitekey = str(match.group("sitekey") or "").strip()
            action = str(match.group("action") or "").strip()
            if sitekey and action:
                return sitekey, action

    # 2) Discover sitekey from the enterprise.js/api.js render URL (common in HTML/JS chunks).
    # Example: https://www.google.com/recaptcha/enterprise.js?render=SITEKEY
    sitekey_patterns = [
        r"recaptcha/(?:enterprise|api)\.js\?render=(?P<sitekey>[0-9A-Za-z_-]{8,200})",
        r"(?:enterprise|api)\.js\?render=(?P<sitekey>[0-9A-Za-z_-]{8,200})",
    ]
    for pattern in sitekey_patterns:
        try:
            match = re.search(pattern, text)
        except re.error:
            continue
        if not match:
            continue
        sitekey = str(match.group("sitekey") or "").strip()
        if sitekey:
            discovered_sitekey = sitekey
            break

    # 3) Discover action from headers/constants in client-side code.
    if "recaptcha" in text.lower() or "X-Recaptcha-Action" in text or "x-recaptcha-action" in text:
        action_patterns = [
            r'X-Recaptcha-Action["\']\s*[:=]\s*["\'](?P<action>[^"\']{1,80})["\']',
            r'X-Recaptcha-Action["\']\s*,\s*["\'](?P<action>[^"\']{1,80})["\']',
            r'x-recaptcha-action["\']\s*[:=]\s*["\'](?P<action>[^"\']{1,80})["\']',
        ]
        for pattern in action_patterns:
            try:
                match = re.search(pattern, text)
            except re.error:
                continue
            if not match:
                continue
            action = str(match.group("action") or "").strip()
            if action:
                discovered_action = action
                break

    return discovered_sitekey, discovered_action


def get_recaptcha_settings(config: dict | None = None) -> tuple[str, str]:
    cfg = config or _m().get_config()
    sitekey = str((cfg or {}).get("recaptcha_sitekey") or "").strip()
    action = str((cfg or {}).get("recaptcha_action") or "").strip()
    if not sitekey:
        sitekey = _m().RECAPTCHA_SITEKEY

    if not action:
        # Support both auth_tokens (list) and auth_token (legacy singular)
        auth_tokens = cfg.get("auth_tokens", []) if cfg else []
        # Backward compatibility: also check for singular auth_token
        singular_token = cfg.get("auth_token", "") if cfg else ""
        if singular_token and isinstance(auth_tokens, list) and not auth_tokens:
            auth_tokens = [singular_token]
        if isinstance(auth_tokens, list):
            auth_tokens = [str(t or "").strip() for t in auth_tokens if str(t or "").strip()]

        # Also check legacy auth_token field
        legacy_token = str(cfg.get("auth_token") or "").strip() if cfg else ""
        if legacy_token and legacy_token not in auth_tokens:
            auth_tokens.append(legacy_token)

        has_valid_token = any(_m().is_probably_valid_arena_auth_token(t) for t in auth_tokens)

        action = "chat_submit" if has_valid_token else "sign_up"

    return sitekey, action


async def _mint_recaptcha_v3_token_in_page(
    page,
    *,
    sitekey: str,
    action: str,
    grecaptcha_timeout_ms: int = 60000,
    grecaptcha_poll_ms: int = 250,
    outer_timeout_seconds: float = 70.0,
) -> str:
    """
    Best-effort reCAPTCHA v3 token minting inside an existing page.

    LMArena currently requires a `recaptchaToken` (action: "sign_up") for anonymous signup.
    """
    sitekey = str(sitekey or "").strip()
    action = str(action or "").strip()
    if not sitekey:
        return ""
    if not action:
        action = "sign_up"

    mint_js = """async ({ sitekey, action, timeoutMs, pollMs }) => {
      // LM_BRIDGE_MINT_RECAPTCHA_V3
      const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
      const w = (window.wrappedJSObject || window);
      const key = String(sitekey || '');
      const act = String(action || 'sign_up');
      const limit = Math.max(1000, Math.min(Number(timeoutMs || 60000), 180000));
      const poll = Math.max(50, Math.min(Number(pollMs || 250), 2000));
      const start = Date.now();

      const pickG = () => {
        const ent = w?.grecaptcha?.enterprise;
        if (ent && typeof ent.execute === 'function' && typeof ent.ready === 'function') return ent;
        const g = w?.grecaptcha;
        if (g && typeof g.execute === 'function' && typeof g.ready === 'function') return g;
        return null;
      };

      const inject = () => {
        try {
          if (w.__LM_BRIDGE_RECAPTCHA_INJECTED) return;
          w.__LM_BRIDGE_RECAPTCHA_INJECTED = true;
          const h = w.document?.head;
          if (!h) return;
          const urls = [
            'https://www.google.com/recaptcha/enterprise.js?render=' + encodeURIComponent(key),
            'https://www.google.com/recaptcha/api.js?render=' + encodeURIComponent(key),
          ];
          for (const u of urls) {
            const s = w.document.createElement('script');
            s.src = u;
            s.async = true;
            s.defer = true;
            h.appendChild(s);
          }
        } catch (e) { console.error('LM Bridge: reCAPTCHA v3 script injection failed', e); }
      };

      let injected = false;
      while ((Date.now() - start) < limit) {
        const g = pickG();
        if (g) {
          try {
            // g.ready can hang; guard with a short timeout.
            await Promise.race([
              new Promise((resolve) => { try { g.ready(resolve); } catch (e) { console.error('LM Bridge: reCAPTCHA v3 ready callback failed', e); resolve(true); } }),
              sleep(5000),
            ]);
          } catch (e) { console.error('LM Bridge: reCAPTCHA v3 ready wait failed', e); }
          try {
            // Firefox Xray wrappers: build params in the page compartment.
            const params = new w.Object();
            params.action = act;
            const tok = await g.execute(key, params);
            return String(tok || '');
          } catch (e) {
            console.error('LM Bridge: reCAPTCHA v3 execute failed', e);
            return '';
          }
        }
        if (!injected) { injected = true; inject(); }
        await sleep(poll);
      }
      return '';
    }"""

    try:
        tok = await asyncio.wait_for(
            page.evaluate(
                mint_js,
                {
                    "sitekey": sitekey,
                    "action": action,
                    "timeoutMs": int(grecaptcha_timeout_ms),
                    "pollMs": int(grecaptcha_poll_ms),
                },
            ),
            timeout=float(outer_timeout_seconds),
        )
    except asyncio.TimeoutError:
        _m().debug_print("reCAPTCHA v3 mint timed out in page.")
        tok = ""
    except Exception as e:
        _m().debug_print(
            f"Unexpected error minting reCAPTCHA v3 token in page: {type(e).__name__}: {e}"
        )
        tok = ""
    return str(tok or "").strip()


async def _camoufox_proxy_signup_anonymous_user(
    page,
    *,
    turnstile_token: str,
    provisional_user_id: str,
    recaptcha_sitekey: str,
    recaptcha_action: str = "sign_up",
) -> dict | None:
    """
    Perform LMArena anonymous signup using the same flow as the site JS:
    POST /nextjs-api/sign-up with {turnstileToken, recaptchaToken, provisionalUserId}.
    """
    turnstile_token = str(turnstile_token or "").strip()
    provisional_user_id = str(provisional_user_id or "").strip()
    recaptcha_sitekey = str(recaptcha_sitekey or "").strip()
    recaptcha_action = str(recaptcha_action or "").strip() or "sign_up"

    if not turnstile_token or not provisional_user_id:
        return None

    recaptcha_token = await _mint_recaptcha_v3_token_in_page(
        page,
        sitekey=recaptcha_sitekey,
        action=recaptcha_action,
    )
    if not recaptcha_token:
        _m().debug_print("⚠️ Camoufox proxy: reCAPTCHA mint failed for anonymous signup.")
        return None

    sign_up_js = """async ({ turnstileToken, recaptchaToken, provisionalUserId }) => {
      // LM_BRIDGE_ANON_SIGNUP
      const w = (window.wrappedJSObject || window);
      const opts = new w.Object();
      opts.method = 'POST';
      opts.credentials = 'include';
      // Match site behavior: let the browser set Content-Type for string bodies (text/plain;charset=UTF-8).
      opts.body = JSON.stringify({
        turnstileToken: String(turnstileToken || ''),
        recaptchaToken: String(recaptchaToken || ''),
        provisionalUserId: String(provisionalUserId || ''),
      });
      const res = await w.fetch('/nextjs-api/sign-up', opts);
      let text = '';
      try { text = await res.text(); } catch (e) { text = ''; }
      return { status: Number(res.status || 0), ok: !!res.ok, body: String(text || '') };
    }"""

    try:
        resp = await asyncio.wait_for(
            page.evaluate(
                sign_up_js,
                {
                    "turnstileToken": turnstile_token,
                    "recaptchaToken": recaptcha_token,
                    "provisionalUserId": provisional_user_id,
                },
            ),
            timeout=20.0,
        )
    except Exception as e:
        _m().debug_print(
            f"Unexpected error during anonymous signup evaluate: {type(e).__name__}: {e}"
        )
        resp = None
    return resp if isinstance(resp, dict) else None


async def _set_provisional_user_id_in_browser(page, context, *, provisional_user_id: str) -> None:
    """
    Best-effort: keep the provisional user id consistent across cookies and storage.

    LMArena uses `provisional_user_id` to mint/restore anonymous sessions. If multiple storages disagree (e.g. a stale
    localStorage value vs a rotated cookie), /nextjs-api/sign-up can fail with confusing errors like "User already exists".
    """
    provisional_user_id = str(provisional_user_id or "").strip()
    if not provisional_user_id:
        return

    try:
        if context is not None:
            # Keep cookie variants in sync:
            # - Some sessions store `provisional_user_id` as a domain cookie on `.arena.ai`
            # - Others store it as a host-only cookie on `arena.ai` (via `url`)
            # If the two disagree, upstream can reject /nextjs-api/sign-up with confusing errors.
            await context.add_cookies(_m()._provisional_user_id_cookie_specs(provisional_user_id))
    except Exception as e:
        _m().debug_print(
            f"Failed to set provisional_user_id cookies in browser context: {type(e).__name__}: {e}"
        )

    try:
        await page.evaluate(
            """(pid) => {
              const w = (window.wrappedJSObject || window);
              try { w.localStorage.setItem('provisional_user_id', String(pid || '')); } catch (e) {}
              return true;
            }""",
            provisional_user_id,
        )
    except Exception as e:
        _m().debug_print(
            f"Failed to set provisional_user_id in localStorage: {type(e).__name__}: {e}"
        )


async def _maybe_inject_arena_auth_cookie_from_localstorage(page, context) -> str | None:
    """
    Best-effort: recover a missing `arena-auth-prod-v1` cookie from browser storage.

    Some auth flows keep the Supabase session JSON in localStorage. If the cookie is missing but the session is still
    present, we can encode it into the `base64-<json>` cookie format and inject it.
    """
    if page is None or context is None:
        return None

    try:
        store = await page.evaluate(
            """() => {
              const w = (window.wrappedJSObject || window);
              try {
                const ls = w.localStorage;
                if (!ls) return {};
                const out = {};
                for (let i = 0; i < ls.length; i++) {
                  const k = ls.key(i);
                  if (!k) continue;
                  const key = String(k);
                  if (!(key.includes('auth') || key.includes('sb-') || key.includes('supabase') || key.includes('session'))) continue;
                  out[key] = String(ls.getItem(key) || '');
                }
                return out;
              } catch (e) {
                return {};
              }
            }"""
        )
    except Exception:
        return None

    if not isinstance(store, dict):
        return None

    for _, raw in list(store.items()):
        text = str(raw or "").strip()
        if not text:
            continue
        try:
            cookie = _m().maybe_build_arena_auth_cookie_from_signup_response_body(text)
        except Exception:
            cookie = None
        if not cookie:
            continue
        try:
            if _m().is_arena_auth_token_expired(cookie, skew_seconds=0):
                continue
        except Exception:
            pass

        try:
            try:
                page_url = str(getattr(page, "url", "") or "")
            except Exception:
                page_url = ""
            await context.add_cookies(_m()._arena_auth_cookie_specs(cookie, page_url=page_url))
            _m()._capture_ephemeral_arena_auth_token_from_cookies(
                [{"name": "arena-auth-prod-v1", "value": cookie}]
            )
            _m().debug_print(
                "🦊 Camoufox proxy: injected arena-auth cookie from localStorage session."
            )
            return cookie
        except Exception:
            continue

    return None


def find_chrome_executable() -> str | None:
    configured = str(os.environ.get("CHROME_PATH") or "").strip()
    if configured and Path(configured).exists():
        return configured

    candidates = [
        Path(os.environ.get("PROGRAMFILES", r"C:\Program Files"))
        / "Google"
        / "Chrome"
        / "Application"
        / "chrome.exe",
        Path(os.environ.get("PROGRAMFILES(X86)", r"C:\Program Files (x86)"))
        / "Google"
        / "Chrome"
        / "Application"
        / "chrome.exe",
        Path(os.environ.get("LOCALAPPDATA", ""))
        / "Google"
        / "Chrome"
        / "Application"
        / "chrome.exe",
        Path(os.environ.get("PROGRAMFILES", r"C:\Program Files"))
        / "Microsoft"
        / "Edge"
        / "Application"
        / "msedge.exe",
        Path(os.environ.get("PROGRAMFILES(X86)", r"C:\Program Files (x86)"))
        / "Microsoft"
        / "Edge"
        / "Application"
        / "msedge.exe",
    ]
    for candidate in candidates:
        if candidate.exists():
            return str(candidate)

    for name in ("google-chrome", "chrome", "chromium", "chromium-browser", "msedge"):
        resolved = shutil.which(name)
        if resolved:
            return resolved

    return None


async def get_recaptcha_v3_token_with_chrome(config: dict) -> str | None:
    try:
        from playwright.async_api import async_playwright  # type: ignore  # noqa: F401
    except Exception:
        return None

    use_firefox = get_playwright_browser_name(config) == "firefox"
    browser_label = "Firefox" if use_firefox else "Chrome"
    if not use_firefox and not find_chrome_executable():
        return None

    user_agent = _m().normalize_user_agent_value(config.get("user_agent"))
    recaptcha_sitekey, recaptcha_action = get_recaptcha_settings(config)

    # Mirror the arena session the upstream request runs in (auth cookie,
    # cf cookies, _GRECAPTCHA) instead of minting from a bare profile.
    cookies = await _mint_browser_cookies(config)
    try:
        browser_page = (
            firefox_page(config, headless=False, user_agent=user_agent)
            if use_firefox
            else _m().chrome_pool.page("mint")
        )
        async with browser_page as (page, context):
            # Small stealth tweak: reduces bot-detection surface for reCAPTCHA v3 scoring.
            with contextlib.suppress(Exception):
                await context.add_init_script(
                    "Object.defineProperty(navigator, 'webdriver', {get: () => undefined});"
                )

            if cookies:
                try:
                    existing_names: set[str] = set()
                    try:
                        existing = await _m()._get_arena_context_cookies(context)
                        for c in existing or []:
                            name = c.get("name")
                            if name:
                                existing_names.add(str(name))
                    except Exception:
                        existing_names = set()

                    # One holder: Chrome stores the auth cookie as
                    # `arena-auth-prod-v1` + `.N` chunks (a single cookie value is
                    # capped at 4096 bytes). Collect every auth spec, drop the
                    # stale copies already in the profile, then write them back -
                    # otherwise the mint page keeps an OLD session and Arena
                    # answers 403 recaptcha validation failed.
                    auth_cookie_specs: list[dict] = []
                    cookies_to_add: list[dict] = []
                    for c in cookies:
                        name = str(c.get("name") or "")
                        if not name:
                            continue
                        if name.startswith("arena-auth-prod-v1"):
                            auth_cookie_specs.append(c)
                            continue

                        # Do NOT overwrite/inject Cloudflare cookies in the persistent profile.
                        # The profile manages these itself; injecting stale ones from config causes 403s.
                        if name in ("cf_clearance", "__cf_bm"):
                            continue

                        # Avoid overwriting existing Cloudflare/session cookies in the persistent profile.
                        if name in existing_names:
                            continue
                        cookies_to_add.append(c)

                    for c in existing or []:
                        name = str(c.get("name") or "")
                        if name.startswith("arena-auth-prod-v1"):
                            with contextlib.suppress(Exception):
                                await context.clear_cookies(name=name, domain=c.get("domain"))
                    cookies_to_add.extend(auth_cookie_specs)

                    if cookies_to_add:
                        await context.add_cookies(cookies_to_add)

                    # Verify what the browser actually holds (fingerprint only).
                    try:
                        expected_token = ""
                        for c in auth_cookie_specs:
                            expected_token += str(c.get("value") or "")
                        jar = await _m()._get_arena_context_cookies(context)
                        groups: dict[str, dict] = {}
                        for c in jar:
                            cname = str(c.get("name") or "")
                            if not cname.startswith("arena-auth-prod-v1"):
                                continue
                            dom = str(c.get("domain") or "")
                            if "arena.ai" not in dom:
                                continue
                            group = groups.setdefault(dom, {"base": "", "chunks": {}})
                            if cname == "arena-auth-prod-v1":
                                group["base"] = str(c.get("value") or "")
                            else:
                                suffix = cname.rsplit(".", 1)[-1]
                                if suffix.isdigit():
                                    group["chunks"][int(suffix)] = str(c.get("value") or "")
                        actual_token = ""
                        for group in groups.values():
                            joined = group["base"] + "".join(
                                group["chunks"][k] for k in sorted(group["chunks"])
                            )
                            if len(joined) > len(actual_token):
                                actual_token = joined

                        def _fp(value: str) -> str:
                            return hashlib.sha256(value.encode()).hexdigest()[:12] if value else "-"

                        _m().debug_print(
                            f"🔐 {browser_label} session fp={_fp(actual_token)} "
                            f"(expected {_fp(expected_token)})"
                        )
                    except Exception:
                        pass
                except Exception:
                    pass

            await _m()._maybe_apply_camoufox_window_mode(
                page,
                config,
                mode_key="chrome_fetch_window_mode",
                marker=f"LMArenaBridge {browser_label} Fetch",
                headless=False,
            )
            # One retry on the same tab: a reCAPTCHA timeout is usually a slow or
            # half-loaded page, not a dead browser, so reload instead of letting
            # the pool relaunch Chrome.
            for attempt in range(2):
                try:
                    await page.goto(
                        "https://arena.ai/?mode=direct",
                        wait_until="domcontentloaded",
                        timeout=120000,
                    )

                    # Best-effort: if we land on a Cloudflare challenge page, try clicking Turnstile.
                    try:
                        for _ in range(5):
                            title = await page.title()
                            if "Just a moment" not in title:
                                break
                            await _m().click_turnstile(page)
                            await asyncio.sleep(2)
                    except Exception:
                        pass

                    # Light warm-up (often improves reCAPTCHA v3 score vs firing immediately).
                    try:
                        await page.mouse.move(100, 100)
                        await page.mouse.wheel(0, 200)
                        await asyncio.sleep(1)
                        await page.mouse.move(200, 300)
                        await page.mouse.wheel(0, 300)
                        await asyncio.sleep(3)  # Increased "Human" pause
                    except Exception:
                        pass

                    # Persist updated cookies/UA from this real browser context (often refreshes arena-auth-prod-v1).
                    try:
                        fresh_cookies = await _m()._get_arena_context_cookies(
                            context, page_url=str(getattr(page, "url", "") or "")
                        )
                        try:
                            ua_now = await page.evaluate("() => navigator.userAgent")
                        except Exception:
                            ua_now = user_agent
                        _m()._upsert_browser_session_into_config(
                            config, fresh_cookies, user_agent=ua_now
                        )
                        # Apply to the current on-disk config: `config` was loaded before browser I/O and
                        # may predate dashboard edits (credentials, proxy) made while we awaited.
                        disk_cfg = _m().get_config()
                        if _m()._upsert_browser_session_into_config(
                            disk_cfg, fresh_cookies, user_agent=ua_now
                        ):
                            _m().save_config(disk_cfg)
                    except Exception:
                        pass

                    await page.wait_for_function(
                        "window.grecaptcha && ("
                        "(window.grecaptcha.enterprise && typeof window.grecaptcha.enterprise.execute === 'function') || "
                        "typeof window.grecaptcha.execute === 'function'"
                        ")",
                        timeout=60000,
                    )

                    token = await page.evaluate(
                        """({sitekey, action}) => new Promise((resolve, reject) => {
                          const g = (window.grecaptcha?.enterprise && typeof window.grecaptcha.enterprise.execute === 'function')
                            ? window.grecaptcha.enterprise
                            : window.grecaptcha;
                          if (!g || typeof g.execute !== 'function') return reject('NO_GRECAPTCHA');
                          try {
                            g.execute(sitekey, { action }).then(resolve).catch((err) => reject(String(err)));
                          } catch (e) { reject(String(e)); }
                        })""",
                        {"sitekey": recaptcha_sitekey, "action": recaptcha_action},
                    )
                    if isinstance(token, str) and token:
                        return token
                    return None
                except Exception as e:
                    is_timeout = "Timeout" in type(e).__name__ or "Timeout" in str(e)
                    try:
                        page_closed = bool(page.is_closed())
                    except Exception:
                        page_closed = True
                    _m().debug_print(
                        f"⚠️ {browser_label} reCAPTCHA attempt {attempt + 1}/2 failed: "
                        f"{type(e).__name__}: {e}"
                    )
                    if attempt > 0:
                        raise
                    if page_closed:
                        # Tab died: recreate it in the same context (no browser restart
                        # unless CDP is really dead - recover_page invalidates then).
                        page = (
                            await context.new_page()
                            if use_firefox
                            else await _m().chrome_pool.recover_page("mint")
                        )
                        continue
                    if is_timeout:
                        with contextlib.suppress(Exception):
                            await page.reload(wait_until="domcontentloaded", timeout=60000)
                        continue
                    raise
            return None
    except ChromePoolBusyError:
        raise
    except Exception as e:
        _m().debug_print(f"⚠️ {browser_label} reCAPTCHA retrieval failed: {e}")
        return None


_REQUEST_SESSION_TOKEN: contextvars.ContextVar[str] = contextvars.ContextVar(
    "lm_recaptcha_request_session", default=""
)
# token -> fingerprint of the arena session it was minted in (bounded).
_TOKEN_SESSION_FP: deque[tuple[str, str, float]] = deque(maxlen=64)
_LAST_MINT_SESSION_TOKEN = ""


def bind_recaptcha_session_token(token: str) -> None:
    """Pin the arena session of the current request for mint/send correlation."""
    _REQUEST_SESSION_TOKEN.set(str(token or ""))


def session_fingerprint(token: str) -> str:
    """Short sha256 prefix used to correlate log lines without exposing tokens."""
    return hashlib.sha256(str(token or "").encode()).hexdigest()[:12]


def _remember_token_session(token: str, session_token: str) -> None:
    token = str(token or "").strip()
    if token:
        _TOKEN_SESSION_FP.append((token, session_fingerprint(session_token), time.monotonic()))


def token_expired_in_queue(token: str, wait_started: float) -> bool:
    issued = next(
        (at for value, _, at in reversed(_TOKEN_SESSION_FP) if value == token), wait_started
    )
    return time.monotonic() - issued >= _m().RECAPTCHA_V3_TOKEN_LIFETIME_SECONDS


def token_session_fingerprint(token: str) -> str:
    """Fingerprint of the arena session a reCAPTCHA token was minted in, if known."""
    token = str(token or "").strip()
    if not token:
        return ""
    for known_token, fp, _ in reversed(_TOKEN_SESSION_FP):
        if known_token == token:
            return fp
    return ""


def _mint_session_auth_token(config: dict) -> str:
    """The arena-auth session the upstream request will use, for the mint browser.

    The request handler pins its session with ``bind_recaptcha_session_token``
    before minting, so the token is minted in exactly the session that will
    send it - even if the shared token pool is refreshed or rotated meanwhile.
    """
    token = _REQUEST_SESSION_TOKEN.get().strip()
    if not token:
        try:
            token = str(_m().EPHEMERAL_ARENA_AUTH_TOKEN or "").strip()
        except Exception:
            token = ""
    if not token:
        tokens = config.get("auth_tokens")
        if isinstance(tokens, list):
            for candidate in tokens:
                candidate = str(candidate or "").strip()
                if candidate:
                    token = candidate
                    break
    if not token:
        store = config.get("browser_cookies")
        if isinstance(store, dict):
            token = str(store.get("arena-auth-prod-v1") or "").strip()
    if token:
        # Correlate with 'Persisting refreshed session <fp>' in the log: the mint
        # must use the same session the upstream request sends.
        global _LAST_MINT_SESSION_TOKEN
        _LAST_MINT_SESSION_TOKEN = token
        _m().debug_print(f"🔐 reCAPTCHA mint session fp={session_fingerprint(token)}")
    return token


async def _mint_browser_cookies(config: dict) -> list[dict]:
    """Cookie specs mirroring the browser session the upstream request runs in.

    Minting in a bare anonymous context produced tokens Arena rejected with
    ``403 recaptcha validation failed``: the token must come from the same
    arena session (auth cookie, cf cookies, ``_GRECAPTCHA``) as the request.
    """
    from .transport import _build_desired_arena_cookies  # local import: avoid a cycle

    return _build_desired_arena_cookies(
        config, _mint_session_auth_token(config), include_grecaptcha=True
    )


async def get_recaptcha_v3_token() -> str | None:
    """
    Retrieves reCAPTCHA v3 token using a 'Side-Channel' approach.
    We write the token to a global window variable and poll for it,
    bypassing Promise serialization issues in the Main World bridge.
    """
    _m().debug_print("🔐 Starting reCAPTCHA v3 token retrieval (Side-Channel Mode)...")

    config = _m().get_config()
    recaptcha_sitekey, recaptcha_action = get_recaptcha_settings(config)
    _m().debug_print(f"  🔑 Using sitekey: {recaptcha_sitekey[:20]}..., action: {recaptcha_action}")

    try:
        # Prefer minting in the real Chrome pool: it is the only browser whose
        # fingerprint matches the upstream session, and Arena rejects tokens
        # minted in the Camoufox proxy browser with ``403 recaptcha validation
        # failed`` (Google scores a Firefox automation browser far lower).
        chrome_token = await _m().get_recaptcha_v3_token_with_chrome(config)
        if chrome_token:
            _m().RECAPTCHA_TOKEN = chrome_token
            _m().RECAPTCHA_EXPIRY = datetime.now(timezone.utc) + timedelta(seconds=110)
            _m().debug_print(f"✅ Token captured in Chrome pool ({len(chrome_token)} chars)")
            return chrome_token

        # Fallback: mint inside the long-lived proxy browser (same arena session).
        proxy_mint_token = ""
        try:
            proxy_mint_token = (
                await _m().mint_recaptcha_via_proxy_browser(timeout_seconds=30.0) or ""
            )
        except Exception as e:
            _m().debug_print(f"  ⚠️ Proxy-browser mint failed: {e}")
        if proxy_mint_token:
            _m().RECAPTCHA_TOKEN = proxy_mint_token
            _m().RECAPTCHA_EXPIRY = datetime.now(timezone.utc) + timedelta(seconds=110)
            _m().debug_print(
                f"✅ Token captured in proxy browser session ({len(proxy_mint_token)} chars)"
            )
            return proxy_mint_token

        # Use main world (main_world_eval=True) to access wrappedJSObject properly.
        # This bypasses Firefox's Xray wrapper for cross-origin reCAPTCHA objects.
        async with bounded_camoufox(
            _m().AsyncCamoufox(
                headless=True,
                main_world_eval=True,
                **(await _m().browser_proxy_kwargs(config)),
                **firefox_window_options(config),
            )
        ) as browser:
            context = await browser.new_context(
                user_agent=_m().normalize_user_agent_value(config.get("user_agent")) or None
            )
            mint_cookies = await _mint_browser_cookies(config)
            if mint_cookies:
                with contextlib.suppress(Exception):
                    await context.add_cookies(mint_cookies)

            page = await context.new_page()

            _m().debug_print("  🌐 Navigating to arena.ai...")
            await page.goto("https://arena.ai/", wait_until="domcontentloaded")

            # --- NEW: Cloudflare/Turnstile Pass-Through ---
            _m().debug_print("  🛡️  Checking for Cloudflare Turnstile...")

            # Allow time for the widget to render if it's going to
            try:
                # Check for challenge title or widget presence
                # click_turnstile() includes a 2-second wait after successful click
                max_attempts = (
                    _m().constants.TURNSTILE_MAX_ATTEMPTS
                )  # 15 attempts with 2s click_turnstile wait = 30s max
                for attempt in range(max_attempts):
                    title = await page.title()
                    if _m().CLOUDFLARE_CHALLENGE_TITLE not in title:
                        # Title changed - Turnstile likely completed
                        _m().debug_print(
                            f"  ✅ Turnstile challenge resolved (title: {title[:30]}...)"
                        )
                        break
                    _m().debug_print(
                        f"  🔒 Cloudflare challenge active (attempt {attempt + 1}/{max_attempts})..."
                    )
                    clicked = await _m().click_turnstile(page)
                    if clicked:
                        _m().debug_print("  🖱️  Clicked Turnstile.")
                    # Note: click_turnstile() already includes 2-second wait after successful click

                # Wait for the page to actually settle into the main app
                await page.wait_for_load_state("domcontentloaded")
            except Exception as e:
                _m().debug_print(f"  ⚠️ Error handling Turnstile: {e}")
            # ----------------------------------------------

            # 1. Wake up the page (Humanize)
            _m().debug_print("  🖱️  Waking up page...")
            await page.mouse.move(100, 100)
            await page.mouse.wheel(0, 200)
            await asyncio.sleep(2)  # Vital "Human" pause

            # 2. Check for Library
            _m().debug_print("  ⏳ Checking for library...")
            # Use wrappedJSObject to check for grecaptcha in the main world
            lib_ready = await _m().safe_page_evaluate(
                page,
                "() => { const w = window.wrappedJSObject || window; return !!(w.grecaptcha && w.grecaptcha.enterprise); }",
            )
            _m().debug_print(f"  📦 Library ready: {lib_ready}")
            if not lib_ready:
                _m().debug_print("  ⚠️ Library not found. Checking basic grecaptcha...")
                lib_ready = await _m().safe_page_evaluate(
                    page,
                    "() => { const w = window.wrappedJSObject || window; return !!(w.grecaptcha); }",
                )
                _m().debug_print(f"  📦 Basic grecaptcha ready: {lib_ready}")
            if not lib_ready:
                _m().debug_print("  ⚠️ Library not found. Injecting reCAPTCHA scripts...")
                # Inject reCAPTCHA scripts since LMArena may not have them loaded
                await _m().safe_page_evaluate(
                    page,
                    """(recaptcha_sitekey) => {
                        const w = window.wrappedJSObject || window;
                        if (w.__LM_BRIDGE_RECAPTCHA_INJECTED) return true;
                        w.__LM_BRIDGE_RECAPTCHA_INJECTED = true;
                        const h = w.document?.head;
                        if (!h) return false;
                        const urls = [
                            'https://www.google.com/recaptcha/enterprise.js?render=' + encodeURIComponent(recaptcha_sitekey),
                            'https://www.google.com/recaptcha/api.js?render=' + encodeURIComponent(recaptcha_sitekey),
                        ];
                        for (const u of urls) {
                            const s = w.document.createElement('script');
                            s.src = u;
                            s.async = true;
                            s.defer = true;
                            h.appendChild(s);
                        }
                        return true;
                    }""",
                    recaptcha_sitekey,
                )
                # Wait for scripts to load
                await asyncio.sleep(5)
                lib_ready = await _m().safe_page_evaluate(
                    page,
                    "() => { const w = window.wrappedJSObject || window; return !!(w.grecaptcha && w.grecaptcha.enterprise); }",
                )
                if not lib_ready:
                    _m().debug_print("❌ reCAPTCHA library still not loaded after injection.")
                    return None

            # 3. Execute reCAPTCHA using await (more reliable than Promise callbacks)
            _m().debug_print(
                f"  🔑 Using sitekey: {recaptcha_sitekey[:20]}..., action: {recaptcha_action}"
            )
            _m().debug_print("  🚀 Triggering reCAPTCHA execution...")

            # Wait for page to stabilize before executing reCAPTCHA
            # SPA navigation can destroy the execution context mid-evaluation
            try:
                await page.wait_for_load_state("networkidle", timeout=10000)
            except Exception:
                with contextlib.suppress(Exception):
                    await page.wait_for_load_state("domcontentloaded")
            await asyncio.sleep(1)

            mint_js = f"""async () => {{
                const w = window.wrappedJSObject || window;
                const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

                const pickG = () => {{
                    const ent = w?.grecaptcha?.enterprise;
                    if (ent && typeof ent.execute === 'function') return ent;
                    const g = w?.grecaptcha;
                    if (g && typeof g.execute === 'function') return g;
                    return null;
                }};

                const g = pickG();
                if (!g || typeof g.execute !== 'function') {{
                    throw new Error('No valid grecaptcha found');
                }}

                // Wait for ready (with timeout)
                try {{
                    await Promise.race([
                        new Promise((resolve) => {{ try {{ g.ready(resolve); }} catch(e) {{ resolve(true); }} }}),
                        sleep(5000),
                    ]);
                }} catch(e) {{}}

                // Firefox Xray wrappers: build params in the page compartment
                const params = new w.Object();
                params.action = '{recaptcha_action}';

                const token = await g.execute('{recaptcha_sitekey}', params);
                return String(token || '');
            }}"""

            try:
                token = await asyncio.wait_for(
                    page.evaluate(mint_js),
                    timeout=70.0,
                )
            except asyncio.TimeoutError:
                _m().debug_print("❌ reCAPTCHA execute timed out.")
                return None
            except Exception as e:
                _m().debug_print(f"❌ reCAPTCHA execute failed: {e}")
                return None

            if token:
                _m().debug_print(f"✅ Token captured! ({len(token)} chars)")
                _m().RECAPTCHA_TOKEN = token
                _m().RECAPTCHA_EXPIRY = datetime.now(timezone.utc) + timedelta(seconds=110)
                return token
            else:
                _m().debug_print("❌ No token returned from reCAPTCHA.")
                return None

    except ChromePoolBusyError:
        raise
    except Exception as e:
        _m().debug_print(f"❌ Unexpected error: {e}")
        return None


def discard_rejected_recaptcha_token(token: str) -> None:
    if token and token == _m().RECAPTCHA_TOKEN:
        _m().RECAPTCHA_TOKEN = None


_REFRESH_LOCK = asyncio.Lock()
_REFRESH_LOCK_WAIT_SECONDS = 15.0

# Failure backoff: a failed mint must not be retried by the next queued request
# immediately (each retry launches a full Camoufox/Chrome browser).
_RECAPTCHA_FAILURE_BACKOFF_BASE_SECONDS = 30.0
_RECAPTCHA_FAILURE_BACKOFF_MAX_SECONDS = 300.0
# A token minted this recently is reused even for force_new requests: callers
# ask for force_new after an upstream rejection, and minting again just because
# several of them queued on the lock is what caused the launch storm.
_RECAPTCHA_FRESH_TOKEN_REUSE_SECONDS = 20.0

# Hard deadline for one mint (browser launch + page + grecaptcha). Overridable
# with the `recaptcha_mint_timeout_seconds` config key.
RECAPTCHA_MINT_TIMEOUT_SECONDS = 45.0

_recaptcha_consecutive_failures = 0
_recaptcha_retry_not_before = 0.0  # time.monotonic()
_recaptcha_minted_at = 0.0  # time.monotonic()

# reCAPTCHA v3 tokens are single-use: once a token has been sent upstream it must
# never be handed to another request. Keep a bounded history of handed-out tokens.
_CLAIMED_RECAPTCHA_TOKENS_MAX = 64
_claimed_recaptcha_tokens: deque[str] = deque(maxlen=_CLAIMED_RECAPTCHA_TOKENS_MAX)


def claim_cached_recaptcha_token() -> str:
    """Return the cached token only if no other request has claimed it yet."""
    token = str(get_cached_recaptcha_token() or "").strip()
    if not token or token in _claimed_recaptcha_tokens:
        return ""
    _claimed_recaptcha_tokens.append(token)
    return token


def _recaptcha_backoff_seconds(consecutive_failures: int) -> float:
    failures = max(0, int(consecutive_failures) - 1)
    return min(
        _RECAPTCHA_FAILURE_BACKOFF_BASE_SECONDS * (2**failures),
        _RECAPTCHA_FAILURE_BACKOFF_MAX_SECONDS,
    )


async def refresh_recaptcha_token(force_new: bool = False):
    """Checks if the global reCAPTCHA token is expired and refreshes it if necessary.

    Singleflight: concurrent requests share one mint (all mints use the same
    persistent Chrome profile, so parallel launches collide). The mint itself
    is bounded by an overall wait_for timeout.
    """
    # Fast path: valid cached token that no other request has claimed yet.
    if not force_new and not os.environ.get("PYTEST_CURRENT_TEST"):
        cached = claim_cached_recaptcha_token()
        if cached:
            return cached
    # Bounded wait: under heavy traffic many requests queue on the lock while
    # one mint runs; never block a caller for minutes.
    try:
        await asyncio.wait_for(_REFRESH_LOCK.acquire(), timeout=_REFRESH_LOCK_WAIT_SECONDS)
    except asyncio.TimeoutError:
        _m().debug_print("⏳ reCAPTCHA refresh lock busy; skipping this mint.")
        return None
    try:
        return await _refresh_recaptcha_token_locked(force_new=force_new)
    finally:
        _REFRESH_LOCK.release()


async def _refresh_recaptcha_token_locked(force_new: bool = False):
    global _recaptcha_consecutive_failures, _recaptcha_retry_not_before, _recaptcha_minted_at

    current_time = datetime.now(timezone.utc)
    if force_new:
        cached = get_cached_recaptcha_token()
        is_fresh = (
            bool(cached)
            and cached not in _claimed_recaptcha_tokens
            and (time.monotonic() - _recaptcha_minted_at < _RECAPTCHA_FRESH_TOKEN_REUSE_SECONDS)
        )
        if not is_fresh:
            _m().RECAPTCHA_TOKEN = None
            _m().RECAPTCHA_EXPIRY = current_time - timedelta(days=365)
    # Unit tests should never launch real browser automation. Tests that need a token patch
    # `refresh_recaptcha_token` / `get_recaptcha_v3_token` explicitly.
    if os.environ.get("PYTEST_CURRENT_TEST"):
        return claim_cached_recaptcha_token() or None
    # Recent mint failed: don't launch another browser just to fail again.
    if time.monotonic() < _recaptcha_retry_not_before:
        return claim_cached_recaptcha_token() or None

    token_is_valid = False
    if _m().RECAPTCHA_TOKEN is not None:
        try:
            token_is_valid = current_time <= _m().RECAPTCHA_EXPIRY - timedelta(seconds=10)
        except TypeError:
            token_is_valid = False
    if token_is_valid:
        claimed = claim_cached_recaptcha_token()
        if claimed:
            return claimed
        # The cached token is already in flight in another request; single-use
        # v3 tokens must not be shared, so mint a replacement below.
        _m().debug_print("🔁 Cached reCAPTCHA token already in use; minting a fresh one...")

    _m().debug_print("🔄 Recaptcha token expired or missing. Refreshing...")
    try:
        # Hard deadline: a mint is Camoufox/Chrome launch + page + grecaptcha and can
        # otherwise hang for minutes while the client waits on keep-alives.
        mint_timeout = RECAPTCHA_MINT_TIMEOUT_SECONDS
        with contextlib.suppress(Exception):
            mint_timeout = float(
                _m().get_config().get("recaptcha_mint_timeout_seconds", mint_timeout)
            )
        mint_timeout = max(10.0, min(mint_timeout, 120.0))
        new_token = await asyncio.wait_for(get_recaptcha_v3_token(), timeout=mint_timeout)
    except ChromePoolBusyError:
        _m().debug_print("Browser profile busy; no challenge attempted.")
        return None
    except asyncio.TimeoutError:
        _m().debug_print(
            f"❌ Recaptcha mint timed out after {mint_timeout:.0f}s; giving up on this mint."
        )
        new_token = None
    except Exception as e:
        _m().debug_print(f"❌ Recaptcha mint failed: {type(e).__name__}: {e}")
        new_token = None
    if new_token:
        _recaptcha_consecutive_failures = 0
        _recaptcha_retry_not_before = 0.0
        _recaptcha_minted_at = time.monotonic()
        _claimed_recaptcha_tokens.append(str(new_token))
        _remember_token_session(
            str(new_token), _REQUEST_SESSION_TOKEN.get() or _LAST_MINT_SESSION_TOKEN
        )
        _m().RECAPTCHA_TOKEN = new_token
        # reCAPTCHA v3 tokens typically last 120 seconds (2 minutes)
        _m().RECAPTCHA_EXPIRY = current_time + timedelta(seconds=120)
        _m().debug_print(
            f"✅ Recaptcha token refreshed, expires at {_m().RECAPTCHA_EXPIRY.isoformat()}"
        )
        return new_token
    else:
        _recaptcha_consecutive_failures += 1
        backoff = _recaptcha_backoff_seconds(_recaptcha_consecutive_failures)
        _recaptcha_retry_not_before = time.monotonic() + backoff
        _m().debug_print(
            f"❌ Failed to refresh recaptcha token. "
            f"Next mint attempt in {backoff:.0f}s "
            f"(consecutive failures: {_recaptcha_consecutive_failures})."
        )
        # Clear the stale token so it can never be served as "cached";
        # EXPIRY=+10s acts purely as a retry-after backoff marker.
        _m().RECAPTCHA_TOKEN = None
        _m().RECAPTCHA_EXPIRY = current_time + timedelta(seconds=10)
        return None


def get_cached_recaptcha_token() -> str:
    """Return the current reCAPTCHA v3 token if it's still valid, without refreshing."""
    token = _m().RECAPTCHA_TOKEN
    if not token:
        return ""
    current_time = datetime.now(timezone.utc)
    if current_time > _m().RECAPTCHA_EXPIRY - timedelta(seconds=10):
        return ""
    return str(token)
