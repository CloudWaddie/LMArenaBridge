import asyncio
import base64
import builtins as _builtins
import hashlib
import hmac
import ipaddress
import json
import math
import mimetypes
import os
import re
import secrets
import sys
import time
import uuid
from collections import defaultdict
from contextlib import AsyncExitStack, asynccontextmanager, suppress
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Optional
from urllib.parse import parse_qs, urlparse, urlsplit

import cloudscraper
import httpx
import requests
import uvicorn
from camoufox.async_api import AsyncCamoufox
from fastapi import Depends, FastAPI, Form, Header, HTTPException, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import APIKeyHeader
from pydantic import BaseModel
from starlette.responses import HTMLResponse, PlainTextResponse, RedirectResponse, StreamingResponse

from . import config as _config_module

# Import from modularized modules
from . import constants
from . import dashboard as _dashboard_module
from . import state as _state_module
from .auth import (
    ARENA_AUTH_COOKIE_CHUNK_SIZE,
    ARENA_AUTH_REFRESH_LOCK,
    _capture_ephemeral_arena_auth_token_from_cookies,
    _close_cloudscraper_session,
    _combine_split_arena_auth_cookies,
    _decode_arena_auth_session_token,
    _decode_jwt_payload,
    _derive_supabase_auth_base_url_from_arena_auth_token,
    _extract_set_cookie_headers,
    _format_arena_auth_cookie_pairs,
    _parse_set_cookie_pairs,
    _upsert_browser_session_into_config,
    auto_relogin_enabled,
    browser_proxy_kwargs,
    canonicalize_auth_tokens,
    extract_supabase_anon_key_from_text,
    get_arena_auth_token_expiry_epoch,
    get_arena_email_credentials,
    get_httpx_proxy_kwargs,
    get_next_auth_token,
    get_playwright_proxy,
    get_proxy_url,
    get_request_headers_with_token,
    get_requests_proxies,
    is_arena_auth_token_expired,
    is_probably_valid_arena_auth_token,
    is_truncated_arena_auth_token,
    mask_proxy_url,
    maybe_build_arena_auth_cookie_from_signup_response_body,
    maybe_refresh_expired_auth_tokens,
    maybe_refresh_expired_auth_tokens_via_lmarena_http,
    normalize_arena_auth_token_input,
    normalize_proxy_url,
    normalize_user_agent_value,
    refresh_arena_auth_token_via_lmarena_http,
    refresh_arena_auth_token_via_supabase,
    refresh_expiring_auth_tokens,
    relogin_arena_account,
    remove_auth_token,
    sign_in_arena_email_via_http,
    try_refresh_arena_auth_token,
    validate_proxy_url,
)
from .browser_utils import (
    _cancel_background_task,
    _consume_background_task_exception,
    _is_windows,
    _maybe_apply_camoufox_window_mode,
    _normalize_camoufox_window_mode,
    _windows_apply_window_mode_by_title_substring,
    chrome_window_launch_args,
    click_turnstile,
    hide_chrome_window_if_needed,
    is_execution_context_destroyed_error,
    safe_page_evaluate,
)
from .chrome_pool import chrome_pool
from .config import get_models, save_models
from .recaptcha import (
    _camoufox_proxy_signup_anonymous_user,
    _maybe_inject_arena_auth_cookie_from_localstorage,
    _mint_recaptcha_v3_token_in_page,
    _set_provisional_user_id_in_browser,
    discard_rejected_recaptcha_token,
    claim_cached_recaptcha_token,
    extract_recaptcha_params_from_text,
    find_chrome_executable,
    get_cached_recaptcha_token,
    get_recaptcha_settings,
    get_recaptcha_v3_token,
    get_recaptcha_v3_token_with_chrome,
    refresh_recaptcha_token,
    bind_recaptcha_session_token,
    session_fingerprint,
    token_session_fingerprint,
)
from .retry_budget import StreamRetryBudget
from .rate_limiter import account_key_for_token, arena_rate_limiter
from .stream_parse import (
    ArenaStreamCollector,
    StreamEvent,
    aiter_with_keepalive,
)
from .stream_parse import (
    extract_media_markdown as _extract_arena_media_markdown,
)
from .stream_parse import (
    parse_citation_sources as _parse_arena_citation_sources,
)
from .tool_calling import (
    anthropic_to_openai_request,
    build_prompt_from_messages,
    extract_tool_names,
    get_tool_calling_mode,
    openai_response_to_anthropic,
    parse_tool_calls_from_text,
)
from .transport import (
    BrowserFetchStreamResponse,
    UserscriptProxyStreamResponse,
    _arena_auth_cookie_specs,
    _arena_origin_candidates,
    _cleanup_userscript_proxy_jobs,
    _detect_arena_origin,
    _finalize_userscript_proxy_job,
    _get_arena_context_cookies,
    _get_userscript_proxy_queue,
    _mark_userscript_proxy_inactive,
    _normalize_userscript_proxy_url,
    _provisional_user_id_cookie_specs,
    _touch_userscript_poll,
    _userscript_proxy_check_secret,
    _userscript_proxy_is_active,
    camoufox_proxy_worker,
    fetch_lmarena_stream_via_camoufox,
    fetch_lmarena_stream_via_chrome,
    fetch_lmarena_stream_via_userscript_proxy,
    fetch_via_proxy_queue,
    mint_recaptcha_via_proxy_browser,
    push_proxy_chunk,
    wait_userscript_proxy_recovery,
)
from .upstream_status import detect_recaptcha_failure, is_redirect, redirect_location
from .vision_solver import (
    VISION_SOLVER_AVAILABLE,
    VisionSolverConfig,
    solve_recaptcha_v2_challenge,
)

# Aliases for backward compatibility
DEBUG = constants.DEBUG
PORT = constants.PORT
HTTPStatus = constants.HTTPStatus
STATUS_MESSAGES = constants.STATUS_MESSAGES
RECAPTCHA_SITEKEY = constants.RECAPTCHA_SITEKEY
RECAPTCHA_ACTION = constants.RECAPTCHA_ACTION
RECAPTCHA_V2_SITEKEY = constants.RECAPTCHA_V2_SITEKEY
TURNSTILE_SITEKEY = constants.TURNSTILE_SITEKEY
STRICT_BROWSER_FETCH_MODELS = constants.STRICT_BROWSER_FETCH_MODELS
STRICT_CHROME_FETCH_MODELS = STRICT_BROWSER_FETCH_MODELS  # backward compat alias
LMARENA_ORIGIN = constants.LMARENA_ORIGIN
ARENA_ORIGIN = constants.ARENA_ORIGIN
ARENA_HOST_TO_ORIGIN = constants.ARENA_HOST_TO_ORIGIN
DEFAULT_REQUEST_TIMEOUT = constants.DEFAULT_REQUEST_TIMEOUT
GRECAPTCHA_TIMEOUT_MS = constants.GRECAPTCHA_TIMEOUT_MS
GRECAPTCHA_POLL_MS = constants.GRECAPTCHA_POLL_MS
TOKEN_EXPIRY_SKEW_SECONDS = constants.TOKEN_EXPIRY_SKEW_SECONDS
RECAPTCHA_TOKEN_EXPIRY_SECONDS = constants.RECAPTCHA_TOKEN_EXPIRY_SECONDS
RECAPTCHA_V3_TOKEN_LIFETIME_SECONDS = constants.RECAPTCHA_V3_TOKEN_LIFETIME_SECONDS
PERIODIC_REFRESH_INTERVAL_SECONDS = constants.PERIODIC_REFRESH_INTERVAL_SECONDS
DEFAULT_RATE_LIMIT_RPM = constants.DEFAULT_RATE_LIMIT_RPM
RATE_LIMIT_WINDOW_SECONDS = constants.RATE_LIMIT_WINDOW_SECONDS
DEFAULT_BID_DODGE_TURNS = constants.DEFAULT_BID_DODGE_TURNS
MAX_BID_DODGE_TURNS = constants.MAX_BID_DODGE_TURNS
BID_DODGE_SEARCH_BUDGET_S = constants.BID_DODGE_SEARCH_BUDGET_S
DEFAULT_USERSCRIPT_PROXY_POLL_TIMEOUT_SECONDS = (
    constants.DEFAULT_USERSCRIPT_PROXY_POLL_TIMEOUT_SECONDS
)
DEFAULT_USERSCRIPT_PROXY_JOB_TTL_SECONDS = constants.DEFAULT_USERSCRIPT_PROXY_JOB_TTL_SECONDS
USERSCRIPT_PROXY_ACTIVE_WINDOW_BUFFER_SECONDS = (
    constants.USERSCRIPT_PROXY_ACTIVE_WINDOW_BUFFER_SECONDS
)
USERSCRIPT_PROXY_JOB_TTL_MAX_SECONDS = constants.USERSCRIPT_PROXY_JOB_TTL_MAX_SECONDS
DEFAULT_CAMOUFOX_PROXY_WINDOW_MODE = constants.DEFAULT_CAMOUFOX_PROXY_WINDOW_MODE
DEFAULT_CAMOUFOX_FETCH_WINDOW_MODE = constants.DEFAULT_CAMOUFOX_FETCH_WINDOW_MODE
DEFAULT_CHROME_FETCH_WINDOW_MODE = constants.DEFAULT_CHROME_FETCH_WINDOW_MODE
VALID_WINDOW_MODES = constants.VALID_WINDOW_MODES
CHROME_PATH_CANDIDATES = constants.CHROME_PATH_CANDIDATES
EDGE_PATH_CANDIDATES = constants.EDGE_PATH_CANDIDATES
DEFAULT_USER_AGENT = constants.DEFAULT_USER_AGENT
MAX_IMAGE_SIZE_BYTES = constants.MAX_IMAGE_SIZE_BYTES
SUPPORTED_IMAGE_MIME_TYPES = constants.SUPPORTED_IMAGE_MIME_TYPES
CF_CLEARANCE_COOKIE = constants.CF_CLEARANCE_COOKIE
CF_BM_COOKIE = constants.CF_BM_COOKIE
CF_UVID_COOKIE = constants.CF_UVID_COOKIE
PROVISIONAL_USER_ID_COOKIE = constants.PROVISIONAL_USER_ID_COOKIE
ARENA_AUTH_COOKIE = constants.ARENA_AUTH_COOKIE
GRECAPTCHA_COOKIE = constants.GRECAPTCHA_COOKIE
ARENA_COOKIE_DOMAINS = constants.ARENA_COOKIE_DOMAINS
ARENA_DIRECT_MODE_URL = constants.ARENA_DIRECT_MODE_URL
NEXTJS_API_SIGNUP = constants.NEXTJS_API_SIGNUP
CONTENT_TYPE_TEXT_PLAIN_UTF8 = constants.CONTENT_TYPE_TEXT_PLAIN_UTF8
CONTENT_TYPE_APPLICATION_JSON = constants.CONTENT_TYPE_APPLICATION_JSON
TURNSTILE_SELECTORS = constants.TURNSTILE_SELECTORS
TURNSTILE_INNER_SELECTORS = constants.TURNSTILE_INNER_SELECTORS
ARENA_ORIGIN_HEADER = constants.ARENA_ORIGIN_HEADER
ARENA_REFERER_HEADER = constants.ARENA_REFERER_HEADER
SUPABASE_JWT_PATTERN = constants.SUPABASE_JWT_PATTERN
CLOUDFLARE_CHALLENGE_TITLE = constants.CLOUDFLARE_CHALLENGE_TITLE


def _cloudscraper_request(
    url: str,
    *,
    http_method: str,
    payload,
    headers: dict,
    proxies,
):
    """Perform one LMArena request through cloudscraper (runs in a worker thread).

    The scraper owns a requests Session (and its connection pool). Always close it:
    otherwise every call leaves its socket open forever, which shows up as a growing
    pile of CLOSED fds in the long-running bridge. The body is buffered first so the
    returned response is still usable afterwards (``.content``/``.text``/``.json()``).
    """
    scraper = cloudscraper.create_scraper()
    try:
        if proxies and hasattr(scraper, "proxies"):
            scraper.proxies.update(proxies)
        if http_method == "PUT":
            response = scraper.put(url, json=payload, headers=headers, timeout=120)
        else:
            response = scraper.post(url, json=payload, headers=headers, timeout=120)
        # requests has already buffered the body; touching .content makes that
        # explicit and keeps the response usable after the session closes below.
        if isinstance(response, requests.Response):
            _ = response.content
        return response
    finally:
        _close_cloudscraper_session(scraper)


async def _post_stream_stop(
    session_id: str,
    message_id: str,
    headers: dict,
    config: dict,
) -> None:
    """Ask Arena to stop an in-flight message. Scheduled detached once a stream is cancelled."""
    async with httpx.AsyncClient(timeout=10.0, **get_httpx_proxy_kwargs(config)) as client:
        await client.post(
            f"https://arena.ai/nextjs-api/stream/stop/{session_id}/messages/{message_id}",
            headers=headers,
        )


# Backoff functions
def get_rate_limit_sleep_seconds(retry_after: str | None, attempt: int) -> int:
    return constants.get_rate_limit_backoff_seconds(retry_after, attempt)


def get_general_backoff_seconds(attempt: int) -> int:
    return constants.get_general_backoff_seconds(attempt)


def safe_print(*args, **kwargs) -> None:
    """
    Print without crashing on Windows console encoding issues (e.g., GBK can't encode emoji).
    This must never raise, because it's used inside request handlers/streaming generators.
    """
    try:
        _builtins.print(*args, **kwargs)
    except UnicodeEncodeError:
        file = kwargs.get("file") or sys.stdout
        sep = kwargs.get("sep", " ")
        end = kwargs.get("end", "\n")
        flush = bool(kwargs.get("flush", False))

        try:
            text = sep.join(str(a) for a in args) + end
            encoding = (
                getattr(file, "encoding", None) or getattr(sys.stdout, "encoding", None) or "utf-8"
            )
            safe_text = text.encode(encoding, errors="backslashreplace").decode(
                encoding, errors="ignore"
            )
            file.write(safe_text)
            if flush:
                with suppress(Exception):
                    file.flush()
        except Exception:
            return


# Ensure all module-level `print(...)` calls are resilient to Windows console encoding issues.
# (Some environments default to GBK, which cannot encode emoji.)
print = safe_print  # type: ignore[assignment]


def debug_print(*args, **kwargs):
    """Print debug messages only if DEBUG is True"""
    if DEBUG:
        print(*args, **kwargs)


_STATUS_CODE_EMOJI = {
    401: "🔒",
    403: "🚫",
    404: "❓",
    429: "⏱️",
}


def get_status_emoji(status_code: int) -> str:
    if 200 <= status_code < 300:
        return "✅"
    if 300 <= status_code < 400:
        return "↪️"
    if 400 <= status_code < 500:
        return _STATUS_CODE_EMOJI.get(status_code, "⚠️")
    if 500 <= status_code < 600:
        return "❌"
    return "ℹ️"


async def _upstream_stream_error_detail(e) -> str:
    """A useful error detail for a non-2xx upstream stream response.

    The transport chain has usually consumed the response body by the time the
    error reaches the handler, so an arena 422 surfaces as a bare status. Arena's
    evaluation endpoint 422s are almost always its ToS content filter ("Request
    rejected: Content violates our terms of use"), so say that instead of a
    bare code the operator can't act on."""
    try:
        raw = await e.response.aread()
        body_text = (
            raw.decode("utf-8", errors="replace")
            if isinstance(raw, (bytes, bytearray))
            else str(raw)
        ).strip()
    except Exception:
        body_text = ""
    if not body_text and getattr(e.response, "status_code", 0) == HTTPStatus.UNPROCESSABLE_ENTITY:
        body_text = (
            "Request rejected without details. Possible causes: invalid payload or "
            '"Content violates arena.ai\'s terms of use".'
        )
    return body_text


def log_http_status(status_code: int, context: str = "") -> None:
    emoji = get_status_emoji(status_code)
    message = STATUS_MESSAGES.get(status_code, f"Unknown Status {status_code}")
    if context:
        debug_print(f"{emoji} HTTP {status_code}: {message} ({context})")
    else:
        debug_print(f"{emoji} HTTP {status_code}: {message}")


# Default reCAPTCHA Enterprise v3/v2 sitekeys (sourced from src.constants)
RECAPTCHA_SITEKEY = constants.RECAPTCHA_SITEKEY
RECAPTCHA_ACTION = constants.RECAPTCHA_ACTION
RECAPTCHA_V2_SITEKEY = constants.RECAPTCHA_V2_SITEKEY
# Cloudflare Turnstile sitekey used by LMArena to mint anonymous-user signup tokens.
# (Used for POST /nextjs-api/sign-up before `arena-auth-prod-v1` exists.)
TURNSTILE_SITEKEY = "0x4AAAAAAA65vWDmG-O_lPtT"
STREAM_CREATE_EVALUATION_PATH = "/nextjs-api/stream/create-evaluation"

# LMArena occasionally changes the reCAPTCHA sitekey/action. We try to discover them from captured JS chunks on startup
# and persist them into config.json; these helpers read and apply those values with safe fallbacks.

# _is_windows, _normalize_camoufox_window_mode imported from browser_utils


USERSCRIPT_PROXY_LAST_POLL_AT: float = 0.0
_USERSCRIPT_PROXY_QUEUE: asyncio.Queue | None = None
_USERSCRIPT_PROXY_JOBS: dict[str, dict] = {}


# Custom UUIDv7 implementation (using correct Unix epoch)
def uuid7():
    """
    Generate a UUIDv7 using Unix epoch (milliseconds since 1970-01-01)
    matching the browser's implementation.
    """
    timestamp_ms = int(time.time() * 1000)
    rand_a = secrets.randbits(12)
    rand_b = secrets.randbits(62)

    uuid_int = timestamp_ms << 80
    uuid_int |= (0x7000 | rand_a) << 64
    uuid_int |= 0x8000000000000000 | rand_b

    hex_str = f"{uuid_int:032x}"
    return f"{hex_str[0:8]}-{hex_str[8:12]}-{hex_str[12:16]}-{hex_str[16:20]}-{hex_str[20:32]}"


DIRECT_BATTLE_SAFE_TURNS = constants.DEFAULT_BID_DODGE_TURNS
DIRECT_BATTLE_BATTLE_THRESHOLD = 0.1
BID_DODGE_MAX_CANDIDATES = 5_000_000
BID_DODGE_MEASURE_CAP = 10_000
LAST_BID_DODGE_STATS: dict = {}


def _seedrandom_arc4(seed: str):
    """Pure-Python match for Arena's `seedrandom` (ARC4) PRNG used in `getNextBIDTurn`."""
    key: list[int] = []
    smear = 0
    for j, ch in enumerate(seed):
        idx = j & 255
        prev = key[idx] if idx < len(key) else 0
        smear ^= prev * 19
        val = (smear + ord(ch)) & 255
        if idx < len(key):
            key[idx] = val
        else:
            key.append(val)
    if not key:
        key = [0]

    S = list(range(256))
    j = 0
    keylen = len(key)
    for i in range(256):
        t = S[i]
        j = (j + key[i % keylen] + t) & 255
        S[i] = S[j]
        S[j] = t

    i_state = 0
    j_state = 0

    def g(count: int) -> int:
        nonlocal i_state, j_state
        r = 0
        ii = i_state
        jj = j_state
        for _ in range(count):
            ii = (ii + 1) & 255
            t = S[ii]
            jj = (jj + t) & 255
            s_jj = S[jj]
            S[ii] = s_jj
            S[jj] = t
            r = (r << 8) + S[(s_jj + t) & 255]
        i_state = ii
        j_state = jj
        return r

    g(256)
    start_denom = float(256**6)
    significance = float(2**52)
    overflow = significance * 2.0

    def next_double() -> float:
        n = float(g(6))
        d = start_denom
        x = 0
        while n < significance:
            n = (n + x) * 256.0
            d *= 256.0
            x = g(1)
        while n >= overflow:
            n /= 2.0
            d /= 2.0
            x >>= 1
        return (n + x) / d

    return next_double


def count_safe_direct_battle_turns(
    session_id: str,
    *,
    max_turns: int = DEFAULT_BID_DODGE_TURNS,
    threshold: float = DIRECT_BATTLE_BATTLE_THRESHOLD,
) -> int:
    """Return how many consecutive follow-up turns (n=2..max_turns+1) avoid a BID battle roll (< threshold)."""
    seed = str(session_id)
    try:
        key = seed.encode("ascii")
        threshold_value = float(threshold)
    except (UnicodeEncodeError, TypeError, ValueError):
        key = b""
        threshold_value = 0.1
        use_reference = True
    else:
        use_reference = (
            len(key) > 256 or not math.isfinite(threshold_value) or threshold_value < 1 / 16
        )
    if use_reference:
        rng = _seedrandom_arc4(seed)
        rng()
        rng()
        safe = 0
        for _ in range(max_turns):
            if rng() < threshold:
                break
            safe += 1
        return safe

    key_length = len(key)
    if not key_length:
        key = b"\0"
        key_length = 1
    state = list(range(256))
    j = 0
    for i in range(256):
        t = state[i]
        j = (j + key[i % key_length] + t) & 255
        state[i] = state[j]
        state[j] = t

    i = j = 0
    for _ in range(256):
        i = (i + 1) & 255
        t = state[i]
        j = (j + t) & 255
        state[i] = state[j]
        state[j] = t

    def take() -> int:
        nonlocal i, j
        i = (i + 1) & 255
        t = state[i]
        j = (j + t) & 255
        state[i] = state[j]
        state[j] = t
        return state[(state[i] + t) & 255]

    for _ in range(2):
        n = 0
        for _ in range(6):
            n = (n << 8) | take()
        while n < (1 << 44):
            n = (n << 8) | take()
        take()

    integer_threshold = int(threshold_value * (1 << 56))
    safe = 0
    for _ in range(max_turns):
        value = 0
        for _ in range(7):
            value = (value << 8) | take()
        if value < integer_threshold:
            break
        safe += 1
    return safe


def pick_direct_battle_safe_session_id(
    *,
    target_turns: int,
    threshold: float = DIRECT_BATTLE_BATTLE_THRESHOLD,
    budget_s: float = BID_DODGE_SEARCH_BUDGET_S,
    max_candidates: int = BID_DODGE_MAX_CANDIDATES,
) -> tuple[str, dict]:
    """Pick a UUIDv7 session ID and return its search statistics."""
    target_turns = max(0, min(int(target_turns), MAX_BID_DODGE_TURNS))
    started_at = time.perf_counter()
    if target_turns <= 0:
        session_id = str(uuid7())
        return session_id, {
            "session_id": session_id,
            "target_turns": target_turns,
            "safe_turns": 0,
            "candidates": 0,
            "elapsed_ms": (time.perf_counter() - started_at) * 1000,
            "hit_target": False,
        }

    best_id = ""
    best_safe = -1
    prev_id = None
    candidates = 0
    candidate_limit = max(0, int(max_candidates))
    budget_s = max(0.0, float(budget_s))
    while candidates < candidate_limit and time.perf_counter() - started_at < budget_s:
        cand = str(uuid7())
        if cand == prev_id:
            break
        prev_id = cand
        safe = count_safe_direct_battle_turns(cand, max_turns=target_turns, threshold=threshold)
        candidates += 1
        if safe >= target_turns:
            best_id = cand
            best_safe = count_safe_direct_battle_turns(
                cand, max_turns=BID_DODGE_MEASURE_CAP, threshold=threshold
            )
            break
        if safe > best_safe:
            best_safe = safe
            best_id = cand
    if not best_id:
        best_id = str(uuid7())
        best_safe = 0
    elapsed_ms = (time.perf_counter() - started_at) * 1000
    return best_id, {
        "session_id": best_id,
        "target_turns": target_turns,
        "safe_turns": max(0, best_safe),
        "candidates": candidates,
        "elapsed_ms": elapsed_ms,
        "hit_target": best_safe >= target_turns,
    }


def generate_direct_battle_safe_session_id(
    *,
    target_turns: int = DIRECT_BATTLE_SAFE_TURNS,
    threshold: float = DIRECT_BATTLE_BATTLE_THRESHOLD,
    max_candidates: int = BID_DODGE_MAX_CANDIDATES,
) -> str:
    """Backward-compatible ID-only wrapper for the BID-dodge picker."""
    return pick_direct_battle_safe_session_id(
        target_turns=target_turns,
        threshold=threshold,
        max_candidates=max_candidates,
    )[0]


def _bid_dodge_target(config: dict) -> int:
    try:
        target = int(config.get("bid_dodge_turns", DEFAULT_BID_DODGE_TURNS))
    except (TypeError, ValueError, OverflowError):
        target = DEFAULT_BID_DODGE_TURNS
    return max(0, min(target, MAX_BID_DODGE_TURNS))


def _format_bid_dodge_odds(safe_turns: int) -> str:
    odds = 1 / (0.9**safe_turns)
    if odds >= 1_000_000_000:
        return f"{odds / 1_000_000_000:.2g}B"
    if odds >= 1_000_000:
        return f"{odds / 1_000_000:.2g}M"
    if odds >= 100_000:
        return f"{round(odds, -3):,.0f}"
    return f"{round(odds):,}"


def _log_bid_dodge(stats: dict) -> None:
    global LAST_BID_DODGE_STATS
    LAST_BID_DODGE_STATS = dict(stats)
    target = int(stats.get("target_turns", 0))
    if target <= 0:
        return
    session_id = str(stats.get("session_id") or "")
    short_id = f"{session_id[:8]}…{session_id[-4:]}"
    safe_turns = int(stats.get("safe_turns", 0))
    candidates = int(stats.get("candidates", 0))
    elapsed_s = float(stats.get("elapsed_ms", 0)) / 1000
    if stats.get("hit_target"):
        print(
            f"🎲 BID-dodge: session {short_id} is battle-free for {safe_turns:,} follow-up turns "
            f"(target {target:,}, 1-in-{_format_bid_dodge_odds(safe_turns)} odds) — searched {candidates:,} UUIDv7 seeds "
            f"through Arena's seedrandom ARC4 replica in {elapsed_s:.2f}s"
        )
    elif elapsed_s >= BID_DODGE_SEARCH_BUDGET_S:
        print(
            f"🎲 BID-dodge: session {short_id} best found {safe_turns:,}/{target:,} battle-free turns "
            f"after {elapsed_s:.2f}s budget (searched {candidates:,} seeds)"
        )
    else:
        print(
            f"🎲 BID-dodge: session {short_id} best found {safe_turns:,}/{target:,} battle-free turns "
            f"after {elapsed_s:.2f}s (searched {candidates:,} seeds)"
        )


def _get_signed_url_expiry(url: str) -> float | None:
    """Extract expiry timestamp from an S3/R2 signed URL."""
    try:
        parsed = urlparse(url)
        params = parse_qs(parsed.query)
        # S3/R2 standard headers for signed URLs
        date_str = params.get("X-Amz-Date", [None])[0]
        expires_str = params.get("X-Amz-Expires", [None])[0]
        if not date_str or not expires_str:
            return None

        # Parse timestamp format: 20260425T071405Z
        dt = datetime.strptime(date_str, "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc)
        return dt.timestamp() + int(expires_str)
    except (ValueError, TypeError, IndexError, AttributeError):
        return None


def _text_to_simple_pdf(text: str) -> bytes | None:
    """Minimal multi-page PDF for latin-1 text. Arena rejects .txt attachments (ZodError)
    but accepts application/pdf and the model reads it; non-latin-1 returns None."""
    try:
        text.encode("latin-1")
    except UnicodeEncodeError:
        return None
    import textwrap

    lines: list[str] = []
    for raw_line in text.splitlines() or [""]:
        lines.extend(textwrap.wrap(raw_line, 95) or [""])
    pages = [lines[i : i + 55] for i in range(0, len(lines), 55)] or [[""]]
    objs: list[bytes] = []
    kids = " ".join(f"{3 + i * 2} 0 R" for i in range(len(pages)))
    objs.append(b"<< /Type /Catalog /Pages 2 0 R >>")
    objs.append(f"<< /Type /Pages /Kids [{kids}] /Count {len(pages)} >>".encode())
    for page_lines in pages:
        content = "BT /F1 11 Tf 36 800 Td 14 TL "
        for ln in page_lines:
            # Drop control chars (except tab) so they cannot corrupt the stream
            clean = "".join(ch if (ch >= " " or ch == "\t") else " " for ch in ln)
            esc = clean.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
            content += f"({esc}) Tj T* "
        content += "ET"
        content_bytes = content.encode("latin-1", "replace")
        objs.append(
            f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 842] /Contents {len(objs) + 2} 0 R /Resources << /Font << /F1 {len(objs) + 3} 0 R >> >> >>".encode()
        )
        objs.append(
            f"<< /Length {len(content_bytes)} >>\nstream\n".encode()
            + content_bytes
            + b"\nendstream"
        )
        objs.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>")
    out = b"%PDF-1.4\n"
    offsets = []
    for i, o in enumerate(objs, 1):
        offsets.append(len(out))
        out += f"{i} 0 obj\n".encode() + o + b"\nendobj\n"
    xref = len(out)
    out += f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode()
    for off in offsets:
        out += f"{off:010d} 00000 n \n".encode()
    out += f"trailer << /Size {len(objs) + 1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF".encode()
    return out


def _ffmpeg_exe() -> str | None:
    path = os.environ.get("LMAB_FFMPEG_PATH", "")
    return path if os.path.isabs(path) and os.path.isfile(path) and os.access(path, os.X_OK) else None


_VIDEO_EXTRACT_SEMAPHORE = asyncio.Semaphore(2)


def _extract_video_frames(raw: bytes, max_frames: int = 8) -> tuple[float | None, list[bytes]]:
    """Sample evenly spaced JPEG frames from video bytes via ffmpeg (temp file, sync)."""
    import subprocess
    import tempfile

    exe = _ffmpeg_exe()
    if not exe:
        return None, []
    frames: list[bytes] = []
    duration: float | None = None
    deadline = time.monotonic() + 90.0  # shared budget across probe + all frames
    try:
        with tempfile.TemporaryDirectory() as td:
            options = [exe, "-nostdin", "-protocol_whitelist", "pipe", "-format_whitelist", "mov,matroska,webm,avi,mpeg,mpegts"]
            probe = subprocess.run(
                [*options, "-hide_banner", "-i", "pipe:0"],
                input=raw,
                env={},
                capture_output=True,
                timeout=max(1.0, min(60.0, deadline - time.monotonic())),
            )
            m = re.search(
                rb"Duration: (\d+):(\d+):(\d+(?:\.\d+)?)", probe.stderr or b""
            )
            if m:
                duration = (
                    int(m.group(1)) * 3600 + int(m.group(2)) * 60 + float(m.group(3))
                )
            if duration and duration > 0:
                stamps = [duration * (i + 0.5) / max_frames for i in range(max_frames)]
            else:
                stamps = [float(i * 5) for i in range(max_frames)]
            for i, t in enumerate(stamps):
                remaining = deadline - time.monotonic()
                if remaining <= 1.0:
                    debug_print("⚠️ Video frame extraction deadline reached; keeping sampled frames so far")
                    break
                out = os.path.join(td, f"f{i}.jpg")
                r = subprocess.run(
                    [
                        *options, "-y", "-v", "error", "-i", "pipe:0", "-ss", f"{t:.2f}",
                        "-frames:v", "1", "-vf", "scale='min(1280,iw)':-2", "-q:v", "3", out,
                    ],
                    input=raw,
                    env={},
                    capture_output=True,
                    timeout=min(60.0, remaining),
                )
                if r.returncode == 0 and os.path.exists(out):
                    frames.append(Path(out).read_bytes())
    except Exception as e:
        debug_print(f"⚠️  Video frame extraction failed: {e}")
    return duration, frames


def _sanitize_zip_name(name: str) -> str:
    base = name.replace("\\", "/").rstrip("/").split("/")[-1]
    base = "".join(ch for ch in base if ch >= " " and ch != "\x7f")[:120]
    return base or "file"


def _unpack_zip(
    raw: bytes, max_entries: int = 20, total_budget: int = 50 * 1024 * 1024
) -> tuple[list[tuple[str, bytes, str]], list[str]]:
    """Unpack with hard budgets: per-entry 25MB ACTUAL bytes (streamed read via
    z.open(info) - immune to duplicate-name lookup bypass), total 50MB across
    entries, deduped sanitized basenames. Returns (entries, skipped_notes)."""
    import io
    import zipfile

    out: list[tuple[str, bytes, str]] = []
    skipped: list[str] = []
    seen: set[str] = set()
    total = 0
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as z:
            for info in z.infolist()[:max_entries]:
                if info.is_dir():
                    continue
                name = _sanitize_zip_name(info.filename)
                if name in seen:
                    skipped.append(f"{name} (duplicate)")
                    continue
                seen.add(name)
                if total >= total_budget:
                    skipped.append(f"{name} (zip total budget exceeded)")
                    continue
                try:
                    with z.open(info) as fh:
                        data = fh.read(25 * 1024 * 1024 + 1)
                except Exception as e:
                    skipped.append(f"{name} (unreadable: {type(e).__name__})")
                    continue
                if len(data) > 25 * 1024 * 1024:
                    skipped.append(f"{name} (entry too large)")
                    continue
                if total + len(data) > total_budget:
                    skipped.append(f"{name} (zip total budget exceeded)")
                    continue
                total += len(data)
                mime = mimetypes.guess_type(name)[0] or "application/octet-stream"
                out.append((name, data, mime))
            extra = len(z.infolist()) - max_entries
            if extra > 0:
                skipped.append(f"{extra} more entries beyond cap {max_entries}")
    except Exception as e:
        debug_print(f"⚠️  ZIP unpack failed: {e}")
        return [], [f"zip unreadable ({type(e).__name__})"]
    return out, skipped


def _extract_docx_text(raw: bytes) -> str | None:
    """Extract plain text from a .docx (word/document.xml) - providers choke on
    raw docx attachments, but the text converts cleanly to PDF/inline."""
    import io
    import zipfile

    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as z:
            xml = z.read("word/document.xml").decode("utf-8", "replace")
    except Exception:
        return None
    xml = re.sub(r"</w:p>", "\n", xml)
    xml = re.sub(r"<[^>]+>", "", xml)
    import html as _html

    return _html.unescape(xml).strip() or None


# Image upload helper functions
async def upload_image_to_lmarena(image_data: bytes, mime_type: str, filename: str) -> tuple | None:
    """
    Upload an image to LMArena R2 storage and return the key and download URL.
    Uses MD5 caching to avoid re-uploading the same image.
    """
    try:
        # Validate inputs
        if not image_data:
            debug_print("❌ Image data is empty")
            return None

        # 0. Check MD5 Cache
        image_hash = hashlib.md5(image_data, usedforsecurity=False).hexdigest()
        cached = _state_module.IMAGES_CACHE.get(image_hash)
        if cached:
            # Use cached expiry directly if available, otherwise fallback to parsing URL
            expiry = cached.get("expiry")
            if expiry is None:
                expiry = _get_signed_url_expiry(cached.get("url", ""))

            if expiry and time.time() < (expiry - 60):
                debug_print(f"📦 Using cached image for hash {image_hash[:8]}...")
                return cached["key"], cached["url"]
            else:
                debug_print(f"📦 Cached image expired for hash {image_hash[:8]}. Re-uploading...")
                _state_module.IMAGES_CACHE.pop(image_hash, None)

        _allowed_file = mime_type.startswith(("image/", "text/", "video/")) or mime_type in (
            "application/pdf",
            "application/zip",
            "application/json",
            "application/msword",
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        )
        if not mime_type or not _allowed_file:
            debug_print(f"❌ Invalid MIME type: {mime_type}")
            return None

        # Step 1: Request upload URL via Arena's storage REST API
        debug_print(f"📤 Step 1: Requesting upload URL for {filename}")

        async def _request_upload_url() -> tuple[httpx.Response, dict]:
            headers = get_request_headers()
            headers.update(
                {
                    "Accept": "application/json",
                    "Content-Type": "application/json",
                    "Referer": "https://arena.ai/?mode=direct",
                }
            )
            async with httpx.AsyncClient(**get_httpx_proxy_kwargs(get_config())) as client:
                resp = await client.post(
                    f"https://arena.ai{constants.STORAGE_GENERATE_UPLOAD_URL_PATH}",
                    headers=headers,
                    json={"fileName": filename, "contentType": mime_type},
                    timeout=30.0,
                )
                resp.raise_for_status()
                return resp, headers

        try:
            response, request_headers = await _request_upload_url()
        except httpx.TimeoutException:
            debug_print("❌ Timeout while requesting upload URL")
            return None
        except httpx.HTTPStatusError as e:
            if e.response is None or e.response.status_code != 401:
                debug_print(f"❌ Error while requesting upload URL: {e}")
                return None
            # The pooled session was stale: refresh it once, then retry with a live token.
            debug_print("🔒 Upload URL request got 401; refreshing Arena session and retrying...")
            try:
                await refresh_expiring_auth_tokens(min_validity_seconds=60)
                response, request_headers = await _request_upload_url()
            except Exception as retry_error:
                debug_print(f"❌ Error while requesting upload URL: {retry_error}")
                return None
        except httpx.HTTPError as e:
            debug_print(f"❌ Error while requesting upload URL: {e}")
            return None

        try:
            upload_data = response.json()
            if (
                not isinstance(upload_data, dict)
                or not upload_data.get("uploadUrl")
                or not upload_data.get("key")
            ):
                debug_print(f"❌ Failed to get upload URL: {response.text[:200]}")
                return None

            upload_url = upload_data["uploadUrl"]
            key = upload_data["key"]
            debug_print(f"✅ Got upload URL and key: {key}")
        except (ValueError, KeyError, TypeError) as e:
            debug_print(f"❌ Failed to parse upload URL response: {e}")
            return None

        # Step 2: Upload image to R2 storage
        debug_print(f"📤 Step 2: Uploading image to R2 storage ({len(image_data)} bytes)")
        try:
            async with httpx.AsyncClient(**get_httpx_proxy_kwargs(get_config())) as client:
                response = await client.put(
                    upload_url,
                    content=image_data,
                    headers={"Content-Type": mime_type},
                    timeout=60.0,
                )
                response.raise_for_status()
                debug_print("✅ Image uploaded successfully")
        except httpx.TimeoutException:
            debug_print("❌ Timeout while uploading image to R2 storage")
            return None
        except httpx.HTTPError as e:
            debug_print(f"❌ HTTP error while uploading image: {e}")
            return None

        # Step 3: Get signed download URL
        debug_print("📤 Step 3: Requesting signed download URL")
        normalized_key = key.lstrip("/") if isinstance(key, str) else key
        try:
            async with httpx.AsyncClient(**get_httpx_proxy_kwargs(get_config())) as client:
                response = await client.post(
                    f"https://arena.ai{constants.STORAGE_GET_SIGNED_URL_PATH}",
                    headers=request_headers,
                    json={"key": normalized_key},
                    timeout=30.0,
                )
                response.raise_for_status()
        except httpx.TimeoutException:
            debug_print("❌ Timeout while requesting download URL")
            return None
        except httpx.HTTPError as e:
            debug_print(f"❌ HTTP error while requesting download URL: {e}")
            return None

        try:
            download_data = response.json()
            if not isinstance(download_data, dict) or not download_data.get("url"):
                debug_print(f"❌ Failed to get download URL: {response.text[:200]}")
                return None

            download_url = download_data["url"]
            debug_print(f"✅ Got signed download URL: {download_url[:100]}...")

            # Cache the uploaded image by MD5 to avoid redundant uploads.
            expiry_ts = _get_signed_url_expiry(download_url)
            if expiry_ts is None:
                expiry_ts = time.time() + 3600

            try:
                # Size limit for IMAGES_CACHE to prevent memory growth (FIFO eviction)
                if len(_state_module.IMAGES_CACHE) >= 1000:
                    # Clear 10% of cache if full
                    keys_to_remove = list(_state_module.IMAGES_CACHE)[:100]
                    for k in keys_to_remove:
                        _state_module.IMAGES_CACHE.pop(k, None)

                _state_module.IMAGES_CACHE[image_hash] = {
                    "key": key,
                    "url": download_url,
                    "expiry": float(expiry_ts),
                }
            except Exception:
                pass

            return (key, download_url)
        except (json.JSONDecodeError, KeyError, IndexError) as e:
            debug_print(f"❌ Failed to parse download URL response: {e}")
            return None

    except Exception as e:
        debug_print(f"❌ Unexpected error uploading image: {type(e).__name__}: {e}")
        return None


def _coerce_message_content_to_text(content) -> str:
    """Best-effort coercion of message content to plain text (no images)."""
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts: list[str] = []
        for part in content:
            if isinstance(part, dict):
                if part.get("type") in ("reasoning", "thinking"):
                    continue  # never leak reasoning content into prompts
                if part.get("type") == "text" or "text" in part:
                    parts.append(str(part.get("text", "")))
                elif "content" in part:
                    parts.append(str(part.get("content", "")))
            elif isinstance(part, str):
                parts.append(part)
        return "\n".join([p for p in parts if p is not None]).strip()
    return str(content)


_SESSION_KEY_VOLATILE_RE = re.compile(
    r"(^\s*(cwd|current working directory|working directory|date|time|timestamp)\b.*$)"
    r"|(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(:\d{2})?(\.\d+)?(Z|[+-]\d{2}:?\d{2})?)",
    re.IGNORECASE | re.MULTILINE,
)


def _normalize_session_key_text(text: str) -> str:
    """Strip per-turn volatile lines (timestamps, cwd) before session hashing.

    Harnesses inject these into system/first-user templates; without
    normalization every such change forks a new Arena session. Content lines
    are otherwise preserved verbatim (only trailing whitespace trimmed).
    """
    cleaned = _SESSION_KEY_VOLATILE_RE.sub("", str(text or ""))
    lines = [ln.rstrip() for ln in cleaned.splitlines()]
    return "\n".join(ln for ln in lines if ln.strip() or True).strip()


def _derive_conversation_id(api_key: str, model_public_name: str, messages) -> str:
    """Stable thread id from api_key + model + FULL system text + FULL first user text.

    The old derivation truncated the first user message to 100 chars; agent
    harnesses (towa) send an identical templated first user message on every
    thread, so distinct threads collided into one Arena session. System +
    first-user text are unchanged across turns of a thread, so this stays
    stable. Fail-safe: any error falls back to the legacy derivation.
    """
    try:
        system_text = "\n\n".join(
            _coerce_message_content_to_text(m.get("content"))
            for m in (messages or [])
            if isinstance(m, dict) and m.get("role") == "system"
        )
        first_user_text = ""
        for m in messages or []:
            if isinstance(m, dict) and m.get("role") == "user":
                first_user_text = _coerce_message_content_to_text(m.get("content"))
                break
        material = "\x00".join(
            [
                str(api_key),
                str(model_public_name),
                _normalize_session_key_text(system_text),
                _normalize_session_key_text(first_user_text),
            ]
        )
        return hashlib.sha256(material.encode()).hexdigest()[:16]
    except Exception:
        try:
            first_user = str(
                next((m.get("content", "") for m in messages if m.get("role") == "user"), "")
            )
        except Exception:
            first_user = ""
        return hashlib.sha256(
            f"{api_key}_{model_public_name}_{first_user[:100]}".encode()
        ).hexdigest()[:16]


def _raw_last_user_fingerprint(messages) -> str:
    """Hash of the coerced text of the last incoming *user* message (raw, pre-truncation)."""
    try:
        for m in reversed(messages or []):
            if isinstance(m, dict) and m.get("role") == "user":
                text = _coerce_message_content_to_text(m.get("content"))
                return hashlib.sha256(text.encode()).hexdigest()
    except Exception:
        pass
    return ""


def _texts_prefix_consistent(stored_text: str, incoming_text: str) -> bool:
    """Containment-based equality: stored user entries hold the *built* prompt
    (system/header/history wrappers, possibly middle-truncated), so exact
    equality with the raw incoming text is too strict. Truncation markers
    make an index unverifiable -> treat as consistent."""
    if not stored_text or not incoming_text:
        return True
    if stored_text == incoming_text or incoming_text in stored_text or stored_text in incoming_text:
        return True
    if "[...proxy truncated" in stored_text or "[...proxy truncated" in incoming_text:
        return True
    if len(incoming_text) > 400 and (incoming_text[:200] in stored_text or incoming_text[-200:] in stored_text):
        return True
    return len(stored_text) > 400 and (stored_text[:200] in incoming_text or stored_text[-200:] in incoming_text)


def _stored_session_is_prefix_consistent(session, messages) -> bool:
    """Guard against conversation-id collisions: True iff stored history looks
    like a prefix of the incoming non-system history. Fail-safe (True) on any
    doubt/exception so current behaviour is preserved."""
    try:
        if not isinstance(session, dict):
            return True
        stored = [m for m in (session.get("messages") or []) if isinstance(m, dict)]
        incoming = [
            m
            for m in (messages or [])
            if isinstance(m, dict) and m.get("role") in ("user", "assistant")
        ]
        if not stored or not incoming:
            return True
        comparable = [
            (s, i)
            for s, i in zip(stored, incoming, strict=False)
            if str(s.get("role") or "") == str(i.get("role") or "")
        ]
        if not comparable:
            return True
        if all(
            _texts_prefix_consistent(
                str(s.get("content") or ""), _coerce_message_content_to_text(i.get("content"))
            )
            for s, i in comparable
        ):
            return True
        # Sliding-window / harness-compacted histories: align from the END.
        # Consistent if the last K stored entries match the last K incoming
        # entries pairwise (roles equal + text containment).
        k = min(len(stored), len(incoming), 5)
        if k >= 2:
            tail_pairs = list(zip(stored[-k:], incoming[-k:], strict=True))
            if all(
                str(s.get("role") or "") == str(i.get("role") or "")
                and _texts_prefix_consistent(
                    str(s.get("content") or ""), _coerce_message_content_to_text(i.get("content"))
                )
                for s, i in tail_pairs
            ):
                return True
        # Index alignment may be off if the client trims/slides its history
        # window: accept if stored texts match incoming as a subsequence.
        stored_user_texts = [
            str(s.get("content") or "") for s in stored if s.get("role") in ("user", "assistant")
        ]
        incoming_texts = [_coerce_message_content_to_text(i.get("content")) for i in incoming]
        pos = 0
        for stext in stored_user_texts:
            matched = False
            while pos < len(incoming_texts):
                itext = incoming_texts[pos]
                pos += 1
                if _texts_prefix_consistent(stext, itext):
                    matched = True
                    break
            if not matched:
                return False
        return True
    except Exception:
        return True


async def process_message_content(content, model_capabilities: dict) -> tuple[str, list[dict]]:
    """
    Process message content, handle images if present and model supports them.

    Args:
        content: Message content (string or list of content parts)
        model_capabilities: Model's capability dictionary

    Returns:
        Tuple of (text_content, experimental_attachments)
    """
    # Check if model supports image input
    supports_images = model_capabilities.get("inputCapabilities", {}).get("image", False)
    supports_files = model_capabilities.get("inputCapabilities", {}).get("file", False)

    # If content is a string, return it as-is
    if isinstance(content, str):
        return content, []

    # If content is a list (OpenAI format with multiple parts)
    if isinstance(content, list):
        text_parts = []
        attachments = []

        for part in content:
            if isinstance(part, dict):
                if part.get("type") in ("reasoning", "thinking"):
                    continue  # never leak reasoning content into prompts
                if part.get("type") == "text" or "text" in part:
                    text_parts.append(part.get("text", ""))
                elif "content" in part:
                    text_parts.append(part.get("content", ""))

                elif part.get("type") in ("file", "input_file"):
                    # OpenAI file parts: {"type":"file","file":{"filename":...,"file_data":"data:...;base64,..."}}
                    # Feeding files as attachments bypasses Arena's ~113567-char prompt limit.
                    file_obj = part.get("file") or part.get("input_file") or {}
                    if not isinstance(file_obj, dict):
                        file_obj = {}
                    filename = (
                        file_obj.get("filename")
                        or file_obj.get("name")
                        or part.get("filename")
                        or "upload.txt"
                    )
                    file_data = file_obj.get("file_data") or file_obj.get("data") or ""
                    mime_type = file_obj.get("mime_type") or file_obj.get("contentType") or ""
                    raw: bytes | None = None
                    if isinstance(file_data, str) and file_data.startswith("data:") and "," in file_data:
                        header, data = file_data.split(",", 1)
                        if not mime_type:
                            mime_type = header.split(";")[0].split(":")[-1]
                        try:
                            raw = base64.b64decode(data) if ";base64" in header else data.encode()
                        except Exception:
                            raw = None
                    elif isinstance(file_data, str) and file_data:
                        try:
                            raw = base64.b64decode(file_data, validate=True)
                        except Exception:
                            raw = file_data.encode()
                    if not mime_type:
                        mime_type = mimetypes.guess_type(filename)[0] or "text/plain"
                    if raw and (supports_files or supports_images):
                        # Expand containers Arena/model cannot read directly:
                        # ZIP -> unpack entries (recursed once); video -> sampled
                        # frames (models have no video input); docx -> text.
                        safe_name = _sanitize_zip_name(str(filename))
                        expand: list[tuple[str, bytes, str]] = [(safe_name, raw, mime_type)]
                        for _depth in range(2):
                            expanded: list[tuple[str, bytes, str]] = []
                            changed = False
                            for fn, fb, fm in expand:
                                if fm == "application/zip" or fn.lower().endswith(".zip"):
                                    unpacked, skipped = await asyncio.to_thread(
                                        _unpack_zip, fb
                                    )
                                    for s in skipped:
                                        text_parts.append(f"[zip entry skipped: {s} in {fn}]")
                                    if unpacked:
                                        expanded.extend(unpacked)
                                        changed = True
                                        debug_print(
                                            f"📦 Unpacked ZIP {fn}: {[n for n, _, _ in unpacked]}"
                                        )
                                    else:
                                        text_parts.append(f"[zip could not be unpacked: {fn}]")
                                else:
                                    expanded.append((fn, fb, fm))
                            expand = expanded
                            if not changed:
                                break
                        for fname, fbytes, fmime in expand:
                            if len(attachments) >= 12:
                                text_parts.append(f"[attachment skipped (cap 12/message): {fname}]")
                                continue
                            if len(fbytes) > 25 * 1024 * 1024:
                                debug_print(f"❌ File too large: {fname} ({len(fbytes)} bytes)")
                                text_parts.append(f"[file too large, skipped: {fname}]")
                                continue
                            if fmime.startswith("video/"):
                                async with _VIDEO_EXTRACT_SEMAPHORE:
                                    duration, frames = await asyncio.to_thread(
                                        _extract_video_frames, fbytes
                                    )
                                if not frames:
                                    text_parts.append(
                                        f"[video could not be processed (no frames extracted): {fname}]"
                                    )
                                    debug_print(f"⚠️ Video {fname}: 0 frames extracted")
                                    continue
                                stem = fname.rsplit(".", 1)[0]
                                attached = 0
                                for i, frame in enumerate(frames):
                                    if len(attachments) >= 12:
                                        break
                                    up = await upload_image_to_lmarena(
                                        frame, "image/jpeg", f"{stem}-frame{i}.jpg"
                                    )
                                    if up:
                                        k, u = up
                                        attachments.append(
                                            {"name": k, "contentType": "image/jpeg", "url": u}
                                        )
                                        attached += 1
                                dur_txt = f"{duration:.1f}s, " if duration else ""
                                text_parts.append(
                                    f"[attached video {fname} ({dur_txt}{attached} sampled frames "
                                    f"as images; audio is not transcribed)]"
                                )
                                debug_print(f"🎬 Video {fname}: attached {attached} frames")
                                continue
                            if fmime.endswith("wordprocessingml.document") or fname.lower().endswith(".docx"):
                                docx_text = _extract_docx_text(fbytes)
                                if docx_text:
                                    fbytes = docx_text.encode("utf-8")
                                    fmime = "text/plain"
                                    fname = fname.rsplit(".", 1)[0] + ".txt"
                                else:
                                    text_parts.append(f"[docx could not be read: {fname}]")
                                    continue
                            if fmime.startswith("text/"):
                                # Arena's zod schema rejects text attachments; PDF is accepted and read.
                                # Non-latin-1 text cannot become a simple PDF: inline it instead
                                # of uploading text/* (which Arena would reject opaquely).
                                converted = _text_to_simple_pdf(fbytes.decode("utf-8", "replace"))
                                if converted:
                                    fbytes, fmime = converted, "application/pdf"
                                    fname = fname.rsplit(".", 1)[0] + ".pdf"
                                else:
                                    text_parts.append(fbytes.decode("utf-8", "replace"))
                                    continue
                            upload_result = await upload_image_to_lmarena(fbytes, fmime, fname)
                            if upload_result:
                                key, download_url = upload_result
                                attachments.append(
                                    {"name": key, "contentType": fmime, "url": download_url}
                                )
                                text_parts.append(f"[attached file: {fname}]")
                                debug_print(f"✅ File uploaded as attachment: {fname}")
                            else:
                                debug_print(f"⚠️  Failed to upload file {fname}, inlining text fallback")
                                if fmime.startswith("text/"):
                                    text_parts.append(fbytes.decode("utf-8", "replace"))
                                else:
                                    text_parts.append(f"[file could not be attached: {fname}]")
                    elif raw and mime_type.startswith("text/"):
                        text_parts.append(raw.decode("utf-8", "replace"))
                    else:
                        text_parts.append(f"[file attachment not supported by model: {filename}]")

                elif part.get("type") == "image_url" and supports_images:
                    image_url = part.get("image_url", {})
                    url = image_url.get("url", "") if isinstance(image_url, dict) else image_url

                    # Handle base64-encoded images
                    if url.startswith("data:"):
                        # Format: data:image/png;base64,iVBORw0KGgo...
                        try:
                            # Validate and parse data URI
                            if "," not in url:
                                debug_print("❌ Invalid data URI format (no comma separator)")
                                continue

                            header, data = url.split(",", 1)

                            # Parse MIME type
                            if ";" not in header or ":" not in header:
                                debug_print("❌ Invalid data URI header format")
                                continue

                            mime_type = header.split(";")[0].split(":")[1]

                            # Validate MIME type
                            if not mime_type.startswith("image/"):
                                debug_print(f"❌ Invalid MIME type: {mime_type}")
                                continue

                            # Decode base64
                            try:
                                image_data = base64.b64decode(data)
                            except Exception as e:
                                debug_print(f"❌ Failed to decode base64 data: {e}")
                                continue

                            # Validate image size (max 10MB)
                            if len(image_data) > 10 * 1024 * 1024:
                                debug_print(
                                    f"❌ Image too large: {len(image_data)} bytes (max 10MB)"
                                )
                                continue

                            filename = f"upload-{uuid.uuid4()}{mimetypes.guess_extension(mime_type) or '.png'}"
                            debug_print(
                                f"🖼️  Processing base64 image: {filename}, size: {len(image_data)} bytes"
                            )
                            upload_result = await upload_image_to_lmarena(
                                image_data, mime_type, filename
                            )
                            if upload_result:
                                key, download_url = upload_result
                                attachments.append(
                                    {"name": key, "contentType": mime_type, "url": download_url}
                                )
                                debug_print("✅ Image uploaded and added to attachments")
                            else:
                                debug_print("⚠️  Failed to upload image, skipping")
                        except Exception as e:
                            debug_print(
                                f"❌ Unexpected error processing base64 image: {type(e).__name__}: {e}"
                            )

                    # Handle URL images (download and re-upload to LMArena)
                    elif url.startswith(("http://", "https://")):
                        try:
                            # SSRF guard: refuse hosts that resolve to non-public IPs
                            _host = urlparse(url).hostname or ""
                            _addrs = {
                                i[4][0]
                                for i in await asyncio.get_running_loop().getaddrinfo(_host, None)
                            }
                            if not _addrs or not all(
                                ipaddress.ip_address(a).is_global for a in _addrs
                            ):
                                debug_print(
                                    f"⚠️  Refusing image URL resolving to a non-public address: {url[:80]}"
                                )
                                continue
                            async with (
                                httpx.AsyncClient(timeout=30.0) as _img_client,
                                _img_client.stream("GET", url) as img_resp,
                            ):
                                if img_resp.status_code != 200:
                                    debug_print(
                                        f"⚠️  Failed to download image (HTTP {img_resp.status_code}): {url[:80]}"
                                    )
                                    continue
                                mime_type = (img_resp.headers.get("content-type") or "").split(";")[
                                    0
                                ].strip() or "image/png"
                                if not mime_type.startswith("image/"):
                                    debug_print(
                                        f"⚠️  URL did not return an image ({mime_type}): {url[:80]}"
                                    )
                                    continue
                                buf = bytearray()
                                async for _chunk in img_resp.aiter_bytes(65536):
                                    buf += _chunk
                                    if len(buf) > 10 * 1024 * 1024:
                                        break
                                if len(buf) > 10 * 1024 * 1024:
                                    debug_print("❌ Image too large: >10MB, aborting download")
                                    continue
                                image_data = bytes(buf)
                            filename = f"upload-{uuid.uuid4()}{mimetypes.guess_extension(mime_type) or '.png'}"
                            upload_result = await upload_image_to_lmarena(
                                image_data, mime_type, filename
                            )
                            if upload_result:
                                key, download_url = upload_result
                                attachments.append(
                                    {"name": key, "contentType": mime_type, "url": download_url}
                                )
                                debug_print("✅ External image uploaded and added to attachments")
                            else:
                                debug_print("⚠️  Failed to upload external image, skipping")
                        except Exception as e:
                            debug_print(
                                f"⚠️  Failed to fetch external image URL: {type(e).__name__}: {e}"
                            )

                elif part.get("type") == "image_url" and not supports_images:
                    debug_print("⚠️  Image provided but model doesn't support images")
            elif isinstance(part, str):
                text_parts.append(part)

        # Combine text parts
        text_content = "\n".join(text_parts).strip()
        return text_content, attachments

    # Fallback
    return str(content), []


@asynccontextmanager
async def lifespan(app: FastAPI):
    try:
        await startup_event()
    except Exception as e:
        debug_print(f"❌ Error during startup: {e}")
    try:
        yield
    finally:
        with suppress(Exception):
            await chrome_pool.close()


app = FastAPI(lifespan=lifespan)


class _BodySizeLimitMiddleware:
    """Reject oversized chat requests by Content-Length BEFORE JSON parsing.

    FastAPI/Starlette has no default body cap: a multi-hundred-MB JSON body
    would be fully buffered and parsed before any per-file size checks run.
    Only the two chat endpoints are capped (64MB), returning 413.
    """

    def __init__(self, app, max_bytes: int = 64 * 1024 * 1024):
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope, receive, send):
        if scope.get("type") == "http" and scope.get("method") == "POST":
            path = scope.get("path", "")
            if path in ("/api/v1/chat/completions", "/api/v1/messages"):
                for k, v in scope.get("headers") or []:
                    if k.lower() == b"content-length":
                        try:
                            if int(v) > self.max_bytes:
                                body = b'{"error":{"message":"request body too large","type":"invalid_request_error","code":"body_too_large"}}'
                                await send(
                                    {
                                        "type": "http.response.start",
                                        "status": 413,
                                        "headers": [
                                            [b"content-type", b"application/json"],
                                            [b"content-length", str(len(body)).encode()],
                                        ],
                                    }
                                )
                                await send({"type": "http.response.body", "body": body})
                                return
                        except (ValueError, TypeError):
                            pass
                        break
        await self.app(scope, receive, send)


app.add_middleware(_BodySizeLimitMiddleware)

# Add CORS middleware to handle preflight requests and avoid 405 errors
app.add_middleware(
    CORSMiddleware,
    allow_origin_regex=r"https?://.*",  # WARNING: For development only. Restrict to specific origins in production.
    allow_credentials=True,
    allow_methods=["*"],  # This includes GET, POST, PUT, DELETE, OPTIONS, etc.
    allow_headers=["*"],
)

# --- Constants & Global State ---
CONFIG_FILE = constants.CONFIG_FILE
MODELS_FILE = constants.MODELS_FILE
API_KEY_HEADER = APIKeyHeader(name="Authorization", auto_error=False)

# In-memory stores
# { "api_key": { "conversation_id": session_data } }
chat_sessions: dict[str, dict[str, dict]] = defaultdict(dict)
# Bounds so a long-running server cannot accumulate chat history forever.
MAX_CHAT_SESSIONS_PER_KEY = constants.MAX_CHAT_SESSIONS_PER_KEY
MAX_MESSAGES_PER_SESSION = 400
# { "session_id": {"user", "csrf", "created"} }
dashboard_sessions = {}
DASHBOARD_SESSION_TTL_SECONDS = constants.DASHBOARD_SESSION_TTL_SECONDS
# { "api_key": [timestamp1, timestamp2, ...] }
api_key_usage = defaultdict(list)
# { "model_id": count }
model_usage_stats = defaultdict(int)
# Token cycling: current index for round-robin selection
current_token_index = 0
# Track config file path changes to reset per-config state in tests/dev.
_LAST_CONFIG_FILE: str | None = None
# Track which token is assigned to each conversation (conversation_id -> token)
conversation_tokens: dict[str, str] = {}
# Track failed tokens per request to avoid retrying with same token
request_failed_tokens: dict[str, set] = {}

# --- Auth-token 401 cooldown -------------------------------------------------
# A token that got a 401 is skipped (for all requests) for a cooldown window
# instead of being retried as round-robin attempt #1 on every new request.
# Keyed by sha256(token) so raw tokens are not kept in another structure.
# Single-loop asyncio: plain dict ops are atomic enough here.
_TOKEN_401_COOLDOWN_UNTIL: dict[str, float] = {}
_TOKEN_401_COOLDOWN_DEFAULT_SECONDS = 600.0


def _token_401_cooldown_seconds() -> float:
    try:
        v = float(os.environ.get("LM_TOKEN_401_COOLDOWN_SECONDS") or "")
    except Exception:
        return _TOKEN_401_COOLDOWN_DEFAULT_SECONDS
    # Finite only, clamped to [0, 86400]; 0 disables cooldown deliberately.
    if v != v or v in (float("inf"), float("-inf")):
        return _TOKEN_401_COOLDOWN_DEFAULT_SECONDS
    return min(max(v, 0.0), 86400.0)


def _token_cooldown_key(token: str) -> str:
    return hashlib.sha256(str(token or "").encode("utf-8", "ignore")).hexdigest()


def _prune_token_cooldowns(now: float) -> None:
    for k in [k for k, until in _TOKEN_401_COOLDOWN_UNTIL.items() if until <= now]:
        _TOKEN_401_COOLDOWN_UNTIL.pop(k, None)


def _is_token_in_cooldown(token: str) -> bool:
    if not token:
        return False
    until = _TOKEN_401_COOLDOWN_UNTIL.get(_token_cooldown_key(token))
    return bool(until and until > time.monotonic())


def _mark_token_auth_failed(token: str) -> None:
    """Record a 401/expiry failure: skip this token for the cooldown window."""
    if not token:
        return
    _TOKEN_401_COOLDOWN_UNTIL[_token_cooldown_key(token)] = (
        time.monotonic() + _token_401_cooldown_seconds()
    )


def _clear_token_auth_cooldown(token: str) -> None:
    """Successful use clears the cooldown for this token."""
    if token:
        _TOKEN_401_COOLDOWN_UNTIL.pop(_token_cooldown_key(token), None)


def _get_next_healthy_auth_token(
    exclude_tokens: set | None = None, *, allow_ephemeral_fallback: bool = True
) -> str:
    """get_next_auth_token() that also excludes tokens in 401-cooldown.

    Falls back to the plain exclude set when every remaining token is in
    cooldown (or excluded), so a cooldown can never lock out all tokens.
    """
    now = time.monotonic()
    _prune_token_cooldowns(now)
    base_exclude = set(exclude_tokens or set())
    cooldown_exclude = set(base_exclude)
    # Build exclusion over the FULL candidate pool get_next_auth_token can
    # serve: canonicalized (merged .0/.1 chunk) tokens, singular auth_token,
    # browser-cookies token, and the ephemeral refreshed token. Excluding only
    # raw config chunks never matches the combined token actually marked.
    pool: list[str] = []
    try:
        cfg = get_config()
    except Exception:
        cfg = {}
    try:
        pool.extend(str(t) for t in canonicalize_auth_tokens(cfg.get("auth_tokens")))
    except Exception:
        raw_list = cfg.get("auth_tokens") or []
        if isinstance(raw_list, list):
            pool.extend(str(t) for t in raw_list)
    for extra in (cfg.get("auth_token"), EPHEMERAL_ARENA_AUTH_TOKEN):
        if isinstance(extra, str) and extra.strip():
            pool.append(extra.strip())
    _bc = cfg.get("browser_cookies")
    if isinstance(_bc, dict):
        _chunks = [
            str(_bc.get("arena-auth-prod-v1") or ""),
            str(_bc.get("arena-auth-prod-v1.0") or "") + str(_bc.get("arena-auth-prod-v1.1") or ""),
        ]
        pool.extend(c for c in _chunks if c)
    for t in pool:
        t = t.strip()
        if t and _is_token_in_cooldown(t):
            cooldown_exclude.add(t)
    if not cooldown_exclude or cooldown_exclude == base_exclude:
        return get_next_auth_token(
            exclude_tokens=base_exclude or None,
            allow_ephemeral_fallback=allow_ephemeral_fallback,
        )
    try:
        return get_next_auth_token(
            exclude_tokens=cooldown_exclude,
            allow_ephemeral_fallback=allow_ephemeral_fallback,
        )
    except HTTPException:
        # All non-excluded tokens are in cooldown (or none healthy left):
        # use them anyway rather than failing the request outright.
        return get_next_auth_token(
            exclude_tokens=base_exclude or None,
            allow_ephemeral_fallback=allow_ephemeral_fallback,
        )


# --- Stream watchdog -----------------------------------------------------------

_DEFAULT_STREAM_FIRST_TOKEN_TIMEOUT_SECONDS = 120.0
_DEFAULT_STREAM_IDLE_TIMEOUT_SECONDS = 180.0

# Upstream lines that carry model output. Metadata-only trickle (``a1:``
# session info, ``: keep-alive`` SSE comments, blanks) must never look like
# progress, otherwise a stalled upstream can keep a request alive forever.
_STREAM_CONTENT_PREFIXES = ("a0:", "ag:", "a2:", "ak:", "ac:", "a3:", "ad:")


class _StreamWatchdogTimeoutError(TimeoutError):
    """Upstream opened the stream but produced no line within the budget."""


_StreamWatchdogTimeout = _StreamWatchdogTimeoutError


def _is_stream_content_line(value: object) -> bool:
    """True when an upstream line is real model output, not a keep-alive."""
    if not isinstance(value, str):
        return False
    line = value.strip()
    if not line or line.startswith(":"):
        return False
    if line.startswith("{"):
        # OpenAI-style JSON chunk.
        return True
    for prefix in _STREAM_CONTENT_PREFIXES:
        if not line.startswith(prefix):
            continue
        payload = line[len(prefix):].strip()
        if not payload:
            return False
        if prefix in ("a0:", "ag:"):
            try:
                return bool(json.loads(payload))
            except Exception:
                # Malformed but non-empty: still a sign of an upstream alive.
                return True
        return True
    return False


def _stream_watchdog_timeout(
    env_name: str, default: float, config_key: str = ""
) -> float:
    raw: object = os.environ.get(env_name)
    if (raw is None or str(raw).strip() == "") and config_key:
        try:
            raw = get_config().get(config_key)
        except Exception:
            raw = None
    try:
        v = float(raw or "")
    except Exception:
        return default
    # Non-positive / non-finite values fall back to the default; finite
    # values are clamped to [5, 600] so a typo can neither trip instantly
    # nor effectively disable the watchdog.
    if v != v or v in (float("inf"), float("-inf")) or v <= 0:
        return default
    return min(max(v, 5.0), 600.0)


async def _aiter_with_stream_watchdog(
    iterator,
    *,
    first_token_timeout: float,
    idle_timeout: float,
    tick: float = 1.0,
    overall_deadline: float | None = None,
):
    """Yield upstream lines, ``None`` keep-alive ticks, or time out.

    A producer task owns the upstream iterator and feeds a bounded queue;
    the consumer applies wait_for() to queue.get(), never to the iterator's
    __anext__ directly. On timeout the producer (and thus the iterator) is
    cancelled and abandoned -- safe because this attempt never reuses it
    (the surrounding ``async with stream_context`` closes the response).
    ``None`` ticks preserve the old aiter_with_keepalive semantics.

    ``overall_deadline`` (monotonic) is the request-wide deadline for the
    wait *before any content*: once real model output has arrived, only the
    idle timeout applies, so a legitimately long answer is never cut. It
    keeps a retry loop from overshooting its total budget by a whole
    attempt while the upstream trickles metadata.
    """
    queue: asyncio.Queue = asyncio.Queue(maxsize=32)

    async def _produce() -> None:
        try:
            async for item in iterator:
                await queue.put(("item", item))
            await queue.put(("done", None))
        except asyncio.CancelledError:
            raise
        except BaseException as exc:  # relayed to the consumer below
            await queue.put(("error", exc))

    producer = asyncio.create_task(_produce())
    saw_content = False
    last_activity = time.monotonic()
    last_keepalive = last_activity
    try:
        while True:
            limit = idle_timeout if saw_content else first_token_timeout
            # The deadline is anchored to the last *content-bearing* line, so
            # keep-alive/metadata trickle cannot mask a stalled upstream.
            deadline = last_activity + float(limit)
            reason = "idle timeout" if saw_content else "first-token timeout"
            if (
                overall_deadline is not None
                and not saw_content
                and float(overall_deadline) < deadline
            ):
                deadline = float(overall_deadline)
                reason = "stream deadline"
            item: tuple[str, Any]
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    producer.cancel()
                    with suppress(BaseException):
                        await asyncio.wait_for(
                            asyncio.gather(producer, return_exceptions=True), timeout=5
                        )
                    raise _StreamWatchdogTimeout(
                        "stream watchdog timeout: no upstream content for "
                        f"{float(limit):.0f}s "
                        f"({reason}, transport line pending)"
                    )
                try:
                    # Poll fast internally; emit client keep-alive only every ~15s
                    # so a stalled upstream does not look like a live stream.
                    item = await asyncio.wait_for(
                        queue.get(), timeout=min(0.25, remaining)
                    )
                    break
                except (asyncio.TimeoutError, TimeoutError):
                    now = time.monotonic()
                    if now - last_keepalive >= 15.0:
                        last_keepalive = now
                        yield None
                    continue
            kind, value = item
            if kind == "done":
                break
            if kind == "error":
                raise value
            if _is_stream_content_line(value):
                saw_content = True
                last_activity = time.monotonic()
            yield value
    finally:
        if not producer.done():
            producer.cancel()

            def _consume(t: asyncio.Task) -> None:
                with suppress(BaseException):
                    t.result()

            producer.add_done_callback(_consume)

# Ephemeral Arena auth cookie captured from browser sessions (not persisted unless enabled).
EPHEMERAL_ARENA_AUTH_TOKEN: str | None = None

# Supabase anon key (public client key) discovered from LMArena's JS bundles. Kept in-memory by default.
SUPABASE_ANON_KEY: str | None = None

# --- New Global State for reCAPTCHA ---
RECAPTCHA_TOKEN: str | None = None
# Initialize expiry far in the past to force a refresh on startup
RECAPTCHA_EXPIRY: datetime = datetime.now(timezone.utc) - timedelta(days=365)

# Serializes Arena session mutations with upstream sends. A reCAPTCHA token is
# bound to the Arena session it was minted in, so the session must not rotate
# between mint and send. Held by the send guard and by the background refresher.
ARENA_SESSION_LOCK: asyncio.Lock = asyncio.Lock()


class SessionSendGuard:
    """Keep the Arena session stable while an upstream request is dispatched.

    Holds ``ARENA_SESSION_LOCK`` across ``before_enter`` (fingerprint check and,
    when needed, re-minting) and the transport's ``__aenter__``, then releases
    as soon as the request is in flight. ``__aexit__`` only delegates, so the
    response body is consumed without holding the lock.
    """

    def __init__(self, cm, *, before_enter=None):
        self._cm = cm
        self._before_enter = before_enter

    async def __aenter__(self):
        await ARENA_SESSION_LOCK.acquire()
        try:
            if self._before_enter is not None:
                await self._before_enter()
            return await self._cm.__aenter__()
        finally:
            ARENA_SESSION_LOCK.release()

    async def __aexit__(self, exc_type, exc, tb):
        return await self._cm.__aexit__(exc_type, exc, tb)
# --------------------------------------

# --- Helper Functions ---


def get_config():
    global current_token_index, _LAST_CONFIG_FILE
    # If tests or callers swap CONFIG_FILE at runtime, reset the token round-robin index so token selection
    # is deterministic per config file.
    if _LAST_CONFIG_FILE != CONFIG_FILE:
        _LAST_CONFIG_FILE = CONFIG_FILE
        current_token_index = 0
    try:
        with open(CONFIG_FILE) as f:
            config = json.load(f)
    except (FileNotFoundError, json.JSONDecodeError) as e:
        debug_print(f"⚠️  Config file error: {e}, using defaults")
        config = {}
    except Exception as e:
        debug_print(f"⚠️  Unexpected error reading config: {e}, using defaults")
        config = {}

    # Ensure default keys exist
    try:
        _config_module._apply_config_defaults(config)
    except Exception as e:
        debug_print(f"⚠️  Error setting config defaults: {e}")

    # Present one canonical entry per session (e.g. `.0` + `.1` chunks stored separately) so every
    # consumer (refresh, uploads, dashboard indexes) sees the same token values.
    if isinstance(config.get("auth_tokens"), list):
        try:
            config["auth_tokens"] = canonicalize_auth_tokens(config["auth_tokens"])
        except Exception as e:
            debug_print(f"⚠️  Error normalizing auth tokens: {e}")

    return config


def load_usage_stats():
    """Load usage stats from config into memory"""
    global model_usage_stats
    try:
        config = get_config()
        model_usage_stats = defaultdict(int, config.get("usage_stats", {}))
    except Exception as e:
        debug_print(f"⚠️  Error loading usage stats: {e}, using empty stats")
        model_usage_stats = defaultdict(int)


def save_config(config, *, preserve_auth_tokens: bool = True):
    config["usage_stats"] = dict(model_usage_stats)
    return _config_module.save_config(
        config, preserve_auth_tokens=preserve_auth_tokens, path=CONFIG_FILE
    )


def _update_config(mutator, *, preserve_auth_tokens: bool = True) -> dict:
    """Read-modify-write config.json under the IO lock so concurrent writers
    (dashboard endpoints, background refreshes) can't drop each other's changes.

    `mutator` is synchronous and must not await anything. If it returns False,
    the write is skipped (the mutation was rejected)."""
    with _config_module.CONFIG_IO_LOCK:
        config = get_config()
        if mutator(config) is False:
            return config
        if not save_config(config, preserve_auth_tokens=preserve_auth_tokens):
            raise HTTPException(status_code=500, detail="Could not persist configuration")
        return config


def get_request_headers():
    """Get request headers with the first available auth token (for compatibility)"""
    config = get_config()

    # Try to get token from auth_tokens first, then fallback to single token
    auth_tokens = config.get("auth_tokens", [])
    if auth_tokens:
        # auth_tokens[0] can be an expired session kept around for refresh; a stale
        # cookie only produces 401s, so prefer a live one when the pool has any.
        token = str(auth_tokens[0])
        for candidate in auth_tokens:
            candidate = str(candidate or "").strip()
            if candidate and not is_arena_auth_token_expired(candidate):
                token = candidate
                break
    else:
        token = config.get("auth_token", "").strip()
        if not token:
            cookie_store = config.get("browser_cookies")
            if isinstance(cookie_store, dict) and bool(config.get("persist_arena_auth_cookie")):
                token = str(cookie_store.get("arena-auth-prod-v1") or "").strip()
                if token:
                    config["auth_tokens"] = [token]
                    save_config(config, preserve_auth_tokens=False)
        if not token:
            raise HTTPException(status_code=500, detail="Arena auth token not set in dashboard.")

    return get_request_headers_with_token(token)


# --- Dashboard Authentication ---


def _prune_chat_sessions(per_key_sessions: dict) -> None:
    """Evict the least recently used sessions and bound each remaining history."""
    max_sessions = max(0, min(MAX_CHAT_SESSIONS_PER_KEY, constants.MAX_CHAT_SESSIONS_PER_KEY))
    max_messages = max(1, int(MAX_MESSAGES_PER_SESSION))
    excess = len(per_key_sessions) - max_sessions
    if excess > 0:
        ordered = sorted(per_key_sessions.items(), key=lambda kv: float(kv[1].get("last_used") or 0))
        for conversation_id, _ in ordered[:excess]:
            per_key_sessions.pop(conversation_id, None)
    for session_data in per_key_sessions.values():
        stored_messages = session_data.get("messages") if isinstance(session_data, dict) else None
        if isinstance(stored_messages, list) and len(stored_messages) > max_messages:
            del stored_messages[:-max_messages]


def _prune_dashboard_sessions(now: float | None = None) -> None:
    """Drop dashboard logins older than the TTL so the session store cannot grow forever."""
    current = time.time() if now is None else float(now)
    ttl = max(1, int(DASHBOARD_SESSION_TTL_SECONDS))
    for session_id, session_data in list(dashboard_sessions.items()):
        if not isinstance(session_data, dict):
            # Legacy/test entries without a timestamp are left alone.
            continue
        try:
            created = float(session_data.get("created") or 0)
        except (TypeError, ValueError):
            created = 0.0
        if created and current - created > ttl:
            dashboard_sessions.pop(session_id, None)


async def get_current_session(request: Request):
    _prune_dashboard_sessions()
    session_id = request.cookies.get("session_id")
    if session_id and session_id in dashboard_sessions:
        return dashboard_sessions[session_id]
    return None


# --- API Key Authentication & Rate Limiting ---


def _find_api_key(api_keys: list, presented: str) -> dict | None:
    """Return the configured key matching `presented`, comparing in constant time."""
    presented_bytes = presented.encode("utf-8")
    match = None
    for candidate in api_keys:
        if not isinstance(candidate, dict):
            continue
        stored = str(candidate.get("key") or "")
        if not stored:
            continue
        if hmac.compare_digest(stored.encode("utf-8"), presented_bytes) and match is None:
            match = candidate
    return match


async def rate_limit_api_key(
    key: str | None = Depends(API_KEY_HEADER),
    anthropic_key: str | None = Header(default=None, alias="x-api-key"),
):
    config = get_config()
    api_keys = config.get("api_keys", [])

    # If no API keys configured, allow anonymous access (optional auth)
    if not api_keys:
        return {"key": "anonymous", "name": "Anonymous", "rpm": 9999}

    api_key_str = ""
    if key and key.startswith("Bearer "):
        api_key_str = key[7:].strip()
    # Anthropic's SDK sends `x-api-key` instead of `Authorization: Bearer`.
    if not api_key_str and anthropic_key:
        api_key_str = anthropic_key.strip()

    # Keys are configured, so a call without one is anonymous and unauthenticated.
    if not api_key_str:
        raise HTTPException(
            status_code=401,
            detail="Missing API Key.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    key_data = _find_api_key(api_keys, api_key_str)
    if not key_data:
        raise HTTPException(status_code=401, detail="Invalid API Key.")

    # Rate Limiting
    rate_limit = key_data.get("rpm", 60)
    current_time = time.time()

    # Clean up old timestamps (older than 60 seconds)
    api_key_usage[api_key_str] = [t for t in api_key_usage[api_key_str] if current_time - t < 60]

    if len(api_key_usage[api_key_str]) >= rate_limit:
        # Calculate seconds until oldest request expires (60 seconds window)
        oldest_timestamp = min(api_key_usage[api_key_str])
        retry_after = int(60 - (current_time - oldest_timestamp))
        retry_after = max(1, retry_after)  # At least 1 second

        raise HTTPException(
            status_code=429,
            detail="Rate limit exceeded. Please try again later.",
            headers={"Retry-After": str(retry_after)},
        )

    api_key_usage[api_key_str].append(current_time)

    return key_data


# --- Core Logic ---


async def _refresh_public_model_catalog():
    try:
        async with httpx.AsyncClient(
            timeout=10.0, **get_httpx_proxy_kwargs(get_config())
        ) as client:
            response = await client.get("https://arena.ai/nextjs-api/model-catalog")
            response.raise_for_status()
        catalog = response.json()

        arenas = {
            "chat": ("text", "vision", "document"),
            "webdev": ("code", "image-to-code"),
            "image": ("text-to-image", "image-edit", "multi-image-edit"),
            "search": ("search",),
            "video": ("text-to-video", "image-to-video", "video-to-video"),
        }
        arena_ranks = {
            arena: (modality, index == 0)
            for modality, names in arenas.items()
            for index, arena in enumerate(names)
        }
        unranked = 2**53 - 1
        models_by_id = {}
        for section in catalog:
            models = section["models"]
            complete = section.get("complete")
            if not isinstance(models, list) or not (bool(models) if complete is None else complete):
                return
            modality, primary = arena_ranks.get(section["arena"], (None, False))
            for model in models:
                if not model.get("id"):
                    continue
                cached = models_by_id.setdefault(model["id"], {**model, "rankByModality": {}})
                if modality:
                    ranks = cached["rankByModality"]
                    if primary:
                        rank = model.get("rank")
                        ranks[modality] = unranked if rank is None else rank
                    else:
                        ranks.setdefault(modality, unranked)
        if models_by_id:
            save_models(list(models_by_id.values()))
    except (httpx.HTTPError, ValueError, TypeError, KeyError, AttributeError) as exc:
        debug_print(f"⚠️ Could not refresh the public model catalog: {exc}")


async def get_initial_data():
    debug_print("Starting initial data retrieval...")
    await _refresh_public_model_catalog()
    try:
        async with AsyncCamoufox(
            headless=True, main_world_eval=True, **(await browser_proxy_kwargs(get_config()))
        ) as browser:
            page = await browser.new_page()

            # Set up route interceptor BEFORE navigating
            debug_print("  🎯 Setting up route interceptor for JS chunks...")
            captured_responses = []
            captured_doc_bodies: list[str] = []

            async def capture_document_response(response):
                """Capture raw document HTML (contains data-dpl-id, removed by JS after boot)."""
                try:
                    if getattr(response.request, "resource_type", "") != "document":
                        return
                    if "arena.ai" not in response.url and "lmarena.ai" not in response.url:
                        return
                    text = await response.text()
                    if text:
                        captured_doc_bodies.append(text)
                except Exception:
                    pass

            page.on("response", lambda r: asyncio.ensure_future(capture_document_response(r)))

            async def capture_js_route(route):
                """Intercept and capture JS chunk responses"""
                url = route.request.url
                if "/_next/static/chunks/" in url and ".js" in url:
                    try:
                        # Fetch the original response
                        response = await route.fetch()
                        # Get the response body
                        body = await response.body()
                        text = body.decode("utf-8")

                        # debug_print(f"    📥 Captured JS chunk: {url.split('/')[-1][:50]}...")
                        captured_responses.append({"url": url, "text": text})

                        # Continue with the original response (don't modify)
                        await route.fulfill(response=response, body=body)
                    except Exception as e:
                        debug_print(f"    ⚠️  Error capturing response: {e}")
                        # If something fails, just continue normally
                        await route.continue_()
                else:
                    # Not a JS chunk, just continue normally
                    await route.continue_()

            # Register the route interceptor
            await page.route("**/*", capture_js_route)

            debug_print("Navigating to arena.ai...")
            await page.goto("https://arena.ai/", wait_until="domcontentloaded")

            debug_print("Waiting for Cloudflare challenge to complete...")
            challenge_passed = False
            for i in range(12):  # Up to 120 seconds
                try:
                    title = await page.title()
                except Exception:
                    title = ""

                if "Just a moment" not in title:
                    challenge_passed = True
                    break

                debug_print(f"  ⏳ Waiting for Cloudflare challenge... (attempt {i + 1}/12)")
                await click_turnstile(page)

                try:
                    await page.wait_for_function(
                        "() => document.title.indexOf('Just a moment...') === -1", timeout=10000
                    )
                    challenge_passed = True
                    break
                except Exception:
                    pass

            if challenge_passed:
                debug_print("✅ Cloudflare challenge passed.")
            else:
                debug_print("❌ Cloudflare challenge took too long or failed.")
                # Even if the challenge didn't clear, persist any cookies we did get.
                # Sometimes Cloudflare/BM cookies are still set and can help subsequent attempts.
                try:
                    cookies = await page.context.cookies()
                    _capture_ephemeral_arena_auth_token_from_cookies(cookies)
                    try:
                        user_agent = await page.evaluate("() => navigator.userAgent")
                    except Exception:
                        user_agent = None

                    config = get_config()
                    ua_for_config = None
                    if not normalize_user_agent_value(config.get("user_agent")):
                        ua_for_config = user_agent
                    if _upsert_browser_session_into_config(
                        config, cookies, user_agent=ua_for_config
                    ):
                        save_config(config)
                except Exception:
                    pass
                return

            # Give it time to capture all JS responses
            await asyncio.sleep(5)

            # Persist cookies + UA for downstream httpx/chrome-fetch alignment.
            cookies = await page.context.cookies()
            _capture_ephemeral_arena_auth_token_from_cookies(cookies)
            try:
                user_agent = await page.evaluate("() => navigator.userAgent")
            except Exception:
                user_agent = None

            config = get_config()
            # Prefer keeping an existing UA (often set by Chrome contexts) instead of overwriting with Camoufox UA.
            ua_for_config = None
            if not normalize_user_agent_value(config.get("user_agent")):
                ua_for_config = user_agent
            if _upsert_browser_session_into_config(config, cookies, user_agent=ua_for_config):
                save_config(config)

            if str(config.get("cf_clearance") or "").strip():
                debug_print(
                    f"✅ Saved cf_clearance token: {str(config.get('cf_clearance'))[:20]}..."
                )
            else:
                debug_print("⚠️ Could not find cf_clearance cookie.")

            # Extract the arena web deployment id (data-dpl-id on <html>, removed by JS after boot)
            try:
                for doc in captured_doc_bodies:
                    dpl_match = re.search(r'data-dpl-id="([^"]+)"', doc)
                    if dpl_match:
                        if config.get("arena_web_deployment") != dpl_match.group(1):
                            config["arena_web_deployment"] = dpl_match.group(1)
                            save_config(config)
                        debug_print(f"✅ Saved arena web deployment id: {dpl_match.group(1)}")
                        break
            except Exception as e:
                debug_print(f"⚠️  Error extracting deployment id: {e}")

            page_body = ""
            try:
                page_body = await page.content()
            except Exception as e:
                debug_print(f"❌ Error reading page content: {e}")

            # Reload after browser I/O so discovery writes below don't restore settings that were
            # changed (e.g. cleared credentials or proxy) while we awaited the page.
            config = get_config()

            # Extract Next-Action IDs from captured JavaScript responses (Aggressive Discovery)
            debug_print(
                f"\nExtracting Next-Action IDs from {len(captured_responses)} captured JS responses..."
            )
            try:
                if not captured_responses:
                    debug_print("  ⚠️  No JavaScript responses were captured")
                else:
                    debug_print(
                        f"  📦 Scanning {len(captured_responses)} JavaScript chunks for Server Actions..."
                    )
                    # Regex pattern based on Next.js server-reference generation:
                    # (0,a.createServerReference)("HASH",a.callServer,void 0,a.findSourceMapURL,"ACTION_NAME")
                    action_pattern = r'\(0,[a-zA-Z_$][\w$]*\.createServerReference\)\(["\']([\w\d]*?)["\'],[a-zA-Z_$][\w$]*\.callServer,void 0,[a-zA-Z_$][\w$]*\.findSourceMapURL,["\'](\w+)["\']\)'

                    found_count = 0
                    for item in captured_responses:
                        text = str(item.get("text", ""))
                        matches = re.findall(action_pattern, text)
                        for action_id, action_name in matches:
                            if _state_module.DISCOVERED_ACTIONS.get(action_name) != action_id:
                                _state_module.DISCOVERED_ACTIONS[action_name] = action_id
                                found_count += 1

                    if found_count > 0:
                        debug_print(f"  ✅ Updated {found_count} Next-Action IDs in memory")
                        if "generateUploadUrl" in _state_module.DISCOVERED_ACTIONS:
                            config["next_action_upload"] = _state_module.DISCOVERED_ACTIONS[
                                "generateUploadUrl"
                            ]
                        if "getSignedUrl" in _state_module.DISCOVERED_ACTIONS:
                            config["next_action_signed_url"] = _state_module.DISCOVERED_ACTIONS[
                                "getSignedUrl"
                            ]
                        save_config(config)

                    if _state_module.DISCOVERED_ACTIONS:
                        debug_print(
                            f"✅ Discovered {len(_state_module.DISCOVERED_ACTIONS)} Server Actions (New/Updated: {found_count})"
                        )

            except Exception as e:
                debug_print(f"❌ Error during Server Action discovery: {e}")
                debug_print("   This is optional - continuing without them")

            # Extract reCAPTCHA params and Supabase anon key from captured JS/HTML responses.
            captured_texts = [
                item["text"]
                for item in (captured_responses or [])
                if isinstance(item, dict) and isinstance(item.get("text"), str) and item["text"]
            ]
            if page_body:
                captured_texts.append(page_body)

            debug_print(
                f"\nExtracting reCAPTCHA params from {len(captured_responses)} captured JS responses..."
            )
            try:
                discovered_sitekey: str | None = None
                discovered_action: str | None = None
                for text in captured_texts:
                    sitekey, action = extract_recaptcha_params_from_text(text)
                    discovered_sitekey = discovered_sitekey or sitekey
                    discovered_action = discovered_action or action
                    if discovered_sitekey and discovered_action:
                        break
                if discovered_sitekey:
                    config["recaptcha_sitekey"] = discovered_sitekey
                if discovered_action:
                    config["recaptcha_action"] = discovered_action
                if discovered_sitekey or discovered_action:
                    save_config(config)
                    debug_print("✅ Saved reCAPTCHA params to config")
                else:
                    debug_print("⚠️ Could not extract reCAPTCHA params; using defaults")
            except Exception as e:
                debug_print(f"❌ Error extracting reCAPTCHA params: {e}")

            try:
                global SUPABASE_ANON_KEY
                if not str(SUPABASE_ANON_KEY or "").strip():
                    discovered_key = next(
                        (
                            k
                            for t in captured_texts
                            if (k := extract_supabase_anon_key_from_text(t))
                        ),
                        None,
                    )
                    if discovered_key:
                        SUPABASE_ANON_KEY = discovered_key
                        debug_print(f"✅ Discovered Supabase anon key: {discovered_key[:16]}...")
            except Exception:
                pass

            debug_print("✅ Initial data retrieval complete")
    except Exception as e:
        debug_print(f"❌ An error occurred during initial data retrieval: {e}")


async def periodic_refresh_task():
    """Background task to refresh cf_clearance and models every 30 minutes"""
    while True:
        try:
            # Wait 30 minutes (1800 seconds)
            await asyncio.sleep(1800)
            debug_print("\n" + "=" * 60)
            debug_print("🔄 Starting scheduled 30-minute refresh...")
            debug_print("=" * 60)
            await get_initial_data()
            debug_print("✅ Scheduled refresh completed")
            debug_print("=" * 60 + "\n")
        except Exception as e:
            debug_print(f"❌ Error in periodic refresh task: {e}")
            # Continue the loop even if there's an error
            continue


AUTH_TOKEN_REFRESH_INTERVAL_SECONDS = 600.0
AUTH_TOKEN_REFRESH_MIN_VALIDITY_SECONDS = 900
AUTH_TOKEN_STARTUP_REFRESH_TIMEOUT_SECONDS = 90.0


async def auth_token_refresh_task():
    """Refresh Arena sessions before they expire, every ~10 minutes.

    periodic_refresh_task only renews cf_clearance/models; without this the token pool
    silently drains to expired sessions and requests start returning 401.
    """
    while True:
        try:
            await asyncio.sleep(AUTH_TOKEN_REFRESH_INTERVAL_SECONDS)
            # Never rotate a session while a request is being minted/sent: the
            # reCAPTCHA token is bound to the session.
            async with ARENA_SESSION_LOCK:
                refreshed = await refresh_expiring_auth_tokens(
                    min_validity_seconds=AUTH_TOKEN_REFRESH_MIN_VALIDITY_SECONDS,
                )
            if refreshed:
                debug_print(f"🔄 Proactively refreshed {len(refreshed)} Arena session(s).")
        except asyncio.CancelledError:
            raise
        except Exception as e:
            debug_print(f"❌ Error in auth token refresh task: {e}")


def _warn_on_default_dashboard_password(config: dict) -> None:
    """Warn when the dashboard is reachable off-host with the shipped default password."""
    password = str(config.get("password") or "")
    if password != "admin":
        return
    bind_host = os.environ.get("HOST", "localhost").strip().lower()
    if bind_host in ("localhost", "127.0.0.1", "::1"):
        return
    safe_print(
        f"⚠️  Dashboard password is still the default 'admin' while bound to {bind_host}. "
        "Set a real password in config.json or via the /dashboard before exposing this host."
    )


def _ensure_default_api_key(config: dict) -> bool:
    """Provision a key on a fresh install so clients have something to authenticate with.

    Without this, a first run would start with no keys and serve anonymous traffic to
    anything that can reach the port. Returns True when a key was generated.
    """
    if config.get("api_keys"):
        return False
    config["api_keys"] = [
        {
            "name": "Default Key",
            "key": f"sk-lmab-{uuid.uuid4()}",
            "rpm": 60,
            "created": int(time.time()),
        }
    ]
    return True


def _ensure_userscript_proxy_secret(config: dict) -> bool:
    """Provision a userscript-proxy secret on a fresh install so the poll/push
    endpoints are never left open. Returns True when a secret was generated."""
    if str(config.get("userscript_proxy_secret") or "").strip():
        return False
    config["userscript_proxy_secret"] = secrets.token_urlsafe(32)
    return True


async def startup_event():
    # Prevent unit tests (TestClient/ASGITransport) from clobbering the user's real config.json
    # and running slow browser/network startup routines.
    if os.environ.get("PYTEST_CURRENT_TEST"):
        return

    try:
        # Ensure config and models files exist
        config = get_config()
        if _ensure_default_api_key(config):
            safe_print(
                f"🔑 Generated an initial API key for this install: {config['api_keys'][0]['key']}"
            )
        if _ensure_userscript_proxy_secret(config):
            safe_print(
                "🔒 Generated a userscript proxy secret for this install: it is stored as "
                "'userscript_proxy_secret' in config.json — paste it into your userscript's "
                "X-LMBridge-Secret header."
            )
        if not save_config(config):
            raise RuntimeError("Could not persist startup configuration")
        save_models(get_models())
        # Load usage stats from config
        load_usage_stats()
        _warn_on_default_dashboard_password(config)

        # 1. Get initial data (cookies, models, etc.) in background so the server starts immediately.
        # This may download camoufox browser on first run; do not block dashboard/API startup.
        asyncio.create_task(get_initial_data())

        # Best-effort: refresh every configured Arena session that is expired or about to expire, so
        # the token pool (and the Camoufox proxy worker) starts healthy. Runs in the BACKGROUND:
        # uvicorn only binds the port after this lifespan startup returns, so awaiting Arena
        # round-trips here turns every restart into a multi-second connection-refused window.
        # get_initial_data() (above) also refreshes tokens, and per-request 401 handling covers
        # anything still stale in the meantime.
        async def _startup_token_refresh():
            try:
                refreshed_tokens = await refresh_expiring_auth_tokens(
                    timeout_seconds=AUTH_TOKEN_STARTUP_REFRESH_TIMEOUT_SECONDS,
                )
            except Exception:
                refreshed_tokens = []
            if refreshed_tokens:
                debug_print(f"🔄 Refreshed {len(refreshed_tokens)} Arena session(s) (startup).")

        asyncio.create_task(_startup_token_refresh())

        # 2. Do not prefetch reCAPTCHA at startup.
        # The internal Camoufox userscript-proxy mints tokens in-page for strict models, and non-strict
        # requests can refresh on-demand. Avoid launching extra browser instances at startup.

        # 3. Start background tasks
        asyncio.create_task(periodic_refresh_task())
        asyncio.create_task(auth_token_refresh_task())

        # Mark userscript proxy as active at startup to allow immediate delegation
        # to the internal Camoufox proxy worker.
        global last_userscript_poll, USERSCRIPT_PROXY_LAST_POLL_AT
        now = time.time()
        last_userscript_poll = now
        USERSCRIPT_PROXY_LAST_POLL_AT = now

        asyncio.create_task(camoufox_proxy_worker())

    except Exception as e:
        debug_print(f"❌ Error during startup: {e}")
        # Continue anyway - server should still start


# --- Diagnostics & UI Endpoints (Debug/Login/Dashboard) ---


@app.get("/debug", response_class=PlainTextResponse)
async def debug_diagnostics(session=Depends(get_current_session)):
    """Return a raw, copy-pasteable plain-text diagnostics report with no sensitive values."""
    if not session:
        return PlainTextResponse(
            content="Log in at /dashboard to view the /debug report.\n",
            status_code=status.HTTP_401_UNAUTHORIZED,
            headers=_dashboard_module.security_headers(),
        )
    report = _dashboard_module.build_debug_report(sys.modules[__name__])
    return PlainTextResponse(content=report, headers=_dashboard_module.security_headers())


@app.get("/", response_class=HTMLResponse)
async def root_redirect():
    return RedirectResponse(url="/dashboard")


@app.get("/login", response_class=HTMLResponse)
async def login_page(request: Request, error: str | None = None):
    if await get_current_session(request):
        return RedirectResponse(url="/dashboard")
    config = get_config()
    body = _dashboard_module.render_login_html(
        error=bool(error),
        default_password_hint=(str(config.get("password") or "") == "admin"),
    )
    return HTMLResponse(content=body, headers=_dashboard_module.security_headers())


_LOGIN_FAILURES: dict[str, list[float]] = defaultdict(list)


def _client_host(request: Request) -> str:
    return str(getattr(request.client, "host", "") or "unknown")


def _login_is_throttled(request: Request) -> bool:
    """Reject password attempts after LOGIN_MAX_FAILURES failures within the window."""
    failures = _LOGIN_FAILURES.get(_client_host(request))
    if not failures:
        return False
    now = time.time()
    recent = [t for t in failures if now - t < constants.LOGIN_FAILURE_WINDOW_SECONDS]
    if recent:
        _LOGIN_FAILURES[_client_host(request)] = recent
    else:
        _LOGIN_FAILURES.pop(_client_host(request), None)
    return len(recent) >= constants.LOGIN_MAX_FAILURES


def _note_login_failure(request: Request) -> None:
    now = time.time()
    host = _client_host(request)
    if host not in _LOGIN_FAILURES and len(_LOGIN_FAILURES) >= 4096:
        for key, timestamps in list(_LOGIN_FAILURES.items()):
            if now - timestamps[-1] >= constants.LOGIN_FAILURE_WINDOW_SECONDS:
                del _LOGIN_FAILURES[key]
        if len(_LOGIN_FAILURES) >= 4096:
            _LOGIN_FAILURES.pop(next(iter(_LOGIN_FAILURES)))
    _LOGIN_FAILURES[host].append(now)


def _clear_login_failures(request: Request) -> None:
    _LOGIN_FAILURES.pop(_client_host(request), None)


@app.post("/login")
async def login_submit(request: Request, password: str = Form(...)):
    if _login_is_throttled(request):
        # Same redirect as a wrong password: don't reveal that throttling tripped.
        return RedirectResponse(url="/login?error=1", status_code=status.HTTP_303_SEE_OTHER)
    config = get_config()
    expected = str(config.get("password") or "")
    if _dashboard_module.verify_dashboard_password(password, expected):
        _clear_login_failures(request)
        session_id = secrets.token_urlsafe(32)
        dashboard_sessions[session_id] = {
            "user": "admin",
            "csrf": secrets.token_urlsafe(32),
            "created": time.time(),
        }
        response = RedirectResponse(url="/dashboard", status_code=status.HTTP_303_SEE_OTHER)
        response.set_cookie(
            key="session_id",
            value=session_id,
            httponly=True,
            samesite="lax",
            secure=(request.url.scheme == "https"),
            path="/",
        )
        return response
    _note_login_failure(request)
    return RedirectResponse(url="/login?error=1", status_code=status.HTTP_303_SEE_OTHER)


@app.get("/logout")
async def logout(request: Request):
    session_id = request.cookies.get("session_id")
    if session_id in dashboard_sessions:
        del dashboard_sessions[session_id]
    response = RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)
    response.delete_cookie("session_id", path="/")
    return response


def _is_secure_or_loopback_request(request: Request) -> bool:
    """True when the request arrived over HTTPS (directly or via a proxy) or from this machine."""
    if request.url.scheme == "https":
        return True
    if str(request.headers.get("x-forwarded-proto") or "").split(",")[0].strip().lower() == "https":
        return True
    host = str(getattr(request.client, "host", "") or "")
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return host in ("localhost", "testclient")


def _require_csrf(request: Request, csrf_token: str) -> None:
    session_id = request.cookies.get("session_id")
    if not _dashboard_module.verify_csrf_token(dashboard_sessions, session_id, csrf_token):
        raise HTTPException(status_code=403, detail="Invalid or missing CSRF token")


_DASHBOARD_NOTICES = {
    "token_added": ("Auth token added.", "ok"),
    "token_truncated": (
        "Token was saved, but it looks like a truncated arena-auth-prod-v1.0 chunk missing arena-auth-prod-v1.1. "
        "Concatenate both chunks or paste the full Cookie header / JSON export.",
        "warn",
    ),
    "token_deleted": ("Auth token removed.", "ok"),
    "account_saved": ("Arena account credentials saved.", "ok"),
    "account_signed_in": ("Signed in to arena.ai and saved fresh session cookies.", "ok"),
    "account_signin_failed": (
        "Credentials saved, but arena.ai sign-in failed. Check your email/password or Cloudflare status in /debug.",
        "err",
    ),
    "account_cleared": ("Saved Arena account credentials removed.", "ok"),
    "account_incomplete": ("Enter both an Arena email and password; nothing was saved.", "err"),
    "account_insecure": (
        "Refusing to accept an Arena password over plain HTTP. Open the dashboard via HTTPS or localhost; "
        "nothing was saved.",
        "err",
    ),
    "key_created": ("API key created.", "ok"),
    "key_deleted": ("API key deleted.", "ok"),
    "key_last_protected": (
        "Refusing to delete the last API key — without it the API would accept anonymous "
        "traffic. Create a new key first, then delete this one.",
        "warn",
    ),
    "proxy_saved": ("Proxy settings saved.", "ok"),
    "proxy_cleared": ("Proxy settings cleared (using direct connection).", "ok"),
    "proxy_invalid": (
        "Invalid proxy URL; nothing was saved. Use scheme://[user:pass@]host:port with http, https, socks5, or socks5h.",
        "err",
    ),
    "bid_dodge_saved": ("Battle-free session target saved.", "ok"),
    "bid_dodge_invalid": (
        "Battle-free turns must be a whole number from 0 to 150; nothing was saved.",
        "err",
    ),
    "refreshed": ("Session and model list refreshed.", "ok"),
}


@app.get("/dashboard", response_class=HTMLResponse)
async def dashboard(
    request: Request,
    session=Depends(get_current_session),
    notice: str | None = None,
):
    if not session:
        return RedirectResponse(url="/login")
    session_id = request.cookies.get("session_id")
    csrf_token = _dashboard_module.get_session_csrf_token(dashboard_sessions, session_id)
    notice_text, notice_level = _DASHBOARD_NOTICES.get(str(notice or ""), (None, "ok"))
    try:
        body = _dashboard_module.render_dashboard_html(
            sys.modules[__name__],
            csrf_token=csrf_token,
            notice=notice_text,
            notice_level=notice_level,
        )
        return HTMLResponse(content=body, headers=_dashboard_module.security_headers())
    except Exception as e:
        debug_print(f"❌ Error loading dashboard data: {e}")
        return HTMLResponse(
            '<html><body style="font-family:sans-serif;padding:40px"><h1>Dashboard Error</h1>'
            "<p>Failed to load configuration. Check server logs.</p>"
            '<p><a href="/dashboard">Retry</a> | <a href="/logout">Logout</a></p></body></html>',
            status_code=500,
            headers=_dashboard_module.security_headers(),
        )


@app.post("/update-auth-token")
async def update_auth_token(
    request: Request,
    session=Depends(get_current_session),
    auth_token: str = Form(...),
    csrf_token: str = Form(""),
):
    if not session:
        return RedirectResponse(url="/login")
    _require_csrf(request, csrf_token)

    def _set_token(cfg):
        cfg["auth_token"] = normalize_arena_auth_token_input(auth_token)

    _update_config(_set_token, preserve_auth_tokens=False)
    return RedirectResponse(
        url="/dashboard?notice=token_added", status_code=status.HTTP_303_SEE_OTHER
    )


@app.post("/create-key")
async def create_key(
    request: Request,
    session=Depends(get_current_session),
    name: str = Form(...),
    rpm: int = Form(...),
    csrf_token: str = Form(""),
):
    if not session:
        return RedirectResponse(url="/login")
    _require_csrf(request, csrf_token)
    try:

        def _add_key(cfg):
            cfg["api_keys"].append(
                {
                    "name": name.strip()[:80] or "Unnamed Key",
                    "key": f"sk-lmab-{uuid.uuid4()}",
                    "rpm": max(1, min(rpm, 1000)),
                    "created": int(time.time()),
                }
            )

        _update_config(_add_key)
    except HTTPException:
        raise
    except Exception as e:
        debug_print(f"❌ Error creating key: {e}")
    return RedirectResponse(
        url="/dashboard?notice=key_created", status_code=status.HTTP_303_SEE_OTHER
    )


@app.post("/delete-key")
async def delete_key(
    request: Request,
    session=Depends(get_current_session),
    key_id: str = Form(...),
    csrf_token: str = Form(""),
):
    if not session:
        return RedirectResponse(url="/login")
    _require_csrf(request, csrf_token)
    notice = "key_deleted"

    def _delete_key(cfg):
        nonlocal notice
        remaining = [k for k in cfg["api_keys"] if k.get("key") != key_id]
        if cfg["api_keys"] and not remaining:
            # Removing the last configured key would reopen the API to anonymous
            # traffic; create a replacement key first.
            notice = "key_last_protected"
            return False
        cfg["api_keys"] = remaining

    try:
        _update_config(_delete_key)
    except HTTPException:
        raise
    except Exception as e:
        debug_print(f"❌ Error deleting key: {e}")
    return RedirectResponse(
        url=f"/dashboard?notice={notice}", status_code=status.HTTP_303_SEE_OTHER
    )


@app.post("/add-auth-token")
async def add_auth_token(
    request: Request,
    session=Depends(get_current_session),
    new_auth_token: str = Form(...),
    csrf_token: str = Form(""),
):
    if not session:
        return RedirectResponse(url="/login")
    _require_csrf(request, csrf_token)
    notice = "token_added"

    def _add_token(cfg):
        nonlocal notice
        token = normalize_arena_auth_token_input(new_auth_token)
        if not token:
            return
        if is_truncated_arena_auth_token(token):
            notice = "token_truncated"
        if not isinstance(cfg.get("auth_tokens"), list):
            cfg["auth_tokens"] = []
        if token not in cfg["auth_tokens"]:
            cfg["auth_tokens"].append(token)

    try:
        _update_config(_add_token, preserve_auth_tokens=False)
    except HTTPException:
        raise
    except Exception as e:
        debug_print(f"❌ Error adding auth token: {e}")
    return RedirectResponse(
        url=f"/dashboard?notice={notice}", status_code=status.HTTP_303_SEE_OTHER
    )


@app.post("/delete-auth-token")
async def delete_auth_token(
    request: Request,
    session=Depends(get_current_session),
    token_index: int = Form(...),
    csrf_token: str = Form(""),
):
    if not session:
        return RedirectResponse(url="/login")
    _require_csrf(request, csrf_token)

    def _delete_token(cfg):
        auth_tokens = cfg.get("auth_tokens", [])
        if 0 <= token_index < len(auth_tokens):
            removed = str(auth_tokens.pop(token_index) or "").strip()
            cfg["auth_tokens"] = auth_tokens
            if removed and removed not in auth_tokens:
                if str(cfg.get("auth_token") or "").strip() == removed:
                    cfg["auth_token"] = ""
                cookie_store = cfg.get("browser_cookies")
                if (
                    isinstance(cookie_store, dict)
                    and str(cookie_store.get("arena-auth-prod-v1") or "").strip() == removed
                ):
                    cookie_store.pop("arena-auth-prod-v1", None)
                global EPHEMERAL_ARENA_AUTH_TOKEN
                if str(EPHEMERAL_ARENA_AUTH_TOKEN or "").strip() == removed:
                    EPHEMERAL_ARENA_AUTH_TOKEN = None

    try:
        _update_config(_delete_token, preserve_auth_tokens=False)
    except HTTPException:
        raise
    except Exception as e:
        debug_print(f"❌ Error deleting auth token: {e}")
    return RedirectResponse(
        url="/dashboard?notice=token_deleted", status_code=status.HTTP_303_SEE_OTHER
    )


@app.post("/save-arena-account")
async def save_arena_account(
    request: Request,
    session=Depends(get_current_session),
    arena_email: str = Form(""),
    arena_password: str = Form(""),
    auto_relogin: list[str] = Form([]),
    action: str = Form("save_and_login"),
    csrf_token: str = Form(""),
):
    if not session:
        return RedirectResponse(url="/login")
    _require_csrf(request, csrf_token)
    def _clear_account(cfg):
        cfg["arena_email"] = ""
        cfg["arena_password"] = ""
        if auto_relogin:
            cfg["auto_relogin"] = "1" in auto_relogin

    if action == "clear":
        _update_config(_clear_account, preserve_auth_tokens=False)
        return RedirectResponse(
            url="/dashboard?notice=account_cleared", status_code=status.HTTP_303_SEE_OTHER
        )

    email = arena_email.strip()
    new_pw = arena_password.strip()
    pw = ""
    if new_pw and not _is_secure_or_loopback_request(request):
        return RedirectResponse(
            url="/dashboard?notice=account_insecure", status_code=status.HTTP_303_SEE_OTHER
        )

    def _save_account(cfg):
        nonlocal pw
        # Only reuse the stored password for the same account; never pair it with a different email.
        stored_email = str(cfg.get("arena_email") or "").strip()
        pw = new_pw or (
            str(cfg.get("arena_password") or "").strip()
            if email.lower() == stored_email.lower()
            else ""
        )
        if not pw:
            pw = ""
            return False
        cfg["arena_email"] = email
        cfg["arena_password"] = pw
        if auto_relogin:
            cfg["auto_relogin"] = "1" in auto_relogin

    if not email:
        return RedirectResponse(
            url="/dashboard?notice=account_incomplete", status_code=status.HTTP_303_SEE_OTHER
        )
    config = _update_config(_save_account, preserve_auth_tokens=False)
    if not pw:
        return RedirectResponse(
            url="/dashboard?notice=account_incomplete", status_code=status.HTTP_303_SEE_OTHER
        )

    if action == "save_and_login":
        new_token = await sign_in_arena_email_via_http(email, pw, config)
        if new_token:
            global EPHEMERAL_ARENA_AUTH_TOKEN
            EPHEMERAL_ARENA_AUTH_TOKEN = new_token
            from .auth import _persist_refreshed_auth_token

            _persist_refreshed_auth_token(config, "", new_token)
            return RedirectResponse(
                url="/dashboard?notice=account_signed_in", status_code=status.HTTP_303_SEE_OTHER
            )
        return RedirectResponse(
            url="/dashboard?notice=account_signin_failed", status_code=status.HTTP_303_SEE_OTHER
        )

    return RedirectResponse(
        url="/dashboard?notice=account_saved", status_code=status.HTTP_303_SEE_OTHER
    )


@app.post("/save-proxy")
async def save_proxy(
    request: Request,
    session=Depends(get_current_session),
    proxy_url: str = Form(""),
    action: str = Form("save"),
    csrf_token: str = Form(""),
):
    if not session:
        return RedirectResponse(url="/login")
    _require_csrf(request, csrf_token)

    def _clear_proxy(cfg):
        cfg["proxy_url"] = ""

    if action == "clear" or not proxy_url.strip():
        _update_config(_clear_proxy)
        return RedirectResponse(
            url="/dashboard?notice=proxy_cleared", status_code=status.HTTP_303_SEE_OTHER
        )
    normalized = normalize_proxy_url(proxy_url)
    if validate_proxy_url(normalized):
        return RedirectResponse(
            url="/dashboard?notice=proxy_invalid", status_code=status.HTTP_303_SEE_OTHER
        )

    def _save_proxy(cfg):
        cfg["proxy_url"] = normalized

    _update_config(_save_proxy)
    return RedirectResponse(
        url="/dashboard?notice=proxy_saved", status_code=status.HTTP_303_SEE_OTHER
    )


@app.post("/save-bid-dodge")
async def save_bid_dodge(
    request: Request,
    session=Depends(get_current_session),
    bid_dodge_turns: str = Form(""),
    csrf_token: str = Form(""),
):
    if not session:
        return RedirectResponse(url="/login")
    _require_csrf(request, csrf_token)
    try:
        target_turns = int(bid_dodge_turns.strip())
    except (AttributeError, ValueError):
        return RedirectResponse(
            url="/dashboard?notice=bid_dodge_invalid", status_code=status.HTTP_303_SEE_OTHER
        )
    if target_turns < 0 or target_turns > MAX_BID_DODGE_TURNS:
        return RedirectResponse(
            url="/dashboard?notice=bid_dodge_invalid", status_code=status.HTTP_303_SEE_OTHER
        )

    def _save_bid_dodge(cfg):
        cfg["bid_dodge_turns"] = target_turns

    _update_config(_save_bid_dodge)
    return RedirectResponse(
        url="/dashboard?notice=bid_dodge_saved", status_code=status.HTTP_303_SEE_OTHER
    )


@app.post("/refresh-tokens")
async def refresh_tokens(
    request: Request,
    session=Depends(get_current_session),
    csrf_token: str = Form(""),
):
    if not session:
        return RedirectResponse(url="/login")
    _require_csrf(request, csrf_token)
    try:
        await get_initial_data()
    except Exception as e:
        debug_print(f"❌ Error refreshing tokens: {e}")
    return RedirectResponse(
        url="/dashboard?notice=refreshed", status_code=status.HTTP_303_SEE_OTHER
    )


# --- Userscript Proxy Support ---

# In-memory queue for Userscript Proxy
# { task_id: asyncio.Future }
proxy_pending_tasks: dict[str, asyncio.Future] = {}
# List of tasks waiting to be picked up by the userscript
# [ { id, url, method, body } ]
proxy_task_queue: list[dict] = []
# Timestamp of last userscript poll
last_userscript_poll: float = 0


@app.get("/proxy/tasks")
async def get_proxy_tasks(api_key: dict = Depends(rate_limit_api_key)):
    """
    Endpoint for the Userscript to poll for new tasks.
    Requires a valid API key to prevent unauthorized task stealing.
    """
    global last_userscript_poll
    last_userscript_poll = time.time()

    # In a real multi-user scenario, we might want to filter tasks by user/session.
    # For this bridge, we assume a single trust domain.
    current_tasks = list(proxy_task_queue)
    proxy_task_queue.clear()
    return current_tasks


@app.post("/proxy/result/{task_id}")
async def post_proxy_result(
    task_id: str, request: Request, api_key: dict = Depends(rate_limit_api_key)
):
    """
    Endpoint for the Userscript to post results (chunks or full response).
    """
    try:
        data = await request.json()
        if task_id in proxy_pending_tasks:
            future = proxy_pending_tasks[task_id]
            if not future.done():
                future.set_result(data)
        return {"status": "ok"}
    except Exception as e:
        debug_print(f"❌ Error processing proxy result for {task_id}: {e}")
        return {"status": "error", "message": str(e)}


@app.post("/api/v1/userscript/poll")
async def userscript_poll(request: Request):
    """
    Long-poll endpoint for the Tampermonkey/Violetmonkey proxy client (docs/lmbridge-proxy.user.js).
    Returns 204 when no jobs are available.
    """
    _userscript_proxy_check_secret(request, required=True)

    global USERSCRIPT_PROXY_LAST_POLL_AT, last_userscript_poll
    now = time.time()
    USERSCRIPT_PROXY_LAST_POLL_AT = now
    # Keep legacy proxy detection working too.
    last_userscript_poll = now

    try:
        data = await request.json()
    except Exception:
        data = {}

    cfg = get_config()
    timeout_seconds = data.get("timeout_seconds")
    if timeout_seconds is None:
        timeout_seconds = cfg.get("userscript_proxy_poll_timeout_seconds", 25)
    try:
        timeout_seconds = int(timeout_seconds)
    except Exception:
        timeout_seconds = 25
    timeout_seconds = max(0, min(timeout_seconds, 60))

    _cleanup_userscript_proxy_jobs(cfg)

    queue = _get_userscript_proxy_queue()
    end = time.time() + float(timeout_seconds)
    while True:
        remaining = end - time.time()
        if remaining <= 0:
            return Response(status_code=204)
        try:
            job_id = await asyncio.wait_for(queue.get(), timeout=remaining)
        except asyncio.TimeoutError:
            return Response(status_code=204)

        job = _USERSCRIPT_PROXY_JOBS.get(str(job_id))
        if not isinstance(job, dict):
            continue
        # Mark as picked up as soon as we hand the job to a poller so the server-side pickup timeout
        # doesn't trip while the poller/browser is starting.
        try:
            picked = job.get("picked_up_event")
            if isinstance(picked, asyncio.Event) and not picked.is_set():
                picked.set()
                if not job.get("picked_up_at_monotonic"):
                    job["picked_up_at_monotonic"] = time.monotonic()
            if str(job.get("phase") or "") == "queued":
                job["phase"] = "picked_up"
        except Exception:
            pass
        return {"job_id": str(job_id), "payload": job.get("payload") or {}}


@app.post("/api/v1/userscript/push")
async def userscript_push(request: Request):
    """
    Receives streamed lines from the userscript proxy and feeds them into the waiting request.
    """
    _userscript_proxy_check_secret(request, required=True)

    try:
        data = await request.json()
    except Exception:
        data = {}

    job_id = str(data.get("job_id") or "").strip()
    if not job_id:
        raise HTTPException(status_code=400, detail="Missing job_id")

    job = _USERSCRIPT_PROXY_JOBS.get(job_id)
    if not isinstance(job, dict):
        raise HTTPException(status_code=404, detail="Unknown job_id")

    fetch_started = data.get("upstream_fetch_started")
    if fetch_started is None:
        fetch_started = data.get("fetch_started")
    status_code = data.get("status")
    if fetch_started or isinstance(status_code, int):
        try:
            if not job.get("upstream_fetch_started_at_monotonic"):
                job["upstream_fetch_started_at_monotonic"] = time.monotonic()
        except Exception:
            pass

    if isinstance(status_code, int):
        job["status_code"] = int(status_code)
        status_event = job.get("status_event")
        if isinstance(status_event, asyncio.Event):
            status_event.set()
    headers = data.get("headers")
    if isinstance(headers, dict):
        job["headers"] = headers

    error = data.get("error")
    if error:
        job["error"] = str(error)

    lines = data.get("lines") or []
    if isinstance(lines, list):
        for line in lines:
            if line is None:
                continue
            await job["lines_queue"].put(str(line))

    if bool(data.get("done")):
        job["done"] = True
        done_event = job.get("done_event")
        if isinstance(done_event, asyncio.Event):
            done_event.set()
        status_event = job.get("status_event")
        if isinstance(status_event, asyncio.Event):
            status_event.set()
        await job["lines_queue"].put(None)

    return {"status": "ok"}


# --- OpenAI Compatible API Endpoints ---


@app.get("/api/v1/health")
async def health_check():
    """Health check endpoint for monitoring"""
    try:
        models = get_models()
        config = get_config()

        # Basic health checks
        has_cf_clearance = bool(config.get("cf_clearance"))
        has_models = len(models) > 0
        has_api_keys = len(config.get("api_keys", [])) > 0

        status = "healthy" if (has_cf_clearance and has_models) else "degraded"

        return {
            "status": status,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "checks": {
                "cf_clearance": has_cf_clearance,
                "models_loaded": has_models,
                "model_count": len(models),
                "api_keys_configured": has_api_keys,
            },
        }
    except Exception as e:
        return {
            "status": "unhealthy",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "error": str(e),
        }


# --- Ollama-compatible stubs (OpenWebUI probes these endpoints) ---


@app.get("/api/v1/api/tags")
async def ollama_tags(api_key: dict = Depends(rate_limit_api_key)):
    models = get_models()

    valid_models = [
        m
        for m in models
        if (
            m.get("capabilities", {}).get("outputCapabilities", {}).get("text")
            or m.get("capabilities", {}).get("outputCapabilities", {}).get("search")
            or m.get("capabilities", {}).get("outputCapabilities", {}).get("image")
        )
        and m.get("organization")
    ]

    seen_public_names = set()
    ollama_models = []
    for model in valid_models:
        name = model.get("publicName")
        if not name or name in seen_public_names:
            continue
        seen_public_names.add(name)
        ollama_models.append(
            {
                "name": name,
                "model": name,
                "modified_at": "2024-01-01T00:00:00Z",
                "size": 0,
            }
        )
    return {"models": ollama_models}


@app.get("/api/v1/api/ps")
async def ollama_ps(api_key: dict = Depends(rate_limit_api_key)):
    return {"models": []}


@app.get("/api/v1/api/version")
async def ollama_version(api_key: dict = Depends(rate_limit_api_key)):
    return {"version": "0.1.0"}


@app.get("/api/v1/models")
async def list_models(api_key: dict = Depends(rate_limit_api_key)):
    try:
        models = get_models()

        # Filter for models with text OR search OR image OR video output capability and an organization (exclude stealth models)
        valid_models = [
            m
            for m in models
            if (
                m.get("capabilities", {}).get("outputCapabilities", {}).get("text")
                or m.get("capabilities", {}).get("outputCapabilities", {}).get("search")
                or m.get("capabilities", {}).get("outputCapabilities", {}).get("image")
                or m.get("capabilities", {}).get("outputCapabilities", {}).get("video")
            )
            and m.get("organization")
        ]

        # The scraped catalog lists the same publicName more than once (variants);
        # OpenAI clients and routers expect one id per model.
        seen_public_names = set()
        deduped_models = []
        for model in valid_models:
            name = model.get("publicName")
            if not name or name in seen_public_names:
                continue
            seen_public_names.add(name)
            deduped_models.append(model)

        return {
            "object": "list",
            "data": [
                {
                    "id": model.get("publicName"),
                    "object": "model",
                    "created": int(time.time()),
                    "owned_by": model.get("organization", "lmarena"),
                }
                for model in deduped_models
            ],
        }
    except Exception as e:
        debug_print(f"❌ Error listing models: {e}")
        raise HTTPException(status_code=500, detail=f"Failed to load models: {str(e)}") from e


@app.get("/api/v1/_debug/stream")
async def debug_stream(api_key: dict = Depends(rate_limit_api_key)):  # noqa: ARG001
    async def _gen():
        yield ": keep-alive\n\n"
        await asyncio.sleep(0.05)
        yield 'data: {"ok":true}\n\n'
        yield "data: [DONE]\n\n"

    return StreamingResponse(_gen(), media_type="text/event-stream")


_INLINE_IMAGE_DATA_URI_RE = re.compile(r"(data:image/[^;,\s)]+;base64,)[A-Za-z0-9+/=]+")


def _redact_inline_data_uris_for_history(text: str) -> str:
    """Strip inline base64 image payloads before storing assistant replies in chat_sessions."""
    return _INLINE_IMAGE_DATA_URI_RE.sub(r"\1[omitted]", text)


def _touch_chat_session(session: dict) -> None:
    """Refresh the LRU timestamp on a stored conversation so hot ones survive eviction."""
    session["last_used"] = time.time()


@app.post("/api/v1/chat/completions")
async def api_chat_completions(request: Request, api_key: dict = Depends(rate_limit_api_key)):
    debug_print("\n" + "=" * 80)
    debug_print("🔵 NEW API REQUEST RECEIVED")
    debug_print("=" * 80)

    try:
        # Parse request body with error handling
        try:
            body = await request.json()
        except json.JSONDecodeError as e:
            debug_print(f"❌ Invalid JSON in request body: {e}")
            raise HTTPException(
                status_code=400, detail=f"Invalid JSON in request body: {str(e)}"
            ) from e
        except Exception as e:
            debug_print(f"❌ Failed to read request body: {e}")
            raise HTTPException(
                status_code=400, detail=f"Failed to read request body: {str(e)}"
            ) from e

        debug_print(f"📥 Request body keys: {list(body.keys())}")

        # Validate required fields
        model_public_name = body.get("model")
        messages = body.get("messages", [])
        stream = body.get("stream", False)

        debug_print(f"🌊 Stream mode: {stream}")
        debug_print(f"🤖 Requested model: {model_public_name}")
        debug_print(f"💬 Number of messages: {len(messages)}")

        if not model_public_name:
            debug_print("❌ Missing 'model' in request")
            raise HTTPException(status_code=400, detail="Missing 'model' in request body.")

        if not messages:
            debug_print("❌ Missing 'messages' in request")
            raise HTTPException(status_code=400, detail="Missing 'messages' in request body.")

        if not isinstance(messages, list):
            debug_print("❌ 'messages' must be an array")
            raise HTTPException(status_code=400, detail="'messages' must be an array.")

        if len(messages) == 0:
            debug_print("❌ 'messages' array is empty")
            raise HTTPException(status_code=400, detail="'messages' array cannot be empty.")

        # Find model ID from public name
        try:
            models = get_models()
            debug_print(f"📚 Total models loaded: {len(models)}")
        except Exception as e:
            debug_print(f"❌ Failed to load models: {e}")
            raise HTTPException(
                status_code=503,
                detail="Failed to load model list from LMArena. Please try again later.",
            ) from e

        model_id = None
        model_org = None
        model_capabilities = {}

        # The same publicName can map to several variants (e.g. text-only vs image-input
        # vs web-only output). Restrict to variants whose output the bridge can serve,
        # then prefer one that accepts the request's image attachments. Only the last
        # message's images matter — earlier turns aren't re-sent upstream.
        last_content = (
            messages[-1].get("content") if messages and isinstance(messages[-1], dict) else None
        )
        num_images = sum(
            1
            for part in (last_content if isinstance(last_content, list) else [])
            if isinstance(part, dict) and part.get("type") == "image_url"
        )
        candidates = [m for m in models if m.get("publicName") == model_public_name]
        servable = [
            m
            for m in candidates
            if any(
                (m.get("capabilities") or {}).get("outputCapabilities", {}).get(k)
                for k in ("text", "search", "image", "video")
            )
        ] or candidates

        # Drop variants that demand input the bridge can't send: a required
        # source video always, and a required image upload when the request
        # carries no images (e.g. image-to-video variants).
        def _required_non_text_input(entry):
            ic = (entry.get("capabilities") or {}).get("inputCapabilities") or {}
            if ic.get("video"):
                return True
            img = ic.get("image")
            return (
                not num_images
                and isinstance(img, dict)
                and bool(img.get("required") or img.get("requiresUpload"))
            )

        compatible = [m for m in servable if not _required_non_text_input(m)]
        if compatible:
            servable = compatible
        selected = servable[0] if servable else None
        if num_images and len(servable) > 1:
            image_capable = [
                m
                for m in servable
                if (m.get("capabilities") or {}).get("inputCapabilities", {}).get("image")
            ]
            if num_images > 1:
                multi = [
                    m
                    for m in image_capable
                    if isinstance(
                        (m.get("capabilities") or {}).get("inputCapabilities", {}).get("image"),
                        dict,
                    )
                    and m["capabilities"]["inputCapabilities"]["image"].get("multipleImages")
                ]
                if multi:
                    image_capable = multi
            if image_capable:
                selected = image_capable[0]
        if selected:
            model_id = selected.get("id")
            model_org = selected.get("organization")
            model_capabilities = selected.get("capabilities", {})

        if not model_id:
            debug_print(f"❌ Model '{model_public_name}' not found in model list")
            raise HTTPException(
                status_code=404,
                detail=f"Model '{model_public_name}' not found. Use /api/v1/models to see available models.",
            )

        # Fail fast rather than silently dropping attachments process_message_content
        # would discard when no servable variant accepts image input.
        if num_images and not (model_capabilities.get("inputCapabilities") or {}).get("image"):
            raise HTTPException(
                status_code=400, detail=f"Model '{model_public_name}' does not support image input."
            )

        # Check if model is a stealth model (no organization)
        if not model_org:
            debug_print(f"❌ Model '{model_public_name}' is a stealth model (no organization)")
            raise HTTPException(
                status_code=403,
                detail="You do not have access to stealth models. Contact cloudwaddie for more info.",
            )

        debug_print(f"✅ Found model ID: {model_id}")
        debug_print(f"🔧 Model capabilities: {model_capabilities}")

        # Look up the existing conversation early so follow-ups reuse the variant
        # the session was created with — re-resolving per request can silently
        # switch variants (e.g. image-edit <-> text-only) while upstream keeps
        # one evaluation session. Must happen before process_message_content so
        # attachment processing uses the same capabilities as the payload.
        conversation_id = _derive_conversation_id(api_key["key"], model_public_name, messages)
        # Fingerprint of the raw last user message, stored on the session user
        # entries at save time; lets retry detection survive prompt truncation.
        raw_last_user_fingerprint = _raw_last_user_fingerprint(messages)
        per_key_sessions = chat_sessions.setdefault(api_key["key"], {})
        # Touch the conversation in use so FIFO eviction never drops it, then enforce bounds.
        if conversation_id in per_key_sessions:
            per_key_sessions[conversation_id] = per_key_sessions.pop(conversation_id)
        _prune_chat_sessions(per_key_sessions)
        session = per_key_sessions.get(conversation_id)
        # Prefix-consistency guard: if a different thread collided into this
        # conversation_id, its stored history will not match the incoming
        # history. Drop the session so we create a fresh Arena conversation
        # (full history is then sent in the prompt) instead of posting into
        # the wrong Arena session. The stale entry is overwritten at save.
        if session and not _stored_session_is_prefix_consistent(session, messages):
            debug_print(
                f"⚠️  Session {conversation_id} history is not prefix-consistent with "
                "incoming messages (possible conversation-id collision); treating as new session"
            )
            session = None
        if session and session.get("model") == model_public_name and session.get("model_id"):
            _saved_caps = session.get("model_capabilities") or {}
            if num_images and not (_saved_caps.get("inputCapabilities") or {}).get("image"):
                raise HTTPException(
                    status_code=400,
                    detail=(
                        f"This conversation was started with a '{model_public_name}' variant that "
                        "does not accept image input, and the upstream evaluation session is bound "
                        "to it. Start a new conversation to send images."
                    ),
                )
            model_id = session["model_id"]
            model_capabilities = _saved_caps or model_capabilities
            _touch_chat_session(session)

        # Determine modality based on model capabilities.
        # Priority: video > image > search > chat (webdev-only variants are
        # excluded upstream by the servable-output filter)
        output_caps = model_capabilities.get("outputCapabilities", {})
        if output_caps.get("video"):
            modality = "video"
        elif output_caps.get("image"):
            modality = "image"
        elif output_caps.get("search"):
            modality = "search"
        else:
            modality = "chat"
        debug_print(f"🔍 Model modality: {modality}")

        # Log usage
        try:
            model_usage_stats[model_public_name] += 1
            # Save stats immediately after incrementing
            config = get_config()
            config["usage_stats"] = dict(model_usage_stats)
            save_config(config)
        except Exception as e:
            # Don't fail the request if usage logging fails
            debug_print(f"⚠️  Failed to log usage stats: {e}")

        # Resolve tool calling mode & validate if tools are supplied
        tools = body.get("tools")
        tool_choice = body.get("tool_choice")
        tool_mode = get_tool_calling_mode(get_config())
        if tools and tool_mode == "error":
            raise HTTPException(
                status_code=400,
                detail="Tool calling is disabled (tool_calling_mode='error'). Set tool_calling_mode to 'json' or 'xml' to enable.",
            )
        tool_names = extract_tool_names(tools)
        if isinstance(tool_choice, dict):
            selected = (tool_choice.get("function") or {}).get("name") or tool_choice.get("name")
            tool_names.intersection_update({selected})
        tools_active = bool(tools) and tool_mode in ("json", "xml") and tool_choice != "none"

        # Compute follow-up state BEFORE processing content: on a follow-up
        # Arena already holds earlier-turn files, so earlier attachments are
        # only collected for new sessions (below).
        non_system_messages = [m for m in messages if m.get("role") != "system"]
        stored_count = len(session.get("messages", [])) if isinstance(session, dict) else 0
        # Only treat as an Arena follow-up when Arena already holds the prior turns.
        is_followup_session = (
            bool(session)
            and len(non_system_messages) > 1
            and stored_count >= len(non_system_messages) - 1
        )

        # Process last message content (may include images)
        try:
            last_message_content = messages[-1].get("content", "")
            try:
                last_message_text, experimental_attachments = await process_message_content(
                    last_message_content, model_capabilities
                )
            except Exception as e:
                debug_print(f"❌ Failed to process message content: {e}")
                raise HTTPException(
                    status_code=400, detail=f"Invalid message content: {str(e)}"
                ) from e

            # Attachments from ALL user messages, not just the last one: earlier
            # file/image parts were previously flattened to text by
            # _coerce_text and silently dropped. Only for new sessions (on a
            # follow-up Arena already has the earlier files; re-attaching is
            # wasteful). Last-message text/prompt building is unchanged --
            # earlier texts returned here are discarded, only attachments kept.
            # Identical re-uploads are deduped by the MD5 cache in the upload
            # helper; identical attachment dicts are also deduped here.
            if not is_followup_session:
                _MAX_TOTAL_ATTACHMENTS = 12
                _seen_attachment_keys = {
                    (a.get("url"), a.get("name")) for a in experimental_attachments if isinstance(a, dict)
                }
                # Newest first: under the cap, recent attachments win over stale ones.
                # Tool messages included: tool_result images ride there (Anthropic path).
                for _earlier in reversed(messages[:-1]):
                    if not isinstance(_earlier, dict) or _earlier.get("role") not in ("user", "tool"):
                        continue
                    if len(experimental_attachments) >= _MAX_TOTAL_ATTACHMENTS:
                        debug_print(
                            f"📎 Attachment cap reached ({_MAX_TOTAL_ATTACHMENTS}); "
                            "skipping attachments from earlier messages"
                        )
                        break
                    try:
                        _earlier_text, _earlier_attachments = await process_message_content(
                            _earlier.get("content", ""), model_capabilities
                        )
                    except Exception as _e:
                        debug_print(f"⚠️  Failed to process earlier message attachments: {_e}")
                        continue
                    for _att in _earlier_attachments:
                        _key = (_att.get("url"), _att.get("name")) if isinstance(_att, dict) else None
                        if _key is not None and _key in _seen_attachment_keys:
                            continue
                        if len(experimental_attachments) >= _MAX_TOTAL_ATTACHMENTS:
                            debug_print(
                                f"📎 Attachment cap reached ({_MAX_TOTAL_ATTACHMENTS}); "
                                "dropping remaining earlier-message attachments"
                            )
                            break
                        if _key is not None:
                            _seen_attachment_keys.add(_key)
                        experimental_attachments.append(_att)
            prompt = build_prompt_from_messages(
                messages,
                last_message_text,
                is_followup_session=is_followup_session,
                tools=tools,
                tool_choice=tool_choice,
                tool_mode=tool_mode,
                max_length=113567,
            )
        except HTTPException:
            raise
        except Exception as e:
            debug_print(f"❌ Failed to process message content: {e}")
            raise HTTPException(
                status_code=400, detail=f"Failed to process message content: {str(e)}"
            ) from e

        # Validate prompt
        # If there is no text but there are attachments, the vision model still has input.
        if not prompt and not experimental_attachments:
            debug_print("❌ Last message has no content")
            raise HTTPException(status_code=400, detail="Last message must have content.")

        # Log prompt length for debugging character limit issues
        debug_print(f"📝 User prompt length: {len(prompt)} characters")
        debug_print(f"🖼️  Attachments: {len(experimental_attachments)} images")
        debug_print(
            f"📝 User prompt preview: {prompt[:100]}..."
            if len(prompt) > 100
            else f"📝 User prompt: {prompt}"
        )

        # Check for reasonable character limit (LMArena appears to have limits)
        # Typical limit seems to be around 32K-64K characters based on testing
        MAX_PROMPT_LENGTH = 113567  # User hardcoded limit
        if len(prompt) > MAX_PROMPT_LENGTH:
            error_msg = f"Prompt too long ({len(prompt)} characters). LMArena has a character limit of approximately {MAX_PROMPT_LENGTH} characters. Please reduce the message size."
            debug_print(f"❌ {error_msg}")
            raise HTTPException(status_code=400, detail=error_msg)

        # Use API key + conversation tracking
        api_key_str = api_key["key"]

        # --- NEW: Get reCAPTCHA v3 Token for Payload ---
        # Keep the session the mint and the upstream request use identical:
        # refresh expiring sessions BEFORE minting. Otherwise a rotation lands
        # between mint and send (Arena tokens live ~20 min and the proactive
        # refresher fires at 15 min left), and Arena answers 403 recaptcha
        # validation failed for a token minted on the previous session.
        try:
            async with ARENA_SESSION_LOCK:
                await refresh_expiring_auth_tokens(min_validity_seconds=900, timeout_seconds=60)
        except Exception:
            pass
        # For strict models, we defer token minting to the in-browser fetch transport to avoid extra
        # automation-driven token requests (which can lower scores and increase flakiness).
        use_browser_fetch_for_model = model_public_name in STRICT_BROWSER_FETCH_MODELS
        strict_chrome_fetch_model = use_browser_fetch_for_model  # compat alias

        recaptcha_token = ""
        if strict_chrome_fetch_model:
            # If the internal proxy is active, we MUST NOT use a cached token, as it causes 403s.
            # Instead, we pass an empty string and let the in-page minting handle it.
            if (time.time() - last_userscript_poll) < 15:
                debug_print("🔐 Strict model + Proxy: token will be minted in-page.")
                recaptcha_token = ""
            else:
                # Best-effort: use a cached token so browser transports don't have to wait on grecaptcha to load.
                # (They can still mint in-session if needed.)
                recaptcha_token = claim_cached_recaptcha_token()
                if recaptcha_token:
                    debug_print("🔐 Strict model: using cached reCAPTCHA v3 token in payload.")
                else:
                    debug_print(
                        "🔐 Strict model: reCAPTCHA token will be minted in the Chrome fetch session."
                    )
        else:
            # reCAPTCHA v3 tokens are single-use and session-bound: for streams the
            # token is minted inside generate_stream right before each send (the
            # guard there pins the arena session and never sends an empty token).
            recaptcha_token = ""
            if not stream:
                recaptcha_token = await refresh_recaptcha_token(force_new=False) or ""
            if recaptcha_token:
                debug_print(f"🔑 Using reCAPTCHA v3 token: {recaptcha_token[:20]}...")
            elif not stream:
                # Do not hard-fail: browser/userscript transports mint the token
                # in-page and accept an empty payload token.
                debug_print(
                    "⚠️ reCAPTCHA mint failed pre-flight; proceeding with empty "
                    "token and letting transport fallback mint in-page."
                )
        # -----------------------------------------------

        # Generate conversation ID from context (API key + model + FULL system
        # prompt + FULL first user message). Must match the early derivation
        # above, which looks the session up before attachment processing.
        conversation_id = _derive_conversation_id(api_key_str, model_public_name, messages)

        debug_print(f"🔑 API Key: {api_key_str[:20]}...")
        debug_print(f"💭 Auto-generated Conversation ID: {conversation_id}")

        # Headers are prepared after selecting an auth token (or when falling back to browser-only transports).
        headers: dict[str, str] = {}

        # Check if conversation exists for this API key (robust to tests patching chat_sessions to a plain dict)
        # Detect retry: if session exists and last message is same user message (no assistant response after it)
        is_retry = False
        retry_message_id = None

        if session and len(session.get("messages", [])) >= 2:
            stored_messages = session["messages"]
            # Check if last stored message is from user with same content.
            # Prompt equality alone misses retries after prompt-fit truncation
            # (stored truncated prompt != client-resent full prompt), so also
            # compare the fingerprint of the raw last user message. Old
            # sessions without the field simply skip the fingerprint check.
            _last_stored = stored_messages[-1] if isinstance(stored_messages[-1], dict) else {}
            # Fingerprint alone is not enough: identical raw user text with a
            # changed built prompt (e.g. tool mode toggled between attempts)
            # is a new request, not a retry. Require the built-prompt head to
            # match too (truncation preserves the head, mode changes don't).
            _fp_match_last = (
                bool(raw_last_user_fingerprint)
                and _last_stored.get("role") == "user"
                and _last_stored.get("raw_last_user_fingerprint") == raw_last_user_fingerprint
                and str(_last_stored.get("content", ""))[:200] == prompt[:200]
            )
            if (
                stored_messages[-1]["role"] == "user"
                and stored_messages[-1]["content"] == prompt
            ) or _fp_match_last:
                # This is a retry - client sent same message again without assistant response
                is_retry = True
                retry_message_id = stored_messages[-1]["id"]
                # Get the assistant message ID that needs to be regenerated
                if len(stored_messages) >= 2 and stored_messages[-2]["role"] == "assistant":
                    # There was a previous assistant response - we'll retry that one
                    retry_message_id = stored_messages[-2]["id"]
                    debug_print(
                        f"🔁 RETRY DETECTED - Regenerating assistant message {retry_message_id}"
                    )
            elif (
                _last_stored.get("role") == "assistant"
                and len(stored_messages) >= 2
                and isinstance(stored_messages[-2], dict)
                and stored_messages[-2].get("role") == "user"
                and bool(raw_last_user_fingerprint)
                and stored_messages[-2].get("raw_last_user_fingerprint")
                == raw_last_user_fingerprint
                and str(stored_messages[-2].get("content", ""))[:200] == prompt[:200]
                and len(non_system_messages) <= len(stored_messages)
            ):
                # Client resent the same final user turn (e.g. never saw the
                # reply) and stored history ends with its assistant reply. The
                # stored user prompt may have been truncated, so the raw-text
                # fingerprint -- not prompt equality -- identifies the retry.
                # The length guard prevents a genuinely new identical turn
                # (which would make incoming longer than stored) matching.
                is_retry = True
                retry_message_id = _last_stored.get("id")
                debug_print(
                    f"🔁 RETRY DETECTED (fingerprint) - Regenerating assistant message {retry_message_id}"
                )

        if is_retry and retry_message_id:
            debug_print("🔁 Using RETRY endpoint")
            # Use LMArena's retry endpoint
            # Format: PUT /nextjs-api/stream/retry-evaluation-session-message/{sessionId}/messages/{messageId}
            payload = {}
            url = f"https://arena.ai/nextjs-api/stream/retry-evaluation-session-message/{session['conversation_id']}/messages/{retry_message_id}"
            debug_print(f"📤 Target URL: {url}")
            debug_print("📦 Using PUT method for retry")
            http_method = "PUT"
        else:
            # If this turn is NOT a follow-up delta (stored history shorter than
            # incoming, e.g. after a guard reset or client-side compaction),
            # posting the full-history prompt into the existing Arena session
            # would duplicate the whole history inside Arena. Force a fresh
            # Arena session for the full prompt instead.
            _force_new_arena = bool(
                session and not is_followup_session and len(non_system_messages) > 1
            )
            if not session or _force_new_arena:
                debug_print("🆕 Creating NEW conversation session")
                # Generate session_id before message IDs so UUIDv7 timestamps stay monotonic.
                session_id, _bid = await asyncio.to_thread(
                    pick_direct_battle_safe_session_id,
                    target_turns=_bid_dodge_target(get_config()),
                )
                _log_bid_dodge(_bid)
                conv_id = session_id
                url = f"https://arena.ai{STREAM_CREATE_EVALUATION_PATH}"
            else:
                debug_print("🔄 Using EXISTING conversation session")
                conv_id = session["conversation_id"]
                url = f"https://arena.ai/nextjs-api/stream/post-to-evaluation/{conv_id}"
            user_msg_id = str(uuid7())
            model_msg_id = str(uuid7())
            payload = {
                "id": conv_id,
                **({"mode": "direct-battle"} if (not session or _force_new_arena) else {}),
                "modelAId": model_id,
                "userMessageId": user_msg_id,
                "modelAMessageId": model_msg_id,
                "userMessage": {
                    "content": prompt,
                    "experimental_attachments": experimental_attachments,
                    "metadata": {},
                },
                "modality": modality,
                "recaptchaV3Token": recaptcha_token,
            }
            debug_print(f"📤 Target URL: {url}")
            debug_print(f"🔍 Full payload: {json.dumps(payload, indent=2)}")
            http_method = "POST"

        debug_print("\n🚀 Making API request to LMArena...")
        debug_print("⏱️  Timeout set to: 120 seconds")

        # Initialize failed tokens tracking for this request
        failed_tokens = set()
        force_browser_transports_in_stream = False

        # Get initial auth token using round-robin (excluding any failed ones)
        current_token = ""
        try:
            current_token = _get_next_healthy_auth_token(exclude_tokens=failed_tokens)
        except HTTPException:
            debug_print("⚠️ No auth token configured; enabling browser/proxy transports.")
            current_token = ""
            force_browser_transports_in_stream = True

        # Strict models: if round-robin picked a placeholder/invalid-looking token but there is a better token
        # available, switch to the first plausible token without mutating user config.
        if (
            strict_chrome_fetch_model
            and current_token
            and not is_probably_valid_arena_auth_token(current_token)
        ):
            try:
                cfg_now = get_config()
                tokens_now = cfg_now.get("auth_tokens", [])
                if not isinstance(tokens_now, list):
                    tokens_now = []
            except Exception:
                tokens_now = []
            better = ""
            for cand in tokens_now:
                cand = str(cand or "").strip()
                if (
                    not cand
                    or cand == current_token
                    or cand in failed_tokens
                    or _is_token_in_cooldown(cand)
                ):
                    continue
                if is_probably_valid_arena_auth_token(cand):
                    better = cand
                    break
            if better:
                debug_print("🔑 Switching to a plausible auth token for strict model streaming.")
                current_token = better
            else:
                debug_print(
                    "⚠️ Selected auth token format looks unusual; continuing with it (no better token found)."
                )

        # If we still don't have a usable token (e.g. only expired base64 sessions remain), try to refresh one
        # in-memory only (do not rewrite the user's config.json auth tokens).
        if (not current_token) or (not is_probably_valid_arena_auth_token(current_token)):
            try:
                refreshed = await maybe_refresh_expired_auth_tokens(exclude_tokens=failed_tokens)
            except Exception:
                refreshed = None
            if refreshed:
                debug_print("🔄 Refreshed arena-auth-prod-v1 session.")
                current_token = refreshed
                force_browser_transports_in_stream = False
        # Pin this request's arena session: the reCAPTCHA token must be minted in
        # (and sent with) exactly this session, even if the shared token pool is
        # refreshed or rotated by another request meanwhile.
        bind_recaptcha_session_token(current_token)

        async def _ensure_mint_matches_session() -> None:
            """Log mint/send fingerprints; re-mint instead of sending a stale token."""
            nonlocal recaptcha_token, headers
            if strict_chrome_fetch_model or not isinstance(payload, dict):
                return
            payload_token = str(payload.get("recaptchaV3Token") or "").strip()
            mint_fp = token_session_fingerprint(payload_token)
            send_fp = session_fingerprint(current_token)
            debug_print(f"🔐 session fingerprint mint={mint_fp or '-'} send={send_fp}")
            if not payload_token or not mint_fp or mint_fp == send_fp:
                return
            debug_print(
                f"♻️ Session changed between mint and send ({mint_fp} -> {send_fp}); "
                "re-minting reCAPTCHA..."
            )
            try:
                new_token = await refresh_recaptcha_token(force_new=True)
            except Exception as exc:
                new_token = None
                debug_print(f"⚠️ Re-mint failed: {exc}")
            if new_token:
                recaptcha_token = new_token
                payload["recaptchaV3Token"] = new_token
                headers = get_request_headers_with_token(current_token, new_token)
                debug_print(
                    "🔁 Re-minted reCAPTCHA for session "
                    f"fp={token_session_fingerprint(new_token) or '?'}"
                )
            else:
                payload["recaptchaV3Token"] = ""

        await _ensure_mint_matches_session()

        headers = get_request_headers_with_token(current_token, recaptcha_token)
        if current_token:
            debug_print(f"🔑 Using token (round-robin): {current_token[:20]}...")
        else:
            debug_print("🔑 No auth token configured (will rely on browser session cookies).")

        async def _refresh_or_rotate_auth_token(*, clear_recaptcha: bool = False) -> bool:
            nonlocal current_token, headers

            def _adopt(token: str, message: str) -> bool:
                nonlocal current_token, headers
                current_token = token
                headers = get_request_headers_with_token(current_token, recaptcha_token)
                if clear_recaptcha and isinstance(payload, dict):
                    payload["recaptchaV3Token"] = ""
                debug_print(message)
                return True

            refreshed = await try_refresh_arena_auth_token(current_token)
            if refreshed and refreshed not in failed_tokens:
                return _adopt(
                    refreshed,
                    "🔄 Refreshed arena-auth-prod-v1 session after 401. Retrying...",
                )
            # Refreshing the failed token did not work. Other pooled sessions may be
            # expired too, and rotation filters those out before ever trying them, so
            # refresh them (bounded) to give rotation a healthy pool.
            with suppress(Exception):
                await refresh_expiring_auth_tokens(
                    exclude_tokens=failed_tokens,
                    timeout_seconds=45,
                )
            try:
                next_token = _get_next_healthy_auth_token(exclude_tokens=failed_tokens)
            except HTTPException as e:
                next_token = ""
                debug_print(f"⚠️ No alternative token to rotate to: {e.detail}")
            if next_token and next_token != current_token and next_token not in failed_tokens:
                return _adopt(next_token, f"🔄 Retrying with next token: {next_token[:20]}...")

            # Last resort: every token is dead and the refresh chain produced nothing.
            # Sign in again with the configured Arena account (bounded, see auth.py).
            relogged = await relogin_arena_account(
                old_token=current_token,
                exclude_tokens=failed_tokens,
                reason="401",
            )
            if relogged:
                return _adopt(relogged, "🔄 Re-logged into Arena. Retrying...")
            debug_print(
                "❌ No usable token left and auto re-login did not recover a session."
            )
            return False

        async def make_request_with_retry(url, payload, http_method, max_retries=3):
            nonlocal current_token, headers, failed_tokens, recaptcha_token

            for attempt in range(max_retries):
                try:
                    await arena_rate_limiter.acquire(
                        account_key_for_token(current_token)
                    )
                    await ARENA_SESSION_LOCK.acquire()
                    try:
                        await _ensure_mint_matches_session()
                        response = await asyncio.to_thread(
                            _cloudscraper_request,
                            url,
                            http_method=http_method,
                            payload=payload,
                            headers=dict(headers),
                            proxies=get_requests_proxies(config),
                        )
                    finally:
                        ARENA_SESSION_LOCK.release()
                    if 200 <= int(response.status_code) < 300:
                        arena_rate_limiter.note_success(
                            account_key_for_token(current_token)
                        )

                    log_http_status(response.status_code, "LMArena API")

                    if response.status_code == HTTPStatus.TOO_MANY_REQUESTS:
                        debug_print(
                            f"⏱️  Attempt {attempt + 1}/{max_retries} - Rate limit with token {current_token[:20]}..."
                        )
                        retry_after = response.headers.get("Retry-After")
                        sleep_seconds = get_rate_limit_sleep_seconds(retry_after, attempt)
                        arena_rate_limiter.note_429(
                            account_key_for_token(current_token), retry_after
                        )
                        debug_print(f"  Retry-After header: {retry_after!r}")

                        if attempt < max_retries - 1:
                            try:
                                current_token = _get_next_healthy_auth_token(
                                    exclude_tokens=failed_tokens
                                )
                                headers = get_request_headers_with_token(
                                    current_token, recaptcha_token
                                )
                                debug_print(f"🔄 Retrying with next token: {current_token[:20]}...")
                                await asyncio.sleep(sleep_seconds)
                                continue
                            except HTTPException as e:
                                debug_print(f"❌ No more tokens available: {e.detail}")
                                response.raise_for_status()

                    elif response.status_code == HTTPStatus.FORBIDDEN:
                        try:
                            error_body = response.json()
                        except Exception:
                            error_body = None
                        if (
                            isinstance(error_body, dict)
                            and error_body.get("error") == "recaptcha validation failed"
                        ):
                            if attempt == max_retries - 1:
                                discard_rejected_recaptcha_token(recaptcha_token)
                                response.raise_for_status()
                            debug_print(
                                f"🤖 Attempt {attempt + 1}/{max_retries} - reCAPTCHA validation failed. Refreshing token..."
                            )
                            new_token = await refresh_recaptcha_token(force_new=True)
                            if new_token and isinstance(payload, dict):
                                payload["recaptchaV3Token"] = new_token
                                recaptcha_token = new_token
                            headers = get_request_headers_with_token(current_token, recaptcha_token)
                            await asyncio.sleep(1)
                            continue

                    elif response.status_code == HTTPStatus.UNAUTHORIZED:
                        debug_print(
                            f"🔒 Attempt {attempt + 1}/{max_retries} - Auth failed with token {current_token[:20]}..."
                        )
                        failed_tokens.add(current_token)
                        _mark_token_auth_failed(current_token)
                        debug_print(f"📝 Failed tokens so far: {len(failed_tokens)}")

                        if attempt < max_retries - 1:
                            if await _refresh_or_rotate_auth_token():
                                await asyncio.sleep(1)
                                continue
                            response.raise_for_status()

                    response.raise_for_status()
                    _clear_token_auth_cooldown(current_token)
                    return response

                except requests.exceptions.HTTPError:
                    raise
                except cloudscraper.exceptions.CloudflareException:
                    if attempt == max_retries - 1:
                        raise

            raise HTTPException(status_code=503, detail="Max retries exceeded")

        if stream:

            async def generate_stream():
                nonlocal current_token, headers, failed_tokens, recaptcha_token
                nonlocal session_id, user_msg_id, model_msg_id

                # Safety: don't keep client sockets open forever on repeated upstream failures.
                try:
                    stream_total_timeout_seconds = float(
                        get_config().get("stream_total_timeout_seconds", 600)
                    )
                except Exception:
                    stream_total_timeout_seconds = 600.0
                stream_total_timeout_seconds = max(30.0, min(stream_total_timeout_seconds, 3600.0))
                stream_started_at = time.monotonic()

                # Flush an immediate comment to keep the client connection alive while we do heavy lifting upstream
                yield ": keep-alive\n\n"
                await asyncio.sleep(0)

                async def wait_for_task(task):
                    while True:
                        done, _ = await asyncio.wait({task}, timeout=1.0)
                        if task in done:
                            break
                        yield ": keep-alive\n\n"

                chunk_id = f"chatcmpl-{uuid.uuid4()}"

                def _sse_chunk(delta: dict, finish_reason=None) -> str:
                    return f"data: {json.dumps({'id': chunk_id, 'object': 'chat.completion.chunk', 'created': int(time.time()), 'model': model_public_name, 'choices': [{'index': 0, 'delta': delta, 'finish_reason': finish_reason}]})}\n\n"

                def _sse_error(message: str, error_type: str, code=None) -> str:
                    err = {"message": message, "type": error_type}
                    if code is not None:
                        err["code"] = code
                    return f"data: {json.dumps({'error': err})}\n\ndata: [DONE]\n\n"

                async def _prepare_429_backoff(retry_after, attempt_num: int, label: str) -> float:
                    nonlocal current_token, headers
                    sleep_seconds = get_rate_limit_sleep_seconds(retry_after, attempt_num)
                    debug_print(f"⏱️  {label} - Upstream rate limited. Waiting {sleep_seconds}s...")
                    old_token = current_token
                    token_rotated = False
                    if current_token or label.startswith("Userscript"):
                        try:
                            rotation_exclude = set(failed_tokens)
                            if current_token:
                                rotation_exclude.add(current_token)
                            current_token = _get_next_healthy_auth_token(
                                exclude_tokens=rotation_exclude, allow_ephemeral_fallback=False
                            )
                            headers = get_request_headers_with_token(current_token, recaptcha_token)
                            token_rotated = True
                            debug_print(
                                f"🔄 Retrying stream with next token: {current_token[:20]}..."
                            )
                        except HTTPException:
                            # No healthy token left: some configured tokens may be expired
                            # sessions that rotation filters out before ever trying them.
                            # Refresh one of those (via its refresh_token) before backing off,
                            # so a rate limit does not silently hold the stream for an hour.
                            refreshed = None
                            try:
                                refreshed = await asyncio.wait_for(
                                    maybe_refresh_expired_auth_tokens(
                                        exclude_tokens=rotation_exclude
                                    ),
                                    timeout=45,
                                )
                            except Exception:
                                refreshed = None
                            if refreshed:
                                current_token = refreshed
                                headers = get_request_headers_with_token(
                                    current_token, recaptcha_token
                                )
                                token_rotated = True
                                debug_print(
                                    "🔄 Refreshed an expired arena session; retrying stream with it..."
                                )
                            else:
                                debug_print(
                                    "⚠️ No alternative token available; retrying with same token after backoff."
                                )
                    if isinstance(payload, dict):
                        payload["recaptchaV3Token"] = ""
                    if token_rotated and current_token and current_token != old_token:
                        remaining_budget = float(stream_total_timeout_seconds) - float(
                            time.monotonic() - stream_started_at
                        )
                        if float(sleep_seconds) > max(0.0, remaining_budget):
                            sleep_seconds = min(float(sleep_seconds), 1.0)
                    return sleep_seconds

                # Helper to keep connection alive during backoff
                async def wait_with_keepalive(seconds: float):
                    end_time = time.time() + float(seconds)
                    while time.time() < end_time:
                        yield ": keep-alive\n\n"
                        await asyncio.sleep(min(1.0, end_time - time.time()))

                # Use browser transports (Userscript proxy / Chrome/Camoufox) proactively for:
                #   - models known to be strict with reCAPTCHA
                #   - any streaming request when no auth token is available (browser session may be able to sign up / reuse cookies)
                disable_userscript_proxy_env = bool(
                    os.environ.get("LM_BRIDGE_DISABLE_USERSCRIPT_PROXY")
                )
                proxy_active_at_start = False
                if not disable_userscript_proxy_env:
                    try:
                        proxy_active_at_start = _userscript_proxy_is_active()
                    except Exception:
                        proxy_active_at_start = False

                # If the userscript proxy is active (internal Camoufox worker / extension poller), route streaming
                # through it immediately to avoid side-channel reCAPTCHA token minting (which can launch headful Chrome).
                # When a valid auth token is available, direct httpx streaming works and avoids
                # slow/flaky browser launches; browser transports remain the fallback for strict
                # models and anonymous/tokenless operation.
                has_valid_auth_token = False
                try:
                    has_valid_auth_token = bool(
                        current_token
                    ) and is_probably_valid_arena_auth_token(current_token)
                except Exception:
                    has_valid_auth_token = bool(current_token)
                use_browser_transports = (
                    force_browser_transports_in_stream
                    or (model_public_name in STRICT_BROWSER_FETCH_MODELS)
                    or (proxy_active_at_start and not has_valid_auth_token)
                )
                # The real Chrome transport is the most trustworthy browser
                # environment for this account, so prefer it when Chrome exists.
                prefer_chrome_transport = bool(find_chrome_executable())
                if use_browser_transports and (model_public_name in STRICT_BROWSER_FETCH_MODELS):
                    debug_print(
                        f"🔐 Strict model detected ({model_public_name}), enabling browser fetch transport."
                    )
                elif use_browser_transports and force_browser_transports_in_stream:
                    debug_print(
                        "⚠️ Stream mode without auth token: preferring userscript proxy / browser fetch transports."
                    )
                elif use_browser_transports and proxy_active_at_start:
                    debug_print(
                        "🦊 Userscript proxy is ACTIVE: routing stream through proxy and skipping side-channel reCAPTCHA mint."
                    )

                # Non-strict models: mint a fresh side-channel token before the first upstream attempt so we don't
                # send an empty `recaptchaV3Token` (which commonly yields 403 "recaptcha validation failed").
                if (not use_browser_transports) and (not str(recaptcha_token or "").strip()):
                    try:
                        refresh_task = asyncio.create_task(refresh_recaptcha_token(force_new=True))
                        async for ka in wait_for_task(refresh_task):
                            yield ka
                        new_token = refresh_task.result()
                    except Exception:
                        new_token = None
                    if new_token:
                        recaptcha_token = new_token
                        if isinstance(payload, dict):
                            payload["recaptchaV3Token"] = new_token
                        headers = get_request_headers_with_token(current_token, recaptcha_token)

                retry_budget = StreamRetryBudget()
                attempt = 0
                recaptcha_403_consecutive = 0
                recaptcha_403_last_transport: str | None = None
                strict_token_prefill_attempted = False
                disable_userscript_for_request = False
                force_proxy_recaptcha_mint = False

                max_retries = 3
                current_retry_attempt = 0

                # Infinite retry loop (until client disconnects, max attempts reached, or we get success)
                while True:
                    attempt += 1

                    # Per-account upstream limiter: a burst over Arena's rolling
                    # window turns every attempt into 429 and burns the retry
                    # budget. Wait for a slot instead (config: upstream_rate_limit).
                    await arena_rate_limiter.acquire(
                        account_key_for_token(current_token)
                    )

                    # Abort if the client disconnects.
                    try:
                        if await request.is_disconnected():
                            return
                    except Exception:
                        pass

                    # Stop retrying after a configurable deadline or too many attempts to avoid infinite hangs.
                    if (
                        time.monotonic() - stream_started_at
                    ) > stream_total_timeout_seconds or attempt > 20:
                        error_chunk = {
                            "error": {
                                "message": "Upstream retry timeout or max attempts exceeded while streaming from LMArena.",
                                "type": "upstream_timeout",
                                "code": HTTPStatus.GATEWAY_TIMEOUT,
                            }
                        }
                        yield f"data: {json.dumps(error_chunk)}\n\n"
                        yield "data: [DONE]\n\n"
                        return

                    # Never hand Arena an empty reCAPTCHA token on transports that do
                    # not mint in-page, and never send a token minted in a different
                    # arena session than the one this attempt uses: either we have a
                    # matching token or we fail honestly.
                    if (
                        not use_browser_transports
                        and isinstance(payload, dict)
                        and "recaptchaV3Token" in payload
                    ):
                        bind_recaptcha_session_token(current_token)
                        send_fp = session_fingerprint(current_token)
                        payload_token = str(payload.get("recaptchaV3Token") or "").strip()
                        if payload_token:
                            mint_fp = token_session_fingerprint(payload_token)
                            if mint_fp and mint_fp != send_fp:
                                debug_print(
                                    f"♻️ reCAPTCHA token session {mint_fp} != request "
                                    f"session {send_fp}; re-minting..."
                                )
                                payload["recaptchaV3Token"] = ""
                                payload_token = ""
                        if not payload_token:
                            try:
                                minted = await refresh_recaptcha_token(force_new=True)
                            except Exception:
                                minted = None
                            if minted:
                                recaptcha_token = minted
                                payload["recaptchaV3Token"] = minted
                                headers = get_request_headers_with_token(
                                    current_token, recaptcha_token
                                )
                            else:
                                yield _sse_error(
                                    "reCAPTCHA token unavailable; refusing to send an empty token to LMArena.",
                                    "recaptcha_error",
                                    HTTPStatus.SERVICE_UNAVAILABLE,
                                )
                                return
                        debug_print(
                            "📡 reCAPTCHA/session check: "
                            f"mint={token_session_fingerprint(str(payload.get('recaptchaV3Token') or ''))} "
                            f"send={send_fp}"
                        )
                    # Reset response data for each attempt
                    response_text = ""
                    reasoning_text = ""
                    citations = []
                    unhandled_preview: list[str] = []
                    finish_reason = None
                    # Pin this attempt's arena session: any mint below (guard, 403
                    # recovery, 429 backoff) must use the session that sends.
                    bind_recaptcha_session_token(current_token)

                    try:
                        async with AsyncExitStack() as stack:
                            debug_print(
                                f"📡 Sending {http_method} request for streaming (attempt {attempt})..."
                            )
                            stream_context = None
                            transport_used = "httpx"

                            # Userscript proxy is now a backup-only transport.  We check
                            # availability here but defer actually using it until after
                            # browser transports have been attempted.
                            use_userscript = False
                            cfg_now = None
                            userscript_proxy_available = False
                            if (
                                use_browser_transports
                                and not disable_userscript_for_request
                                and not disable_userscript_proxy_env
                            ):
                                try:
                                    cfg_now = get_config()
                                except Exception:
                                    cfg_now = None

                                try:
                                    proxy_active = _userscript_proxy_is_active(cfg_now)
                                except Exception:
                                    proxy_active = False

                                if not proxy_active:
                                    try:
                                        grace_seconds = float(
                                            (cfg_now or {}).get(
                                                "userscript_proxy_grace_seconds", 0.5
                                            )
                                        )
                                    except Exception:
                                        grace_seconds = 0.5
                                    grace_seconds = max(0.0, min(grace_seconds, 2.0))
                                    if grace_seconds > 0:
                                        deadline = time.time() + grace_seconds
                                        while time.time() < deadline:
                                            try:
                                                if _userscript_proxy_is_active(cfg_now):
                                                    proxy_active = True
                                                    break
                                            except Exception:
                                                pass
                                            yield ": keep-alive\n\n"
                                            await asyncio.sleep(0.05)

                                if proxy_active:
                                    userscript_proxy_available = True
                                    debug_print(
                                        "🌐 Userscript Proxy is ACTIVE (will use as backup after browser transports)."
                                    )
                                # Default behavior: mint in-page (higher success rate than side-channel cached tokens).
                                # Optional: allow pre-filling a cached token for speed via config flag.
                                try:
                                    prefill_cached = bool(
                                        (cfg_now or {}).get(
                                            "userscript_proxy_prefill_cached_recaptcha", False
                                        )
                                    )
                                except Exception:
                                    prefill_cached = False
                                if (
                                    prefill_cached
                                    and isinstance(payload, dict)
                                    and not force_proxy_recaptcha_mint
                                    and not str(payload.get("recaptchaV3Token") or "").strip()
                                ):
                                    try:
                                        cached = claim_cached_recaptcha_token()
                                    except Exception:
                                        cached = ""
                                    if cached:
                                        debug_print(
                                            f"🔐 Using cached reCAPTCHA v3 token for proxy (len={len(str(cached))})"
                                        )
                                        payload["recaptchaV3Token"] = cached

                            # Strict models: when we're about to fall back to buffered browser fetch transports (not the
                            # streaming proxy), a side-channel token can avoid hangs while grecaptcha loads in-page.
                            if (
                                stream_context is None
                                and use_browser_transports
                                and not use_userscript
                                and isinstance(payload, dict)
                                and not strict_token_prefill_attempted
                                and not str(payload.get("recaptchaV3Token") or "").strip()
                            ):
                                strict_token_prefill_attempted = True
                                try:
                                    refresh_task = asyncio.create_task(
                                        refresh_recaptcha_token(force_new=True)
                                    )
                                except Exception:
                                    refresh_task = None
                                if refresh_task is not None:
                                    while True:
                                        done, _ = await asyncio.wait({refresh_task}, timeout=1.0)
                                        if refresh_task in done:
                                            break
                                        yield ": keep-alive\n\n"
                                    try:
                                        new_token = refresh_task.result()
                                    except Exception:
                                        new_token = None
                                    if new_token:
                                        payload["recaptchaV3Token"] = new_token

                            if stream_context is None and use_browser_transports:
                                browser_fetch_attempts = 5
                                try:
                                    browser_fetch_attempts = int(
                                        get_config().get("chrome_fetch_recaptcha_max_attempts", 5)
                                    )
                                except Exception:
                                    browser_fetch_attempts = 5

                                # If we have a cached side-channel reCAPTCHA token, prefer passing it into the browser
                                # fetch transports (they will reuse it on the first attempt and only mint in-page if
                                # needed). This helps when in-page grecaptcha is slow/flaky.
                                if (
                                    isinstance(payload, dict)
                                    and not str(payload.get("recaptchaV3Token") or "").strip()
                                ):
                                    try:
                                        cached_token = claim_cached_recaptcha_token()
                                    except Exception:
                                        cached_token = ""
                                    if cached_token:
                                        payload["recaptchaV3Token"] = cached_token

                                async def _try_browser_fetch(
                                    kind: str,
                                    auth_token: str,
                                    max_recaptcha_attempts: int,
                                ) -> BrowserFetchStreamResponse | None:
                                    is_chrome = kind == "chrome"
                                    label = "Chrome" if is_chrome else "Camoufox"
                                    debug_print(
                                        f"{'🌐' if is_chrome else '🦊'} Using {label} fetch transport for streaming..."
                                    )
                                    try:
                                        auth_for_browser = str(auth_token or "").strip()
                                        cand = str(EPHEMERAL_ARENA_AUTH_TOKEN or "").strip()
                                        if cand:
                                            try:
                                                if (
                                                    is_probably_valid_arena_auth_token(cand)
                                                    and not is_arena_auth_token_expired(
                                                        cand, skew_seconds=0
                                                    )
                                                    and (
                                                        not auth_for_browser
                                                        or not is_probably_valid_arena_auth_token(
                                                            auth_for_browser
                                                        )
                                                        or is_arena_auth_token_expired(
                                                            auth_for_browser, skew_seconds=0
                                                        )
                                                    )
                                                ):
                                                    auth_for_browser = cand
                                            except Exception:
                                                auth_for_browser = cand

                                        cfg_key = (
                                            "chrome_fetch_outer_timeout_seconds"
                                            if is_chrome
                                            else "camoufox_fetch_outer_timeout_seconds"
                                        )
                                        default_timeout = 120.0 if is_chrome else 180.0
                                        try:
                                            outer_timeout = float(
                                                get_config().get(cfg_key, default_timeout)
                                            )
                                        except Exception:
                                            outer_timeout = default_timeout
                                        outer_timeout = max(20.0, min(outer_timeout, 300.0))

                                        fetch_fn = (
                                            fetch_lmarena_stream_via_chrome
                                            if is_chrome
                                            else fetch_lmarena_stream_via_camoufox
                                        )
                                        return await asyncio.wait_for(
                                            fetch_fn(
                                                http_method=http_method,
                                                url=url,
                                                payload=payload
                                                if isinstance(payload, dict)
                                                else {},
                                                auth_token=auth_for_browser,
                                                timeout_seconds=120,
                                                max_recaptcha_attempts=max_recaptcha_attempts,
                                            ),
                                            timeout=outer_timeout,
                                        )
                                    except asyncio.TimeoutError:
                                        debug_print(
                                            f"⚠️ {label} fetch transport timed out (launch/nav hang)."
                                        )
                                        return None
                                    except Exception as e:
                                        debug_print(f"⚠️ {label} fetch transport error: {e}")
                                        return None

                                for kind in (
                                    ("chrome", "camoufox")
                                    if prefer_chrome_transport
                                    else ("camoufox", "chrome")
                                ):
                                    task = asyncio.create_task(
                                        _try_browser_fetch(
                                            kind, current_token, browser_fetch_attempts
                                        )
                                    )
                                    async for ka in wait_for_task(task):
                                        yield ka
                                    try:
                                        stream_context = task.result()
                                    except Exception:
                                        stream_context = None
                                    if stream_context is not None:
                                        transport_used = kind
                                        break

                            # Userscript proxy: backup transport after browser transports fail.
                            if (
                                stream_context is None
                                and userscript_proxy_available
                                and not disable_userscript_for_request
                            ):
                                use_userscript = True
                                debug_print(
                                    f"📫 Delegating request to Userscript Proxy (poll active {int(time.time() - last_userscript_poll)}s ago)..."
                                )
                                proxy_auth_token = str(current_token or "").strip()
                                try:
                                    if (
                                        proxy_auth_token
                                        and not str(proxy_auth_token).startswith("base64-")
                                        and is_arena_auth_token_expired(
                                            proxy_auth_token, skew_seconds=0
                                        )
                                    ):
                                        proxy_auth_token = ""
                                except Exception:
                                    pass
                                stream_context = await fetch_via_proxy_queue(
                                    url=url,
                                    payload=payload if isinstance(payload, dict) else {},
                                    http_method=http_method,
                                    timeout_seconds=120,
                                    streaming=True,
                                    auth_token=proxy_auth_token,
                                )
                                if stream_context is None:
                                    debug_print(
                                        "⚠️ Userscript Proxy returned None (timeout?). Falling back to cloudscraper..."
                                    )
                                    use_userscript = False
                                else:
                                    transport_used = "userscript"

                            if stream_context is None:
                                # Last-resort: httpx streaming fallback.
                                client = await stack.enter_async_context(
                                    httpx.AsyncClient(**get_httpx_proxy_kwargs(config))
                                )
                                if http_method == "PUT":
                                    stream_context = client.stream(
                                        "PUT", url, json=payload, headers=headers, timeout=120
                                    )
                                else:
                                    stream_context = client.stream(
                                        "POST", url, json=payload, headers=headers, timeout=120
                                    )
                                transport_used = "httpx"

                            # Userscript proxy jobs report their upstream HTTP status asynchronously.
                            # Wait for the status (or completion) before branching on status_code, while still
                            # keeping the client connection alive.
                            if transport_used == "userscript":
                                proxy_job_id = ""
                                try:
                                    proxy_job_id = str(
                                        getattr(stream_context, "job_id", "") or ""
                                    ).strip()
                                except Exception:
                                    proxy_job_id = ""

                                proxy_job = (
                                    _USERSCRIPT_PROXY_JOBS.get(proxy_job_id)
                                    if proxy_job_id
                                    else None
                                )
                                status_event = None
                                done_event = None
                                picked_up_event = None
                                lines_queue = None
                                if isinstance(proxy_job, dict):
                                    status_event = proxy_job.get("status_event")
                                    done_event = proxy_job.get("done_event")
                                    picked_up_event = proxy_job.get("picked_up_event")
                                    lines_queue = proxy_job.get("lines_queue")

                                if (
                                    isinstance(status_event, asyncio.Event)
                                    and not status_event.is_set()
                                ):
                                    try:
                                        pickup_timeout_seconds = float(
                                            get_config().get(
                                                "userscript_proxy_pickup_timeout_seconds", 10
                                            )
                                        )
                                    except Exception:
                                        pickup_timeout_seconds = 10.0
                                    pickup_timeout_seconds = max(
                                        0.5, min(pickup_timeout_seconds, 15.0)
                                    )

                                    try:
                                        proxy_status_timeout_seconds = float(
                                            get_config().get(
                                                "userscript_proxy_status_timeout_seconds", 30
                                            )
                                        )
                                    except Exception:
                                        proxy_status_timeout_seconds = 30.0
                                    proxy_status_timeout_seconds = max(
                                        5.0, min(proxy_status_timeout_seconds, 300.0)
                                    )

                                    # Time between pickup and the proxy actually starting the upstream fetch. When the
                                    # Camoufox proxy needs to perform anonymous signup / Turnstile preflight, this can
                                    # legitimately take much longer than the upstream-status timeout.
                                    try:
                                        proxy_preflight_timeout_seconds = float(
                                            get_config().get(
                                                "userscript_proxy_preflight_timeout_seconds",
                                                proxy_status_timeout_seconds,
                                            )
                                        )
                                    except Exception:
                                        proxy_preflight_timeout_seconds = (
                                            proxy_status_timeout_seconds
                                        )
                                    proxy_preflight_timeout_seconds = max(
                                        5.0, min(proxy_preflight_timeout_seconds, 600.0)
                                    )

                                    try:
                                        proxy_signup_preflight_timeout_seconds = float(
                                            get_config().get(
                                                "userscript_proxy_signup_preflight_timeout_seconds",
                                                240,
                                            )
                                        )
                                    except Exception:
                                        proxy_signup_preflight_timeout_seconds = 240.0
                                    proxy_signup_preflight_timeout_seconds = max(
                                        proxy_preflight_timeout_seconds,
                                        min(proxy_signup_preflight_timeout_seconds, 900.0),
                                    )

                                    started = time.monotonic()
                                    proxy_status_timed_out = False
                                    while True:
                                        if status_event.is_set():
                                            break
                                        if (
                                            isinstance(done_event, asyncio.Event)
                                            and done_event.is_set()
                                        ):
                                            break
                                        # If the proxy is already streaming lines, don't stall waiting for a separate
                                        # status report.
                                        if (
                                            isinstance(lines_queue, asyncio.Queue)
                                            and not lines_queue.empty()
                                        ):
                                            break
                                        # If an error has already been recorded, stop waiting and let downstream handle it.
                                        try:
                                            if isinstance(proxy_job, dict) and proxy_job.get(
                                                "error"
                                            ):
                                                break
                                        except Exception:
                                            pass

                                        # Abort quickly if the client disconnected.
                                        try:
                                            if await request.is_disconnected():
                                                with suppress(Exception):
                                                    await _finalize_userscript_proxy_job(
                                                        proxy_job_id,
                                                        error="client disconnected",
                                                        remove=True,
                                                    )
                                                return
                                        except Exception:
                                            pass

                                        now_mono = time.monotonic()
                                        elapsed = now_mono - started
                                        picked_up = True
                                        if isinstance(picked_up_event, asyncio.Event):
                                            picked_up = bool(picked_up_event.is_set())

                                        if (not picked_up) and elapsed >= pickup_timeout_seconds:
                                            debug_print(
                                                f"⚠️ Userscript proxy did not pick up job within {int(pickup_timeout_seconds)}s."
                                            )
                                            disable_userscript_for_request = True
                                            with suppress(Exception):
                                                _mark_userscript_proxy_inactive()
                                            with suppress(Exception):
                                                await _finalize_userscript_proxy_job(
                                                    proxy_job_id,
                                                    error="userscript proxy pickup timeout",
                                                    remove=True,
                                                )
                                            proxy_status_timed_out = True
                                            break

                                        if picked_up and isinstance(proxy_job, dict):
                                            pickup_at = proxy_job.get("picked_up_at_monotonic")
                                            try:
                                                pickup_at_mono = float(pickup_at)
                                            except Exception:
                                                pickup_at_mono = 0.0
                                            if pickup_at_mono <= 0:
                                                pickup_at_mono = float(now_mono)
                                                proxy_job["picked_up_at_monotonic"] = pickup_at_mono

                                            upstream_fetch_started_at = proxy_job.get(
                                                "upstream_fetch_started_at_monotonic"
                                            )
                                            try:
                                                upstream_fetch_started_at_mono = float(
                                                    upstream_fetch_started_at
                                                )
                                            except Exception:
                                                upstream_fetch_started_at_mono = 0.0

                                            if upstream_fetch_started_at_mono > 0:
                                                status_elapsed = (
                                                    now_mono - upstream_fetch_started_at_mono
                                                )
                                                if status_elapsed < 0:
                                                    status_elapsed = 0.0
                                                if status_elapsed >= proxy_status_timeout_seconds:
                                                    debug_print(
                                                        f"⚠️ Userscript proxy did not report upstream status within {int(proxy_status_timeout_seconds)}s."
                                                    )
                                                    # Treat the proxy as unavailable for the rest of this request and fall back
                                                    # to other transports (Chrome/Camoufox/httpx). Otherwise we'd keep queuing
                                                    # jobs that will never be picked up and stall for a long time.
                                                    disable_userscript_for_request = True
                                                    with suppress(Exception):
                                                        _mark_userscript_proxy_inactive()
                                                    with suppress(Exception):
                                                        await _finalize_userscript_proxy_job(
                                                            proxy_job_id,
                                                            error="userscript proxy status timeout",
                                                            remove=True,
                                                        )
                                                    proxy_status_timed_out = True
                                                    break
                                            else:
                                                phase = str(proxy_job.get("phase") or "")
                                                preflight_timeout = proxy_preflight_timeout_seconds
                                                if phase == "signup":
                                                    preflight_timeout = (
                                                        proxy_signup_preflight_timeout_seconds
                                                    )
                                                preflight_started_at_mono = pickup_at_mono
                                                if phase == "fetch":
                                                    upstream_started_at = proxy_job.get(
                                                        "upstream_started_at_monotonic"
                                                    )
                                                    try:
                                                        upstream_started_at_mono = float(
                                                            upstream_started_at
                                                        )
                                                    except Exception:
                                                        upstream_started_at_mono = 0.0
                                                    if upstream_started_at_mono > 0:
                                                        preflight_started_at_mono = (
                                                            upstream_started_at_mono
                                                        )

                                                preflight_elapsed = (
                                                    now_mono - preflight_started_at_mono
                                                )
                                                if preflight_elapsed < 0:
                                                    preflight_elapsed = 0.0
                                                if preflight_elapsed >= preflight_timeout:
                                                    phase_note = phase or "unknown"
                                                    debug_print(
                                                        f"⚠️ Userscript proxy did not start upstream fetch within {int(preflight_timeout)}s (phase={phase_note})."
                                                    )
                                                    disable_userscript_for_request = True
                                                    with suppress(Exception):
                                                        _mark_userscript_proxy_inactive()
                                                    with suppress(Exception):
                                                        await _finalize_userscript_proxy_job(
                                                            proxy_job_id,
                                                            error="userscript proxy preflight timeout",
                                                            remove=True,
                                                        )
                                                    proxy_status_timed_out = True
                                                    break

                                        yield ": keep-alive\n\n"
                                        await asyncio.sleep(1.0)

                                    if proxy_status_timed_out:
                                        async for ka in wait_with_keepalive(0.5):
                                            yield ka
                                        continue

                            async with SessionSendGuard(
                                stream_context,
                                before_enter=_ensure_mint_matches_session,
                            ) as response:
                                # Log status with human-readable message
                                log_http_status(response.status_code, "LMArena API Stream")
                                try:
                                    if 200 <= int(response.status_code) < 300:
                                        arena_rate_limiter.note_success(
                                            account_key_for_token(current_token)
                                        )
                                except Exception:
                                    pass

                                # Redirects break SSE streaming and usually indicate an origin change (arena.ai vs
                                # lmarena.ai) or bot-mitigation. Switch to browser transports (userscript proxy when
                                # active) and retry instead of trying to parse the redirect body as stream data.
                                try:
                                    status_int = int(getattr(response, "status_code", 0) or 0)
                                except Exception:
                                    status_int = 0
                                if is_redirect(status_int):
                                    location = redirect_location(response.headers)

                                    if transport_used == "httpx":
                                        debug_print(
                                            f"Upstream returned redirect {status_int} ({location or 'no Location header'}). "
                                            "Enabling browser transports and retrying..."
                                        )
                                        use_browser_transports = True
                                    else:
                                        debug_print(
                                            f"Upstream returned redirect {status_int} ({location or 'no Location header'}). Retrying..."
                                        )

                                    async for ka in wait_with_keepalive(0.5):
                                        yield ka
                                    continue

                                # Check for retry-able errors before processing stream
                                if response.status_code == HTTPStatus.TOO_MANY_REQUESTS:
                                    if retry_budget.note_429():
                                        yield _sse_error(
                                            "Too Many Requests (429) from upstream. Retries exhausted.",
                                            "rate_limit_error",
                                            HTTPStatus.TOO_MANY_REQUESTS,
                                        )
                                        return

                                    retry_after = None
                                    with suppress(Exception):
                                        retry_after = response.headers.get(
                                            "Retry-After"
                                        ) or response.headers.get("retry-after")
                                    arena_rate_limiter.note_429(
                                        account_key_for_token(current_token), retry_after
                                    )
                                    sleep_seconds = await _prepare_429_backoff(
                                        retry_after, attempt, f"Stream attempt {attempt}"
                                    )
                                    if (
                                        time.monotonic() - stream_started_at + float(sleep_seconds)
                                    ) > stream_total_timeout_seconds:
                                        yield _sse_error(
                                            f"Upstream rate limit (429) would exceed stream deadline ({int(sleep_seconds)}s backoff).",
                                            "rate_limit_error",
                                            HTTPStatus.TOO_MANY_REQUESTS,
                                        )
                                        return
                                    async for ka in wait_with_keepalive(sleep_seconds):
                                        yield ka
                                    continue

                                elif response.status_code == HTTPStatus.FORBIDDEN:
                                    # Userscript proxy note:
                                    # The in-page fetch script can report an initial 403 while it mints/retries
                                    # reCAPTCHA (v3 retry + v2 fallback) and may later update the status to 200
                                    # without needing a new proxy job.
                                    if transport_used == "userscript":
                                        proxy_job_id = ""
                                        try:
                                            proxy_job_id = str(
                                                getattr(stream_context, "job_id", "") or ""
                                            ).strip()
                                        except Exception:
                                            proxy_job_id = ""

                                        proxy_job = (
                                            _USERSCRIPT_PROXY_JOBS.get(proxy_job_id)
                                            if proxy_job_id
                                            else None
                                        )
                                        proxy_done_event = None
                                        if isinstance(proxy_job, dict):
                                            proxy_done_event = proxy_job.get("done_event")

                                        # Give the proxy a chance to finish its in-page reCAPTCHA retry path before we
                                        # abandon this response and queue a new job (which can lead to pickup timeouts).
                                        try:
                                            grace_seconds = float(
                                                get_config().get(
                                                    "userscript_proxy_recaptcha_grace_seconds", 25
                                                )
                                            )
                                        except Exception:
                                            grace_seconds = 25.0
                                        grace_seconds = max(0.0, min(grace_seconds, 90.0))

                                        if (
                                            grace_seconds > 0.0
                                            and isinstance(proxy_done_event, asyncio.Event)
                                            and not proxy_done_event.is_set()
                                        ):
                                            # Important: do not enqueue a new proxy job while the current one is still
                                            # running. The internal Camoufox worker is single-threaded and will not pick
                                            # up new jobs until `page.evaluate()` returns.
                                            remaining_budget = float(
                                                stream_total_timeout_seconds
                                            ) - float(time.monotonic() - stream_started_at)
                                            remaining_budget = max(0.0, remaining_budget)
                                            max_wait_seconds = min(
                                                max(float(grace_seconds), 200.0), remaining_budget
                                            )

                                            debug_print(
                                                f"⏳ Userscript proxy reported 403. Waiting up to {int(max_wait_seconds)}s for in-page retry..."
                                            )
                                            async for _ in wait_userscript_proxy_recovery(
                                                response,
                                                proxy_job,
                                                proxy_done_event,
                                                grace_seconds=grace_seconds,
                                                max_wait_seconds=max_wait_seconds,
                                            ):
                                                yield ": keep-alive\n\n"
                                            if response.status_code != HTTPStatus.FORBIDDEN:
                                                debug_print(
                                                    f"✅ Userscript proxy recovered from 403 (status: {response.status_code})."
                                                )

                                    # If the userscript proxy recovered (status changed after in-page retries),
                                    # proceed to normal stream parsing below.
                                    if response.status_code != HTTPStatus.FORBIDDEN:
                                        pass
                                    else:
                                        if retry_budget.note_403():
                                            error_chunk = {
                                                "error": {
                                                    "message": "Forbidden (403) from upstream. Retries exhausted.",
                                                    "type": "forbidden_error",
                                                    "code": HTTPStatus.FORBIDDEN,
                                                }
                                            }
                                            yield f"data: {json.dumps(error_chunk)}\n\n"
                                            yield "data: [DONE]\n\n"
                                            return

                                        body_text = ""
                                        with suppress(Exception):
                                            body_bytes = await response.aread()
                                            body_text = body_bytes.decode("utf-8", errors="replace")

                                        is_recaptcha_failure = detect_recaptcha_failure(body_text)

                                        if transport_used == "userscript":
                                            # The proxy is our only truly streaming browser transport. Prefer retrying
                                            # it with a fresh in-page token mint over switching to buffered browser
                                            # fetch fallbacks (which can stall SSE).
                                            force_proxy_recaptcha_mint = True
                                            if (
                                                is_recaptcha_failure
                                                and retry_budget.note_recaptcha_failure()
                                            ):
                                                debug_print(
                                                    "❌ Too many reCAPTCHA failures in userscript proxy. Failing fast."
                                                )
                                                yield _sse_error(
                                                    "Forbidden: reCAPTCHA validation failed repeatedly in userscript proxy.",
                                                    "recaptcha_error",
                                                    HTTPStatus.FORBIDDEN,
                                                )
                                                return

                                            if isinstance(payload, dict):
                                                payload["recaptchaV3Token"] = ""
                                                payload.pop("recaptchaV2Token", None)

                                            async for ka in wait_with_keepalive(1.5):
                                                yield ka
                                            continue

                                        if is_recaptcha_failure:
                                            retry_budget.note_recaptcha_failure()
                                            if recaptcha_403_last_transport == transport_used:
                                                recaptcha_403_consecutive += 1
                                            else:
                                                recaptcha_403_consecutive = 1
                                                recaptcha_403_last_transport = transport_used

                                            try:
                                                debug_print(
                                                    "Refreshing token (side-channel) after 403..."
                                                )
                                                refresh_task = asyncio.create_task(
                                                    refresh_recaptcha_token(force_new=True)
                                                )
                                                async for ka in wait_for_task(refresh_task):
                                                    yield ka
                                                new_token = refresh_task.result()
                                            except Exception:
                                                new_token = None
                                            if isinstance(payload, dict):
                                                if transport_used in ("chrome", "camoufox"):
                                                    payload["recaptchaV3Token"] = new_token or ""
                                                elif new_token:
                                                    payload["recaptchaV3Token"] = new_token

                                            if (
                                                recaptcha_403_consecutive >= 2
                                                and transport_used == "chrome"
                                            ):
                                                debug_print(
                                                    "Switching to Camoufox-first after repeated Chrome reCAPTCHA failures."
                                                )
                                                use_browser_transports = True
                                                prefer_chrome_transport = False
                                                recaptcha_403_consecutive = 0
                                                recaptcha_403_last_transport = None
                                            elif (
                                                recaptcha_403_consecutive >= 2
                                                and transport_used != "chrome"
                                            ):
                                                debug_print(
                                                    "🌐 Switching to Chrome fetch transport after repeated reCAPTCHA failures."
                                                )
                                                use_browser_transports = True
                                                prefer_chrome_transport = True
                                                recaptcha_403_consecutive = 0
                                                recaptcha_403_last_transport = None

                                            async for ka in wait_with_keepalive(1.5):
                                                yield ka
                                            continue

                                        # If 403 but not recaptcha, might be other auth issue, but let's retry anyway
                                        async for ka in wait_with_keepalive(2.0):
                                            yield ka
                                        continue

                                elif response.status_code == HTTPStatus.UNAUTHORIZED:
                                    debug_print("🔒 Stream token expired")
                                    # Add current token to failed set
                                    failed_tokens.add(current_token)
                                    _mark_token_auth_failed(current_token)

                                    if await _refresh_or_rotate_auth_token(clear_recaptcha=True):
                                        if retry_budget.note_401():
                                            # Every pooled token is an expired session:
                                            # rotation keeps "succeeding" while all of them
                                            # 401. Fail the stream instead of cycling until
                                            # the overall deadline with keep-alives.
                                            debug_print(
                                                "🛑 401 budget exhausted: no usable Arena session left."
                                            )
                                            yield _sse_error(
                                                "Unauthorized: every LMArena session in the pool is expired or invalid. "
                                                "Reconnect an Arena account or paste a fresh token in the bridge dashboard.",
                                                "authentication_error",
                                                HTTPStatus.UNAUTHORIZED,
                                            )
                                            return
                                        async for ka in wait_with_keepalive(1.0):
                                            yield ka
                                        continue
                                    debug_print("No more tokens available for streaming request.")
                                    truncated_hint = (
                                        " Your token looks like a truncated arena-auth-prod-v1.0 chunk missing arena-auth-prod-v1.1."
                                        if is_truncated_arena_auth_token(current_token)
                                        else ""
                                    )
                                    yield _sse_error(
                                        f"Unauthorized: Your LMArena auth token has expired or is invalid.{truncated_hint} "
                                        "Please combine both .0 and .1 chunks or configure email/password auto-refresh in the dashboard.",
                                        "authentication_error",
                                        HTTPStatus.UNAUTHORIZED,
                                    )
                                    return

                                log_http_status(response.status_code, "Stream Connection")
                                response.raise_for_status()

                                # Stream watchdog: producer task + queue (see
                                # _aiter_with_stream_watchdog). wait_for() is applied to
                                # queue.get(), never to the iterator's __anext__; on
                                # timeout the producer/iterator is cancelled and this
                                # attempt abandoned (response closed by the async-with).
                                collector = ArenaStreamCollector(
                                    tools_active=tools_active,
                                    tool_mode=tool_mode,
                                    tool_names=tool_names,
                                )
                                _first_token_timeout = _stream_watchdog_timeout(
                                    "LM_STREAM_FIRST_TOKEN_TIMEOUT",
                                    _DEFAULT_STREAM_FIRST_TOKEN_TIMEOUT_SECONDS,
                                    config_key="stream_first_delta_timeout_seconds",
                                )
                                _idle_timeout = _stream_watchdog_timeout(
                                    "LM_STREAM_IDLE_TIMEOUT",
                                    _DEFAULT_STREAM_IDLE_TIMEOUT_SECONDS,
                                    config_key="stream_idle_timeout_seconds",
                                )
                                try:
                                    async for maybe_line in _aiter_with_stream_watchdog(
                                        response.aiter_lines().__aiter__(),
                                        first_token_timeout=_first_token_timeout,
                                        idle_timeout=_idle_timeout,
                                        overall_deadline=(
                                            stream_started_at
                                            + float(stream_total_timeout_seconds)
                                        ),
                                    ):
                                        if maybe_line is None:
                                            yield ": keep-alive\n\n"
                                            continue

                                        for event in collector.feed(maybe_line):
                                            if event.kind == StreamEvent.CONTENT:
                                                yield _sse_chunk({"content": event.value})
                                            elif event.kind == StreamEvent.REASONING:
                                                yield _sse_chunk(
                                                    {"reasoning_content": event.value}
                                                )
                                            elif event.kind == StreamEvent.TOOL_CALLS:
                                                yield _sse_chunk(
                                                    {
                                                        "tool_calls": [
                                                            {"index": i, **tc}
                                                            for i, tc in enumerate(event.value)
                                                        ]
                                                    }
                                                )
                                            elif event.kind == StreamEvent.FINISH:
                                                yield _sse_chunk(
                                                    {}, finish_reason=event.value
                                                )
                                except _StreamWatchdogTimeout as _wt:
                                    debug_print(
                                        f"⏱️ stream watchdog timeout (attempt {attempt}, "
                                        f"transport={transport_used}): {_wt}"
                                    )
                                    if (
                                        collector.text
                                        or collector.reasoning
                                        or collector.citations
                                    ):
                                        # Partial content already sent to the client;
                                        # retrying would duplicate it. Surface through
                                        # the existing generic stream-error handler.
                                        raise TimeoutError(str(_wt)) from _wt
                                    # Nothing emitted yet: fall through to the
                                    # existing no-content-deltas retry below.

                                # EOF without an ad: finish line: flush buffered
                                # content/tool calls instead of silently dropping them.
                                if collector.finish_reason is None and (
                                    collector.text.strip() or collector.reasoning
                                ):
                                    for event in collector.finalize():
                                        if event.kind == StreamEvent.CONTENT:
                                            yield _sse_chunk({"content": event.value})
                                        elif event.kind == StreamEvent.TOOL_CALLS:
                                            yield _sse_chunk(
                                                {
                                                    "tool_calls": [
                                                        {"index": i, **tc}
                                                        for i, tc in enumerate(event.value)
                                                    ]
                                                }
                                            )
                                        elif event.kind == StreamEvent.FINISH:
                                            yield _sse_chunk(
                                                {}, finish_reason=event.value
                                            )

                                response_text = collector.text
                                reasoning_text = collector.reasoning
                                citations = collector.citations
                                unhandled_preview = collector.unhandled_preview
                                if collector.finish_reason is not None:
                                    finish_reason = collector.finish_reason

                            # If we got no usable deltas, treat it as an upstream failure and retry.
                            if (
                                (not response_text.strip())
                                and (not reasoning_text.strip())
                                and (not citations)
                            ):
                                upstream_hint: str | None = None
                                proxy_status: int | None = None
                                proxy_headers: dict | None = None
                                if transport_used == "userscript":
                                    try:
                                        proxy_job_id = str(
                                            getattr(stream_context, "job_id", "") or ""
                                        ).strip()
                                        proxy_job = _USERSCRIPT_PROXY_JOBS.get(proxy_job_id)
                                        if isinstance(proxy_job, dict):
                                            if proxy_job.get("error"):
                                                upstream_hint = str(proxy_job.get("error") or "")
                                            status = proxy_job.get("status_code")
                                            headers = proxy_job.get("headers")
                                            if isinstance(headers, dict):
                                                proxy_headers = headers
                                            if isinstance(status, int) and int(status) >= 400:
                                                proxy_status = int(status)
                                                upstream_hint = (
                                                    upstream_hint
                                                    or f"Userscript proxy upstream HTTP {int(status)}"
                                                )
                                    except Exception:
                                        pass

                                if not upstream_hint and unhandled_preview:
                                    # Common case: upstream returns a JSON error body (not a0:/ad: lines).
                                    try:
                                        obj = json.loads(unhandled_preview[0])
                                        if isinstance(obj, dict):
                                            upstream_hint = str(
                                                obj.get("error") or obj.get("message") or ""
                                            )
                                    except Exception:
                                        pass

                                    if not upstream_hint:
                                        upstream_hint = unhandled_preview[0][:500]

                                debug_print(
                                    f"⚠️ Stream produced no content deltas (transport={transport_used}, attempt {attempt}). Retrying..."
                                )
                                if getattr(collector, "raw_tail", None):
                                    debug_print(
                                        "   Raw upstream tail: "
                                        + " | ".join(collector.raw_tail[-8:])
                                    )
                                if upstream_hint:
                                    debug_print(f"   Upstream hint: {upstream_hint[:200]}")
                                    if (
                                        "recaptcha" in upstream_hint.lower()
                                        and retry_budget.note_recaptcha_failure()
                                    ):
                                        debug_print(
                                            "❌ Too many reCAPTCHA failures (detected in body). Failing fast."
                                        )
                                        yield _sse_error(
                                            f"Forbidden: reCAPTCHA validation failed. Upstream hint: {upstream_hint[:200]}",
                                            "recaptcha_error",
                                            HTTPStatus.FORBIDDEN,
                                        )
                                        return
                                elif unhandled_preview:
                                    debug_print(
                                        f"   Upstream preview: {unhandled_preview[0][:200]}"
                                    )

                                if retry_budget.note_no_delta():
                                    debug_print(
                                        "❌ Too many attempts with no content produced. Failing fast."
                                    )
                                    yield _sse_error(
                                        f"Upstream failure: The request produced no content after multiple retries. Last hint: {upstream_hint[:200] if upstream_hint else 'None'}",
                                        "upstream_error",
                                        HTTPStatus.BAD_GATEWAY,
                                    )
                                    return

                                if transport_used == "userscript" and proxy_status in (
                                    HTTPStatus.UNAUTHORIZED,
                                    HTTPStatus.FORBIDDEN,
                                ):
                                    if proxy_status == HTTPStatus.UNAUTHORIZED:
                                        debug_print(
                                            "🔒 Userscript proxy upstream 401. Refreshing or re-logging in..."
                                        )
                                        failed_tokens.add(current_token)
                                        _mark_token_auth_failed(current_token)
                                        if not await _refresh_or_rotate_auth_token(
                                            clear_recaptcha=True
                                        ):
                                            truncated_hint = (
                                                " Your token looks like a truncated arena-auth-prod-v1.0 chunk missing arena-auth-prod-v1.1."
                                                if is_truncated_arena_auth_token(current_token)
                                                else ""
                                            )
                                            yield _sse_error(
                                                f"Unauthorized: Your LMArena auth token has expired or is invalid.{truncated_hint} "
                                                "Auto re-login did not recover the session; check Arena email/password in the dashboard or paste a fresh token.",
                                                "authentication_error",
                                                HTTPStatus.UNAUTHORIZED,
                                            )
                                            return

                                    if proxy_status == HTTPStatus.FORBIDDEN:
                                        if retry_budget.note_recaptcha_failure():
                                            debug_print(
                                                "❌ Too many reCAPTCHA failures in userscript proxy. Failing fast."
                                            )
                                            yield _sse_error(
                                                "Forbidden: reCAPTCHA validation failed repeatedly in userscript proxy.",
                                                "recaptcha_error",
                                                HTTPStatus.FORBIDDEN,
                                            )
                                            return
                                        force_proxy_recaptcha_mint = True
                                        debug_print(
                                            "🚫 Userscript proxy upstream 403: retrying userscript (fresh reCAPTCHA)."
                                        )
                                        if isinstance(payload, dict):
                                            payload["recaptchaV3Token"] = ""
                                            payload.pop("recaptchaV2Token", None)

                                    yield ": keep-alive\n\n"
                                    continue

                                # If the proxy upstream is rate-limited, respect Retry-After/backoff.
                                if (
                                    transport_used == "userscript"
                                    and proxy_status == HTTPStatus.TOO_MANY_REQUESTS
                                ):
                                    retry_after = (
                                        proxy_headers.get("retry-after")
                                        or proxy_headers.get("Retry-After")
                                        if isinstance(proxy_headers, dict)
                                        else None
                                    )
                                    sleep_seconds = await _prepare_429_backoff(
                                        retry_after, attempt, "Userscript proxy upstream 429"
                                    )
                                    if (
                                        time.monotonic() - stream_started_at + float(sleep_seconds)
                                    ) > stream_total_timeout_seconds:
                                        yield _sse_error(
                                            f"Upstream rate limit (429) would exceed stream deadline ({int(sleep_seconds)}s backoff).",
                                            "rate_limit_error",
                                            HTTPStatus.TOO_MANY_REQUESTS,
                                        )
                                        return

                                    async for ka in wait_with_keepalive(sleep_seconds):
                                        yield ka
                                else:
                                    # New-session create-evaluation retries must use fresh IDs. Reusing IDs after an
                                    # upstream no-delta/error response can trigger 400 duplicate/invalid request errors.
                                    if (
                                        (not session)
                                        and isinstance(payload, dict)
                                        and http_method.upper() == "POST"
                                        and STREAM_CREATE_EVALUATION_PATH in url
                                    ):
                                        # Keep session UUID generation ahead of message IDs for UUIDv7 ordering.
                                        session_id, _bid = await asyncio.to_thread(
                                            pick_direct_battle_safe_session_id,
                                            target_turns=_bid_dodge_target(get_config()),
                                        )
                                        _log_bid_dodge(_bid)
                                        user_msg_id = str(uuid7())
                                        model_msg_id = str(uuid7())
                                        payload["id"] = session_id
                                        payload["userMessageId"] = user_msg_id
                                        payload["modelAMessageId"] = model_msg_id
                                        payload.pop("modelBMessageId", None)
                                        debug_print(
                                            "🔁 Retrying create-evaluation with fresh session/message IDs."
                                        )
                                    async for ka in wait_with_keepalive(1.5):
                                        yield ka
                                continue

                            # Update session - Store message history with IDs (including reasoning and citations if present)
                            assistant_message = {
                                "id": model_msg_id,
                                "role": "assistant",
                                "content": _redact_inline_data_uris_for_history(
                                    response_text.strip()
                                ),
                            }
                            if reasoning_text:
                                assistant_message["reasoning_content"] = reasoning_text.strip()
                            if citations:
                                # Deduplicate citations by URL
                                unique_citations = []
                                seen_urls = set()
                                for citation in citations:
                                    citation_url = citation.get("url")
                                    if citation_url and citation_url not in seen_urls:
                                        seen_urls.add(citation_url)
                                        unique_citations.append(citation)
                                assistant_message["citations"] = unique_citations

                            if not session:
                                chat_sessions[api_key_str][conversation_id] = {
                                    "conversation_id": session_id,
                                    "model": model_public_name,
                                    "model_id": model_id,
                                    "model_capabilities": model_capabilities,
                                    "last_used": time.time(),
                                    "messages": [
                                        {"id": user_msg_id, "role": "user", "content": prompt, "raw_last_user_fingerprint": raw_last_user_fingerprint},
                                        assistant_message,
                                    ],
                                }
                                _prune_chat_sessions(chat_sessions[api_key_str])
                                debug_print(
                                    f"💾 Saved new session for conversation {conversation_id}"
                                )
                            else:
                                # Append new messages to history
                                _touch_chat_session(session)
                                session["messages"].append(
                                    {"id": user_msg_id, "role": "user", "content": prompt, "raw_last_user_fingerprint": raw_last_user_fingerprint}
                                )
                                session["messages"].append(assistant_message)
                                debug_print(
                                    f"💾 Updated existing session for conversation {conversation_id}"
                                )

                            if (
                                not str(response_text or "").strip()
                                and not str(reasoning_text or "").strip()
                                and not citations
                                and str(finish_reason or "") != "tool_calls"
                            ):
                                debug_print(
                                    "❌ Upstream completed with an empty response; not masking it as success."
                                )
                                yield _sse_error(
                                    "Upstream returned an empty completion (no content, no tool calls).",
                                    "upstream_error",
                                    HTTPStatus.BAD_GATEWAY,
                                )
                                return

                            _clear_token_auth_cooldown(current_token)
                            yield "data: [DONE]\n\n"
                            debug_print(f"✅ Stream completed - {len(response_text)} chars sent")
                            return  # Success, exit retry loop

                    except asyncio.CancelledError:
                        # Client disconnected or server shutdown. Avoid leaking proxy jobs or surfacing noisy uvicorn
                        # "response not completed" warnings on cancellation.
                        try:
                            if transport_used == "userscript":
                                jid = str(getattr(stream_context, "job_id", "") or "").strip()
                                if jid:
                                    await _finalize_userscript_proxy_job(
                                        jid, error="client disconnected", remove=True
                                    )
                        except Exception:
                            pass
                        # Best-effort: tell arena to stop generating so the session's
                        # rate-limit budget isn't spent on a response nobody reads.
                        try:
                            _stop_session = (
                                session["conversation_id"]
                                if session
                                else locals().get("session_id")
                            )
                            _stop_cookie_header = "; ".join(
                                f"{k}={v}"
                                for k, v in _format_arena_auth_cookie_pairs(current_token)
                            )
                            _stop_headers = {
                                "Content-Type": "text/plain;charset=UTF-8",
                                "cookie": _stop_cookie_header,
                            }
                            _dep = str((config or {}).get("arena_web_deployment") or "").strip()
                            if _dep:
                                _stop_headers["x-arena-web-deployment"] = _dep
                                _stop_headers["x-deployment-id"] = _dep
                            if _stop_session and model_msg_id:
                                # Detached: the stream's AnyIO scope is already being
                                # cancelled, so an awaited (even shielded) request may
                                # never leave the box.
                                _stop_task = asyncio.ensure_future(
                                    _post_stream_stop(
                                        _stop_session,
                                        model_msg_id,
                                        dict(_stop_headers),
                                        config,
                                    )
                                )
                                _stop_task.add_done_callback(lambda t: t.exception())
                        except Exception:
                            pass
                        return
                    except httpx.HTTPStatusError as e:
                        # Handle retry-able errors
                        if e.response.status_code == 429:
                            current_retry_attempt += 1
                            if current_retry_attempt > max_retries:
                                error_msg = "LMArena API error 429: Too many requests. Max retries exceeded. Terminating stream."
                                debug_print(f"❌ {error_msg}")
                                error_chunk = {
                                    "error": {
                                        "message": error_msg,
                                        "type": "api_error",
                                        "code": e.response.status_code,
                                    }
                                }
                                yield f"data: {json.dumps(error_chunk)}\n\n"
                                yield "data: [DONE]\n\n"
                                return

                            retry_after_header = e.response.headers.get("Retry-After")
                            sleep_seconds = get_rate_limit_sleep_seconds(
                                retry_after_header, current_retry_attempt
                            )
                            debug_print(
                                f"⏱️ LMArena API returned 429 (Too Many Requests). "
                                f"Retrying in {sleep_seconds} seconds (attempt {current_retry_attempt}/{max_retries})."
                            )
                            async for ka in wait_with_keepalive(sleep_seconds):
                                yield ka
                            continue  # Continue to the next iteration of the while True loop
                        elif e.response.status_code == 403:
                            current_retry_attempt += 1
                            if current_retry_attempt > max_retries:
                                error_msg = "LMArena API error 403: Forbidden. Max retries exceeded. Terminating stream."
                                debug_print(f"❌ {error_msg}")
                                yield _sse_error(error_msg, "api_error", e.response.status_code)
                                return
                            debug_print(
                                f"🚫 LMArena API returned 403 (Forbidden). Retrying with exponential backoff (attempt {current_retry_attempt}/{max_retries})."
                            )
                            async for ka in wait_with_keepalive(
                                get_general_backoff_seconds(current_retry_attempt)
                            ):
                                yield ka
                            continue
                        elif e.response.status_code == 401:
                            failed_tokens.add(current_token)
                            _mark_token_auth_failed(current_token)
                            current_retry_attempt += 1
                            if (
                                current_retry_attempt <= max_retries
                                and await _refresh_or_rotate_auth_token(clear_recaptcha=True)
                            ):
                                async for ka in wait_with_keepalive(1.0):
                                    yield ka
                                continue
                            error_msg = (
                                "LMArena API error 401: Unauthorized and no Arena session could be "
                                "recovered. Configure Arena email/password in the dashboard "
                                "(auto re-login) or paste a fresh token."
                            )
                            debug_print(f"❌ {error_msg}")
                            yield _sse_error(error_msg, "authentication_error", e.response.status_code)
                            return
                        else:
                            body_text = await _upstream_stream_error_detail(e)
                            error_msg = (
                                f"LMArena API error {e.response.status_code}: {body_text[:800]}"
                                if body_text
                                else f"LMArena API error: {e.response.status_code}"
                            )
                            debug_print(f"❌ {error_msg}")
                            yield _sse_error(error_msg, "api_error", e.response.status_code)
                            return
                    except Exception as e:
                        debug_print(f"❌ Stream error: {str(e)}")
                        yield _sse_error(str(e), "internal_error")
                        return

            return StreamingResponse(generate_stream(), media_type="text/event-stream")

        # Handle non-streaming mode with retry
        direct_recaptcha_failed = False
        try:
            response = None
            if time.time() - last_userscript_poll < 15:
                debug_print("🌐 Userscript Proxy is ACTIVE. Delegating non-streaming request...")
                response = await fetch_via_proxy_queue(
                    url=url,
                    payload=payload if isinstance(payload, dict) else {},
                    http_method=http_method,
                    timeout_seconds=120,
                    auth_token=current_token,
                )
                if response and response.status_code == HTTPStatus.FORBIDDEN:
                    debug_print(
                        "⚠️ Userscript Proxy returned 403. Falling back to direct/browser retry..."
                    )
                    response = None
                elif response:
                    # Raise for status to trigger the standard error handling block below if needed
                    response.raise_for_status()
                else:
                    debug_print("⚠️ Userscript Proxy returned None. Falling back...")

            if response is None:
                if strict_chrome_fetch_model or force_browser_transports_in_stream:
                    debug_print(
                        f"🌐 Using Chrome fetch transport for non-streaming strict model ({model_public_name})..."
                    )
                    # Chrome fetch transport has its own internal reCAPTCHA retries,
                    # but we add an outer loop here to handle token rotation (401) and rate limits (429).
                    max_chrome_retries = 3
                    for chrome_attempt in range(max_chrome_retries):
                        response = await fetch_lmarena_stream_via_chrome(
                            http_method=http_method,
                            url=url,
                            payload=payload if isinstance(payload, dict) else {},
                            auth_token=current_token,
                            timeout_seconds=120,
                        )

                        if response is None:
                            debug_print(
                                f"⚠️ Chrome fetch transport failed (attempt {chrome_attempt + 1}). Trying Camoufox..."
                            )
                            response = await fetch_lmarena_stream_via_camoufox(
                                http_method=http_method,
                                url=url,
                                payload=payload if isinstance(payload, dict) else {},
                                auth_token=current_token,
                                timeout_seconds=120,
                            )
                            if response is None:
                                break  # Critical error

                        if response.status_code == HTTPStatus.UNAUTHORIZED:
                            debug_print(
                                f"🔒 Token {current_token[:20]}... expired in Chrome fetch (attempt {chrome_attempt + 1})"
                            )
                            failed_tokens.add(current_token)
                            _mark_token_auth_failed(current_token)
                            # (Pruning disabled)
                            if chrome_attempt < max_chrome_retries - 1:
                                if await _refresh_or_rotate_auth_token():
                                    continue
                                break
                        elif response.status_code == HTTPStatus.TOO_MANY_REQUESTS:
                            debug_print(
                                f"⏱️  Rate limit in Chrome fetch (attempt {chrome_attempt + 1})"
                            )
                            if chrome_attempt < max_chrome_retries - 1:
                                sleep_seconds = get_rate_limit_sleep_seconds(
                                    response.headers.get("Retry-After"), chrome_attempt
                                )
                                await asyncio.sleep(sleep_seconds)
                                continue

                        # If success or non-retryable error, break and use this response
                        break
                else:
                    try:
                        response = await make_request_with_retry(url, payload, http_method)
                    except (httpx.HTTPStatusError, requests.exceptions.HTTPError) as http_err:
                        if (
                            getattr(http_err.response, "status_code", None) == HTTPStatus.FORBIDDEN
                            and "recaptcha"
                            in str(getattr(http_err.response, "text", "") or "").lower()
                        ):
                            debug_print(
                                "🌐 Direct HTTP hit reCAPTCHA 403; falling back to Chrome fetch..."
                            )
                            direct_recaptcha_failed = True

                            async def fetch_fallback(token):
                                return await fetch_lmarena_stream_via_chrome(
                                    http_method=http_method,
                                    url=url,
                                    payload={**payload, "recaptchaV3Token": ""},
                                    auth_token=token,
                                    timeout_seconds=120,
                                )

                            response = await fetch_fallback(current_token)
                            if response is None:
                                raise
                            if response.status_code == HTTPStatus.UNAUTHORIZED:
                                refreshed = await try_refresh_arena_auth_token(
                                    current_token, same_account_only=True
                                )
                                if refreshed and refreshed != current_token:
                                    retry = await fetch_fallback(refreshed)
                                    if retry is not None:
                                        current_token = refreshed
                                        response = retry
                        else:
                            raise

            if response is None:
                debug_print("⚠️ Browser transports returned None; falling back to direct httpx.")
                response = await make_request_with_retry(url, payload, http_method)

            if response is None:
                raise HTTPException(
                    status_code=502,
                    detail="Failed to fetch response from LMArena (transport returned None)",
                )

            log_http_status(response.status_code, "LMArena API Response")
            if getattr(response, "status_code", 200) >= 400 and hasattr(
                response, "raise_for_status"
            ):
                response.raise_for_status()
            _clear_token_auth_cooldown(current_token)

            # Buffer the body: async streaming responses expose aread(), while
            # cloudscraper/requests responses already hold the body in .content.
            if hasattr(response, "aread"):
                response_bytes = await response.aread()
            else:
                response_bytes = response.content
            response_text_body = response_bytes.decode("utf-8", errors="replace")

            debug_print(f"📏 Response length: {len(response_text_body)} characters")
            debug_print(f"📋 Response headers: {dict(response.headers)}")

            debug_print("🔍 Processing response...")
            debug_print(f"📄 First 500 chars of response:\n{response_text_body[:500]}")

            # Process response in lmarena format
            # Format: ag:"thinking" for reasoning, a0:"text chunk" for content, ac:{...} for citations, ad:{...} for metadata
            collector = ArenaStreamCollector(tools_active=False)
            error_message = None
            debug_print("📊 Parsing response lines...")
            for line in response_text_body.splitlines():
                collector.feed(line)

            response_text = collector.text
            reasoning_text = collector.reasoning
            citations = collector.citations
            finish_reason = collector.finish_reason
            if collector.errors:
                error_message = collector.errors[-1]
            line_count = collector.lines_seen
            text_chunks_found = collector.text_chunks
            reasoning_chunks_found = collector.reasoning_chunks
            citation_chunks_found = collector.citation_chunks
            metadata_found = collector.metadata_entries

            debug_print("\n📊 Parsing Summary:")
            debug_print(f"  - Total lines: {line_count}")
            debug_print(f"  - Reasoning chunks found: {reasoning_chunks_found}")
            debug_print(f"  - Text chunks found: {text_chunks_found}")
            debug_print(f"  - Citation chunks found: {citation_chunks_found}")
            debug_print(f"  - Metadata entries: {metadata_found}")
            debug_print(f"  - Final response length: {len(response_text)} chars")
            debug_print(f"  - Final reasoning length: {len(reasoning_text)} chars")
            debug_print(f"  - Citations found: {len(citations)}")
            debug_print(f"  - Finish reason: {finish_reason}")

            if not response_text:
                debug_print("\n⚠️  WARNING: Empty response text!")
                debug_print(f"📄 Full raw response:\n{response_text_body}")
                if error_message:
                    error_detail = f"LMArena API error: {error_message}"
                    print(f"❌ {error_detail}")
                else:
                    error_detail = "LMArena API returned an empty completion (no content, no tool calls). This could be due to: invalid auth token, expired cf_clearance, model unavailable, or API rate limiting."
                    debug_print(f"❌ {error_detail}")
                # A dict with an "error" key would be serialized as HTTP 200, which
                # clients (and users) read as an empty success. Surface it properly.
                raise HTTPException(
                    status_code=HTTPStatus.BAD_GATEWAY,
                    detail=error_detail,
                )
            else:
                debug_print(f"✅ Response text preview: {response_text[:200]}...")

            # Update session - Store message history with IDs (including reasoning and citations if present)
            assistant_message = {
                "id": model_msg_id,
                "role": "assistant",
                "content": _redact_inline_data_uris_for_history(response_text.strip()),
            }
            if reasoning_text:
                assistant_message["reasoning_content"] = reasoning_text.strip()
            if citations:
                # Deduplicate citations by URL
                unique_citations = []
                seen_urls = set()
                for citation in citations:
                    citation_url = citation.get("url")
                    if citation_url and citation_url not in seen_urls:
                        seen_urls.add(citation_url)
                        unique_citations.append(citation)
                assistant_message["citations"] = unique_citations

            if not session:
                chat_sessions[api_key_str][conversation_id] = {
                    "conversation_id": session_id,
                    "model": model_public_name,
                    "model_id": model_id,
                    "model_capabilities": model_capabilities,
                    "last_used": time.time(),
                    "messages": [
                        {"id": user_msg_id, "role": "user", "content": prompt, "raw_last_user_fingerprint": raw_last_user_fingerprint},
                        assistant_message,
                    ],
                }
                _prune_chat_sessions(chat_sessions[api_key_str])
                debug_print(f"💾 Saved new session for conversation {conversation_id}")
            else:
                # Append new messages to history
                _touch_chat_session(session)
                session["messages"].append(
                    {"id": user_msg_id, "role": "user", "content": prompt, "raw_last_user_fingerprint": raw_last_user_fingerprint}
                )
                session["messages"].append(assistant_message)
                debug_print(f"💾 Updated existing session for conversation {conversation_id}")

            # Build message object with reasoning, tool_calls, and citations if present
            parsed_tool_calls: list[dict] = []
            final_text = response_text.strip()
            if tools_active:
                final_text, parsed_tool_calls = parse_tool_calls_from_text(
                    final_text, mode=tool_mode, allowed_names=tool_names
                )
            message_obj: dict[str, Any] = {
                "role": "assistant",
                "content": final_text if (final_text or not parsed_tool_calls) else None,
            }
            if parsed_tool_calls:
                message_obj["tool_calls"] = parsed_tool_calls
                finish_reason = "tool_calls"
            if reasoning_text:
                message_obj["reasoning_content"] = reasoning_text.strip()
            if citations:
                # Deduplicate citations by URL
                unique_citations = []
                seen_urls = set()
                for citation in citations:
                    citation_url = citation.get("url")
                    if citation_url and citation_url not in seen_urls:
                        seen_urls.add(citation_url)
                        unique_citations.append(citation)
                message_obj["citations"] = unique_citations

                # Add citations as markdown footnotes
                if unique_citations:
                    footnotes = "\n\n---\n\n**Sources:**\n\n"
                    for i, citation in enumerate(unique_citations, 1):
                        title = citation.get("title", "Untitled")
                        url = citation.get("url", "")
                        footnotes += f"{i}. [{title}]({url})\n"
                    message_obj["content"] = response_text.strip() + footnotes

            # Image models already have markdown formatting from parsing
            # No additional conversion needed

            # Calculate token counts (including reasoning tokens)
            prompt_tokens = len(prompt)
            completion_tokens = len(response_text)
            reasoning_tokens = len(reasoning_text)
            total_tokens = prompt_tokens + completion_tokens + reasoning_tokens

            # Build usage object with reasoning tokens if present
            usage_obj = {
                "prompt_tokens": prompt_tokens,
                "completion_tokens": completion_tokens,
                "total_tokens": total_tokens,
            }
            if reasoning_tokens > 0:
                usage_obj["reasoning_tokens"] = reasoning_tokens

            # Never mask an empty upstream completion as a successful response.
            if (
                not str(message_obj.get("content") or "").strip()
                and not message_obj.get("tool_calls")
                and not str(message_obj.get("reasoning_content") or "").strip()
                and not message_obj.get("citations")
            ):
                debug_print(
                    "❌ Upstream returned an empty completion; surfacing an error instead of an empty success."
                )
                raise HTTPException(
                    status_code=HTTPStatus.BAD_GATEWAY,
                    detail="Upstream returned an empty completion (no content, no tool calls).",
                )

            final_response = {
                "id": f"chatcmpl-{uuid.uuid4()}",
                "object": "chat.completion",
                "created": int(time.time()),
                "model": model_public_name,
                "conversation_id": conversation_id,
                "choices": [
                    {"index": 0, "message": message_obj, "finish_reason": finish_reason or "stop"}
                ],
                "usage": usage_obj,
            }

            debug_print("\n✅ REQUEST COMPLETED SUCCESSFULLY")
            debug_print("=" * 80 + "\n")

            return final_response

        except (httpx.HTTPStatusError, requests.exceptions.HTTPError) as e:
            # Log error status
            log_http_status(e.response.status_code, "Error Response")

            # Try to parse JSON error response from LMArena
            lmarena_error = None
            try:
                error_body = e.response.json()
                if isinstance(error_body, dict):
                    lmarena_error = error_body.get("error") or error_body.get("message")
                    if lmarena_error:
                        debug_print(f"📛 LMArena error message: {lmarena_error}")
            except Exception:
                pass

            # Provide user-friendly error messages
            if e.response.status_code == HTTPStatus.TOO_MANY_REQUESTS:
                error_detail = "Rate limit exceeded on LMArena. Please try again in a few moments."
                error_type = "rate_limit_error"
            elif e.response.status_code == HTTPStatus.UNAUTHORIZED:
                prefix = f"Unauthorized: {lmarena_error}." if lmarena_error else "Unauthorized:"
                error_detail = f"{prefix} Arena did not accept the session."
                if direct_recaptcha_failed:
                    error_detail += (
                        " Direct HTTP returned 403 (reCAPTCHA); the browser fallback returned 401."
                    )
                if is_truncated_arena_auth_token(current_token):
                    error_detail += " The token looks incomplete. Combine arena-auth-prod-v1.0 and arena-auth-prod-v1.1."
                else:
                    error_detail += " Check the signed-in Arena session in the dashboard."
                error_type = "authentication_error"
            elif e.response.status_code == HTTPStatus.FORBIDDEN:
                error_detail = f"Forbidden: Access to this resource is denied. {e.response.text}"
                error_type = "forbidden_error"
            elif e.response.status_code == HTTPStatus.NOT_FOUND:
                error_detail = "Not Found: The requested resource doesn't exist."
                error_type = "not_found_error"
            elif e.response.status_code == HTTPStatus.BAD_REQUEST:
                # Use LMArena's error message if available
                if lmarena_error:
                    error_detail = f"Bad Request: {lmarena_error}"
                else:
                    error_detail = f"Bad Request: Invalid request parameters. {e.response.text}"
                error_type = "bad_request_error"
            elif e.response.status_code >= 500:
                error_detail = f"Server Error: LMArena API returned {e.response.status_code}"
                error_type = "server_error"
            else:
                error_detail = f"LMArena API error {e.response.status_code}: {e.response.text}"
                error_type = "upstream_error"

            print("\n❌ HTTP STATUS ERROR")
            print(f"📛 Error detail: {error_detail}")
            print(f"📤 Request URL: {url}")
            debug_print(f"📤 Request payload (truncated): {json.dumps(payload, indent=2)[:500]}")
            debug_print(f"📥 Response text: {e.response.text[:500]}")
            print("=" * 80 + "\n")

            # Return OpenAI-compatible error response
            return {
                "error": {
                    "message": error_detail,
                    "type": error_type,
                    "code": f"http_{e.response.status_code}",
                }
            }

        except (httpx.TimeoutException, requests.exceptions.Timeout):
            print("\n⏱️  TIMEOUT ERROR")
            print("📛 Request timed out after 120 seconds")
            print(f"📤 Request URL: {url}")
            print("=" * 80 + "\n")
            # Return OpenAI-compatible error response
            return {
                "error": {
                    "message": "Request to LMArena API timed out after 120 seconds",
                    "type": "timeout_error",
                    "code": "request_timeout",
                }
            }

        except HTTPException:
            raise

        except Exception as e:
            print("\n❌ UNEXPECTED ERROR IN HTTP CLIENT")
            print(f"📛 Error type: {type(e).__name__}")
            print(f"📛 Error message: {str(e)}")
            print(f"📤 Request URL: {url}")
            print("=" * 80 + "\n")
            # Return OpenAI-compatible error response
            return {
                "error": {
                    "message": f"Unexpected error: {str(e)}",
                    "type": "internal_error",
                    "code": type(e).__name__.lower(),
                }
            }

    except HTTPException:
        raise
    except Exception as e:
        print("\n❌ TOP-LEVEL EXCEPTION")
        print(f"📛 Error type: {type(e).__name__}")
        print(f"📛 Error message: {str(e)}")
        print("=" * 80 + "\n")
        raise HTTPException(status_code=500, detail=f"Internal server error: {str(e)}") from e


# Anthropic API Models


class AnthropicMessageRequest(BaseModel):
    model: str
    messages: list[dict[str, Any]]
    max_tokens: int
    system: Any | None = None
    temperature: float | None = None
    stream: bool | None = False
    tools: list[dict[str, Any]] | None = None
    tool_choice: Any | None = None
    thinking: dict[str, Any] | None = None
    metadata: dict[str, Any] | None = None


@app.post("/api/v1/messages")
async def anthropic_messages(
    request: AnthropicMessageRequest,
    raw_request: Request,
    api_key: dict = Depends(rate_limit_api_key),
):
    """
    Anthropic Messages API endpoint.
    Translates Anthropic-style requests to OpenAI-style and processes through LMArena.
    """
    debug_print("\n" + "=" * 80)
    debug_print("🟣 ANTHROPIC MESSAGES REQUEST RECEIVED")
    debug_print("=" * 80)
    debug_print(f"🤖 Model: {request.model}")
    debug_print(f"💬 Messages: {len(request.messages)}")
    debug_print(f"🌊 Stream: {request.stream}")

    openai_body = anthropic_to_openai_request(request)
    openai_messages = openai_body["messages"]
    debug_print("📦 Converted to OpenAI format")

    # Create a mock request object for the chat completions handler
    class MockRequest:
        def __init__(self, body):
            self._body = body

        async def json(self):
            return self._body

        async def is_disconnected(self):
            return await raw_request.is_disconnected()

    mock_request = MockRequest(openai_body)

    if request.stream:
        # Streaming response - convert OpenAI SSE to Anthropic format
        async def anthropic_stream_generator():
            message_id = f"msg_{uuid.uuid4()}"
            accumulated_text = ""
            emitted_tool_calls: list[dict[str, Any]] = []
            buffer = ""
            block_idx = 0
            text_block_started = False

            yield f"event: message_start\ndata: {json.dumps({'type': 'message_start', 'message': {'id': message_id, 'type': 'message', 'role': 'assistant', 'content': [], 'model': request.model, 'stop_reason': None, 'usage': {'input_tokens': sum(len(str(m.get('content', ''))) for m in openai_messages), 'output_tokens': 0}}})}\n\n"

            try:
                result = await api_chat_completions(mock_request, api_key)

                if isinstance(result, dict) and result.get("error"):
                    yield f"event: error\ndata: {json.dumps({'type': 'error', 'error': {'message': result['error'].get('message', 'Unknown error'), 'type': result['error'].get('type', 'invalid_request_error')}})}\n\n"
                    return

                if isinstance(result, StreamingResponse):
                    async for chunk in result.body_iterator:
                        chunk_str = (
                            chunk.decode("utf-8") if isinstance(chunk, bytes) else str(chunk)
                        )
                        buffer += chunk_str
                        while "\n" in buffer:
                            line, buffer = buffer.split("\n", 1)
                            line = line.strip()
                            if not line.startswith("data: "):
                                continue
                            data = line[6:]
                            if data == "[DONE]":
                                break
                            try:
                                chunk_data = json.loads(data)
                                delta = chunk_data.get("choices", [{}])[0].get("delta", {})
                                if "content" in delta and delta["content"]:
                                    if not text_block_started:
                                        yield f"event: content_block_start\ndata: {json.dumps({'type': 'content_block_start', 'index': block_idx, 'content_block': {'type': 'text', 'text': ''}})}\n\n"
                                        text_block_started = True
                                    content = delta["content"]
                                    accumulated_text += content
                                    yield f"event: content_block_delta\ndata: {json.dumps({'type': 'content_block_delta', 'index': block_idx, 'delta': {'type': 'text_delta', 'text': content}})}\n\n"
                                if delta.get("tool_calls"):
                                    emitted_tool_calls.extend(delta["tool_calls"])
                            except json.JSONDecodeError:
                                continue
                else:
                    yield f"event: error\ndata: {json.dumps({'type': 'error', 'error': {'message': 'Unexpected non-streaming response from API', 'type': 'internal_error'}})}\n\n"
                    return

            except Exception as e:
                yield f"event: error\ndata: {json.dumps({'type': 'error', 'error': {'message': str(e), 'type': 'internal_error'}})}\n\n"
                return

            if text_block_started:
                yield f"event: content_block_stop\ndata: {json.dumps({'type': 'content_block_stop', 'index': block_idx})}\n\n"
                block_idx += 1

            for tc in emitted_tool_calls:
                fn = tc.get("function") or {}
                raw_args = fn.get("arguments", "{}")
                yield f"event: content_block_start\ndata: {json.dumps({'type': 'content_block_start', 'index': block_idx, 'content_block': {'type': 'tool_use', 'id': tc.get('id', f'toolu_{uuid.uuid4().hex[:24]}'), 'name': fn.get('name', ''), 'input': {}}})}\n\n"
                yield f"event: content_block_delta\ndata: {json.dumps({'type': 'content_block_delta', 'index': block_idx, 'delta': {'type': 'input_json_delta', 'partial_json': raw_args if isinstance(raw_args, str) else json.dumps(raw_args)}})}\n\n"
                yield f"event: content_block_stop\ndata: {json.dumps({'type': 'content_block_stop', 'index': block_idx})}\n\n"
                block_idx += 1

            stop_reason = "tool_use" if emitted_tool_calls else "end_turn"
            yield f"event: message_delta\ndata: {json.dumps({'type': 'message_delta', 'delta': {'stop_reason': stop_reason}, 'usage': {'output_tokens': len(accumulated_text)}})}\n\n"
            yield f"event: message_stop\ndata: {json.dumps({'type': 'message_stop'})}\n\n"

        return StreamingResponse(
            anthropic_stream_generator(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "Connection": "keep-alive",
                "X-Accel-Buffering": "no",
            },
        )
    else:
        # Non-streaming response
        result = await api_chat_completions(mock_request, api_key)

        if isinstance(result, StreamingResponse):
            # Read streaming response
            full_text = ""
            async for chunk in result.body_iterator:
                chunk_str = chunk.decode("utf-8") if isinstance(chunk, bytes) else str(chunk)
                for line in chunk_str.strip().split("\n"):
                    if line.startswith("data: "):
                        data = line[6:]
                        if data == "[DONE]":
                            break
                        try:
                            chunk_data = json.loads(data)
                            delta = chunk_data.get("choices", [{}])[0].get("delta", {})
                            if "content" in delta:
                                full_text += delta["content"]
                        except json.JSONDecodeError:
                            continue

            return {
                "id": f"msg_{uuid.uuid4()}",
                "type": "message",
                "role": "assistant",
                "content": [{"type": "text", "text": full_text}],
                "model": request.model,
                "stop_reason": "end_turn",
                "usage": {"input_tokens": 0, "output_tokens": len(full_text.split())},
            }

        if isinstance(result, dict) and "error" in result:
            raise HTTPException(
                status_code=400, detail=result["error"].get("message", "Unknown error")
            )

        return openai_response_to_anthropic(result, request.model)


if __name__ == "__main__":
    # Avoid crashes on Windows consoles with non-UTF8 code pages (e.g., GBK) when printing emojis.
    try:
        import sys

        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

    HOST = os.environ.get("HOST", "localhost")
    SHUTDOWN_GRACE_SECONDS = 3
    print("=" * 60)
    print("🚀 LMArena Bridge Server Starting...")
    print("=" * 60)
    print(f"📍 Dashboard: http://{HOST}:{PORT}/dashboard")
    print(f"🔐 Login: http://{HOST}:{PORT}/login")
    print(f"📚 API Base URL: http://{HOST}:{PORT}/api/v1")
    print("=" * 60)
    # Bound graceful shutdown: with open SSE streams uvicorn otherwise waits forever
    # for connections to close, and launchd has to SIGKILL the job (restart window).
    uvicorn.run(
        app,
        host=HOST,
        port=PORT,
        timeout_graceful_shutdown=SHUTDOWN_GRACE_SECONDS,
    )
