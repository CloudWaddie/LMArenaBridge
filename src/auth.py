"""
Auth token management for LMArenaBridge.

Handles:
- Token decode/encode (base64 session, JWT)
- Token expiry detection
- Token refresh (via LMArena HTTP and Supabase)
- Round-robin token selection (get_next_auth_token)
- Token removal
- Browser session cookie helpers
- Supabase anon key extraction

Globals _m().EPHEMERAL_ARENA_AUTH_TOKEN, _m().SUPABASE_ANON_KEY, _m().current_token_index are owned
by main.py and accessed here via late imports (from . import main as _main) so that
test patches on main.X continue to work.
"""

import asyncio
import base64
import contextlib
import hashlib
import json
import os
import re
import time
from functools import partial
from urllib.parse import quote, unquote, urlsplit, urlunsplit

import httpx
import requests
from fastapi import HTTPException


def _m():
    """Late import of main module so tests can patch main.X and it is reflected here."""
    from . import main

    return main


ARENA_AUTH_COOKIE_CHUNK_SIZE = 3180
_ARENA_AUTH_COOKIE_PAIR_RE = re.compile(r"(?:^|[;\s])(arena-auth-prod-v1(?:\.(\d+))?)=([^;\s]+)")


def _format_arena_auth_cookie_pairs(token: str) -> list[tuple[str, str]]:
    """
    Format an arena auth token as cookie (name, value) pairs.
    Long tokens (> 3180 bytes) are split into numbered chunks matching @supabase/ssr.
    """
    token = str(token or "").strip()
    if not token:
        return []
    if len(token) > ARENA_AUTH_COOKIE_CHUNK_SIZE:
        return [
            (f"arena-auth-prod-v1.{idx}", token[i : i + ARENA_AUTH_COOKIE_CHUNK_SIZE])
            for idx, i in enumerate(range(0, len(token), ARENA_AUTH_COOKIE_CHUNK_SIZE))
        ]
    return [("arena-auth-prod-v1", token)]


def is_truncated_arena_auth_token(token: str) -> bool:
    """
    Return True when `token` looks like an incomplete `base64-...` auth cookie
    (for example, only `arena-auth-prod-v1.0` without `arena-auth-prod-v1.1`).
    """
    tok = str(token or "").strip()
    if not tok.startswith("base64-"):
        return False
    return _decode_arena_auth_session_token(tok) is None


def normalize_arena_auth_token_input(raw: str) -> str:
    """
    Normalize a user-pasted auth token into a single `arena-auth-prod-v1` value.

    Supports:
    - Plain combined `base64-...` value
    - Raw `Cookie` header or `arena-auth-prod-v1.0=...; arena-auth-prod-v1.1=...`
    - JSON cookie export arrays (e.g. Cookie-Editor / EditThisCookie)
    - Multi-line / whitespace-separated `.0` + `.1` chunks pasted together
    """
    text = str(raw or "").strip()
    if not text:
        return ""

    # 1) JSON cookie export array: [{"name": "arena-auth-prod-v1.0", "value": "..."}, ...]
    if text.startswith("[") and text.endswith("]"):
        try:
            parsed = json.loads(text)
            if isinstance(parsed, list):
                combined = _combine_split_arena_auth_cookies(
                    [c for c in parsed if isinstance(c, dict)]
                )
                if combined:
                    return combined
                for c in parsed:
                    if isinstance(c, dict) and str(c.get("name") or "") == "arena-auth-prod-v1":
                        val = str(c.get("value") or "").strip()
                        if val:
                            return val
        except Exception:
            pass

    # 2) Cookie header / name=value pairs containing arena-auth-prod-v1(.N)=...
    matches = _ARENA_AUTH_COOKIE_PAIR_RE.findall(text)
    if matches:
        chunks: dict[int, str] = {}
        base_val = ""
        for name, idx_str, val in matches:
            val = val.strip().strip('"').strip("'")
            if not val:
                continue
            if idx_str and idx_str.isdigit():
                chunks[int(idx_str)] = val
            elif name == "arena-auth-prod-v1" and not base_val:
                base_val = val
        if chunks:
            return "".join(chunks[i] for i in sorted(chunks))
        if base_val:
            return base_val

    # 3) Multi-line / whitespace-separated chunks (e.g. user pasted .0 then .1)
    if any(ch.isspace() for ch in text):
        joined = "".join(text.split())
        if joined.startswith("base64-") and _decode_arena_auth_session_token(joined) is not None:
            return joined

    return text


def _combine_split_token_entries(tokens: list[str]) -> list[str]:
    """
    If `tokens` contains a truncated `base64-...` entry (.0) followed by one or more
    continuation entries (.1, .2, ...) that decode to a valid session when concatenated,
    merge them into a single token entry.
    """
    out: list[str] = []
    i = 0
    n = len(tokens)
    while i < n:
        cur = tokens[i]
        if cur.startswith("base64-") and _decode_arena_auth_session_token(cur) is None:
            merged = cur
            j = i + 1
            found = False
            while j < n and not tokens[j].startswith("base64-"):
                merged += tokens[j]
                if _decode_arena_auth_session_token(merged) is not None:
                    out.append(merged)
                    i = j + 1
                    found = True
                    break
                j += 1
            if found:
                continue
        out.append(cur)
        i += 1
    return out


def canonicalize_auth_tokens(tokens: object) -> list[str]:
    """Normalize configured auth token entries and merge separately stored `.0`/`.1` chunks."""
    if not isinstance(tokens, list):
        return []
    normalized = [
        normalize_arena_auth_token_input(str(t or "")) for t in tokens if str(t or "").strip()
    ]
    return _combine_split_token_entries([t for t in normalized if t])


def _combine_split_arena_auth_cookies(cookies: list[dict]) -> str | None:
    """
    Combine split arena-auth-prod-v1.<n> cookies into a single value.
    Signed-in Supabase SSR sessions exceed 3180 bytes and are split across numbered chunks.
    """
    parts: dict[int, str] = {}
    for cookie in cookies or []:
        name = str(cookie.get("name") or "")
        if name.startswith("arena-auth-prod-v1."):
            suffix = name.rsplit(".", 1)[1]
            val = str(cookie.get("value") or "")
            if suffix.isdigit() and val:
                parts[int(suffix)] = val
    if parts:
        combined = "".join(parts[i] for i in sorted(parts)).strip()
        return combined if combined else None
    return None


def _capture_ephemeral_arena_auth_token_from_cookies(cookies: list[dict]) -> None:
    """
    Capture the current `arena-auth-prod-v1` cookie value into an in-memory global.

    This keeps the bridge usable even if the user hasn't pasted tokens into config.json,
    while still honoring `persist_arena_auth_cookie` for persistence.
    """
    try:
        best: str | None = None
        fallback: str | None = None

        # First try to combine split cookies (.0 and .1)
        combined = _combine_split_arena_auth_cookies(cookies)
        if combined:
            try:
                if not is_arena_auth_token_expired(combined, skew_seconds=0):
                    _m().EPHEMERAL_ARENA_AUTH_TOKEN = combined
                    return
                fallback = combined  # It's expired, but a candidate for fallback.
            except Exception:
                # If expiry check fails, treat it as a valid token and return.
                _m().EPHEMERAL_ARENA_AUTH_TOKEN = combined
                return

        for cookie in cookies or []:
            if str(cookie.get("name") or "") != "arena-auth-prod-v1":
                continue
            value = str(cookie.get("value") or "").strip()
            if not value:
                continue
            if fallback is None:
                fallback = value
            try:
                if not is_arena_auth_token_expired(value, skew_seconds=0):
                    best = value
                    break
            except Exception:
                # Unknown formats: treat as usable if we don't have anything better yet.
                if best is None:
                    best = value
        if best:
            _m().EPHEMERAL_ARENA_AUTH_TOKEN = best
        elif fallback:
            _m().EPHEMERAL_ARENA_AUTH_TOKEN = fallback
    except Exception:
        return None


def _upsert_browser_session_into_config(
    config: dict, cookies: list[dict], user_agent: str | None = None
) -> bool:
    """
    Persist useful browser session identity (cookies + UA) into config.json.
    This helps keep Cloudflare + LMArena auth aligned with reCAPTCHA/browser fetch flows.
    """
    changed = False

    cookie_store = config.get("browser_cookies")
    if not isinstance(cookie_store, dict):
        cookie_store = {}
        config["browser_cookies"] = cookie_store
        changed = True

    for cookie in cookies or []:
        name = cookie.get("name")
        value = cookie.get("value")
        if not name or value is None:
            continue
        name = str(name)
        # Always save non-empty arena-auth-prod-v1 to browser_cookies (for HTTP fallback)
        # Only promote to top-level auth_tokens when persist_arena_auth_cookie is true
        if name == "arena-auth-prod-v1" and not bool(config.get("persist_arena_auth_cookie")):
            value = str(value).strip()
            if value and cookie_store.get(name) != value:
                cookie_store[name] = value
                changed = True
            continue
        value = str(value)
        if cookie_store.get(name) != value:
            cookie_store[name] = value
            changed = True

    # Combine split cookies (.0 and .1) and save as arena-auth-prod-v1
    # Always save combined cookie to browser_cookies
    combined = _combine_split_arena_auth_cookies(cookies)
    if combined and cookie_store.get("arena-auth-prod-v1") != combined:
        cookie_store["arena-auth-prod-v1"] = combined
        changed = True
    # Only promote to auth_tokens if persist is enabled
    if bool(config.get("persist_arena_auth_cookie")) and combined:
        existing = config.get("auth_tokens")
        if isinstance(existing, list):
            tokens = [str(t or "").strip() for t in existing if str(t or "").strip()]
        else:
            tokens = []
        if combined not in tokens:
            tokens.append(combined)
        if existing != tokens:
            config["auth_tokens"] = tokens
            changed = True

    # Promote frequently-used cookies to top-level config keys.
    cf_clearance = str(cookie_store.get("cf_clearance") or "").strip()
    cf_bm = str(cookie_store.get("__cf_bm") or "").strip()
    cfuvid = str(cookie_store.get("_cfuvid") or "").strip()
    provisional_user_id = str(cookie_store.get("provisional_user_id") or "").strip()

    if cf_clearance and config.get("cf_clearance") != cf_clearance:
        config["cf_clearance"] = cf_clearance
        changed = True
    if cf_bm and config.get("cf_bm") != cf_bm:
        config["cf_bm"] = cf_bm
        changed = True
    if cfuvid and config.get("cfuvid") != cfuvid:
        config["cfuvid"] = cfuvid
        changed = True
    if provisional_user_id and config.get("provisional_user_id") != provisional_user_id:
        config["provisional_user_id"] = provisional_user_id
        changed = True

    ua = str(user_agent or "").strip()
    if ua and str(config.get("user_agent") or "").strip() != ua:
        config["user_agent"] = ua
        changed = True

    return changed


def normalize_user_agent_value(user_agent: object) -> str:
    ua = str(user_agent or "").strip()
    if not ua:
        return ""
    if ua.lower() in ("user-agent", "user agent"):
        return ""
    return ua


def get_request_headers_with_token(token: str, recaptcha_v3_token: str | None = None):
    """Get request headers with a specific auth token and optional reCAPTCHA v3 token"""
    config = arena_account_session_config(_m().get_config(), token=token)
    cf_clearance = str(config.get("cf_clearance") or "").strip()
    cf_bm = str(config.get("cf_bm") or "").strip()
    cfuvid = str(config.get("cfuvid") or "").strip()
    provisional_user_id = str(config.get("provisional_user_id") or "").strip()

    cookie_store = config.get("browser_cookies")
    if isinstance(cookie_store, dict):
        if not cf_clearance:
            cf_clearance = str(cookie_store.get("cf_clearance") or "").strip()
        if not cf_bm:
            cf_bm = str(cookie_store.get("__cf_bm") or "").strip()
        if not cfuvid:
            cfuvid = str(cookie_store.get("_cfuvid") or "").strip()
        if not provisional_user_id:
            provisional_user_id = str(cookie_store.get("provisional_user_id") or "").strip()

    cookie_parts: list[str] = []

    def _add_cookie(name: str, value: str) -> None:
        value = str(value or "").strip()
        if value:
            cookie_parts.append(f"{name}={value}")

    _add_cookie("cf_clearance", cf_clearance)
    _add_cookie("__cf_bm", cf_bm)
    _add_cookie("_cfuvid", cfuvid)
    _add_cookie("provisional_user_id", provisional_user_id)
    for cookie_name, cookie_value in _format_arena_auth_cookie_pairs(token):
        _add_cookie(cookie_name, cookie_value)

    headers: dict[str, str] = {
        "Content-Type": "text/plain;charset=UTF-8",
        "Cookie": "; ".join(cookie_parts),
        "Origin": "https://arena.ai",
        "Referer": "https://arena.ai/?mode=direct",
    }

    deployment_id = str(config.get("arena_web_deployment") or "").strip()
    if deployment_id:
        headers["x-arena-web-deployment"] = deployment_id
        headers["x-deployment-id"] = deployment_id

    user_agent = normalize_user_agent_value(config.get("user_agent"))
    if user_agent:
        headers["User-Agent"] = user_agent

    # NOTE: the current arena.ai API rejects requests carrying X-Recaptcha-* headers
    # (responds 429 {"error":"prompt failed"}); the token goes in the payload instead.
    return headers


def _decode_arena_auth_session_token(token: str) -> dict | None:
    """
    Decode the `arena-auth-prod-v1` cookie value when it is stored as `base64-<json>`.

    LMArena commonly stores a base64-encoded JSON session payload containing:
      - access_token (JWT)
      - refresh_token
      - expires_at (unix seconds)
    """
    token = str(token or "").strip()
    if not token.startswith("base64-"):
        return None
    b64 = token[len("base64-") :]
    if not b64:
        return None
    try:
        b64 = b64.replace("-", "+").replace("_", "/")
        b64 += "=" * ((4 - (len(b64) % 4)) % 4)
        raw = base64.b64decode(b64.encode("utf-8"))
        obj = json.loads(raw.decode("utf-8"))
    except Exception:
        return None
    if isinstance(obj, dict):
        return obj
    return None


def maybe_build_arena_auth_cookie_from_signup_response_body(
    body_text: str, *, now: float | None = None
) -> str | None:
    """
    Best-effort: derive an `arena-auth-prod-v1` cookie value from the /nextjs-api/sign-up response body.

    LMArena often uses a base64-encoded Supabase session payload as the cookie value. Some sign-up responses return
    the session JSON in the response body (instead of a Set-Cookie header). When that happens, we can encode it into
    the `base64-<json>` cookie format and inject it into the browser context.
    """
    text = str(body_text or "").strip()
    if not text:
        return None
    if text.startswith("base64-"):
        return text

    try:
        obj = json.loads(text)
    except Exception:
        return None

    def _looks_like_session(val: object) -> bool:
        if not isinstance(val, dict):
            return False
        access = str(val.get("access_token") or "").strip()
        refresh = str(val.get("refresh_token") or "").strip()
        return bool(access and refresh)

    session: dict | None = None
    if isinstance(obj, dict):
        if _looks_like_session(obj):
            session = obj
        else:
            nested = obj.get("session")
            if _looks_like_session(nested):
                session = nested  # type: ignore[assignment]
            else:
                data = obj.get("data")
                if isinstance(data, dict):
                    if _looks_like_session(data):
                        session = data
                    else:
                        nested2 = data.get("session")
                        if _looks_like_session(nested2):
                            session = nested2  # type: ignore[assignment]
    if not isinstance(session, dict):
        return None

    updated = dict(session)
    if not str(updated.get("expires_at") or "").strip():
        try:
            expires_in = int(updated.get("expires_in") or 0)
        except Exception:
            expires_in = 0
        if expires_in > 0:
            base = float(now) if now is not None else float(time.time())
            updated["expires_at"] = int(base) + int(expires_in)

    try:
        raw = json.dumps(updated, separators=(",", ":")).encode("utf-8")
        b64 = base64.b64encode(raw).decode("utf-8").rstrip("=")
        return "base64-" + b64
    except Exception:
        return None


def _decode_jwt_payload(token: str) -> dict | None:
    token = str(token or "").strip()
    if token.count(".") < 2:
        return None
    parts = token.split(".")
    if len(parts) < 2:
        return None
    payload_b64 = str(parts[1] or "")
    if not payload_b64:
        return None
    try:
        payload_b64 += "=" * ((4 - (len(payload_b64) % 4)) % 4)
        raw = base64.urlsafe_b64decode(payload_b64.encode("utf-8"))
        obj = json.loads(raw.decode("utf-8"))
    except Exception:
        return None
    if isinstance(obj, dict):
        return obj
    return None


_SUPABASE_JWT_RE = re.compile(r"eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+")


def extract_supabase_anon_key_from_text(text: str) -> str | None:
    """
    Best-effort extraction of Supabase anon key from minified HTML/JS.

    The Supabase anon key is a JWT-like string whose payload commonly contains: {"role":"anon"}.
    """
    text = str(text or "")
    if not text:
        return None

    try:
        matches = _SUPABASE_JWT_RE.findall(text)
    except Exception:
        matches = []

    seen: set[str] = set()
    for cand in matches or []:
        cand = str(cand or "").strip()
        if not cand or cand in seen:
            continue
        seen.add(cand)
        payload = _decode_jwt_payload(cand)
        if not isinstance(payload, dict):
            continue
        if str(payload.get("role") or "") == "anon":
            return cand
    return None


def _derive_supabase_auth_base_url_from_arena_auth_token(token: str) -> str | None:
    """
    Derive the Supabase Auth base URL (e.g. https://<ref>.supabase.co/auth/v1) from an arena-auth session cookie.
    """
    session = _decode_arena_auth_session_token(token)
    if not isinstance(session, dict):
        return None
    access = str(session.get("access_token") or "").strip()
    if not access:
        return None
    payload = _decode_jwt_payload(access)
    if not isinstance(payload, dict):
        return None
    iss = str(payload.get("iss") or "").strip()
    if not iss:
        return None
    if "/auth/v1" in iss:
        base = iss.split("/auth/v1", 1)[0] + "/auth/v1"
        return base
    return iss


def get_arena_auth_token_expiry_epoch(token: str) -> int | None:
    """
    Best-effort expiry detection for arena-auth tokens.

    Returns a unix epoch (seconds) when the token expires, or None if unknown.
    """
    session = _decode_arena_auth_session_token(token)
    if isinstance(session, dict):
        try:
            exp = session.get("expires_at")
            if exp is not None:
                return int(exp)
        except Exception:
            pass
        try:
            access = str(session.get("access_token") or "").strip()
        except Exception:
            access = ""
        if access:
            payload = _decode_jwt_payload(access)
            if isinstance(payload, dict):
                try:
                    exp = payload.get("exp")
                    if exp is not None:
                        return int(exp)
                except Exception:
                    pass

    payload = _decode_jwt_payload(token)
    if isinstance(payload, dict):
        try:
            exp = payload.get("exp")
            if exp is not None:
                return int(exp)
        except Exception:
            return None
    return None


def is_arena_auth_token_expired(token: str, *, skew_seconds: int = 30) -> bool:
    """
    Return True if we can determine that a token is expired (or about to expire).
    Unknown/opaque token formats return False (do not assume expired).
    """
    exp = get_arena_auth_token_expiry_epoch(token)
    if exp is None:
        return False
    try:
        skew = int(skew_seconds)
    except Exception:
        skew = 30
    now = time.time()
    return now >= (float(exp) - float(max(0, skew)))


def is_probably_valid_arena_auth_token(token: str) -> bool:
    """
    LMArena's `arena-auth-prod-v1` cookie is typically a base64-encoded JSON session payload.

    This helper is intentionally conservative: it returns True only for formats we recognize
    as plausible session cookies (base64 session payloads or JWT-like strings).
    """
    token = str(token or "").strip()
    if not token:
        return False
    if token.startswith("base64-"):
        session = _decode_arena_auth_session_token(token)
        if not isinstance(session, dict):
            return False
        access = str(session.get("access_token") or "").strip()
        if access.count(".") < 2:
            return False
        return not is_arena_auth_token_expired(token)
    if token.count(".") >= 2:
        # JWT-like token: require a reasonable length to avoid treating random short strings as tokens.
        if len(token) < 100:
            return False
        return not is_arena_auth_token_expired(token)
    return False


ARENA_AUTH_REFRESH_LOCK: asyncio.Lock = asyncio.Lock()
_ACCOUNT_RETRY_AT: dict[tuple[str, str], float] = {}

# Full re-login (email/password) is the last resort after refresh and rotation failed.
# One attempt at a time, and a failed attempt is not repeated for a while so a dead
# credential cannot turn every request into a browser launch.
AUTO_RELOGIN_LOCK: asyncio.Lock = asyncio.Lock()
AUTO_RELOGIN_FAILURE_COOLDOWN_SECONDS = 120.0
AUTO_RELOGIN_BROWSER_TIMEOUT_SECONDS = 90.0
_AUTO_RELOGIN_LAST_FAILED_AT: float = 0.0


def _close_cloudscraper_session(scraper) -> None:
    """Close a cloudscraper/requests session, ignoring teardown errors.

    A per-call session keeps its connection pool - and therefore its sockets - alive
    until it is closed. Leaving it to the garbage collector leaks one fd per call in
    the long-running bridge process, so every cloudscraper call site must close it.
    """
    close = getattr(scraper, "close", None)
    if callable(close):
        with contextlib.suppress(Exception):
            close()


def _extract_set_cookie_headers(resp) -> list[str]:
    """Extract individual Set-Cookie header strings from a requests/cloudscraper/httpx response."""
    set_cookie_headers: list[str] = []
    try:
        set_cookie_headers = list(resp.raw.headers.getlist("set-cookie") or [])
    except Exception:
        set_cookie_headers = []
    if not set_cookie_headers:
        try:
            set_cookie_headers = list(resp.headers.get_list("set-cookie") or [])
        except Exception:
            raw = resp.headers.get("set-cookie")
            set_cookie_headers = [raw] if raw else []
        expanded: list[str] = []
        for h in set_cookie_headers:
            parts = re.split(r",\s*(?=[A-Za-z_][A-Za-z0-9_.\-]*=)", h)
            expanded.extend(p for p in parts if p)
        set_cookie_headers = expanded
    return set_cookie_headers


def _parse_set_cookie_pairs(set_cookie_headers: list[str]) -> list[dict[str, str]]:
    """Parse Set-Cookie header strings into [{'name': ..., 'value': ...}] dicts."""
    parsed: list[dict[str, str]] = []
    for sc in set_cookie_headers or []:
        if not isinstance(sc, str) or not sc:
            continue
        name_val = sc.split(";", 1)[0]
        name, sep, value = name_val.partition("=")
        if not sep:
            continue
        name = name.strip()
        value = value.strip()
        if name:
            parsed.append({"name": name, "value": value})
    return parsed


def normalize_proxy_url(raw: str) -> str:
    """
    Normalize a proxy string into a standard URL.

    Supports:
    - Standard URLs: `socks5h://user:pass@host:port`, `http://user:pass@host:port`, `http://host:port`
    - Shorthand `host:port:user:pass` (defaults to `socks5h://` for port 1080, `http://` otherwise)
    - Shorthand `host:port`
    """
    text = str(raw or "").strip()
    if not text:
        return ""
    if "://" in text:
        return text
    parts = text.split(":")
    if len(parts) == 4 and parts[1].isdigit():
        host, port, user, pw = parts[0].strip(), parts[1].strip(), parts[2], parts[3]
        scheme = "socks5h" if port == "1080" else "http"
        return f"{scheme}://{quote(user, safe='')}:{quote(pw, safe='')}@{host}:{port}"
    if len(parts) == 2 and parts[1].isdigit():
        host, port = parts[0].strip(), parts[1].strip()
        scheme = "socks5h" if port == "1080" else "http"
        return f"{scheme}://{host}:{port}"
    return text


SUPPORTED_PROXY_SCHEMES = ("http", "https", "socks5", "socks5h")
_DEFAULT_PROXY_PORTS = {"http": 80, "https": 443}


def validate_proxy_url(url: str) -> str | None:
    """Return an error message when `url` is not a usable proxy URL, otherwise None."""
    text = str(url or "").strip()
    if not text:
        return None
    try:
        parsed = urlsplit(text)
        port = parsed.port
        host = parsed.hostname
    except ValueError as exc:
        return f"Invalid proxy URL: {exc}"
    if parsed.scheme.lower() not in SUPPORTED_PROXY_SCHEMES:
        return f"Unsupported proxy scheme {parsed.scheme or '(none)'!r}; use http, https, socks5, or socks5h."
    if not host:
        return "Proxy URL is missing a host."
    if port is None and parsed.scheme.lower() not in _DEFAULT_PROXY_PORTS:
        return "SOCKS proxy URL is missing a port."
    return None


def get_proxy_scheme(url: str) -> str:
    """Return the proxy URL scheme, or 'invalid' when it cannot be parsed."""
    if not url:
        return "none"
    if validate_proxy_url(url):
        return "invalid"
    return urlsplit(url).scheme.lower()


def mask_proxy_url(raw: str) -> str:
    """Return a display-safe proxy string with any username/password redacted."""
    url = normalize_proxy_url(raw)
    if not url:
        return ""
    try:
        parsed = urlsplit(url)
        if not parsed.scheme or not parsed.hostname:
            return "Configured"
        netloc = f"{parsed.hostname}:{parsed.port}" if parsed.port else parsed.hostname
        if parsed.username or parsed.password:
            netloc = f"***:***@{netloc}"
        return urlunsplit((parsed.scheme, netloc, parsed.path, "", ""))
    except Exception:
        return "Configured"


def get_proxy_url(config: dict | None = None) -> str:
    cfg = config if isinstance(config, dict) else {}
    raw = str(cfg.get("proxy_url") or os.environ.get("LM_PROXY_URL") or "").strip()
    return normalize_proxy_url(raw)


def get_requests_proxies(config: dict | None = None) -> dict[str, str] | None:
    url = get_proxy_url(config)
    return {"http": url, "https": url} if url else None


def get_httpx_proxy_kwargs(config: dict | None = None) -> dict[str, str]:
    """Keyword arguments for `httpx.AsyncClient` that route through the configured proxy."""
    url = get_proxy_url(config)
    return {"proxy": url} if url else {}


async def get_playwright_proxy(config: dict | None = None) -> dict[str, str] | None:
    """
    Return a Playwright/Camoufox `proxy` setting for the configured proxy, or None when unset.

    Raises ValueError for a configured-but-unusable proxy so browsers never silently go direct.
    Authenticated SOCKS5 proxies are reached via a local bridge because browsers can't
    authenticate to SOCKS5 themselves.
    """
    url = get_proxy_url(config)
    if not url:
        return None
    error = validate_proxy_url(url)
    if error:
        raise ValueError(f"Configured proxy is unusable: {error}")
    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    if scheme in ("socks5", "socks5h") and (parsed.username or parsed.password):
        from .socks_bridge import get_socks_bridge_proxy

        return await get_socks_bridge_proxy(url)
    if scheme == "socks5h":
        scheme = "socks5"
    host = parsed.hostname or ""
    if ":" in host:
        host = f"[{host}]"
    port = parsed.port or _DEFAULT_PROXY_PORTS[scheme]
    proxy: dict[str, str] = {"server": f"{scheme}://{host}:{port}"}
    if parsed.username:
        proxy["username"] = unquote(parsed.username)
    if parsed.password:
        proxy["password"] = unquote(parsed.password)
    return proxy


async def browser_proxy_kwargs(config: dict | None = None) -> dict[str, dict[str, str]]:
    """Keyword arguments for Playwright/Camoufox launches that route through the configured proxy."""
    proxy = await get_playwright_proxy(config)
    return {"proxy": proxy} if proxy else {}


def arena_token_email(token: str) -> str:
    """Read the account identifier embedded in a session for local token association."""
    session = _decode_arena_auth_session_token(token) or {}
    user = session.get("user") if isinstance(session.get("user"), dict) else {}
    claims = _decode_jwt_payload(str(session.get("access_token") or "")) or {}
    return str(user.get("email") or claims.get("email") or "").strip().lower()


def get_arena_accounts(config: dict | None = None) -> list[dict]:
    """Return saved accounts, including legacy credentials until they are migrated."""
    cfg = config if isinstance(config, dict) else {}
    raw = cfg.get("arena_accounts")
    if not isinstance(raw, list):
        raw = [{"email": cfg.get("arena_email"), "password": cfg.get("arena_password")}]
        if isinstance(cfg.get("managed_account"), dict):
            raw.append({**cfg["managed_account"], "email": cfg["managed_account"].get("address")})

    tokens = canonicalize_auth_tokens(cfg.get("auth_tokens"))
    single = str(cfg.get("auth_token") or "").strip()
    if single:
        tokens.append(single)
    cookies = cfg.get("browser_cookies")
    if cfg.get("persist_arena_auth_cookie") and isinstance(cookies, dict):
        browser_token = str(cookies.get("arena-auth-prod-v1") or "").strip()
        if browser_token:
            tokens.append(browser_token)
    accounts = []
    seen = set()
    for entry in raw:
        if not isinstance(entry, dict):
            continue
        email = str(entry.get("email") or entry.get("address") or "").strip()
        password = str(entry.get("password") or "").strip()
        key = email.lower()
        if not email or not password or key in seen:
            continue
        seen.add(key)
        account = {**entry, "email": email, "password": password}
        token = str(account.get("auth_token") or "").strip()
        if token and arena_token_email(token) not in ("", key):
            token = ""
        candidates = ([token] if token else []) + [t for t in tokens if arena_token_email(t) == key]
        if candidates:
            token = max(candidates, key=lambda t: get_arena_auth_token_expiry_epoch(t) or 0)
        account["auth_token"] = token
        accounts.append(account)
    return accounts


def synchronize_arena_account_tokens(config: dict) -> None:
    """Include each managed account's current token in the existing round-robin pool."""
    if not isinstance(config.get("arena_accounts"), list):
        return
    accounts = get_arena_accounts(config)
    tokens = canonicalize_auth_tokens(config.get("auth_tokens"))
    for account in accounts:
        token = account["auth_token"]
        if token:
            email = account["email"].lower()
            tokens = [t for t in tokens if t == token or arena_token_email(t) != email]
            if token not in tokens:
                tokens.append(token)
    config["arena_accounts"] = accounts
    config["auth_tokens"] = tokens


def set_arena_accounts(config: dict, accounts: list[dict]) -> None:
    """Save the account list and keep the original first-account fields compatible."""
    config["arena_accounts"] = accounts
    first = accounts[0] if accounts else {}
    config["arena_email"] = first.get("email", "")
    config["arena_password"] = first.get("password", "")
    synchronize_arena_account_tokens(config)


def clear_arena_account_token(config: dict, token: str) -> None:
    """Invalidate a managed session so its credentials can obtain a fresh token."""
    if not isinstance(config.get("arena_accounts"), list):
        return
    for account in config["arena_accounts"]:
        if isinstance(account, dict) and account.get("auth_token") == token:
            account["auth_token"] = ""


def get_arena_account(config: dict, *, token: str = "", email: str = "") -> dict | None:
    """Find the account that owns a token or has the specified email."""
    key = email.strip().lower() or arena_token_email(token)
    for account in get_arena_accounts(config):
        if token and account.get("auth_token") == token:
            return account
        if key and account["email"].lower() == key:
            return account
    return None


_ACCOUNT_SESSION_KEYS = (
    "cf_clearance",
    "cf_bm",
    "cfuvid",
    "provisional_user_id",
    "user_agent",
)


def arena_account_session_config(config: dict, *, token: str = "", email: str = "") -> dict:
    """Use the selected account's cookies and identity for its requests and refreshes."""
    if not isinstance(config.get("arena_accounts"), list):
        return config
    account = get_arena_account(config, token=token, email=email)
    if account is None:
        return config
    result = dict(config)
    cookies = account.get("browser_cookies")
    result["browser_cookies"] = dict(cookies) if isinstance(cookies, dict) else {}
    for key in _ACCOUNT_SESSION_KEYS:
        result[key] = account.get(key, "")
    return result


def get_arena_email_credentials(
    config: dict | None = None, token: str | None = None
) -> tuple[str, str]:
    """
    Resolve Arena email/password credentials from config or environment variables.
    Uses the matching saved account when a token is supplied, with legacy and
    environment credential support for existing configurations.
    """
    cfg = config if isinstance(config, dict) else {}
    accounts = get_arena_accounts(cfg)
    if token:
        account = get_arena_account(cfg, token=token)
        if account:
            return account["email"], account["password"]
        if isinstance(cfg.get("arena_accounts"), list) or arena_token_email(token):
            # Unassociated tokens must not be reauthenticated as a different saved account.
            email = str(os.environ.get("LM_ARENA_EMAIL") or "").strip()
            password = str(os.environ.get("LM_ARENA_PASSWORD") or "").strip()
            if email and password and email.lower() == arena_token_email(token):
                return email, password
            return "", ""
    if accounts:
        return accounts[0]["email"], accounts[0]["password"]
    email = str(os.environ.get("LM_ARENA_EMAIL") or "").strip()
    password = str(os.environ.get("LM_ARENA_PASSWORD") or "").strip()
    if email and password:
        return email, password
    return "", ""


def auto_relogin_enabled(config: dict | None = None) -> bool:
    """Whether a failed refresh may fall back to a full Arena email/password sign-in.

    Defaults to True; `auto_relogin: false` turns the fallback off.
    """
    cfg = config if isinstance(config, dict) else {}
    value = cfg.get("auto_relogin", True)
    if isinstance(value, str):
        return value.strip().lower() not in ("", "0", "false", "no", "off")
    return bool(value)


async def sign_in_arena_email_via_http(
    email: str,
    password: str,
    config: dict | None = None,
) -> str | None:
    """
    Sign into arena.ai via POST /nextjs-api/sign-in/email and capture all Set-Cookie headers.

    Combines chunked `arena-auth-prod-v1.<n>` cookies and upserts all returned cookies
    (including `__cf_bm`, `cf_clearance`, `provisional_user_id`, etc.) into `config`.
    """
    email = str(email or "").strip()
    password = str(password or "").strip()
    if not email or not password:
        return None

    cfg = config if isinstance(config, dict) else {}
    ua = normalize_user_agent_value(cfg.get("user_agent")) or (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/131.0.0.0 Safari/537.36"
    )

    cookies: dict[str, str] = {}
    cookie_store = (
        cfg.get("browser_cookies") if isinstance(cfg.get("browser_cookies"), dict) else {}
    )
    for cfg_key, cookie_name in (
        ("cf_clearance", "cf_clearance"),
        ("cf_bm", "__cf_bm"),
        ("cfuvid", "_cfuvid"),
        ("provisional_user_id", "provisional_user_id"),
    ):
        val = str(cfg.get(cfg_key) or cookie_store.get(cookie_name) or "").strip()
        if val:
            cookies[cookie_name] = val

    headers: dict[str, str] = {
        "Accept": "*/*",
        "Content-Type": "application/json",
        "Origin": "https://arena.ai",
        "Referer": "https://arena.ai/",
        "User-Agent": ua,
    }
    deployment_id = str(cfg.get("arena_web_deployment") or "").strip()
    if deployment_id:
        headers["x-arena-web-deployment"] = deployment_id
        headers["x-deployment-id"] = deployment_id

    payload = {
        "email": email,
        "password": password,
        "shouldLinkHistory": True,
    }

    try:
        import cloudscraper as _cs

        proxies = get_requests_proxies(cfg)

        def _cs_post():
            scraper = _cs.create_scraper()
            try:
                if proxies and hasattr(scraper, "proxies"):
                    scraper.proxies.update(proxies)
                resp = scraper.post(
                    "https://arena.ai/nextjs-api/sign-in/email",
                    json=payload,
                    headers=headers,
                    cookies=cookies or None,
                    timeout=30,
                    allow_redirects=True,
                )
                # Buffer the body so the response stays usable after the session
                # (and its connection pool) is closed below.
                _ = resp.content
                return resp
            finally:
                _close_cloudscraper_session(scraper)

        resp = await asyncio.to_thread(_cs_post)
    except Exception as exc:
        _m().debug_print(f"⚠️ Arena email HTTP sign-in request failed: {type(exc).__name__}: {exc}")
        return None

    try:
        data = resp.json()
    except Exception:
        data = None

    status_code = int(getattr(resp, "status_code", 0) or 0)
    if status_code != 200 or not isinstance(data, dict) or not data.get("success"):
        err_msg = ""
        if isinstance(data, dict):
            if data.get("requiresVerification"):
                err_msg = "email requires verification"
            else:
                err_msg = str(data.get("error") or data.get("message") or "").strip()
        _m().debug_print(
            f"⚠️ Arena email HTTP sign-in failed (HTTP {status_code}"
            + (f": {err_msg}" if err_msg else "")
            + ")."
        )
        return None

    user_info = data.get("user")
    if isinstance(user_info, dict) and user_info.get("emailConfirmed") is False:
        _m().debug_print("⚠️ Arena email HTTP sign-in succeeded but email is not confirmed.")
        return None

    parsed_cookies = _parse_set_cookie_pairs(_extract_set_cookie_headers(resp))
    if parsed_cookies:
        _upsert_browser_session_into_config(cfg, parsed_cookies)

    combined = _combine_split_arena_auth_cookies(parsed_cookies)
    candidates: list[str] = []
    if combined:
        candidates.append(combined)
    for c in parsed_cookies:
        if c.get("name") == "arena-auth-prod-v1" and c.get("value"):
            candidates.append(c["value"])

    for new_value in candidates:
        if is_probably_valid_arena_auth_token(new_value) and not is_arena_auth_token_expired(
            new_value, skew_seconds=0
        ):
            return new_value

    return None


async def refresh_arena_auth_token_via_lmarena_http(
    old_token: str, config: dict | None = None
) -> str | None:
    """
    Best-effort refresh for `arena-auth-prod-v1` using LMArena itself.

    LMArena appears to refresh Supabase session cookies server-side when you request a page with an expired session
    cookie (it rotates refresh tokens and returns a new `arena-auth-prod-v1` via Set-Cookie).

    This avoids needing the Supabase anon key locally and keeps the bridge working even after `expires_at` passes.
    """
    old_token = str(old_token or "").strip()
    if not old_token or not old_token.startswith("base64-"):
        return None

    cfg = config or _m().get_config()
    ua = normalize_user_agent_value((cfg or {}).get("user_agent")) or (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/120.0.0.0 Safari/537.36"
    )

    cookies: dict[str, str] = {}
    try:
        cf_clearance = str((cfg or {}).get("cf_clearance") or "").strip()
        if cf_clearance:
            cookies["cf_clearance"] = cf_clearance
    except Exception:
        pass
    try:
        cf_bm = str((cfg or {}).get("cf_bm") or "").strip()
        if cf_bm:
            cookies["__cf_bm"] = cf_bm
    except Exception:
        pass
    try:
        cfuvid = str((cfg or {}).get("cfuvid") or "").strip()
        if cfuvid:
            cookies["_cfuvid"] = cfuvid
    except Exception:
        pass
    try:
        provisional_user_id = str((cfg or {}).get("provisional_user_id") or "").strip()
        if provisional_user_id:
            cookies["provisional_user_id"] = provisional_user_id
    except Exception:
        pass

    for cookie_name, cookie_value in _format_arena_auth_cookie_pairs(old_token):
        cookies[cookie_name] = cookie_value

    try:
        import cloudscraper as _cs

        proxies = get_requests_proxies(cfg)

        def _cs_get():
            scraper = _cs.create_scraper()
            try:
                if proxies and hasattr(scraper, "proxies"):
                    scraper.proxies.update(proxies)
                scraper.headers.update({"User-Agent": ua})
                resp = scraper.get(
                    "https://arena.ai/", cookies=cookies, timeout=30, allow_redirects=True
                )
                # Buffer the body so the response stays usable after the session
                # (and its connection pool) is closed below.
                _ = resp.content
                return resp
            finally:
                _close_cloudscraper_session(scraper)

        import asyncio as _aio

        resp = await _aio.to_thread(_cs_get)
    except (_cs.exceptions.CloudflareException, requests.exceptions.RequestException):
        return None

    set_cookie_headers = _extract_set_cookie_headers(resp)
    parsed_cookies = _parse_set_cookie_pairs(set_cookie_headers)
    if parsed_cookies and isinstance(cfg, dict):
        _upsert_browser_session_into_config(cfg, parsed_cookies)

    candidates: list[str] = []
    combined = _combine_split_arena_auth_cookies(parsed_cookies)
    if combined:
        candidates.append(combined)
    for c in parsed_cookies:
        if c.get("name") == "arena-auth-prod-v1" and c.get("value"):
            candidates.append(c["value"])

    for new_value in candidates:
        # Accept even if identical (some servers still refresh internal tokens while keeping value stable),
        # but prefer a clearly-valid, non-expired cookie.
        if is_probably_valid_arena_auth_token(new_value) and not is_arena_auth_token_expired(
            new_value, skew_seconds=0
        ):
            return new_value

    return None


async def refresh_arena_auth_token_via_supabase(
    old_token: str, *, anon_key: str | None = None
) -> str | None:
    """
    Refresh an expired `arena-auth-prod-v1` base64 session directly via Supabase using the embedded refresh_token.

    Requires the Supabase anon key (public client key). We keep it in-memory (_m().SUPABASE_ANON_KEY) by default.
    """
    old_token = str(old_token or "").strip()
    if not old_token or not old_token.startswith("base64-"):
        return None

    session = _decode_arena_auth_session_token(old_token)
    if not isinstance(session, dict):
        return None

    refresh_token = str(session.get("refresh_token") or "").strip()
    if not refresh_token:
        return None

    auth_base = _derive_supabase_auth_base_url_from_arena_auth_token(old_token)
    if not auth_base:
        return None

    key = str(anon_key or _m().SUPABASE_ANON_KEY or "").strip()
    if not key:
        return None

    url = auth_base.rstrip("/") + "/token?grant_type=refresh_token"

    headers = {
        "apikey": key,
        "Authorization": f"Bearer {key}",
        "Accept": "application/json",
        "Content-Type": "application/json",
    }

    try:
        async with httpx.AsyncClient(
            timeout=httpx.Timeout(connect=10.0, read=20.0, write=10.0, pool=10.0),
            follow_redirects=True,
            **get_httpx_proxy_kwargs(_m().get_config()),
        ) as client:
            resp = await client.post(url, headers=headers, json={"refresh_token": refresh_token})
    except Exception:
        return None

    try:
        if int(getattr(resp, "status_code", 0) or 0) != 200:
            return None
    except Exception:
        return None

    try:
        data = resp.json()
    except Exception:
        return None
    if not isinstance(data, dict):
        return None

    updated = dict(session)
    for k in ("access_token", "refresh_token", "expires_in", "expires_at", "token_type", "user"):
        if k in data and data.get(k) is not None:
            updated[k] = data.get(k)

    # Ensure expires_at is populated if possible.
    try:
        exp = updated.get("expires_at")
        if exp is not None:
            exp = int(exp)
    except Exception:
        exp = None
    if exp is None:
        try:
            access = str(updated.get("access_token") or "").strip()
        except Exception:
            access = ""
        payload = _decode_jwt_payload(access) if access else None
        if isinstance(payload, dict):
            try:
                jwt_exp = payload.get("exp")
                if jwt_exp is not None:
                    updated["expires_at"] = int(jwt_exp)
            except Exception:
                pass
        if "expires_at" not in updated:
            try:
                expires_in = int(updated.get("expires_in") or 0)
            except Exception:
                expires_in = 0
            if expires_in > 0:
                updated["expires_at"] = int(time.time()) + int(expires_in)

    try:
        raw = json.dumps(updated, separators=(",", ":")).encode("utf-8")
        b64 = base64.b64encode(raw).decode("utf-8").rstrip("=")
        return "base64-" + b64
    except Exception:
        return None


async def maybe_refresh_expired_auth_tokens_via_lmarena_http(
    exclude_tokens: set | None = None,
) -> str | None:
    """
    If the on-disk auth token list only contains expired base64 sessions, try to refresh one via LMArena and return it.

    This is in-memory only by default (does not mutate config.json), to avoid surprising users by rewriting tokens.
    """
    excluded = exclude_tokens or set()

    cfg = _m().get_config()
    tokens = cfg.get("auth_tokens", [])
    if not isinstance(tokens, list):
        tokens = []

    expired_base64: list[str] = []
    for t in tokens:
        t = str(t or "").strip()
        if not t or t in excluded:
            continue
        if isinstance(cfg.get("arena_accounts"), list) and get_arena_account(cfg, token=t):
            continue
        if t.startswith("base64-") and is_arena_auth_token_expired(t):
            expired_base64.append(t)

    if not expired_base64:
        return None

    async with ARENA_AUTH_REFRESH_LOCK:
        # Reload config within the lock to avoid concurrent writers.
        cfg = _m().get_config()
        tokens = cfg.get("auth_tokens", [])
        if not isinstance(tokens, list):
            tokens = []

        for old in list(expired_base64):
            if old in excluded:
                continue
            if old not in tokens:
                continue
            if not is_arena_auth_token_expired(old):
                continue

            account_cfg = arena_account_session_config(cfg, token=old)
            new_token = await _m().refresh_arena_auth_token_via_lmarena_http(old, account_cfg)
            if not new_token:
                continue

            # Also prefer it immediately for subsequent requests.
            if not _persist_refreshed_auth_token(account_cfg, old, new_token):
                continue
            _m().EPHEMERAL_ARENA_AUTH_TOKEN = new_token
            return new_token

    return None


def _persist_refreshed_auth_token(
    cfg: dict,
    old_token: str,
    new_token: str,
    *,
    managed_account: dict | None = None,
    account_email: str | None = None,
) -> bool:
    """Save a refreshed session token and any newly created managed account."""
    try:
        _m().debug_print(
            f"🔐 Persisting refreshed session {token_fp(old_token)} -> {token_fp(new_token)}"
        )
        if account_email is None and old_token and isinstance(cfg.get("arena_accounts"), list):
            previous_owner = get_arena_account(cfg, token=old_token)
            if previous_owner:
                account_email = previous_owner["email"]
        # Re-read the on-disk config and apply the swap to it: writing back the stale
        # in-memory cfg would erase credentials added via the dashboard mid-request,
        # while save_config's default merge would restore the expired token over ours.
        from .config import CONFIG_IO_LOCK

        with CONFIG_IO_LOCK:
            disk_cfg = _m().get_config()
            if not isinstance(disk_cfg, dict):
                disk_cfg = cfg
            owner = None
            if isinstance(disk_cfg.get("arena_accounts"), list):
                accounts = get_arena_accounts(disk_cfg)
                if managed_account is not None:
                    address = str(managed_account.get("address") or "").strip()
                    if address and not any(a["email"].lower() == address.lower() for a in accounts):
                        accounts.append({**managed_account, "email": address, "auth_token": ""})
                    disk_cfg["arena_accounts"] = accounts
                    account_email = address
                owner = (
                    get_arena_account(disk_cfg, email=account_email)
                    if account_email
                    else get_arena_account(disk_cfg, token=old_token or new_token)
                )
                # The saved account may have been removed while sign-in was in flight.
                if (
                    account_email
                    and owner is None
                    and account_email.lower() != str(os.environ.get("LM_ARENA_EMAIL") or "").lower()
                ):
                    return False
                if owner:
                    identity = owner["email"].lower()
                    if arena_token_email(new_token) not in ("", identity):
                        return False
                    old_token = str(owner.get("auth_token") or old_token or "")
                    owner["auth_token"] = new_token
                    owner["browser_cookies"] = {
                        k: v
                        for k, v in (cfg.get("browser_cookies") or {}).items()
                        if not k.startswith("arena-auth-prod-v1")
                    }
                    for key in _ACCOUNT_SESSION_KEYS:
                        if cfg.get(key) is not None:
                            owner[key] = cfg[key]
                    disk_cfg["arena_accounts"] = [
                        owner if a["email"].lower() == identity else a for a in accounts
                    ]
            tokens = disk_cfg.get("auth_tokens", [])
            if not isinstance(tokens, list):
                tokens = []
            replaced = False
            for i, t in enumerate(tokens):
                if str(t or "").strip() == old_token:
                    tokens[i] = new_token
                    replaced = True
                    break
            if not replaced and new_token not in [str(t or "").strip() for t in tokens]:
                tokens.append(new_token)
            disk_cfg["auth_tokens"] = tokens
            if str(disk_cfg.get("auth_token") or "").strip() == old_token:
                disk_cfg["auth_token"] = new_token
            cookies = disk_cfg.get("browser_cookies")
            if not isinstance(cookies, dict):
                cookies = {}
                disk_cfg["browser_cookies"] = cookies
            previous_browser_token = str(cookies.get("arena-auth-prod-v1") or "").strip()
            # Merge non-auth browser cookies captured during HTTP refresh/sign-in. The auth
            # session itself lives in `auth_tokens`; a browser copy is only kept in sync when
            # one already existed, so deleting the token in the dashboard fully removes it.
            src_cookies = cfg.get("browser_cookies") if isinstance(cfg, dict) else None
            if not owner and isinstance(src_cookies, dict):
                for k, v in src_cookies.items():
                    if not k or v is None or not str(v).strip():
                        continue
                    if str(k).startswith("arena-auth-prod-v1"):
                        continue
                    cookies[str(k)] = str(v)
            if previous_browser_token and previous_browser_token == old_token:
                cookies["arena-auth-prod-v1"] = new_token
            if not owner and isinstance(cfg, dict):
                for top_key in (
                    "cf_clearance",
                    "cf_bm",
                    "cfuvid",
                    "provisional_user_id",
                    "arena_web_deployment",
                ):
                    val = str(cfg.get(top_key) or "").strip()
                    if val:
                        disk_cfg[top_key] = val
            if managed_account is not None:
                disk_cfg["managed_account"] = managed_account
            synchronize_arena_account_tokens(disk_cfg)
            return _m().save_config(disk_cfg, preserve_auth_tokens=False) is not False
    except Exception:
        return False


def has_usable_signed_in_auth_token(cfg: dict | None, exclude_tokens: set | None = None) -> bool:
    """True when config already holds a non-expired, non-excluded signed-in Arena session."""
    excluded = exclude_tokens or set()
    cfg = cfg if isinstance(cfg, dict) else {}
    for t in canonicalize_auth_tokens(cfg.get("auth_tokens")):
        if t in excluded or not t.startswith("base64-"):
            continue
        session = _decode_arena_auth_session_token(t)
        if not isinstance(session, dict):
            continue
        user = session.get("user") if isinstance(session.get("user"), dict) else {}
        if user.get("is_anonymous") is True:
            continue
        if not is_arena_auth_token_expired(t):
            return True
    return False


async def relogin_arena_account(
    config: dict | None = None,
    *,
    old_token: str = "",
    exclude_tokens: set | None = None,
    reason: str = "auth failed",
) -> str | None:
    """Full Arena sign-in after the refresh/rotation chain is exhausted.

    Tries the HTTP email/password endpoint first and falls back to the browser
    recovery flow from `account_recovery`. The new session is persisted with
    `_persist_refreshed_auth_token` and returned so the caller can retry once.

    Bounded by `AUTO_RELOGIN_LOCK` (one attempt at a time) and a failure cooldown,
    so a wrong password cannot loop or spawn a browser per request.
    """
    global _AUTO_RELOGIN_LAST_FAILED_AT

    excluded = set(exclude_tokens or set())
    cfg = config if isinstance(config, dict) else _m().get_config()
    if not auto_relogin_enabled(cfg):
        _m().debug_print(
            "🔐 Auto re-login is disabled (auto_relogin=false); keeping the current error."
        )
        return None

    async with AUTO_RELOGIN_LOCK:
        now = time.monotonic()
        if (
            _AUTO_RELOGIN_LAST_FAILED_AT
            and now - _AUTO_RELOGIN_LAST_FAILED_AT < AUTO_RELOGIN_FAILURE_COOLDOWN_SECONDS
        ):
            _m().debug_print("🔐 Auto re-login skipped: the previous attempt failed recently.")
            return None

        cfg = _m().get_config()
        if not auto_relogin_enabled(cfg):
            return None
        managed = isinstance(cfg.get("arena_accounts"), list)
        email, password = get_arena_email_credentials(cfg, token=old_token)
        if managed and not (email and password):
            return None
        if not (email and password) and not (config or {}).get("arena_accounts"):
            # Callers may pass a config that is not on disk yet (tests, embedded use).
            email, password = get_arena_email_credentials(config, token=old_token)
            if email and password:
                cfg = config
        cfg = arena_account_session_config(cfg, token=old_token, email=email)

        # The shared Arena vault (built by the `arena-login` skill) is the durable
        # credential store for Google-only accounts; it is optional and lives
        # outside this repo.
        login_via_vault = None
        vault_ready = False
        try:
            from .arena_vault import login_via_vault as _login_via_vault
            from .arena_vault import vault_available

            vault_ready = not managed and vault_available()
            login_via_vault = _login_via_vault
        except Exception:
            vault_ready = False

        if not email or not password:
            if not vault_ready:
                _m().debug_print(
                    "🔐 Auto re-login unavailable: no Arena email/password configured. "
                    "Add them in the dashboard (Arena account) or set "
                    "LM_ARENA_EMAIL/LM_ARENA_PASSWORD."
                )
                return None
            _m().debug_print(
                "🔐 Auto re-login: no Arena email/password configured; using the shared Arena vault."
            )
        else:
            _m().debug_print(
                f"🔐 Refresh chain is dead after {reason}; attempting a full Arena sign-in..."
            )

        token: str | None = None
        if email and password:
            try:
                token = await _m().sign_in_arena_email_via_http(email, password, cfg)
            except Exception as exc:
                _m().debug_print(f"⚠️ Arena HTTP sign-in failed: {type(exc).__name__}: {exc}")

        # Vault browser login replaces the legacy browser recovery: both drive
        # Chrome, and running them back to back would open two windows.
        if not token and vault_ready and login_via_vault is not None:
            try:
                _m().debug_print("🔐 Trying a full browser sign-in from the shared Arena vault...")
                token = await login_via_vault(
                    cfg,
                    old_token=old_token,
                    exclude_tokens=excluded,
                    reason=reason,
                )
            except Exception as exc:
                _m().debug_print(f"⚠️ Arena vault sign-in failed: {type(exc).__name__}: {exc}")
                token = None
        elif not token and not vault_ready:
            try:
                from .account_recovery import login_arena_email_account

                _m().debug_print("🔐 Falling back to Arena browser sign-in...")
                token = await asyncio.wait_for(
                    login_arena_email_account(email, password, config=cfg),
                    timeout=AUTO_RELOGIN_BROWSER_TIMEOUT_SECONDS,
                )
            except Exception as exc:
                _m().debug_print(f"⚠️ Arena browser sign-in failed: {type(exc).__name__}: {exc}")
                token = None

        token = str(token or "").strip()
        if (
            not token
            or token in excluded
            or not _persist_refreshed_auth_token(
                cfg, old_token, token, account_email=email if managed else None
            )
        ):
            _AUTO_RELOGIN_LAST_FAILED_AT = time.monotonic()
            _m().debug_print(
                "❌ Auto re-login did not produce a usable Arena session; "
                "check the Arena email/password or paste a fresh token."
            )
            return None

        _AUTO_RELOGIN_LAST_FAILED_AT = 0.0
        _m().EPHEMERAL_ARENA_AUTH_TOKEN = token
        _m().debug_print("✅ Auto re-login succeeded; retrying with the new Arena session.")
        return token


async def refresh_configured_arena_accounts(
    exclude_tokens: set | None = None, *, only_email: str = ""
) -> str | None:
    """Sign in missing accounts and refresh each expired account using its own credentials."""
    cfg = _m().get_config()
    if not isinstance(cfg.get("arena_accounts"), list):
        return None
    excluded = exclude_tokens or set()
    accounts = get_arena_accounts(cfg)
    if all(
        account["auth_token"] not in excluded
        and is_probably_valid_arena_auth_token(account["auth_token"])
        for account in accounts
    ):
        return None
    last_refreshed = None
    async with ARENA_AUTH_REFRESH_LOCK:
        cfg = _m().get_config()
        for account in get_arena_accounts(cfg):
            if only_email and account["email"].lower() != only_email.lower():
                continue
            old = account["auth_token"]
            if old and old not in excluded and is_probably_valid_arena_auth_token(old):
                continue
            email = account["email"]
            key = (str(_m().CONFIG_FILE), email.lower())
            if time.monotonic() < _ACCOUNT_RETRY_AT.get(key, 0):
                continue
            account_cfg = arena_account_session_config(cfg, email=email)
            refreshed = None
            if old.startswith("base64-") and old not in excluded:
                for refresh in (
                    partial(_m().refresh_arena_auth_token_via_lmarena_http, old, account_cfg),
                    partial(_m().refresh_arena_auth_token_via_supabase, old),
                ):
                    try:
                        refreshed = await refresh()
                    except Exception:
                        refreshed = None
                    if refreshed and refreshed not in excluded:
                        break
            if (not refreshed or refreshed in excluded) and auto_relogin_enabled(cfg):
                try:
                    refreshed = await _m().sign_in_arena_email_via_http(
                        email, account["password"], account_cfg
                    )
                except Exception:
                    refreshed = None
            if (
                refreshed
                and refreshed not in excluded
                and _persist_refreshed_auth_token(account_cfg, old, refreshed, account_email=email)
            ):
                _ACCOUNT_RETRY_AT.pop(key, None)
                last_refreshed = refreshed
                cfg = _m().get_config()
            else:
                _ACCOUNT_RETRY_AT[key] = time.monotonic() + 60
    return last_refreshed


async def maybe_refresh_expired_auth_tokens(exclude_tokens: set | None = None) -> str | None:
    """
    Refresh an expired `arena-auth-prod-v1` base64 session without mutating user settings.

    Strategy:
      1) Try LMArena Set-Cookie refresh (no anon key required).
      2) Fall back to Supabase refresh_token grant (requires Supabase anon key discovered from JS bundles).
    """
    excluded = exclude_tokens or set()

    if refreshed := await refresh_configured_arena_accounts(excluded):
        return refreshed

    try:
        token = await maybe_refresh_expired_auth_tokens_via_lmarena_http(exclude_tokens=excluded)
    except Exception:
        token = None
    if token:
        return token

    cfg = _m().get_config()
    tokens = cfg.get("auth_tokens", [])
    if not isinstance(tokens, list):
        tokens = []

    expired_base64: list[str] = []
    for t in tokens:
        t = str(t or "").strip()
        if not t or t in excluded:
            continue
        if isinstance(cfg.get("arena_accounts"), list) and get_arena_account(cfg, token=t):
            continue
        if t.startswith("base64-") and is_arena_auth_token_expired(t):
            expired_base64.append(t)
    if expired_base64:
        async with ARENA_AUTH_REFRESH_LOCK:
            cfg = _m().get_config()
            tokens = cfg.get("auth_tokens", [])
            if not isinstance(tokens, list):
                tokens = []

            for old in list(expired_base64):
                if old in excluded:
                    continue
                if old not in tokens:
                    continue
                if not is_arena_auth_token_expired(old):
                    continue

                new_token = await _m().refresh_arena_auth_token_via_supabase(old)
                if not new_token:
                    continue

                if not _persist_refreshed_auth_token(
                    arena_account_session_config(cfg, token=old), old, new_token
                ):
                    continue
                _m().EPHEMERAL_ARENA_AUTH_TOKEN = new_token
                return new_token

    # Fallback: direct HTTP email/password sign-in when configured and no valid token exists.
    email, password = get_arena_email_credentials(cfg)
    if (
        not cfg.get("arena_accounts")
        and email
        and password
        and auto_relogin_enabled(cfg)
        and not has_usable_signed_in_auth_token(cfg, excluded)
    ):
        async with ARENA_AUTH_REFRESH_LOCK:
            cfg = _m().get_config()
            email, password = get_arena_email_credentials(cfg)
            if (
                not cfg.get("arena_accounts")
                and email
                and password
                and auto_relogin_enabled(cfg)
                and not has_usable_signed_in_auth_token(cfg, excluded)
            ):
                new_token = await _m().sign_in_arena_email_via_http(email, password, cfg)
                if new_token and new_token not in excluded:
                    old_to_replace = expired_base64[0] if expired_base64 else ""
                    if not _persist_refreshed_auth_token(cfg, old_to_replace, new_token):
                        return None
                    _m().EPHEMERAL_ARENA_AUTH_TOKEN = new_token
                    return new_token

    return None


def _session_identity(token: str) -> tuple[str, str]:
    session = _decode_arena_auth_session_token(token) or {}
    user = session.get("user") if isinstance(session.get("user"), dict) else {}
    claims = _decode_jwt_payload(session.get("access_token") or "") or {}
    subject = str(claims.get("sub") or user.get("id") or "").strip()
    email = str(claims.get("email") or user.get("email") or "").strip().casefold()
    return subject, email


AUTH_TOKEN_REFRESH_MIN_VALIDITY_SECONDS = 900

# Fingerprints (sha256) of sessions already found to carry no refresh_token, so the
# periodic refresher does not retry them forever. In-memory only, never persisted.
_AUTH_TOKENS_WITHOUT_REFRESH: set[str] = set()


def _auth_token_fingerprint(token: str) -> str:
    """Stable in-memory key for a token; never logged or persisted."""
    return hashlib.sha256(str(token or "").encode("utf-8", "replace")).hexdigest()


def token_fp(token: str) -> str:
    """Short sha256 prefix so logs can correlate a token without holding its value."""
    return _auth_token_fingerprint(token)[:12]


def _arena_auth_session_user_key(token: str) -> str:
    """Per-account key for a base64 session ('' when the payload carries no user id)."""
    session = _decode_arena_auth_session_token(token)
    if not isinstance(session, dict):
        return ""
    user = session.get("user")
    if not isinstance(user, dict):
        return ""
    return str(user.get("id") or "").strip()


def _arena_auth_session_refresh_token(token: str) -> str:
    session = _decode_arena_auth_session_token(token)
    if not isinstance(session, dict):
        return ""
    return str(session.get("refresh_token") or "").strip()


async def _refresh_one_auth_token(old_token: str, cfg: dict) -> str | None:
    """Refresh one session: embedded refresh_token grant first, then LMArena Set-Cookie."""
    try:
        new_token = await _m().refresh_arena_auth_token_via_supabase(old_token)
    except Exception:
        new_token = None
    if new_token:
        return new_token
    try:
        return await _m().refresh_arena_auth_token_via_lmarena_http(old_token, cfg)
    except Exception:
        return None


async def refresh_expiring_auth_tokens(
    *,
    min_validity_seconds: int = AUTH_TOKEN_REFRESH_MIN_VALIDITY_SECONDS,
    exclude_tokens: set | None = None,
    prefer_token: str | None = None,
    timeout_seconds: float | None = None,
) -> list[str]:
    """
    Refresh every configured session that is expired or expires within the window.

    Unlike `maybe_refresh_expired_auth_tokens` (one token, only once nothing valid is left),
    this walks the whole pool so round-robin never silently drains to expired sessions.
    Refreshed sessions are persisted via `_persist_refreshed_auth_token` (which also keeps
    the legacy single `auth_token` and a matching browser cookie in sync).

    Only the newest session per account is refreshed while any session of that account
    is still alive: an older session usually holds an already-rotated refresh_token, and
    replaying it can revoke the live session. Older ones are tried only after every
    session of the account has expired and the newest refresh failed. Sessions without a
    refresh_token are remembered and skipped on later passes.
    """
    excluded = set(exclude_tokens or set())
    prefer = str(prefer_token or "").strip()
    refreshed: list[str] = []
    deadline = time.monotonic() + float(timeout_seconds) if timeout_seconds is not None else None

    def _expiry(token: str) -> int:
        try:
            return int(get_arena_auth_token_expiry_epoch(token) or 0)
        except Exception:
            return 0

    async with ARENA_AUTH_REFRESH_LOCK:
        cfg = _m().get_config()
        candidates: list[str] = []
        for t in canonicalize_auth_tokens(cfg.get("auth_tokens")):
            if t and t not in candidates:
                candidates.append(t)
        single = str(cfg.get("auth_token") or "").strip()
        if single and single not in candidates:
            candidates.append(single)

        # Newest sessions first, so an ancestor is only reached after its descendant.
        candidates.sort(key=_expiry, reverse=True)
        if prefer and prefer in candidates:
            candidates.remove(prefer)
            candidates.insert(0, prefer)

        # Accounts that still have a live session must not have an older session refreshed:
        # replaying an ancestor's already-rotated refresh_token can revoke the whole session
        # family on Supabase. Older sessions are only tried once every session has expired.
        live_sessions: dict[str, list[str]] = {}
        for t in candidates:
            user_key = _arena_auth_session_user_key(t)
            if user_key and not is_arena_auth_token_expired(t, skew_seconds=0):
                live_sessions.setdefault(user_key, []).append(t)

        for old in candidates:
            if deadline is not None and time.monotonic() >= deadline:
                _m().debug_print(
                    "⏱️  Auth refresh time budget reached; remaining sessions refresh on the next pass."
                )
                break
            if old in excluded or not old.startswith("base64-"):
                continue
            if not is_arena_auth_token_expired(old, skew_seconds=min_validity_seconds):
                continue
            user_key = _arena_auth_session_user_key(old)
            if user_key and any(x != old for x in live_sessions.get(user_key, [])):
                continue
            fingerprint = _auth_token_fingerprint(old)
            if fingerprint in _AUTH_TOKENS_WITHOUT_REFRESH:
                continue
            if not _arena_auth_session_refresh_token(old):
                _AUTH_TOKENS_WITHOUT_REFRESH.add(fingerprint)
                _m().debug_print(
                    "🔐 Auth session has no refresh_token; skipping it until it is replaced."
                )
                continue
            account_cfg = arena_account_session_config(cfg, token=old)
            new_token = await _refresh_one_auth_token(old, account_cfg)
            if not new_token or new_token == old or new_token in excluded:
                continue
            if not _persist_refreshed_auth_token(account_cfg, old, new_token):
                continue
            _m().EPHEMERAL_ARENA_AUTH_TOKEN = new_token
            refreshed.append(new_token)
            if user_key:
                live_sessions.setdefault(user_key, []).append(new_token)
            _m().debug_print("🔄 Proactively refreshed an expiring Arena session.")
            cfg = _m().get_config()

    return refreshed


async def try_refresh_arena_auth_token(
    current_token: str,
    config: dict | None = None,
    *,
    same_account_only: bool = False,
    allow_relogin: bool = True,
) -> str | None:
    """Refresh an `arena-auth-prod-v1` token after 401 (LMArena HTTP -> Supabase -> email HTTP sign-in -> account recovery)."""
    async with ARENA_AUTH_REFRESH_LOCK:
        return await _try_refresh_arena_auth_token(
            current_token, config, same_account_only=same_account_only, allow_relogin=allow_relogin
        )


async def _try_refresh_arena_auth_token(
    current_token: str,
    config: dict | None = None,
    *,
    same_account_only: bool = False,
    allow_relogin: bool = True,
) -> str | None:
    token = str(current_token or "").strip()
    subject, session_email = _session_identity(token) if same_account_only else ("", "")

    def accept(candidate: str | None) -> bool:
        if not candidate or not same_account_only:
            return bool(candidate)
        if candidate == token:
            return False
        new_subject, new_email = _session_identity(candidate)
        if subject:
            return subject == new_subject
        return bool(session_email) and session_email == new_email

    cfg = config if isinstance(config, dict) else {}
    if not cfg:
        try:
            loaded = _m().get_config()
            if isinstance(loaded, dict):
                cfg = loaded
        except Exception:
            pass

    if token and isinstance(cfg.get("arena_accounts"), list):
        account = get_arena_account(cfg, token=token)
        latest = account.get("auth_token", "") if account else ""
        if latest != token and accept(latest) and is_probably_valid_arena_auth_token(latest):
            return latest

    cfg = arena_account_session_config(cfg, token=token)
    if token.startswith("base64-") and not is_truncated_arena_auth_token(token):
        for refresh_fn in (
            lambda: _m().refresh_arena_auth_token_via_lmarena_http(token, cfg),
            lambda: _m().refresh_arena_auth_token_via_supabase(token),
        ):
            try:
                refreshed = await refresh_fn()
            except Exception:
                refreshed = None
            if accept(refreshed) and _persist_refreshed_auth_token(cfg, token, refreshed):
                _m().EPHEMERAL_ARENA_AUTH_TOKEN = refreshed
                return refreshed

    if not allow_relogin:
        return None
    if not same_account_only:
        return await relogin_arena_account(cfg, old_token=token, reason="401")
    if not auto_relogin_enabled(cfg):
        return None
    email, password = get_arena_email_credentials(cfg, token=token)
    if not session_email or session_email != email.casefold():
        return None
    if email and password:
        try:
            refreshed = await _m().sign_in_arena_email_via_http(email, password, cfg)
        except Exception:
            refreshed = None
        if accept(refreshed) and _persist_refreshed_auth_token(cfg, token, refreshed):
            _m().EPHEMERAL_ARENA_AUTH_TOKEN = refreshed
            return refreshed

    return None


def get_next_auth_token(exclude_tokens: set = None, *, allow_ephemeral_fallback: bool = True):
    """Get next auth token using round-robin selection

    Args:
        exclude_tokens: Set of tokens to exclude from selection (e.g., already tried tokens)
        allow_ephemeral_fallback: If True, may fall back to an in-memory `_m().EPHEMERAL_ARENA_AUTH_TOKEN` when all
            configured tokens are excluded.
    """
    config = _m().get_config()

    # Get all available tokens
    auth_tokens = config.get("auth_tokens", [])
    if not isinstance(auth_tokens, list):
        auth_tokens = []

    # Normalize and drop empty tokens, and combine split .0/.1 chunks pasted as separate entries.
    auth_tokens = canonicalize_auth_tokens(auth_tokens)

    # Drop tokens we can confidently determine are expired, *except* base64 session cookies.
    # Expired base64 session cookies can often be refreshed via `Set-Cookie` (see
    # `maybe_refresh_expired_auth_tokens_via_lmarena_http`), so we keep them as a better fallback than short
    # placeholder strings like "test-auth".
    filtered_tokens: list[str] = []
    for t in auth_tokens:
        if t.startswith("base64-"):
            filtered_tokens.append(t)
            continue
        try:
            if is_arena_auth_token_expired(t):
                continue
        except Exception:
            # Unknown formats: do not assume expired.
            pass
        filtered_tokens.append(t)
    auth_tokens = filtered_tokens

    # Token preference order:
    #   1) plausible, non-expired tokens (base64/JWT-like)
    #   2) base64 session cookies (even if expired, refreshable)
    #   3) long opaque tokens
    #   4) anything else
    try:
        probable = [t for t in auth_tokens if is_probably_valid_arena_auth_token(t)]
    except Exception:
        probable = []
    base64_any = [t for t in auth_tokens if t.startswith("base64-")]
    long_opaque = [t for t in auth_tokens if len(str(t)) >= 100]
    if probable:
        auth_tokens = probable
    elif base64_any:
        auth_tokens = base64_any
    elif long_opaque:
        auth_tokens = long_opaque

    # If we have at least one *configured* token we recognize as a plausible arena-auth cookie, ignore
    # obviously placeholder/invalid entries (e.g. short "test-token" strings). Do not let an in-memory
    # ephemeral token cause us to drop user-configured tokens, because tests and some deployments use
    # opaque token formats.
    has_probably_valid_config = False
    for t in auth_tokens:
        try:
            if is_probably_valid_arena_auth_token(str(t)):
                has_probably_valid_config = True
                break
        except Exception:
            continue
    if has_probably_valid_config:
        filtered_tokens: list[str] = []
        for t in auth_tokens:
            s = str(t or "").strip()
            if not s:
                continue
            try:
                if is_probably_valid_arena_auth_token(s):
                    filtered_tokens.append(s)
                    continue
            except Exception:
                # Keep unknown formats (they may still be valid).
                filtered_tokens.append(s)
                continue
            # Drop short placeholders when we have at least one plausible token.
            if len(s) < 100:
                continue
            filtered_tokens.append(s)
        auth_tokens = filtered_tokens

    # Back-compat: support single-token config without persisting/mutating user settings.
    if not auth_tokens:
        single_token = str(config.get("auth_token") or "").strip()
        if single_token and not is_arena_auth_token_expired(single_token):
            auth_tokens = [single_token]
    if (
        not auth_tokens
        and _m().EPHEMERAL_ARENA_AUTH_TOKEN
        and not is_arena_auth_token_expired(_m().EPHEMERAL_ARENA_AUTH_TOKEN)
    ):
        auth_tokens = [_m().EPHEMERAL_ARENA_AUTH_TOKEN]
    if not auth_tokens:
        cookie_store = config.get("browser_cookies")
        if isinstance(cookie_store, dict):
            token = str(cookie_store.get("arena-auth-prod-v1") or "").strip()
            if token and not is_arena_auth_token_expired(token):
                auth_tokens = [token]
                if bool(config.get("persist_arena_auth_cookie")):
                    existing = config.get("auth_tokens")
                    tokens = (
                        [str(t or "").strip() for t in existing if str(t or "").strip()]
                        if isinstance(existing, list)
                        else []
                    )
                    if token not in tokens:
                        tokens.append(token)
                        config["auth_tokens"] = tokens
                        _m().save_config(config, preserve_auth_tokens=False)
                _m().debug_print(
                    "🔑 Using arena-auth cookie from browser session (browser_cookies)."
                )
    if not auth_tokens:
        raise HTTPException(status_code=500, detail="No auth tokens configured")

    # Filter out excluded tokens
    if exclude_tokens:
        available_tokens = [t for t in auth_tokens if t not in exclude_tokens]
        if not available_tokens:
            if allow_ephemeral_fallback:
                # Last resort: if we have a valid in-memory token (captured/refreshed) that isn't excluded,
                # use it rather than failing hard.
                try:
                    candidate = str(_m().EPHEMERAL_ARENA_AUTH_TOKEN or "").strip()
                except Exception:
                    candidate = ""
                if (
                    candidate
                    and candidate not in exclude_tokens
                    and is_probably_valid_arena_auth_token(candidate)
                    and not is_arena_auth_token_expired(candidate, skew_seconds=0)
                ):
                    return candidate
            raise HTTPException(status_code=500, detail="No more auth tokens available to try")
    else:
        available_tokens = auth_tokens

    # Round-robin selection from available tokens
    token = available_tokens[_m().current_token_index % len(available_tokens)]
    _m().current_token_index = (_m().current_token_index + 1) % len(auth_tokens)
    # If we selected a token we can conclusively determine is expired, prefer a valid in-memory token
    # captured from the browser session (Camoufox/Chrome) rather than hammering upstream with 401s.
    try:
        if token and is_arena_auth_token_expired(token, skew_seconds=0):
            candidate = str(_m().EPHEMERAL_ARENA_AUTH_TOKEN or "").strip()
            if (
                candidate
                and (not exclude_tokens or candidate not in exclude_tokens)
                and is_probably_valid_arena_auth_token(candidate)
                and not is_arena_auth_token_expired(candidate, skew_seconds=0)
            ):
                return candidate
    except Exception:
        pass
    return token


def remove_auth_token(token: str, force: bool = False):
    """Remove an expired/invalid auth token from the list if prune is enabled or forced"""
    try:
        config = _m().get_config()
        prune_enabled = config.get("prune_invalid_tokens", False)

        if not prune_enabled and not force:
            _m().debug_print("Token failed but pruning is disabled.")
            return

        auth_tokens = config.get("auth_tokens", [])
        if token in auth_tokens:
            auth_tokens.remove(token)
            config["auth_tokens"] = auth_tokens
            clear_arena_account_token(config, token)
            _m().save_config(config, preserve_auth_tokens=False)
            _m().debug_print("Removed expired session.")
    except Exception as e:
        _m().debug_print(f"⚠️  Error removing auth token: {e}")
