"""Dashboard HTML UI, CSRF/session helpers, and /debug diagnostics report."""

from __future__ import annotations

import hashlib
import hmac
import html
import importlib.util
import os
import platform
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import constants
from .auth import (
    ARENA_AUTH_COOKIE_CHUNK_SIZE,
    _decode_arena_auth_session_token,
    get_arena_accounts,
    get_arena_auth_token_expiry_epoch,
    get_arena_email_credentials,
    get_proxy_scheme,
    get_proxy_url,
    is_arena_auth_token_expired,
    is_truncated_arena_auth_token,
    mask_proxy_url,
)
from .config import get_playwright_browser_name

SERVER_STARTED_AT: float = time.time()
_GIT_INFO_CACHE: dict[str, str] | None = None


def _get_git_info() -> dict[str, str]:
    """Return cached git commit, branch, and dirty state without raising."""
    global _GIT_INFO_CACHE
    if _GIT_INFO_CACHE is not None:
        return _GIT_INFO_CACHE
    repo_root = str(Path(__file__).resolve().parent.parent)
    info = {"commit": "unknown", "branch": "unknown", "dirty": "unknown"}

    def _run(args: list[str]) -> str:
        res = subprocess.run(
            args,
            cwd=repo_root,
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
        return res.stdout.strip() if res.returncode == 0 else ""

    try:
        commit = _run(["git", "rev-parse", "--short=12", "HEAD"])
        if commit:
            info["commit"] = commit
        branch = _run(["git", "rev-parse", "--abbrev-ref", "HEAD"])
        if branch:
            info["branch"] = branch
        status_out = _run(["git", "status", "--porcelain"])
        info["dirty"] = "true" if status_out else "false"
    except Exception:
        pass
    _GIT_INFO_CACHE = info
    return info


def _format_uptime(seconds: float) -> str:
    total = max(0, int(seconds))
    days, rem = divmod(total, 86400)
    hours, rem = divmod(rem, 3600)
    mins, secs = divmod(rem, 60)
    parts: list[str] = []
    if days:
        parts.append(f"{days}d")
    if hours or parts:
        parts.append(f"{hours}h")
    if mins or parts:
        parts.append(f"{mins}m")
    parts.append(f"{secs}s")
    return " ".join(parts)


def classify_auth_token(token: str) -> dict[str, Any]:
    """Return non-sensitive diagnostic metadata for a single auth token."""
    tok = str(token or "").strip()
    length = len(tok)
    chunks = (
        max(1, (length + ARENA_AUTH_COOKIE_CHUNK_SIZE - 1) // ARENA_AUTH_COOKIE_CHUNK_SIZE)
        if length
        else 0
    )
    if not tok:
        return {
            "status": "empty",
            "label": "Empty",
            "kind": "none",
            "length": 0,
            "chunks": 0,
            "expires_in": None,
        }
    if is_truncated_arena_auth_token(tok):
        return {
            "status": "truncated",
            "label": "Truncated (.0 only — missing .1)",
            "kind": "base64-truncated",
            "length": length,
            "chunks": chunks,
            "expires_in": None,
        }
    session = _decode_arena_auth_session_token(tok)
    if isinstance(session, dict):
        user = session.get("user") if isinstance(session.get("user"), dict) else {}
        is_anon = user.get("is_anonymous") is True
        exp = get_arena_auth_token_expiry_epoch(tok)
        expires_in = int(exp - time.time()) if exp is not None else None
        expired = is_arena_auth_token_expired(tok, skew_seconds=0)
        if expired:
            status = "expired"
            label = "Expired"
        elif is_anon:
            status = "anonymous"
            label = "Anonymous (login required)"
        else:
            status = "valid"
            if expires_in is not None and expires_in > 0:
                mins = max(1, expires_in // 60)
                label = f"Valid ({mins}m left)"
            else:
                label = "Valid"
        return {
            "status": status,
            "label": label,
            "kind": "base64-session",
            "length": length,
            "chunks": chunks,
            "expires_in": expires_in,
            "has_refresh_token": bool(str(session.get("refresh_token") or "").strip()),
        }
    if tok.count(".") >= 2 and length >= 100:
        expired = is_arena_auth_token_expired(tok, skew_seconds=0)
        return {
            "status": "expired" if expired else "valid",
            "label": "Expired (JWT)" if expired else "Valid (JWT)",
            "kind": "jwt",
            "length": length,
            "chunks": chunks,
            "expires_in": None,
        }
    return {
        "status": "opaque",
        "label": "Opaque / Unknown format",
        "kind": "opaque",
        "length": length,
        "chunks": chunks,
        "expires_in": None,
    }


def _mask_secret(value: str, *, prefix: int = 8, suffix: int = 6) -> str:
    s = str(value or "").strip()
    if not s:
        return "Not set"
    if len(s) <= prefix + suffix + 3:
        return s[:4] + "…"
    return f"{s[:prefix]}…{s[-suffix:]}"


def _mask_email(email: str) -> str:
    s = str(email or "").strip()
    if "@" not in s:
        return _mask_secret(s, prefix=2, suffix=2)
    local, domain = s.split("@", 1)
    masked_local = local[:1] + "***" if len(local) <= 2 else local[:2] + "***"
    return f"{masked_local}@{domain}"


def build_debug_report(main_module: Any) -> str:
    """
    Build a raw, copy-pasteable plain-text diagnostics report for GitHub issues.
    Contains NO tokens, passwords, emails, API keys, or cookie values.
    """
    now = time.time()
    git_info = _get_git_info()
    config = main_module.get_config()
    models = main_module.get_models()
    try:
        bid_dodge_turns = int(config.get("bid_dodge_turns", constants.DEFAULT_BID_DODGE_TURNS))
    except (TypeError, ValueError, OverflowError):
        bid_dodge_turns = constants.DEFAULT_BID_DODGE_TURNS
    bid_dodge_turns = max(0, min(bid_dodge_turns, constants.MAX_BID_DODGE_TURNS))

    raw_tokens = config.get("auth_tokens")
    tokens = (
        [str(t or "").strip() for t in raw_tokens if str(t or "").strip()]
        if isinstance(raw_tokens, list)
        else []
    )
    classifications = [classify_auth_token(t) for t in tokens]
    counts = {"valid": 0, "expired": 0, "truncated": 0, "anonymous": 0, "opaque": 0}
    for c in classifications:
        st = c["status"]
        if st in counts:
            counts[st] += 1

    ephemeral = str(getattr(main_module, "EPHEMERAL_ARENA_AUTH_TOKEN", "") or "").strip()
    ephemeral_info = classify_auth_token(ephemeral) if ephemeral else None

    email_cfg = bool(
        str(config.get("arena_email") or "").strip()
        and str(config.get("arena_password") or "").strip()
    )
    managed = (
        config.get("managed_account") if isinstance(config.get("managed_account"), dict) else {}
    )
    managed_cfg = bool(
        str(managed.get("address") or "").strip() and str(managed.get("password") or "").strip()
    )
    env_email_cfg = bool(
        str(os.environ.get("LM_ARENA_EMAIL") or "").strip()
        and str(os.environ.get("LM_ARENA_PASSWORD") or "").strip()
    )
    has_any_email_creds = bool(get_arena_email_credentials(config)[0])
    imap_cfg = bool(
        (os.environ.get("LM_IMAP_HOST") or config.get("imap_host"))
        and (os.environ.get("LM_IMAP_USER") or config.get("imap_user"))
        and (os.environ.get("LM_IMAP_PASSWORD") or config.get("imap_password"))
    )

    cookie_store = (
        config.get("browser_cookies") if isinstance(config.get("browser_cookies"), dict) else {}
    )
    non_empty_cookie_names = sorted(
        str(k) for k, v in cookie_store.items() if k and str(v or "").strip()
    )

    text_models = sum(
        1 for m in models if (m.get("capabilities") or {}).get("outputCapabilities", {}).get("text")
    )
    image_models = sum(
        1
        for m in models
        if (m.get("capabilities") or {}).get("outputCapabilities", {}).get("image")
    )
    video_models = sum(
        1
        for m in models
        if (m.get("capabilities") or {}).get("outputCapabilities", {}).get("video")
    )

    rc_token = getattr(main_module, "RECAPTCHA_TOKEN", None)
    rc_expiry = getattr(main_module, "RECAPTCHA_EXPIRY", None)
    rc_valid = bool(rc_token and rc_expiry and datetime.now(timezone.utc) < rc_expiry)

    try:
        chrome_found = bool(main_module.find_chrome_executable())
    except Exception:
        chrome_found = False
    camoufox_installed = importlib.util.find_spec("camoufox") is not None

    try:
        userscript_active = bool(main_module._userscript_proxy_is_active())
    except Exception:
        userscript_active = False

    api_key_usage = getattr(main_module, "api_key_usage", {}) or {}
    requests_24h = sum(
        1 for ts_list in api_key_usage.values() for ts in ts_list if now - ts < 86400
    )
    chat_sessions = getattr(main_module, "chat_sessions", {}) or {}
    active_sessions = sum(len(v) for v in chat_sessions.values() if isinstance(v, dict))
    bid_dodge_last = getattr(main_module, "LAST_BID_DODGE_STATS", {}) or {}
    bid_dodge_last_line = ""
    if isinstance(bid_dodge_last, dict) and bid_dodge_last:
        try:
            bid_dodge_last_line = (
                "bid_dodge_last: "
                f"safe_turns={int(bid_dodge_last['safe_turns'])} "
                f"target={int(bid_dodge_last['target_turns'])} "
                f"candidates={int(bid_dodge_last['candidates'])} "
                f"elapsed_ms={float(bid_dodge_last['elapsed_ms']):.1f}"
            )
        except (KeyError, TypeError, ValueError, OverflowError):
            bid_dodge_last_line = ""

    lines = [
        "=== LMArenaBridge Debug Report ===",
        f"timestamp_utc: {datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}",
        f"uptime: {_format_uptime(now - SERVER_STARTED_AT)} ({int(now - SERVER_STARTED_AT)}s)",
        f"git_commit: {git_info['commit']}",
        f"git_branch: {git_info['branch']}",
        f"git_dirty: {git_info['dirty']}",
        f"python_version: {sys.version.split()[0]}",
        f"os: {platform.system()} {platform.release()} ({platform.machine()})",
        f"config_file_exists: {os.path.exists(main_module.CONFIG_FILE)}",
        "",
        "[auth]",
        "auth_token_checks: local only; valid does not confirm Arena accepts the session",
        f"auth_tokens_total: {len(tokens)}",
        f"auth_tokens_valid: {counts['valid']}",
        f"auth_tokens_expired: {counts['expired']}",
        f"auth_tokens_truncated: {counts['truncated']}",
        f"auth_tokens_anonymous: {counts['anonymous']}",
        f"auth_tokens_opaque: {counts['opaque']}",
        f"legacy_auth_token_set: {bool(str(config.get('auth_token') or '').strip())}",
        f"ephemeral_token_status: {ephemeral_info['status'] if ephemeral_info else 'none'}",
        f"email_auto_refresh_enabled: {has_any_email_creds}",
        f"email_creds_sources: config={email_cfg}, managed_account={managed_cfg}, env={env_email_cfg}",
        f"arena_accounts_total: {len(get_arena_accounts(config))}",
        f"imap_recovery_configured: {imap_cfg}",
    ]
    for idx, info in enumerate(classifications):
        lines.append(
            f"token[{idx}]: status={info['status']} kind={info['kind']} "
            f"len={info['length']} chunks={info['chunks']}"
            + (f" expires_in={info['expires_in']}s" if info.get("expires_in") is not None else "")
        )

    proxy_url = get_proxy_url(config)
    proxy_scheme = get_proxy_scheme(proxy_url)

    lines.extend(
        [
            "",
            "[cookies_and_session]",
            f"browser_cookies_count: {len(non_empty_cookie_names)}",
            f"browser_cookie_names: {', '.join(non_empty_cookie_names) if non_empty_cookie_names else 'none'}",
            f"cf_clearance_set: {bool(str(config.get('cf_clearance') or '').strip())}",
            f"cf_bm_set: {bool(str(config.get('cf_bm') or '').strip())}",
            f"provisional_user_id_set: {bool(str(config.get('provisional_user_id') or '').strip())}",
            f"user_agent_set: {bool(str(config.get('user_agent') or '').strip())}",
            f"arena_web_deployment_set: {bool(str(config.get('arena_web_deployment') or '').strip())}",
            "",
            "[challenges_and_transports]",
            f"recaptcha_cached: {bool(rc_token)}",
            f"recaptcha_valid: {rc_valid}",
            f"recaptcha_action: {str(config.get('recaptcha_action') or getattr(main_module, 'RECAPTCHA_ACTION', 'unknown'))}",
            f"supabase_anon_key_discovered: {bool(getattr(main_module, 'SUPABASE_ANON_KEY', None))}",
            f"userscript_proxy_active: {userscript_active}",
            f"userscript_proxy_secret_set: {bool(str(config.get('userscript_proxy_secret') or '').strip())}",
            f"playwright_browser: {get_playwright_browser_name(config)}",
            f"native_firefox_configured: {bool(config.get('firefox_executable_path'))}",
            f"chrome_executable_found: {chrome_found}",
            f"camoufox_installed: {camoufox_installed}",
            "",
            "[models_and_usage]",
            f"models_loaded: {len(models)} (text={text_models}, image={image_models}, video={video_models})",
            f"api_keys_count: {len(config.get('api_keys') or [])}",
            f"active_chat_sessions: {active_sessions}",
            f"requests_last_24h: {requests_24h}",
            "",
            "[config_flags]",
            f"proxy_configured: {bool(proxy_url)}",
            f"proxy_scheme: {proxy_scheme}",
            f"persist_arena_auth_cookie: {bool(config.get('persist_arena_auth_cookie'))}",
            f"prune_invalid_tokens: {bool(config.get('prune_invalid_tokens'))}",
            f"tool_calling_mode: {str(config.get('tool_calling_mode') or 'json')}",
            f"bid_dodge_turns: {bid_dodge_turns}",
            f"camoufox_proxy_window_mode: {str(config.get('camoufox_proxy_window_mode') or '')}",
            f"camoufox_fetch_window_mode: {str(config.get('camoufox_fetch_window_mode') or '')}",
            f"chrome_fetch_window_mode: {str(config.get('chrome_fetch_window_mode') or '')}",
            *([bid_dodge_last_line] if bid_dodge_last_line else []),
            "==================================",
        ]
    )
    return "\n".join(lines) + "\n"


def get_session_csrf_token(dashboard_sessions: dict[str, Any], session_id: str | None) -> str:
    """Return the CSRF token bound to a dashboard session."""
    if not session_id or session_id not in dashboard_sessions:
        return ""
    entry = dashboard_sessions[session_id]
    if isinstance(entry, dict):
        return str(entry.get("csrf") or "")
    return ""


def verify_csrf_token(
    dashboard_sessions: dict[str, Any], session_id: str | None, provided: str
) -> bool:
    expected = get_session_csrf_token(dashboard_sessions, session_id)
    if not expected or not provided:
        return False
    return hmac.compare_digest(expected, str(provided))


def verify_dashboard_password(provided: str, expected: str) -> bool:
    a = hashlib.sha256(str(provided or "").encode("utf-8")).digest()
    b = hashlib.sha256(str(expected or "").encode("utf-8")).digest()
    return hmac.compare_digest(a, b)


def security_headers() -> dict[str, str]:
    return {
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "no-referrer",
        "Cache-Control": "no-store",
    }


_BASE_STYLES = """
:root {
  color-scheme: dark;
  --bg: #0f0f10;
  --surface: #161618;
  --surface-2: #1c1c1f;
  --border: #26262a;
  --border-strong: #36363b;
  --text: #ededed;
  --muted: #8f8f96;
  --faint: #5f5f66;
  --primary: #ededed;
  --primary-hover: #ffffff;
  --primary-text: #0f0f10;
  --ok: #4cb36b;
  --warn: #d9a441;
  --err: #e5534b;
  --mono: ui-monospace, SFMono-Regular, "SF Mono", Menlo, Consolas, "Liberation Mono", monospace;
  --sans: Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", sans-serif;
}
* { box-sizing: border-box; margin: 0; padding: 0; }
body {
  font-family: var(--sans);
  background: var(--bg);
  color: var(--text);
  font-size: 14px;
  line-height: 1.5;
  -webkit-font-smoothing: antialiased;
  font-feature-settings: "tnum";
}
a { color: var(--text); text-decoration: underline; text-decoration-color: var(--border-strong); text-underline-offset: 3px; }
a:hover { text-decoration-color: var(--text); }
code, pre { font-family: var(--mono); font-size: 0.92em; }
::selection { background: rgba(237, 237, 237, 0.18); }
input, textarea {
  width: 100%;
  padding: 8px 10px;
  background: var(--bg);
  border: 1px solid var(--border-strong);
  border-radius: 6px;
  color: var(--text);
  font: inherit;
  font-size: 13px;
}
input::placeholder, textarea::placeholder { color: var(--faint); }
.checkbox { display: flex; align-items: center; gap: 8px; margin: 0 0 12px; cursor: pointer; }
.checkbox input[type="checkbox"] { width: auto; margin: 0; }
input:focus, textarea:focus {
  outline: none;
  border-color: #6c6c73;
  box-shadow: 0 0 0 3px rgba(237, 237, 237, 0.07);
}
label { display: block; font-size: 12px; color: var(--muted); margin-bottom: 6px; }
.btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  height: 32px;
  padding: 0 12px;
  border-radius: 6px;
  border: 1px solid var(--border-strong);
  background: transparent;
  color: var(--text);
  font: inherit;
  font-size: 13px;
  font-weight: 500;
  cursor: pointer;
  text-decoration: none;
  white-space: nowrap;
}
.btn:hover { background: var(--surface-2); text-decoration: none; }
.btn-primary { background: var(--primary); border-color: var(--primary); color: var(--primary-text); }
.btn-primary:hover { background: var(--primary-hover); border-color: var(--primary-hover); }
.btn-danger { border-color: transparent; color: var(--err); padding: 0 8px; }
.btn-danger:hover { background: rgba(229, 83, 75, 0.1); }
.btn-sm { height: 26px; padding: 0 8px; font-size: 12px; }
.btn:focus-visible { outline: 2px solid var(--text); outline-offset: 2px; }
.status { display: inline-flex; align-items: center; gap: 7px; font-size: 13px; color: var(--text); white-space: nowrap; }
.status::before { content: ""; width: 7px; height: 7px; border-radius: 50%; background: var(--faint); flex: none; }
.status-ok::before { background: var(--ok); }
.status-warn::before { background: var(--warn); }
.status-err::before { background: var(--err); }
.status-off { color: var(--muted); }
.alert {
  padding: 10px 14px;
  border: 1px solid var(--border);
  border-left: 2px solid var(--faint);
  border-radius: 6px;
  background: var(--surface);
  font-size: 13px;
  margin-bottom: 20px;
}
.alert-ok { border-left-color: var(--ok); }
.alert-warn { border-left-color: var(--warn); }
.alert-err { border-left-color: var(--err); }
"""

_LOGIN_STYLES = """
body {
  min-height: 100vh;
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 24px;
}
.login { width: 100%; max-width: 340px; }
.login h1 { font-size: 15px; font-weight: 600; margin-bottom: 2px; }
.login .sub { color: var(--muted); font-size: 13px; margin-bottom: 24px; }
.login input { margin-bottom: 12px; height: 36px; }
.login .btn { width: 100%; height: 36px; }
.hint { margin-top: 16px; font-size: 12px; color: var(--muted); }
.hint code { color: var(--text); }
"""

_DASHBOARD_STYLES = """
header {
  position: sticky;
  top: 0;
  z-index: 10;
  background: rgba(15, 15, 16, 0.9);
  backdrop-filter: blur(8px);
  border-bottom: 1px solid var(--border);
}
.topbar {
  max-width: 1120px;
  margin: 0 auto;
  padding: 0 24px;
  height: 52px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 16px;
}
.brand { display: flex; align-items: baseline; gap: 12px; min-width: 0; }
.brand h1 { font-size: 14px; font-weight: 600; }
.brand .meta { font-size: 12px; color: var(--faint); font-family: var(--mono); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.top-links { display: flex; gap: 18px; font-size: 13px; }
.top-links a { color: var(--muted); text-decoration: none; }
.top-links a:hover { color: var(--text); }
.statusbar-wrap { border-bottom: 1px solid var(--border); }
.statusbar {
  max-width: 1120px;
  margin: 0 auto;
  padding: 14px 24px;
  display: flex;
  flex-wrap: wrap;
  gap: 8px 22px;
  align-items: center;
  font-size: 13px;
}
.statusbar .counts { margin-left: auto; color: var(--muted); }
.statusbar .counts b { color: var(--text); font-weight: 500; }
.shell {
  max-width: 1120px;
  margin: 0 auto;
  padding: 0 24px 80px;
  display: grid;
  grid-template-columns: 168px minmax(0, 1fr);
  gap: 40px;
}
.sidenav { position: sticky; top: 52px; align-self: start; padding-top: 28px; }
.sidenav a {
  display: block;
  padding: 5px 0;
  font-size: 13px;
  color: var(--muted);
  text-decoration: none;
}
.sidenav a:hover { color: var(--text); }
main { padding-top: 28px; min-width: 0; }
.section {
  display: grid;
  grid-template-columns: 240px minmax(0, 1fr);
  gap: 32px;
  padding: 28px 0;
  border-top: 1px solid var(--border);
  scroll-margin-top: 60px;
}
main > .alert + .section, main > .section:first-child { border-top: none; padding-top: 0; }
.section-info h2 { font-size: 14px; font-weight: 600; margin-bottom: 6px; }
.section-info p { color: var(--muted); font-size: 13px; }
.section-info p + p { margin-top: 8px; }
.section-info .status { margin-top: 12px; white-space: normal; overflow-wrap: anywhere; }
.section-body { min-width: 0; }
.form-row { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 12px; margin-bottom: 14px; }
.field { margin-bottom: 14px; }
.field-narrow { max-width: 160px; }
.actions { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; }
textarea { font-family: var(--mono); font-size: 12px; min-height: 72px; resize: vertical; }
.table-wrap { overflow-x: auto; margin-bottom: 20px; }
table { width: 100%; border-collapse: collapse; }
td { white-space: nowrap; }
th, td { padding: 9px 12px 9px 0; text-align: left; border-bottom: 1px solid var(--border); font-size: 13px; vertical-align: middle; }
th { color: var(--faint); font-weight: 500; font-size: 12px; }
td:last-child, th:last-child { padding-right: 0; }
td.right, th.right { text-align: right; }
td code { color: var(--muted); }
.muted { color: var(--muted); }
.empty { color: var(--muted); font-size: 13px; padding: 14px 0; }
dl.kv { display: grid; grid-template-columns: max-content minmax(0, 1fr); gap: 8px 24px; font-size: 13px; margin-bottom: 18px; }
dl.kv dt { color: var(--muted); }
dl.kv dd { min-width: 0; overflow-wrap: anywhere; }
dl.kv code { color: var(--text); }
.note { font-size: 13px; color: var(--muted); margin-bottom: 14px; }
.note b { color: var(--text); font-weight: 500; }
.usage { display: grid; gap: 12px; }
.usage-row { display: grid; grid-template-columns: minmax(0, 200px) minmax(0, 1fr) 48px; gap: 14px; align-items: center; font-size: 13px; }
.usage-row .name { white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.usage-row .count { text-align: right; color: var(--muted); }
.bar-track { height: 4px; background: var(--surface-2); border-radius: 2px; overflow: hidden; }
.bar-fill { height: 100%; background: #a8a8ae; border-radius: 2px; }
pre.debug-box {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 14px 16px;
  font-size: 12px;
  line-height: 1.5;
  overflow: auto;
  max-height: 360px;
  color: #c4c4ca;
  margin-bottom: 14px;
}
@media (max-width: 960px) {
  .shell { grid-template-columns: minmax(0, 1fr); gap: 0; }
  .sidenav { display: none; }
  .section { grid-template-columns: minmax(0, 1fr); gap: 16px; }
}
@media (max-width: 560px) {
  .brand .meta { display: none; }
  .statusbar .counts { margin-left: 0; }
}
"""


def _status(level: str, text: str) -> str:
    return f'<span class="status status-{level}">{text}</span>'


def render_login_html(*, error: bool = False, default_password_hint: bool = False) -> str:
    err_html = '<div class="alert alert-err">Incorrect password.</div>' if error else ""
    hint_html = (
        '<p class="hint">The password is still the default <code>admin</code>. Change <code>password</code> in <code>config.json</code>.</p>'
        if default_password_hint
        else ""
    )
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Sign in — LMArenaBridge</title>
  <style>{_BASE_STYLES}{_LOGIN_STYLES}</style>
</head>
<body>
  <div class="login">
    <h1>LMArenaBridge</h1>
    <p class="sub">Sign in to the dashboard.</p>
    {err_html}
    <form action="/login" method="post">
      <label for="password">Password</label>
      <input type="password" id="password" name="password" required autofocus autocomplete="current-password">
      <button type="submit" class="btn btn-primary">Sign in</button>
    </form>
    {hint_html}
  </div>
</body>
</html>"""


def render_dashboard_html(
    main_module: Any,
    *,
    csrf_token: str,
    notice: str | None = None,
    notice_level: str = "ok",
) -> str:
    config = main_module.get_config()
    models = main_module.get_models()
    try:
        bid_dodge_turns = int(config.get("bid_dodge_turns", constants.DEFAULT_BID_DODGE_TURNS))
    except (TypeError, ValueError, OverflowError):
        bid_dodge_turns = constants.DEFAULT_BID_DODGE_TURNS
    bid_dodge_turns = max(0, min(bid_dodge_turns, constants.MAX_BID_DODGE_TURNS))
    debug_text = build_debug_report(main_module)

    raw_tokens = config.get("auth_tokens")
    tokens = (
        [str(t or "").strip() for t in raw_tokens if str(t or "").strip()]
        if isinstance(raw_tokens, list)
        else []
    )
    token_infos = [classify_auth_token(t) for t in tokens]
    valid_count = sum(1 for c in token_infos if c["status"] == "valid")
    truncated_count = sum(1 for c in token_infos if c["status"] == "truncated")

    arena_email, arena_pw = get_arena_email_credentials(config)
    email_configured = bool(arena_email and arena_pw)
    auto_relogin_checked = "checked" if config.get("auto_relogin", True) else ""
    accounts = get_arena_accounts(config)
    cf_clearance = str(config.get("cf_clearance") or "").strip()
    deployment_id = str(config.get("arena_web_deployment") or "").strip()
    api_keys = config.get("api_keys") if isinstance(config.get("api_keys"), list) else []

    now = time.time()
    api_key_usage = getattr(main_module, "api_key_usage", {}) or {}
    requests_24h = sum(
        1 for ts_list in api_key_usage.values() for ts in ts_list if now - ts < 86400
    )
    usage_stats = getattr(main_module, "model_usage_stats", {}) or {}
    top_usage = sorted(usage_stats.items(), key=lambda x: x[1], reverse=True)[:10]
    max_usage = max((cnt for _, cnt in top_usage), default=1)

    csrf_esc = html.escape(csrf_token, quote=True)
    git_info = _get_git_info()

    banner_html = ""
    if notice:
        cls = (
            "alert-err"
            if notice_level == "err"
            else ("alert-warn" if notice_level == "warn" else "alert-ok")
        )
        banner_html = f'<div class="alert {cls}">{html.escape(notice)}</div>'
    elif truncated_count > 0:
        banner_html = (
            '<div class="alert alert-warn">'
            "An auth token looks truncated: it has <code>arena-auth-prod-v1.0</code> without "
            "<code>arena-auth-prod-v1.1</code>. Paste both chunks together, or set up the Arena account below."
            "</div>"
        )

    token_rows = []
    for idx, (tok, info) in enumerate(zip(tokens, token_infos, strict=False)):
        st = info["status"]
        level = "ok" if st == "valid" else ("err" if st in ("truncated", "expired") else "warn")
        token_rows.append(
            f"<tr>"
            f'<td class="muted">{idx + 1}</td>'
            f"<td>{_status(level, html.escape(info['label']))}</td>"
            f"<td><code>{html.escape(_mask_secret(tok, prefix=14, suffix=8))}</code></td>"
            f'<td class="muted">{info["length"]:,} chars · {info["chunks"]} chunk{"s" if info["chunks"] != 1 else ""}</td>'
            f'<td class="right">'
            f'<form action="/delete-auth-token" method="post" onsubmit="return confirm(\'Delete token #{idx + 1}?\');">'
            f'<input type="hidden" name="csrf_token" value="{csrf_esc}">'
            f'<input type="hidden" name="token_index" value="{idx}">'
            f'<button type="submit" class="btn btn-danger btn-sm">Delete</button>'
            f"</form></td>"
            f"</tr>"
        )
    tokens_table_html = (
        '<div class="table-wrap"><table><thead><tr><th>#</th><th>Status</th><th>Token</th><th>Size</th><th></th></tr></thead><tbody>'
        + "\n".join(token_rows)
        + "</tbody></table></div>"
        if token_rows
        else '<p class="empty">No tokens yet.</p>'
    )

    key_rows = []
    for k in api_keys:
        if not isinstance(k, dict) or not k.get("key"):
            continue
        k_name = html.escape(str(k.get("name") or "Unnamed"))
        k_val = str(k.get("key") or "")
        k_val_esc = html.escape(k_val, quote=True)
        k_masked = html.escape(_mask_secret(k_val, prefix=12, suffix=6))
        k_rpm = int(k.get("rpm", 60))
        k_created = time.strftime("%Y-%m-%d", time.localtime(k.get("created", 0)))
        key_rows.append(
            f"<tr>"
            f"<td>{k_name}</td>"
            f"<td><code>{k_masked}</code></td>"
            f'<td class="muted">{k_rpm} rpm</td>'
            f'<td class="muted">{html.escape(k_created)}</td>'
            f'<td class="right"><div class="actions" style="justify-content:flex-end">'
            f'<button type="button" class="btn btn-sm" data-copy="{k_val_esc}" onclick="copyFromAttr(this)">Copy</button>'
            f'<form action="/delete-key" method="post" onsubmit="return confirm(\'Delete API key {k_name}?\');">'
            f'<input type="hidden" name="csrf_token" value="{csrf_esc}">'
            f'<input type="hidden" name="key_id" value="{k_val_esc}">'
            f'<button type="submit" class="btn btn-danger btn-sm">Delete</button>'
            f"</form></div></td>"
            f"</tr>"
        )
    keys_table_html = (
        '<div class="table-wrap"><table><thead><tr><th>Name</th><th>Key</th><th>Limit</th><th>Created</th><th></th></tr></thead><tbody>'
        + "\n".join(key_rows)
        + "</tbody></table></div>"
        if key_rows
        else '<p class="empty">No API keys yet.</p>'
    )

    usage_rows = []
    for model_name, cnt in top_usage:
        pct = max(2, int((cnt / max_usage) * 100))
        usage_rows.append(
            f'<div class="usage-row">'
            f'<span class="name">{html.escape(str(model_name))}</span>'
            f'<div class="bar-track"><div class="bar-fill" style="width:{pct}%"></div></div>'
            f'<span class="count">{int(cnt):,}</span>'
            f"</div>"
        )
    usage_html = (
        '<div class="usage">' + "\n".join(usage_rows) + "</div>"
        if usage_rows
        else '<p class="empty">No requests yet.</p>'
    )

    if valid_count > 0:
        auth_status = _status("ok", f"{valid_count} valid token{'s' if valid_count != 1 else ''}")
    elif email_configured:
        auth_status = _status("warn", "Signs in on next request")
    elif tokens:
        auth_status = _status("err", "Tokens expired or invalid")
    else:
        auth_status = _status("err", "Not signed in")

    if accounts:
        email_status = _status(
            "ok", f"{len(accounts)} saved account{'s' if len(accounts) != 1 else ''}"
        )
    elif email_configured:
        email_status = _status("ok", "Environment account")
    else:
        email_status = _status("off", "Not set")
    cf_status = _status("ok", "Clearance set") if cf_clearance else _status("warn", "No clearance")
    proxy_url = get_proxy_url(config)
    proxy_masked = mask_proxy_url(proxy_url) if proxy_url else ""
    proxy_status = (
        _status("ok", html.escape(proxy_masked))
        if proxy_masked
        else _status("off", "Direct connection")
    )
    proxy_placeholder = (
        "New proxy URL to replace the current one" if proxy_url else "socks5h://user:pass@host:1080"
    )
    bid_dodge_turns_esc = html.escape(str(bid_dodge_turns), quote=True)
    bid_dodge_status = (
        _status("ok", f"Target {bid_dodge_turns} turns")
        if bid_dodge_turns > 0
        else _status("off", "Off")
    )
    bid_dodge_stats_html = ""
    bid_dodge_stats = getattr(main_module, "LAST_BID_DODGE_STATS", {}) or {}
    if isinstance(bid_dodge_stats, dict) and bid_dodge_stats:
        safe_raw = bid_dodge_stats.get("safe_turns", "")
        cand_raw = bid_dodge_stats.get("candidates", "")
        ms_raw = bid_dodge_stats.get("elapsed_ms", "")
        try:
            safe_str = f"{int(safe_raw):,}"
        except (TypeError, ValueError):
            safe_str = str(safe_raw)
        try:
            cand_str = f"{int(cand_raw):,}"
        except (TypeError, ValueError):
            cand_str = str(cand_raw)
        try:
            ms_str = f"{float(ms_raw):.0f}"
        except (TypeError, ValueError):
            ms_str = str(ms_raw)
        bid_dodge_stats_html = (
            '<p class="note">Last session: '
            f"<b>{html.escape(safe_str)}</b> battle-free turns, "
            f"found in {html.escape(cand_str)} seeds ({html.escape(ms_str)} ms).</p>"
        )
    clear_proxy_btn = (
        '<button type="submit" name="action" value="clear" class="btn btn-danger" '
        "onclick=\"return confirm('Remove saved proxy setting?');\">Remove proxy</button>"
        if proxy_url
        else ""
    )
    account_forms = []
    for idx, account in enumerate(accounts):
        email = html.escape(account["email"], quote=True)
        token = account.get("auth_token") or ""
        account_status = (
            _status("ok", "Session active")
            if token and not is_arena_auth_token_expired(token)
            else _status("warn", "Sign-in needed")
        )
        account_forms.append(f'''
          <form action="/save-arena-account" method="post" style="margin-bottom:20px">
            <input type="hidden" name="csrf_token" value="{csrf_esc}">
            <div class="form-row">
              <div><label for="arena_email_{idx}">Email {account_status}</label>
                <input type="email" id="arena_email_{idx}" name="arena_email" value="{email}" readonly autocomplete="username"></div>
              <div><label for="arena_password_{idx}">Password</label>
                <input type="password" id="arena_password_{idx}" name="arena_password" placeholder="Leave blank to keep saved password" autocomplete="current-password"></div>
            </div>
            <div class="actions">
              <button type="submit" name="action" value="save_and_login" class="btn btn-primary">Sign in</button>
              <button type="submit" name="action" value="save" class="btn">Save</button>
              <button type="submit" name="action" value="clear" class="btn btn-danger" onclick="return confirm('Remove this Arena account and its session?');">Remove account</button>
            </div>
          </form>
        ''')
    account_forms_html = "".join(account_forms)
    cf_display = (
        html.escape(_mask_secret(cf_clearance, prefix=10, suffix=6)) if cf_clearance else "Not set"
    )
    deployment_display = html.escape(deployment_id) if deployment_id else "Not detected"
    key_count = len([k for k in api_keys if isinstance(k, dict) and k.get("key")])

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Dashboard — LMArenaBridge</title>
  <style>{_BASE_STYLES}{_DASHBOARD_STYLES}</style>
</head>
<body>
  <header>
    <div class="topbar">
      <div class="brand">
        <h1>LMArenaBridge</h1>
        <span class="meta">{html.escape(git_info["commit"])} · up {html.escape(_format_uptime(now - SERVER_STARTED_AT))}</span>
      </div>
      <div class="top-links">
        <a href="/debug" target="_blank" rel="noopener">/debug</a>
        <a href="/logout">Sign out</a>
      </div>
    </div>
  </header>

  <div class="statusbar-wrap">
    <div class="statusbar">
      {auth_status}
      {_status("ok", "Auto sign-in on") if email_configured else _status("off", "Auto sign-in off")}
      {cf_status}
      <span class="counts"><b>{len(models)}</b> models · <b>{key_count}</b> keys · <b>{requests_24h:,}</b> requests in 24h</span>
    </div>
  </div>

  <div class="shell">
    <nav class="sidenav">
      <a href="#account">Arena accounts</a>
      <a href="#tokens">Auth tokens</a>
      <a href="#keys">API keys</a>
      <a href="#proxy">Proxy</a>
      <a href="#session">Session</a>
      <a href="#battle-free">Battle-free sessions</a>
      <a href="#usage">Usage</a>
      <a href="#debug">Diagnostics</a>
    </nav>

    <main>
      {banner_html}

      <section id="account" class="section">
        <div class="section-info">
          <h2>Arena accounts</h2>
          <p>Save multiple accounts. Each maintains its own session and renews using its own credentials.</p>
          {email_status}
        </div>
        <div class="section-body">
          {account_forms_html}
          <form action="/save-arena-account" method="post">
            <input type="hidden" name="csrf_token" value="{csrf_esc}">
            <div class="form-row">
              <div>
                <label for="arena_email">Email</label>
                <input type="email" id="arena_email" name="arena_email" placeholder="Add account email" autocomplete="username">
              </div>
              <div>
                <label for="arena_password">Password</label>
                <input type="password" id="arena_password" name="arena_password" autocomplete="current-password">
              </div>
            </div>
            <div class="actions">
              <button type="submit" name="action" value="save_and_login" class="btn btn-primary">Add and sign in</button>
              <button type="submit" name="action" value="save" class="btn">Add account</button>
            </div>
          </form>
          <form action="/save-arena-account" method="post" style="margin-top:20px">
            <input type="hidden" name="csrf_token" value="{csrf_esc}">
            <label class="checkbox"><input type="hidden" name="auto_relogin" value="0"><input type="checkbox" name="auto_relogin" value="1" {auto_relogin_checked}> Auto re-login when the session expires</label>
            <button type="submit" name="action" value="save_preference" class="btn">Save sign-in preference</button>
          </form>
        </div>
      </section>

      <section id="tokens" class="section">
        <div class="section-info">
          <h2>Auth tokens</h2>
          <p>Paste the <code>arena-auth-prod-v1.0</code> and <code>.1</code> cookies together, a Cookie header, or a JSON cookie export.</p>
          {auth_status}
        </div>
        <div class="section-body">
          {tokens_table_html}
          <form action="/add-auth-token" method="post">
            <input type="hidden" name="csrf_token" value="{csrf_esc}">
            <div class="field">
              <label for="new_auth_token">New token</label>
              <textarea id="new_auth_token" name="new_auth_token" required></textarea>
            </div>
            <button type="submit" class="btn btn-primary">Add token</button>
          </form>
        </div>
      </section>

      <section id="keys" class="section">
        <div class="section-info">
          <h2>API keys</h2>
          <p>Clients send these as a Bearer token to <code>/api/v1</code>.</p>
        </div>
        <div class="section-body">
          {keys_table_html}
          <form action="/create-key" method="post">
            <input type="hidden" name="csrf_token" value="{csrf_esc}">
            <div class="form-row">
              <div>
                <label for="key_name">Name</label>
                <input type="text" id="key_name" name="name" placeholder="Local client" required>
              </div>
              <div>
                <label for="key_rpm">Requests per minute</label>
                <input type="number" id="key_rpm" name="rpm" value="60" min="1" max="1000" required>
              </div>
            </div>
            <button type="submit" class="btn btn-primary">Create key</button>
          </form>
        </div>
      </section>

      <section id="proxy" class="section">
        <div class="section-info">
          <h2>Proxy</h2>
          <p>HTTP or SOCKS5 proxy for requests to arena.ai. <code>host:port:user:pass</code> also works.</p>
          {proxy_status}
        </div>
        <div class="section-body">
          <form action="/save-proxy" method="post">
            <input type="hidden" name="csrf_token" value="{csrf_esc}">
            <div class="field">
              <label for="proxy_url">Proxy URL</label>
              <input type="text" id="proxy_url" name="proxy_url" placeholder="{proxy_placeholder}" autocomplete="off">
            </div>
            <div class="actions">
              <button type="submit" name="action" value="save" class="btn btn-primary">Save proxy</button>
              {clear_proxy_btn}
            </div>
          </form>
        </div>
      </section>

      <section id="session" class="section">
        <div class="section-info">
          <h2>Session</h2>
          <p>Values discovered from arena.ai on startup and every 30 minutes.</p>
          {cf_status}
        </div>
        <div class="section-body">
          <dl class="kv">
            <dt>Cloudflare clearance</dt><dd><code>{cf_display}</code></dd>
            <dt>Deployment ID</dt><dd><code>{deployment_display}</code></dd>
            <dt>Models cached</dt><dd>{len(models)}</dd>
          </dl>
          <form action="/refresh-tokens" method="post">
            <input type="hidden" name="csrf_token" value="{csrf_esc}">
            <button type="submit" class="btn">Refresh now</button>
          </form>
        </div>
      </section>

      <section id="battle-free" class="section">
        <div class="section-info">
          <h2>Battle-free sessions</h2>
          <p>Arena turns about 1 in 10 follow-ups into a blind two-model battle. The bridge picks session IDs that avoid this for the target number of turns.</p>
          <p>Each +7 turns doubles search time, capped at 5 s. 0 turns it off.</p>
          {bid_dodge_status}
        </div>
        <div class="section-body">
          {bid_dodge_stats_html}
          <form action="/save-bid-dodge" method="post">
            <input type="hidden" name="csrf_token" value="{csrf_esc}">
            <div class="field field-narrow">
              <label for="bid_dodge_turns">Target turns</label>
              <input type="number" id="bid_dodge_turns" name="bid_dodge_turns" min="0" max="150" value="{bid_dodge_turns_esc}">
            </div>
            <button type="submit" class="btn btn-primary">Save target</button>
          </form>
        </div>
      </section>

      <section id="usage" class="section">
        <div class="section-info">
          <h2>Usage</h2>
          <p>Top 10 models by request count.</p>
        </div>
        <div class="section-body">
          {usage_html}
        </div>
      </section>

      <section id="debug" class="section">
        <div class="section-info">
          <h2>Diagnostics</h2>
          <p>Safe to paste into a GitHub issue. Contains no tokens, passwords, emails, or keys.</p>
        </div>
        <div class="section-body">
          <pre id="debug-output" class="debug-box">{html.escape(debug_text)}</pre>
          <div class="actions">
            <button type="button" class="btn" onclick="copyDebug(this)">Copy report</button>
            <a href="/debug" target="_blank" rel="noopener" class="btn">Open raw</a>
          </div>
        </div>
      </section>
    </main>
  </div>

  <script>
    function copyText(text, btn) {{
      navigator.clipboard.writeText(text).then(function() {{
        var prev = btn.textContent;
        btn.textContent = 'Copied';
        setTimeout(function() {{ btn.textContent = prev; }}, 1500);
      }});
    }}
    function copyFromAttr(btn) {{
      copyText(btn.getAttribute('data-copy') || '', btn);
    }}
    function copyDebug(btn) {{
      var el = document.getElementById('debug-output');
      copyText(el ? el.textContent : '', btn);
    }}
  </script>
</body>
</html>"""
