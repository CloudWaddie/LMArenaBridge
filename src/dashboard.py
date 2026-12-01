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
from typing import Any, Optional

from . import constants
from .auth import (
    ARENA_AUTH_COOKIE_CHUNK_SIZE,
    _decode_arena_auth_session_token,
    get_arena_email_credentials,
    get_arena_auth_token_expiry_epoch,
    get_proxy_scheme,
    get_proxy_url,
    is_arena_auth_token_expired,
    is_probably_valid_arena_auth_token,
    is_truncated_arena_auth_token,
    mask_proxy_url,
)

SERVER_STARTED_AT: float = time.time()
_GIT_INFO_CACHE: Optional[dict[str, str]] = None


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
    chunks = max(1, (length + ARENA_AUTH_COOKIE_CHUNK_SIZE - 1) // ARENA_AUTH_COOKIE_CHUNK_SIZE) if length else 0
    if not tok:
        return {"status": "empty", "label": "Empty", "kind": "none", "length": 0, "chunks": 0, "expires_in": None}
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
    if len(local) <= 2:
        masked_local = local[:1] + "***"
    else:
        masked_local = local[:2] + "***"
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
    tokens = [str(t or "").strip() for t in raw_tokens if str(t or "").strip()] if isinstance(raw_tokens, list) else []
    classifications = [classify_auth_token(t) for t in tokens]
    counts = {"valid": 0, "expired": 0, "truncated": 0, "anonymous": 0, "opaque": 0}
    for c in classifications:
        st = c["status"]
        if st in counts:
            counts[st] += 1

    ephemeral = str(getattr(main_module, "EPHEMERAL_ARENA_AUTH_TOKEN", "") or "").strip()
    ephemeral_info = classify_auth_token(ephemeral) if ephemeral else None

    email_cfg = bool(str(config.get("arena_email") or "").strip() and str(config.get("arena_password") or "").strip())
    managed = config.get("managed_account") if isinstance(config.get("managed_account"), dict) else {}
    managed_cfg = bool(str(managed.get("address") or "").strip() and str(managed.get("password") or "").strip())
    env_email_cfg = bool(
        str(os.environ.get("LM_ARENA_EMAIL") or "").strip() and str(os.environ.get("LM_ARENA_PASSWORD") or "").strip()
    )
    has_any_email_creds = bool(get_arena_email_credentials(config)[0])
    imap_cfg = bool(
        (os.environ.get("LM_IMAP_HOST") or config.get("imap_host"))
        and (os.environ.get("LM_IMAP_USER") or config.get("imap_user"))
        and (os.environ.get("LM_IMAP_PASSWORD") or config.get("imap_password"))
    )

    cookie_store = config.get("browser_cookies") if isinstance(config.get("browser_cookies"), dict) else {}
    non_empty_cookie_names = sorted(str(k) for k, v in cookie_store.items() if k and str(v or "").strip())

    text_models = sum(1 for m in models if (m.get("capabilities") or {}).get("outputCapabilities", {}).get("text"))
    image_models = sum(1 for m in models if (m.get("capabilities") or {}).get("outputCapabilities", {}).get("image"))
    video_models = sum(1 for m in models if (m.get("capabilities") or {}).get("outputCapabilities", {}).get("video"))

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
    requests_24h = sum(1 for ts_list in api_key_usage.values() for ts in ts_list if now - ts < 86400)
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

    lines.extend([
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
    ])
    return "\n".join(lines) + "\n"


def get_session_csrf_token(dashboard_sessions: dict[str, Any], session_id: Optional[str]) -> str:
    """Return the CSRF token bound to a dashboard session."""
    if not session_id or session_id not in dashboard_sessions:
        return ""
    entry = dashboard_sessions[session_id]
    if isinstance(entry, dict):
        return str(entry.get("csrf") or "")
    return ""


def verify_csrf_token(dashboard_sessions: dict[str, Any], session_id: Optional[str], provided: str) -> bool:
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
  --bg: #0c0f14;
  --surface: #131820;
  --surface-2: #1a212d;
  --border: #263042;
  --text: #e6edf5;
  --muted: #8b98ab;
  --accent: #3b82f6;
  --accent-hover: #2563eb;
  --ok: #22c55e;
  --ok-bg: rgba(34, 197, 94, 0.12);
  --warn: #f59e0b;
  --warn-bg: rgba(245, 158, 11, 0.12);
  --err: #ef4444;
  --err-bg: rgba(239, 68, 68, 0.12);
  --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
  --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, sans-serif;
}
* { box-sizing: border-box; margin: 0; padding: 0; }
body {
  font-family: var(--sans);
  background: var(--bg);
  color: var(--text);
  font-size: 14px;
  line-height: 1.5;
  -webkit-font-smoothing: antialiased;
}
a { color: var(--accent); text-decoration: none; }
a:hover { text-decoration: underline; }
code, pre { font-family: var(--mono); }
"""


def render_login_html(*, error: bool = False, default_password_hint: bool = False) -> str:
    err_html = (
        '<div class="alert alert-err">Invalid password. Please try again.</div>'
        if error
        else ""
    )
    hint_html = (
        '<p class="hint">Default password is still set to <code>admin</code>. Change <code>password</code> in <code>config.json</code>.</p>'
        if default_password_hint
        else ""
    )
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Sign in — LMArenaBridge</title>
  <style>
    {_BASE_STYLES}
    body {{
      min-height: 100vh;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 24px;
    }}
    .card {{
      width: 100%;
      max-width: 380px;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 28px;
    }}
    h1 {{ font-size: 18px; font-weight: 600; margin-bottom: 4px; }}
    .sub {{ color: var(--muted); font-size: 13px; margin-bottom: 20px; }}
    label {{ display: block; font-size: 12px; font-weight: 500; color: var(--muted); margin-bottom: 6px; }}
    input[type="password"] {{
      width: 100%;
      padding: 10px 12px;
      background: var(--bg);
      border: 1px solid var(--border);
      border-radius: 6px;
      color: var(--text);
      font-size: 14px;
      margin-bottom: 14px;
    }}
    input[type="password"]:focus {{ outline: none; border-color: var(--accent); }}
    button {{
      width: 100%;
      padding: 10px 14px;
      background: var(--accent);
      color: #fff;
      border: none;
      border-radius: 6px;
      font-size: 14px;
      font-weight: 500;
      cursor: pointer;
    }}
    button:hover {{ background: var(--accent-hover); }}
    .alert-err {{
      background: var(--err-bg);
      border: 1px solid rgba(239, 68, 68, 0.35);
      color: #fca5a5;
      padding: 10px 12px;
      border-radius: 6px;
      font-size: 13px;
      margin-bottom: 16px;
    }}
    .hint {{ margin-top: 14px; font-size: 12px; color: var(--muted); }}
    .hint code {{ background: var(--surface-2); padding: 1px 5px; border-radius: 4px; color: var(--text); }}
  </style>
</head>
<body>
  <div class="card">
    <h1>LMArenaBridge</h1>
    <p class="sub">Sign in to manage tokens, accounts, and API keys.</p>
    {err_html}
    <form action="/login" method="post">
      <label for="password">Dashboard password</label>
      <input type="password" id="password" name="password" placeholder="Enter password" required autofocus autocomplete="current-password">
      <button type="submit">Sign in</button>
    </form>
    {hint_html}
  </div>
</body>
</html>"""


def render_dashboard_html(
    main_module: Any,
    *,
    csrf_token: str,
    notice: Optional[str] = None,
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
    tokens = [str(t or "").strip() for t in raw_tokens if str(t or "").strip()] if isinstance(raw_tokens, list) else []
    token_infos = [classify_auth_token(t) for t in tokens]
    valid_count = sum(1 for c in token_infos if c["status"] == "valid")
    truncated_count = sum(1 for c in token_infos if c["status"] == "truncated")

    arena_email, arena_pw = get_arena_email_credentials(config)
    email_configured = bool(arena_email and arena_pw)
    cf_clearance = str(config.get("cf_clearance") or "").strip()
    deployment_id = str(config.get("arena_web_deployment") or "").strip()
    api_keys = config.get("api_keys") if isinstance(config.get("api_keys"), list) else []

    now = time.time()
    api_key_usage = getattr(main_module, "api_key_usage", {}) or {}
    requests_24h = sum(1 for ts_list in api_key_usage.values() for ts in ts_list if now - ts < 86400)
    usage_stats = getattr(main_module, "model_usage_stats", {}) or {}
    top_usage = sorted(usage_stats.items(), key=lambda x: x[1], reverse=True)[:10]
    max_usage = max((cnt for _, cnt in top_usage), default=1)

    csrf_esc = html.escape(csrf_token, quote=True)
    git_info = _get_git_info()

    banner_html = ""
    if notice:
        cls = "alert-err" if notice_level == "err" else ("alert-warn" if notice_level == "warn" else "alert-ok")
        banner_html = f'<div class="alert {cls}">{html.escape(notice)}</div>'
    elif truncated_count > 0:
        banner_html = (
            '<div class="alert alert-warn">'
            "One or more configured auth tokens appear to be a truncated chunk "
            "(only <code>arena-auth-prod-v1.0</code> without <code>arena-auth-prod-v1.1</code>). "
            "Concatenate both chunks (or paste the full Cookie header / JSON export) or configure Email/Password Auto-Refresh below."
            "</div>"
        )

    # Render tokens table rows
    token_rows = []
    for idx, (tok, info) in enumerate(zip(tokens, token_infos)):
        st = info["status"]
        pill_cls = "pill-ok" if st == "valid" else ("pill-err" if st in ("truncated", "expired") else "pill-warn")
        token_rows.append(
            f"<tr>"
            f"<td><code>#{idx + 1}</code></td>"
            f"<td><span class=\"pill {pill_cls}\">{html.escape(info['label'])}</span></td>"
            f"<td><code class=\"muted\">{html.escape(_mask_secret(tok, prefix=14, suffix=8))}</code></td>"
            f"<td class=\"muted\">{info['length']} chars ({info['chunks']} chunk{'s' if info['chunks'] != 1 else ''})</td>"
            f"<td class=\"right\">"
            f"<form action=\"/delete-auth-token\" method=\"post\" onsubmit=\"return confirm('Delete token #{idx + 1}?');\">"
            f"<input type=\"hidden\" name=\"csrf_token\" value=\"{csrf_esc}\">"
            f"<input type=\"hidden\" name=\"token_index\" value=\"{idx}\">"
            f"<button type=\"submit\" class=\"btn btn-danger btn-sm\">Delete</button>"
            f"</form></td>"
            f"</tr>"
        )
    tokens_table_html = (
        "\n".join(token_rows)
        if token_rows
        else '<tr><td colspan="5" class="empty">No auth tokens configured. Add one below or configure email auto-refresh.</td></tr>'
    )

    # Render API keys rows
    key_rows = []
    for k in api_keys:
        if not isinstance(k, dict) or not k.get("key"):
            continue
        k_name = html.escape(str(k.get("name") or "Unnamed"))
        k_val = str(k.get("key") or "")
        k_val_esc = html.escape(k_val, quote=True)
        k_masked = html.escape(_mask_secret(k_val, prefix=12, suffix=6))
        k_rpm = int(k.get("rpm", 60))
        k_created = time.strftime("%Y-%m-%d %H:%M", time.localtime(k.get("created", 0)))
        key_rows.append(
            f"<tr>"
            f"<td><strong>{k_name}</strong></td>"
            f"<td><code>{k_masked}</code> "
            f"<button type=\"button\" class=\"btn btn-ghost btn-sm\" data-copy=\"{k_val_esc}\" onclick=\"copyFromAttr(this)\">Copy</button></td>"
            f"<td><span class=\"pill pill-neutral\">{k_rpm} RPM</span></td>"
            f"<td class=\"muted\">{html.escape(k_created)}</td>"
            f"<td class=\"right\">"
            f"<form action=\"/delete-key\" method=\"post\" onsubmit=\"return confirm('Delete API key {k_name}?');\">"
            f"<input type=\"hidden\" name=\"csrf_token\" value=\"{csrf_esc}\">"
            f"<input type=\"hidden\" name=\"key_id\" value=\"{k_val_esc}\">"
            f"<button type=\"submit\" class=\"btn btn-danger btn-sm\">Delete</button>"
            f"</form></td>"
            f"</tr>"
        )
    keys_table_html = (
        "\n".join(key_rows)
        if key_rows
        else '<tr><td colspan="5" class="empty">No API keys configured yet.</td></tr>'
    )

    # Render usage bars
    usage_rows = []
    for model_name, cnt in top_usage:
        pct = max(4, int((cnt / max_usage) * 100))
        usage_rows.append(
            f"<div class=\"bar-row\">"
            f"<div class=\"bar-label\"><span>{html.escape(str(model_name))}</span><strong>{int(cnt)}</strong></div>"
            f"<div class=\"bar-track\"><div class=\"bar-fill\" style=\"width:{pct}%\"></div></div>"
            f"</div>"
        )
    usage_html = "\n".join(usage_rows) if usage_rows else '<p class="empty">No requests recorded yet.</p>'

    # Auth summary badge
    if valid_count > 0:
        auth_pill = f'<span class="pill pill-ok">{valid_count} valid</span>'
    elif email_configured:
        auth_pill = '<span class="pill pill-warn">Will auto-login</span>'
    elif tokens:
        auth_pill = '<span class="pill pill-err">Expired / Invalid</span>'
    else:
        auth_pill = '<span class="pill pill-err">Not configured</span>'

    email_stat_pill = (
        '<span class="pill pill-ok">Enabled</span>'
        if email_configured
        else '<span class="pill pill-neutral">Not set</span>'
    )
    email_pill = (
        f'<span class="pill pill-ok">Enabled ({html.escape(_mask_email(arena_email))})</span>'
        if email_configured
        else '<span class="pill pill-neutral">Not set</span>'
    )
    cf_pill = '<span class="pill pill-ok">Present</span>' if cf_clearance else '<span class="pill pill-warn">Not set</span>'
    proxy_url = get_proxy_url(config)
    proxy_masked = mask_proxy_url(proxy_url) if proxy_url else ""
    proxy_pill = (
        f'<span class="pill pill-ok">{html.escape(proxy_masked)}</span>'
        if proxy_masked
        else '<span class="pill pill-neutral">Direct (no proxy)</span>'
    )
    proxy_placeholder = (
        "Enter new proxy URL to replace current setting"
        if proxy_url
        else "e.g. socks5h://user:pass@host:1080 or host:1080:user:pass"
    )
    bid_dodge_turns_esc = html.escape(str(bid_dodge_turns), quote=True)
    bid_dodge_pill = (
        f'<span class="pill pill-ok">{bid_dodge_turns} turns</span>'
        if bid_dodge_turns > 0
        else '<span class="pill pill-neutral">Off</span>'
    )
    bid_dodge_stats_html = ""
    bid_dodge_stats = getattr(main_module, "LAST_BID_DODGE_STATS", {}) or {}
    if isinstance(bid_dodge_stats, dict) and bid_dodge_stats:
        safe_raw = bid_dodge_stats.get("safe_turns", "")
        cand_raw = bid_dodge_stats.get("candidates", "")
        ms_raw = bid_dodge_stats.get("elapsed_ms", "")
        try:
            cand_str = f"{int(cand_raw):,}"
        except (TypeError, ValueError):
            cand_str = str(cand_raw)
        try:
            ms_str = f"{float(ms_raw):.1f}"
        except (TypeError, ValueError):
            ms_str = str(ms_raw)
        safe_turns_esc = html.escape(str(safe_raw))
        candidates_esc = html.escape(cand_str)
        elapsed_ms_esc = html.escape(ms_str)
        bid_dodge_stats_html = (
            '<p class="desc">Last pick: '
            f"<strong>{safe_turns_esc}</strong> battle-free turns, "
            f"<strong>{candidates_esc}</strong> seeds searched, "
            f"<strong>{elapsed_ms_esc}</strong> ms.</p>"
        )
    clear_proxy_btn = (
        '<button type="submit" name="action" value="clear" class="btn btn-danger" '
        "onclick=\"return confirm('Remove saved proxy setting?');\">Clear Proxy</button>"
        if proxy_url
        else ""
    )
    pw_placeholder = "Leave blank to keep saved password" if email_configured else "Enter account password"
    clear_creds_btn = (
        '<button type="submit" name="action" value="clear" class="btn btn-danger" '
        "onclick=\"return confirm('Remove saved Arena email/password?');\">Clear Credentials</button>"
        if email_configured
        else ""
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Dashboard — LMArenaBridge</title>
  <style>
    {_BASE_STYLES}
    header {{
      position: sticky;
      top: 0;
      z-index: 10;
      background: rgba(12, 15, 20, 0.92);
      backdrop-filter: blur(8px);
      border-bottom: 1px solid var(--border);
    }}
    .topbar {{
      max-width: 1180px;
      margin: 0 auto;
      padding: 14px 20px;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 16px;
      flex-wrap: wrap;
    }}
    .brand {{ display: flex; align-items: center; gap: 10px; }}
    .brand h1 {{ font-size: 16px; font-weight: 600; }}
    .brand .meta {{ font-size: 12px; color: var(--muted); font-family: var(--mono); }}
    nav {{ display: flex; align-items: center; gap: 16px; font-size: 13px; }}
    nav a {{ color: var(--muted); }}
    nav a:hover {{ color: var(--text); text-decoration: none; }}
    main {{ max-width: 1180px; margin: 0 auto; padding: 24px 20px 64px; }}
    .alert {{
      padding: 12px 14px;
      border-radius: 8px;
      font-size: 13px;
      margin-bottom: 20px;
      border: 1px solid transparent;
    }}
    .alert-ok {{ background: var(--ok-bg); border-color: rgba(34, 197, 94, 0.35); color: #86efac; }}
    .alert-warn {{ background: var(--warn-bg); border-color: rgba(245, 158, 11, 0.35); color: #fcd34d; }}
    .alert-err {{ background: var(--err-bg); border-color: rgba(239, 68, 68, 0.35); color: #fca5a5; }}
    .alert code {{ background: rgba(0, 0, 0, 0.25); padding: 1px 5px; border-radius: 4px; }}
    .stats {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(175px, 1fr));
      gap: 12px;
      margin-bottom: 20px;
    }}
    .stat {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 14px 16px;
      min-width: 0;
    }}
    .stat-label {{ font-size: 11px; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); margin-bottom: 6px; }}
    .stat-val {{ font-size: 20px; font-weight: 600; }}
    .grid-2 {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(460px, 1fr));
      gap: 16px;
      margin-bottom: 16px;
    }}
    @media (max-width: 560px) {{
      .grid-2 {{ grid-template-columns: 1fr; }}
    }}
    .panel {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 20px;
      margin-bottom: 16px;
      min-width: 0;
    }}
    .grid-2 .panel {{ margin-bottom: 0; }}
    .panel-head {{
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      margin-bottom: 12px;
      flex-wrap: wrap;
    }}
    .panel-head h2 {{ font-size: 15px; font-weight: 600; }}
    .desc {{ color: var(--muted); font-size: 13px; margin-bottom: 14px; }}
    .pill {{
      display: inline-block;
      padding: 2px 8px;
      border-radius: 999px;
      font-size: 11px;
      font-weight: 500;
      white-space: nowrap;
      max-width: 100%;
      overflow: hidden;
      text-overflow: ellipsis;
      vertical-align: middle;
    }}
    .pill-ok {{ background: var(--ok-bg); color: #86efac; }}
    .pill-warn {{ background: var(--warn-bg); color: #fcd34d; }}
    .pill-err {{ background: var(--err-bg); color: #fca5a5; }}
    .pill-neutral {{ background: var(--surface-2); color: var(--muted); }}
    table {{ width: 100%; border-collapse: collapse; margin-bottom: 14px; }}
    th, td {{ padding: 9px 10px; text-align: left; border-bottom: 1px solid var(--border); font-size: 13px; }}
    th {{ color: var(--muted); font-weight: 500; font-size: 12px; }}
    td.right, th.right {{ text-align: right; }}
    .muted {{ color: var(--muted); }}
    .empty {{ color: var(--muted); font-size: 13px; text-align: center; padding: 18px 8px; }}
    label {{ display: block; font-size: 12px; color: var(--muted); margin-bottom: 5px; font-weight: 500; }}
    input[type="text"], input[type="email"], input[type="password"], input[type="number"], textarea {{
      width: 100%;
      padding: 9px 11px;
      background: var(--bg);
      border: 1px solid var(--border);
      border-radius: 6px;
      color: var(--text);
      font-size: 13px;
      font-family: inherit;
    }}
    textarea {{ font-family: var(--mono); font-size: 12px; min-height: 76px; resize: vertical; }}
    input:focus, textarea:focus {{ outline: none; border-color: var(--accent); }}
    .form-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 10px; margin-bottom: 12px; }}
    .field {{ margin-bottom: 12px; }}
    .actions {{ display: flex; gap: 8px; align-items: center; flex-wrap: wrap; }}
    .btn {{
      display: inline-flex;
      align-items: center;
      justify-content: center;
      padding: 8px 14px;
      border-radius: 6px;
      border: 1px solid transparent;
      font-size: 13px;
      font-weight: 500;
      cursor: pointer;
      background: var(--accent);
      color: #fff;
    }}
    .btn:hover {{ background: var(--accent-hover); }}
    .btn-ghost {{ background: var(--surface-2); border-color: var(--border); color: var(--text); }}
    .btn-ghost:hover {{ background: #232c3b; }}
    .btn-danger {{ background: transparent; border-color: rgba(239, 68, 68, 0.4); color: #fca5a5; }}
    .btn-danger:hover {{ background: var(--err-bg); }}
    .btn-sm {{ padding: 4px 9px; font-size: 12px; }}
    .bar-row {{ margin-bottom: 10px; }}
    .bar-label {{ display: flex; justify-content: space-between; font-size: 12px; margin-bottom: 4px; }}
    .bar-track {{ height: 6px; background: var(--surface-2); border-radius: 999px; overflow: hidden; }}
    .bar-fill {{ height: 100%; background: var(--accent); border-radius: 999px; }}
    pre.debug-box {{
      background: var(--bg);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 14px;
      font-size: 12px;
      line-height: 1.45;
      overflow-x: auto;
      max-height: 360px;
      color: #c9d5e3;
    }}
  </style>
</head>
<body>
  <header>
    <div class="topbar">
      <div class="brand">
        <h1>LMArenaBridge</h1>
        <span class="meta">{html.escape(git_info['commit'])} · up {html.escape(_format_uptime(now - SERVER_STARTED_AT))}</span>
      </div>
      <nav>
        <a href="#auth">Auth</a>
        <a href="#keys">API Keys</a>
        <a href="#session">Session</a>
        <a href="#debug">Debug</a>
        <a href="/debug" target="_blank" rel="noopener">Raw /debug</a>
        <a href="/logout">Sign out</a>
      </nav>
    </div>
  </header>

  <main>
    {banner_html}

    <section class="stats">
      <div class="stat">
        <div class="stat-label">Auth Status</div>
        <div class="stat-val">{auth_pill}</div>
      </div>
      <div class="stat">
        <div class="stat-label">Email Auto-Refresh</div>
        <div class="stat-val">{email_stat_pill}</div>
      </div>
      <div class="stat">
        <div class="stat-label">Cloudflare Clearance</div>
        <div class="stat-val">{cf_pill}</div>
      </div>
      <div class="stat">
        <div class="stat-label">Models Loaded</div>
        <div class="stat-val">{len(models)}</div>
      </div>
      <div class="stat">
        <div class="stat-label">API Keys</div>
        <div class="stat-val">{len(api_keys)}</div>
      </div>
      <div class="stat">
        <div class="stat-label">Requests (24h)</div>
        <div class="stat-val">{requests_24h}</div>
      </div>
    </section>

    <section id="auth" class="panel">
      <div class="panel-head">
        <h2>Arena Account Auto-Refresh (Recommended)</h2>
        {email_pill}
      </div>
      <p class="desc">
        Automatically refreshes your <code>arena-auth-prod-v1</code> session via <code>POST /nextjs-api/sign-in/email</code> whenever cookies expire or return 401. All returned <code>Set-Cookie</code> headers are saved automatically.
      </p>
      <form action="/save-arena-account" method="post">
        <input type="hidden" name="csrf_token" value="{csrf_esc}">
        <div class="form-grid">
          <div>
            <label for="arena_email">Arena Email</label>
            <input type="email" id="arena_email" name="arena_email" value="{html.escape(str(config.get('arena_email') or ''), quote=True)}" placeholder="you@example.com" autocomplete="username">
          </div>
          <div>
            <label for="arena_password">Arena Password</label>
            <input type="password" id="arena_password" name="arena_password" placeholder="{pw_placeholder}" autocomplete="current-password">
          </div>
        </div>
        <div class="actions">
          <button type="submit" name="action" value="save_and_login" class="btn">Save &amp; Sign In Now</button>
          <button type="submit" name="action" value="save" class="btn btn-ghost">Save Only</button>
          {clear_creds_btn}
        </div>
      </form>
    </section>

    <section class="panel">
      <div class="panel-head">
        <h2>Auth Tokens (<code>arena-auth-prod-v1</code>)</h2>
        {auth_pill}
      </div>
      <p class="desc">
        Signed-in Arena sessions are split across <code>arena-auth-prod-v1.0</code> and <code>arena-auth-prod-v1.1</code>. Paste both concatenated together, a raw <code>Cookie</code> header, or a JSON cookie export — chunks are merged automatically.
      </p>
      <table>
        <thead>
          <tr>
            <th>#</th>
            <th>Status</th>
            <th>Preview</th>
            <th>Size</th>
            <th class="right">Action</th>
          </tr>
        </thead>
        <tbody>
          {tokens_table_html}
        </tbody>
      </table>
      <form action="/add-auth-token" method="post">
        <input type="hidden" name="csrf_token" value="{csrf_esc}">
        <div class="field">
          <label for="new_auth_token">Add Token (combined .0 + .1, Cookie header, or JSON export)</label>
          <textarea id="new_auth_token" name="new_auth_token" placeholder="Paste arena-auth-prod-v1.0 + arena-auth-prod-v1.1 combined, or raw Cookie header / JSON export" required></textarea>
        </div>
        <button type="submit" class="btn">Add Token</button>
      </form>
    </section>

    <section id="keys" class="panel">
      <div class="panel-head">
        <h2>API Keys</h2>
        <span class="pill pill-neutral">{len(api_keys)} configured</span>
      </div>
      <table>
        <thead>
          <tr>
            <th>Name</th>
            <th>Key</th>
            <th>Rate Limit</th>
            <th>Created</th>
            <th class="right">Action</th>
          </tr>
        </thead>
        <tbody>
          {keys_table_html}
        </tbody>
      </table>
      <form action="/create-key" method="post">
        <input type="hidden" name="csrf_token" value="{csrf_esc}">
        <div class="form-grid">
          <div>
            <label for="key_name">Key Name</label>
            <input type="text" id="key_name" name="name" placeholder="e.g. Local Client" required>
          </div>
          <div>
            <label for="key_rpm">Rate Limit (RPM)</label>
            <input type="number" id="key_rpm" name="rpm" value="60" min="1" max="1000" required>
          </div>
        </div>
        <button type="submit" class="btn">Create API Key</button>
      </form>
    </section>

    <div id="session" class="grid-2">
      <section class="panel">
        <div class="panel-head">
          <h2>Proxy Settings</h2>
          {proxy_pill}
        </div>
        <p class="desc">
          Optional HTTP or SOCKS5 proxy for upstream requests to <code>arena.ai</code>. Accepts <code>socks5h://user:pass@host:port</code>, <code>http://host:port</code>, or <code>host:port:user:pass</code> shorthand.
        </p>
        <form action="/save-proxy" method="post">
          <input type="hidden" name="csrf_token" value="{csrf_esc}">
          <div class="field">
            <label for="proxy_url">Proxy URL</label>
            <input type="text" id="proxy_url" name="proxy_url" placeholder="{proxy_placeholder}" autocomplete="off">
          </div>
          <div class="actions">
            <button type="submit" name="action" value="save" class="btn">Save Proxy</button>
            {clear_proxy_btn}
          </div>
        </form>
      </section>

      <section class="panel">
        <div class="panel-head">
          <h2>Session &amp; Models</h2>
          {cf_pill}
        </div>
        <p class="desc">
          Cloudflare clearance: <code>{html.escape(_mask_secret(cf_clearance, prefix=10, suffix=6)) if cf_clearance else 'Not set'}</code><br>
          Deployment ID: <code>{html.escape(deployment_id) if deployment_id else 'Not detected'}</code><br>
          Models cached: <strong>{len(models)}</strong>
        </p>
        <form action="/refresh-tokens" method="post">
          <input type="hidden" name="csrf_token" value="{csrf_esc}">
          <button type="submit" class="btn btn-ghost">Refresh Session &amp; Models</button>
        </form>
      </section>
    </div>

    <div class="grid-2">
      <section class="panel">
        <div class="panel-head">
          <h2>Battle-free Sessions</h2>
          {bid_dodge_pill}
        </div>
        <p class="desc">
          Arena's direct-battle mode secretly turns about 10% of follow-up turns into blind two-model battles.
          The bridge picks session IDs whose turns stay single-model for the configured number of follow-ups.
          80 takes about 0.2 seconds per new chat; every +7 turns doubles search time. Search stops after 5 seconds
          and uses the best ID found. Set to 0 to turn this off.
        </p>
        {bid_dodge_stats_html}
        <form action="/save-bid-dodge" method="post">
          <input type="hidden" name="csrf_token" value="{csrf_esc}">
          <div class="field">
            <label for="bid_dodge_turns">Battle-free follow-up turns</label>
            <input type="number" id="bid_dodge_turns" name="bid_dodge_turns" min="0" max="150" value="{bid_dodge_turns_esc}">
          </div>
          <button type="submit" class="btn">Save Target</button>
        </form>
      </section>

      <section class="panel">
        <div class="panel-head">
          <h2>Top Models (Usage)</h2>
        </div>
        {usage_html}
      </section>
    </div>

    <section id="debug" class="panel">
      <div class="panel-head">
        <h2>Diagnostics (<code>/debug</code>)</h2>
        <div class="actions">
          <button type="button" class="btn btn-ghost btn-sm" onclick="copyDebug(this)">Copy /debug output</button>
          <a href="/debug" target="_blank" rel="noopener" class="btn btn-ghost btn-sm">Open Raw</a>
        </div>
      </div>
      <p class="desc">Safe to paste into GitHub bug reports — contains no tokens, passwords, emails, or API keys.</p>
      <pre id="debug-output" class="debug-box">{html.escape(debug_text)}</pre>
    </section>
  </main>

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
