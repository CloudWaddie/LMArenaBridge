"""Bridge-side adapter for the shared Arena credential vault.

The vault (``~/.config/arena-vault`` by default, override with
``ARENA_VAULT_DIR``) is owned by the ``arena-login`` tool and shared with its
launchd job.  This module is deliberately thin: it only *reads* account records
and, when every pooled session is dead, drives the vault's browser helper once
to obtain a fresh Arena session.

Guarantees:

* one login at a time - an asyncio lock inside the process plus an ``flock``
  that is shared with the ``arena-login`` CLI (the launchd job cannot start a
  second Chrome login while the bridge is doing one);
* a hard cooldown between attempts, persisted in the vault so a bridge restart
  does not reset it;
* no credential is copied into this repository or into a log line.  The only
  value that leaves the vault is the fresh ``arena-auth-prod-v1`` session.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import fcntl
import json
import os
import signal
import subprocess
import sys
import time
from typing import Any

DEFAULT_COOLDOWN_SECONDS = 600
DEFAULT_TIMEOUT_SECONDS = 300
DEFAULT_ACCOUNT_RETRY_SECONDS = 3600
NEEDS_HUMAN_COOLDOWN_SECONDS = 1800

_LOGIN_LOCK: asyncio.Lock = asyncio.Lock()

# Indirection kept patchable for tests: patching asyncio itself is process-global.
_spawn = asyncio.create_subprocess_exec


# ------------------------------------------------------------------ paths
def vault_dir() -> str:
    """Return the vault root; read the env every time so tests can redirect it."""
    return os.environ.get("ARENA_VAULT_DIR") or os.path.expanduser("~/.config/arena-vault")


def _accounts_dir() -> str:
    return os.path.join(vault_dir(), "accounts")


def _state_path() -> str:
    return os.path.join(vault_dir(), "state", "bridge-login.json")


def _lock_path() -> str:
    return os.path.join(vault_dir(), "state", "bridge-login.lock")


def _helper_path() -> str:
    return os.path.join(vault_dir(), "bin", "arena_browser_login.py")


def _read_text(path: str) -> str:
    try:
        with open(path) as fh:
            return fh.read().strip()
    except OSError:
        return ""


def _read_json(path: str) -> dict:
    try:
        with open(path) as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def _write_json(path: str, data: dict) -> None:
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        json.dump(data, fh, indent=2)
    os.replace(tmp, path)


def vault_config() -> dict:
    return _read_json(os.path.join(vault_dir(), "config.json"))


# ------------------------------------------------------------------ accounts
def account_slugs() -> list[str]:
    try:
        return sorted(
            d for d in os.listdir(_accounts_dir())
            if os.path.isdir(os.path.join(_accounts_dir(), d))
        )
    except OSError:
        return []


def load_account(slug: str) -> dict:
    base = os.path.join(_accounts_dir(), slug)
    return {
        "slug": slug,
        "email": _read_text(os.path.join(base, "email")),
        "password": _read_text(os.path.join(base, "google-password")),
        "token": _read_text(os.path.join(base, "arena-token")),
        "meta": _read_json(os.path.join(base, "meta.json")),
    }


def vault_available() -> bool:
    """True when the vault can actually perform a login on this machine."""
    if not os.path.exists(_helper_path()):
        return False
    return any(
        acc["email"] and acc["password"]
        for acc in (load_account(s) for s in account_slugs())
    )


# ------------------------------------------------------------------ tokens
def token_info(token: str) -> dict:
    """Return {email, exp} from an Arena session token; never raises, never logs."""
    out = {"email": "", "exp": 0}
    raw = str(token or "").strip()
    if not raw:
        return out
    body = raw[len("base64-"):] if raw.startswith("base64-") else raw
    body += "=" * (-len(body) % 4)
    try:
        outer = json.loads(base64.urlsafe_b64decode(body))
        access = str(outer.get("access_token") or "")
        parts = access.split(".")
        if len(parts) < 2:
            return out
        payload = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
        out["email"] = str(payload.get("email") or "").lower()
        out["exp"] = int(payload.get("exp") or 0)
    except Exception:
        return out
    return out


# ------------------------------------------------------------------ cooldown
def cooldown_seconds() -> int:
    env = os.environ.get("ARENA_VAULT_LOGIN_COOLDOWN_SECONDS")
    if env and env.isdigit():
        return int(env)
    value = vault_config().get("bridge_login_cooldown_seconds")
    try:
        return int(value) if value else DEFAULT_COOLDOWN_SECONDS
    except (TypeError, ValueError):
        return DEFAULT_COOLDOWN_SECONDS


def login_timeout_seconds() -> int:
    env = os.environ.get("ARENA_VAULT_LOGIN_TIMEOUT_SECONDS")
    if env and env.isdigit():
        return int(env)
    value = vault_config().get("bridge_login_timeout_seconds")
    try:
        return int(value) if value else DEFAULT_TIMEOUT_SECONDS
    except (TypeError, ValueError):
        return DEFAULT_TIMEOUT_SECONDS


def cooldown_remaining() -> int:
    state = _read_json(_state_path())
    try:
        next_allowed = int(state.get("next_allowed_at") or 0)
    except (TypeError, ValueError):
        next_allowed = 0
    return max(0, next_allowed - int(time.time()))


def account_retry_seconds() -> int:
    value = vault_config().get("bridge_login_account_cooldown_seconds")
    try:
        return int(value) if value else DEFAULT_ACCOUNT_RETRY_SECONDS
    except (TypeError, ValueError):
        return DEFAULT_ACCOUNT_RETRY_SECONDS


def _account_failures() -> dict:
    """Per-account last-failure timestamps persisted next to the global cooldown."""
    failures = _read_json(_state_path()).get("failed_accounts")
    return dict(failures) if isinstance(failures, dict) else {}


def _update_state(**changes: Any) -> None:
    state = _read_json(_state_path())
    state.update(changes)
    _write_json(_state_path(), state)


# ------------------------------------------------------------------ helpers
def _debug(message: str) -> None:
    try:
        from .main import debug_print

        debug_print(f"🔐 arena-vault: {message}")
    except Exception:
        print(f"arena-vault: {message}", flush=True)


def _acquire_file_lock():
    """Non-blocking flock shared with the arena-login CLI; returns the handle or None."""
    try:
        os.makedirs(os.path.dirname(_lock_path()), mode=0o700, exist_ok=True)
        handle = open(_lock_path(), "w")
    except OSError:
        return None
    try:
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return handle
    except BlockingIOError:
        handle.close()
        return None


def pick_account() -> dict | None:
    """Choose the account most likely to restore a session (expired token first).

    Accounts whose automatic login cannot succeed are skipped entirely: a
    deleted Google account, a pending human challenge or a missing password
    would only open a Chrome window that has to be closed again.  A human
    retries those deliberately with ``arena-login login <slug> --force``.
    """
    hopeless = ("account_gone", "needs_approval", "no_password", "missing_password")
    failures = _account_failures()
    retry_after = account_retry_seconds()
    now = int(time.time())
    candidates: list[tuple[int, int, str]] = []
    for slug in account_slugs():
        acc = load_account(slug)
        if not acc["email"] or not acc["password"]:
            continue
        meta = acc["meta"]
        if meta.get("state") in hopeless:
            continue
        try:
            failed_at = int(failures.get(slug) or 0)
        except (TypeError, ValueError):
            failed_at = 0
        if failed_at and now - failed_at < retry_after:
            continue
        last_attempt = int(meta.get("last_login_attempt") or 0)
        candidates.append((token_info(acc["token"]).get("exp") or 0, last_attempt, slug))
    candidates.sort()
    return load_account(candidates[0][2]) if candidates else None


def _close_profile_chrome(profile: str) -> None:
    """Terminate a Chrome left behind by a failed login on this vault profile.

    Only a process whose command line names this exact user-data-dir is
    touched, so a browser a human is using for a pending approval is safe:
    callers never do this for rc=5.
    """
    profile = os.path.abspath(os.path.expanduser(profile))
    try:
        out = subprocess.run(["ps", "-axo", "pid=,command="], capture_output=True,
                             text=True, timeout=10).stdout
    except (OSError, subprocess.SubprocessError):
        return
    for line in out.splitlines():
        pid, _, command = line.strip().partition(" ")
        if f"--user-data-dir={profile}" in command and "--remote-debugging-port" in command:
            try:
                os.kill(int(pid), signal.SIGTERM)
            except (OSError, ValueError):
                pass


async def _run_helper(account: dict) -> int:
    """Run the vault's Chrome helper for one account; returns its exit code."""
    vault = vault_dir()
    logs = os.path.join(vault, "logs")
    os.makedirs(logs, mode=0o700, exist_ok=True)
    log_path = os.path.join(logs, f"bridge-login-{time.strftime('%Y%m%d')}.log")
    port = int(vault_config().get("cdp_port_base") or 9530)
    env = dict(os.environ)
    env["ARENA_VAULT_DIR"] = vault
    with open(log_path, "ab") as logf:
        proc = await _spawn(
            sys.executable,
            _helper_path(),
            "--slug", account["slug"],
            "--port", str(port),
            "--mode", "password",
            "--vault", vault,
            stdout=logf,
            stderr=logf,
            env=env,
            start_new_session=True,
        )
        try:
            rc = await asyncio.wait_for(proc.wait(), timeout=login_timeout_seconds())
        except asyncio.TimeoutError:
            with contextlib.suppress(ProcessLookupError):
                proc.kill()
            await proc.wait()
            rc = 124
    if rc not in (0, 5):
        # account gone / failed / wrong owner: the helper leaves its Chrome
        # running, and an orphan window would keep the dead profile busy.
        _close_profile_chrome(os.path.join(vault, "chrome", account["slug"]))
    return rc


# ------------------------------------------------------------------ login
async def login_via_vault(
    config: dict[str, Any] | None = None,
    *,
    old_token: str = "",
    exclude_tokens: set | None = None,
    reason: str = "auth failed",
) -> str | None:
    """Perform at most one full browser login from the vault and return a new token.

    Returns ``None`` when the vault is unavailable, the cooldown is active,
    another login holds the lock, or the helper could not produce a usable
    session.  The caller is responsible for persisting the token.
    """
    excluded = set(exclude_tokens or set())
    if not vault_available():
        return None
    # Single holder: never open Chrome while the pool still has a usable
    # signed-in session. Chrome loading arena.ai refreshes the same session
    # family, and Supabase rotation then revokes the bridge's copy (reuse
    # detection) - the exact loop of 401 -> re-login -> 401.
    if isinstance(config, dict):
        try:
            from .auth import has_usable_signed_in_auth_token

            if has_usable_signed_in_auth_token(config, excluded):
                _debug("browser sign-in skipped: a live Arena session is still in the pool "
                       "(a Chrome refresh would revoke it).")
                return None
        except Exception:
            pass

    async with _LOGIN_LOCK:
        remaining = cooldown_remaining()
        if remaining > 0:
            _debug(f"browser sign-in skipped: cooldown has {remaining}s left.")
            return None

        lock_handle = _acquire_file_lock()
        if lock_handle is None:
            _debug("browser sign-in skipped: another login already holds the lock.")
            return None
        try:
            account = pick_account()
            if account is None:
                _update_state(last_attempt_at=int(time.time()), last_result="no_account",
                              next_allowed_at=int(time.time()) + cooldown_seconds())
                _debug("browser sign-in skipped: no vault account with a password.")
                return None

            started = int(time.time())
            _update_state(last_attempt_at=started, last_account=account["slug"],
                          last_result="running",
                          next_allowed_at=started + cooldown_seconds())
            _debug(f"starting browser sign-in for {account['slug']} after {reason}.")
            rc = await _run_helper(account)

            fresh = load_account(account["slug"])
            info = token_info(fresh["token"])
            usable = (
                rc == 0
                and fresh["token"]
                and info["email"] == account["email"].lower()
                and info["exp"] > int(time.time())
                and fresh["token"] not in excluded
            )
            now = int(time.time())
            if usable:
                failures = _account_failures()
                failures.pop(account["slug"], None)
                _update_state(
                    last_attempt_at=started, last_account=account["slug"],
                    last_result="ok", last_success_at=now,
                    # Even after a success, keep the hard floor between browser
                    # logins: a token that dies instantly must not reopen Chrome
                    # on every request.
                    next_allowed_at=now + cooldown_seconds(),
                    failed_accounts=failures,
                )
                _debug(f"browser sign-in for {account['slug']} produced a fresh session.")
                return fresh["token"]

            result = "needs_human" if rc == 5 else "timeout" if rc == 124 else "failed"
            cooldown = cooldown_seconds()
            if result == "needs_human":
                cooldown = max(cooldown, NEEDS_HUMAN_COOLDOWN_SECONDS)
            # Remember the failure per account: one account that cannot log in
            # must not consume every 10-minute window while others never get a
            # turn.
            failures = _account_failures()
            failures[account["slug"]] = now
            _update_state(last_attempt_at=started, last_account=account["slug"],
                          last_result=result, next_allowed_at=now + cooldown,
                          failed_accounts=failures)
            _debug(
                f"browser sign-in for {account['slug']} ended with rc={rc} ({result}); "
                f"next attempt in {cooldown}s."
            )
            return None
        finally:
            with contextlib.suppress(OSError):
                fcntl.flock(lock_handle, fcntl.LOCK_UN)
            lock_handle.close()
