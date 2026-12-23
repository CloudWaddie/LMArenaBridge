"""Per-account upstream request limiter for LMArena (adaptive, AIMD).

Arena enforces a short rolling window per account (429 with ``Retry-After`` of
up to ~57s was observed in the logs).  Without a local limiter a burst of
parallel sessions spends the budget and every attempt answers 429, which then
burns the reCAPTCHA/session retry budget as well.

The limiter starts from a measured-safe rate and adapts:

* **429** -> multiplicative decrease (``limit = max(min, floor(limit * factor))``)
  plus a whole-account cooldown for the upstream ``Retry-After``;
* **successes** -> after ``increase_after_successes`` clean responses the limit
  grows by one (additive increase), capped at ``max_requests``;
* **idle reset** -> after several idle windows the limit returns to
  ``initial_requests``.

Config (config.json)::

    "upstream_rate_limit": {
        "enabled": true,         # false disables the limiter entirely
        "per_account": true,     # false = one global bucket instead of per account
        "initial_requests": 3,   # start / reset value
        "min_requests": 1,       # AIMD floor
        "max_requests": 6,       # AIMD ceiling
        "window_seconds": 60,    # sliding window length
        "increase_after_successes": 10,
        "decrease_factor": 0.5
    }
"""

from __future__ import annotations

import asyncio
import hashlib
import math
import time
from collections import deque

DEFAULT_INITIAL_REQUESTS = 3
DEFAULT_MIN_REQUESTS = 1
DEFAULT_MAX_REQUESTS = 6
DEFAULT_WINDOW_SECONDS = 60.0
DEFAULT_INCREASE_AFTER = 10
DEFAULT_DECREASE_FACTOR = 0.5
# Idle longer than this many windows: forget the adaptation.
IDLE_RESET_WINDOWS = 5.0


def account_key_for_token(token: str) -> str:
    """Stable per-account key: the account email when the token decodes."""
    raw = str(token or "").strip()
    if not raw:
        return "anonymous"
    try:
        from .arena_vault import token_info

        email = str(token_info(raw).get("email") or "").lower()
        if email:
            return hashlib.sha256(email.encode("utf-8")).hexdigest()[:12]
    except Exception:
        pass
    return hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()[:12]


def _log(message: str) -> None:
    try:
        from . import main as _main

        _main.debug_print(f"⏱️ Rate limiter: {message}")
    except Exception:
        print(f"Rate limiter: {message}", flush=True)


class AccountRateLimiter:
    """Sliding-window limiter with AIMD adaptation and 429 cooldown."""

    def __init__(self) -> None:
        self._events: dict[str, deque[float]] = {}
        self._blocked_until: dict[str, float] = {}
        self._limits: dict[str, int] = {}
        self._successes: dict[str, int] = {}
        self._last_activity: dict[str, float] = {}
        self._locks: dict[str, asyncio.Lock] = {}

    # -- config ---------------------------------------------------------
    @staticmethod
    def _settings() -> dict:
        try:
            from . import main as _main

            cfg = _main.get_config()
        except Exception:
            cfg = {}
        raw = cfg.get("upstream_rate_limit") if isinstance(cfg, dict) else None
        data = raw if isinstance(raw, dict) else {}

        def _num(key: str, default):
            try:
                return float(data.get(key, default))
            except (TypeError, ValueError):
                return float(default)

        initial = int(_num("initial_requests", data.get("requests", DEFAULT_INITIAL_REQUESTS)))
        minimum = int(_num("min_requests", DEFAULT_MIN_REQUESTS))
        maximum = int(_num("max_requests", DEFAULT_MAX_REQUESTS))
        return {
            "enabled": bool(data.get("enabled", True)),
            "per_account": bool(data.get("per_account", True)),
            "initial": max(1, initial),
            "min": max(1, min(minimum, initial)),
            "max": max(initial, maximum),
            "window": max(5.0, _num("window_seconds", DEFAULT_WINDOW_SECONDS)),
            "increase_after": max(1, int(_num("increase_after_successes", DEFAULT_INCREASE_AFTER))),
            "decrease_factor": min(1.0, max(0.1, _num("decrease_factor", DEFAULT_DECREASE_FACTOR))),
        }

    @staticmethod
    def _key(key: str, per_account: bool) -> str:
        return key if per_account else "global"

    # -- AIMD state -------------------------------------------------------
    def _limit(self, key: str, settings: dict) -> int:
        now = time.monotonic()
        last = self._last_activity.get(key, 0.0)
        if last and now - last > settings["window"] * IDLE_RESET_WINDOWS:
            # Idle reset: forget a previously throttled rate.
            self._limits[key] = settings["initial"]
            self._successes[key] = 0
            self._events.pop(key, None)
        self._last_activity[key] = now
        if key not in self._limits:
            self._limits[key] = settings["initial"]
        return self._limits[key]

    def current_limit(self, key: str) -> int:
        settings = self._settings()
        return self._limit(self._key(key, settings["per_account"]), settings)

    # -- main API -------------------------------------------------------
    async def acquire(self, key: str) -> None:
        """Wait until one upstream start for ``key`` is allowed."""
        settings = self._settings()
        if not settings["enabled"]:
            return
        key = self._key(key, settings["per_account"])
        window = settings["window"]
        lock = self._locks.setdefault(key, asyncio.Lock())
        async with lock:
            events = self._events.setdefault(key, deque())
            while True:
                now = time.monotonic()
                limit = self._limit(key, settings)
                blocked = self._blocked_until.get(key, 0.0)
                if blocked > now:
                    await asyncio.sleep(min(blocked - now, window))
                    continue
                while events and now - events[0] >= window:
                    events.popleft()
                if len(events) < limit:
                    events.append(now)
                    return
                await asyncio.sleep(max(0.05, window - (now - events[0])))

    def note_429(self, key: str, retry_after: float | str | None = None) -> float:
        """Record an upstream 429: decrease the limit and pause the account."""
        settings = self._settings()
        key = self._key(key, settings["per_account"])
        wait = settings["window"]
        try:
            if retry_after is not None and str(retry_after).strip():
                wait = max(1.0, float(str(retry_after).strip()))
        except (TypeError, ValueError):
            pass
        old = self._limit(key, settings)
        new = max(settings["min"], int(math.floor(old * settings["decrease_factor"])))
        self._limits[key] = new
        self._successes[key] = 0
        until = time.monotonic() + wait
        self._blocked_until[key] = max(self._blocked_until.get(key, 0.0), until)
        if new != old:
            _log(f"{key}: limit {old} -> {new} (429, Retry-After {wait:.0f}s)")
        return wait

    def note_success(self, key: str) -> None:
        """Record a clean upstream response; grow the limit after a streak."""
        settings = self._settings()
        if not settings["enabled"]:
            return
        key = self._key(key, settings["per_account"])
        old = self._limit(key, settings)
        self._successes[key] = self._successes.get(key, 0) + 1
        if self._successes[key] >= settings["increase_after"] and old < settings["max"]:
            self._limits[key] = old + 1
            self._successes[key] = 0
            _log(f"{key}: limit {old} -> {old + 1} ({settings['increase_after']} successes)")

    def snapshot(self) -> dict:
        """Debug view: per-key limit, in-window starts and cooldown seconds."""
        now = time.monotonic()
        out = {}
        for key in set(self._events) | set(self._limits):
            out[key] = {
                "limit": self._limits.get(key),
                "in_window": len(self._events.get(key) or ()),
                "cooldown_s": round(max(0.0, self._blocked_until.get(key, 0.0) - now), 1),
            }
        return out

    def reset(self) -> None:
        """Forget all state (tests, or a manual reset from the dashboard)."""
        self._events.clear()
        self._blocked_until.clear()
        self._limits.clear()
        self._successes.clear()
        self._last_activity.clear()
        self._locks.clear()


arena_rate_limiter = AccountRateLimiter()
