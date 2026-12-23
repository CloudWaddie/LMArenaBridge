import contextlib
import json
import os
import tempfile
import unittest
from pathlib import Path

import httpx


class FakeStreamResponse:
    """A fake response for httpx.AsyncClient.stream context manager."""

    def __init__(self, status_code: int, headers: dict | None = None, text: str = "") -> None:
        self.status_code = int(status_code)
        self.headers = headers or {}
        self._text = text or ""

    async def aiter_lines(self):
        for line in (self._text or "").splitlines():
            yield line

    async def aread(self) -> bytes:
        return (self._text or "").encode("utf-8")

    def raise_for_status(self) -> None:
        if int(self.status_code or 0) >= 400:
            request = httpx.Request("POST", "https://arena.ai/nextjs-api/stream/create-evaluation")
            response = httpx.Response(
                int(self.status_code or 0),
                request=request,
                content=(self._text or "").encode("utf-8"),
            )
            raise httpx.HTTPStatusError("HTTP error", request=request, response=response)


class FakeStreamContext:
    """A fake async context manager for httpx.AsyncClient.stream."""

    def __init__(self, response: FakeStreamResponse) -> None:
        self._response = response

    async def __aenter__(self) -> FakeStreamResponse:
        return self._response

    async def __aexit__(self, exc_type, exc, tb) -> bool:  # noqa: ANN001
        return False


class BaseBridgeTest(unittest.IsolatedAsyncioTestCase):
    """Base class for LMArenaBridge tests, handling common setup/teardown."""

    async def asyncSetUp(self) -> None:
        from src import main

        self.main = main
        # The Chrome pool keeps asyncio primitives and a browser context across
        # requests; each test gets a fresh event loop, so start from a clean pool.
        self.main.chrome_pool.reset()
        # The rate limiter keeps a sliding window per account across requests;
        # a leftover window from an earlier test would stall the next one.
        self.main.arena_rate_limiter.reset()
        self._orig_debug = self.main.DEBUG
        self.main.DEBUG = False

        # Ensure FastAPI lifespan startup skips real browser/network work when running unit tests under unittest.
        self._orig_pytest_current_test = os.environ.get("PYTEST_CURRENT_TEST")
        if not self._orig_pytest_current_test:
            os.environ["PYTEST_CURRENT_TEST"] = "unittest"

        self.main.chat_sessions.clear()
        self.main.api_key_usage.clear()
        try:
            # Ensure userscript-proxy state doesn't leak across tests.
            self.main._USERSCRIPT_PROXY_JOBS.clear()
            self.main._USERSCRIPT_PROXY_QUEUE = None
            self.main.proxy_pending_tasks.clear()
            self.main.proxy_task_queue.clear()
            self.main._mark_userscript_proxy_inactive()
        except Exception:
            pass

        self._orig_config_file = self.main.CONFIG_FILE
        self._orig_token_index = getattr(self.main, "current_token_index", 0)
        self._orig_ephemeral_token = self.main.EPHEMERAL_ARENA_AUTH_TOKEN
        self.main.EPHEMERAL_ARENA_AUTH_TOKEN = None

        self._temp_dir = tempfile.TemporaryDirectory()
        self._config_path = Path(self._temp_dir.name) / "config.json"

        # Never let a test reach the real shared Arena vault (it can drive Chrome).
        self._orig_arena_vault_dir = os.environ.get("ARENA_VAULT_DIR")
        os.environ["ARENA_VAULT_DIR"] = str(Path(self._temp_dir.name) / "arena-vault")

        # Set a minimal valid config by default
        self.setup_config(
            {
                "password": "admin",
                "cf_clearance": "",
                "auth_tokens": ["auth-token-1"],
                "api_keys": [{"name": "Test Key", "key": "test-key", "rpm": 999}],
            }
        )
        self.main.CONFIG_FILE = str(self._config_path)

    async def asyncTearDown(self) -> None:
        self.main.chrome_pool.reset()
        # The rate limiter keeps a sliding window per account across requests;
        # a leftover window from an earlier test would stall the next one.
        self.main.arena_rate_limiter.reset()
        self.main.DEBUG = self._orig_debug
        self.main.CONFIG_FILE = self._orig_config_file
        if hasattr(self.main, "current_token_index"):
            self.main.current_token_index = self._orig_token_index
        self.main.EPHEMERAL_ARENA_AUTH_TOKEN = self._orig_ephemeral_token
        if self._orig_pytest_current_test is None:
            os.environ.pop("PYTEST_CURRENT_TEST", None)
        else:
            os.environ["PYTEST_CURRENT_TEST"] = self._orig_pytest_current_test
        if self._orig_arena_vault_dir is None:
            os.environ.pop("ARENA_VAULT_DIR", None)
        else:
            os.environ["ARENA_VAULT_DIR"] = self._orig_arena_vault_dir
        self._temp_dir.cleanup()

    def setup_config(self, config_data: dict) -> None:
        """Helper to write or update the mock config.json."""
        current_config = {}
        if self._config_path.exists():
            with contextlib.suppress(Exception):
                current_config = json.loads(self._config_path.read_text(encoding="utf-8"))

        current_config.update(config_data)
        self._config_path.write_text(json.dumps(current_config), encoding="utf-8")
