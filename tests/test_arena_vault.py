"""Arena vault adapter: one bounded browser login, then a hard cooldown."""

import base64
import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from src import arena_vault


def _make_token(email: str, exp: int) -> str:
    header = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').decode().rstrip("=")
    payload = (
        base64.urlsafe_b64encode(json.dumps({"email": email, "exp": exp}).encode())
        .decode()
        .rstrip("=")
    )
    session = {
        "access_token": f"{header}.{payload}.sig",
        "refresh_token": "rt",
        "expires_at": exp,
        "user": {"id": "user-1"},
    }
    raw = json.dumps(session, separators=(",", ":")).encode()
    return "base64-" + base64.b64encode(raw).decode().rstrip("=")


class _FakeProc:
    def __init__(self, token_path: Path, token: str, rc: int = 0) -> None:
        self._token_path = token_path
        self._token = token
        self._rc = rc
        self.killed = False

    async def wait(self) -> int:
        if self._rc == 0:
            self._token_path.parent.mkdir(parents=True, exist_ok=True)
            self._token_path.write_text(self._token)
        return self._rc

    def kill(self) -> None:
        self.killed = True


class TestArenaVaultLogin(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name) / "vault"
        (self.root / "bin").mkdir(parents=True)
        (self.root / "bin" / "arena_browser_login.py").write_text("# stub helper\n")
        self.account = self.root / "accounts" / "stub"
        self.account.mkdir(parents=True)
        (self.account / "email").write_text("stub@example.com")
        (self.account / "google-password").write_text("pw")
        self.token_path = self.account / "arena-token"

        self._orig_vault = os.environ.get("ARENA_VAULT_DIR")
        self._orig_cooldown = os.environ.get("ARENA_VAULT_LOGIN_COOLDOWN_SECONDS")
        os.environ["ARENA_VAULT_DIR"] = str(self.root)
        os.environ.pop("ARENA_VAULT_LOGIN_COOLDOWN_SECONDS", None)
        self.calls: list[tuple] = []

    def tearDown(self) -> None:
        if self._orig_vault is None:
            os.environ.pop("ARENA_VAULT_DIR", None)
        else:
            os.environ["ARENA_VAULT_DIR"] = self._orig_vault
        if self._orig_cooldown is None:
            os.environ.pop("ARENA_VAULT_LOGIN_COOLDOWN_SECONDS", None)
        else:
            os.environ["ARENA_VAULT_LOGIN_COOLDOWN_SECONDS"] = self._orig_cooldown
        self._tmp.cleanup()

    async def _fake_exec(self, *args, **kwargs):  # noqa: ANN002, ANN003
        self.calls.append(args)
        token = _make_token("stub@example.com", int(time.time()) + 3600)
        return _FakeProc(self.token_path, token)

    async def test_login_runs_once_then_cooldown_blocks_the_second_call(self) -> None:
        with patch.object(arena_vault, "_spawn", self._fake_exec):
            first = await arena_vault.login_via_vault({})
            second = await arena_vault.login_via_vault({})

        self.assertTrue(first and first.startswith("base64-"))
        self.assertIsNone(second)
        self.assertEqual(len(self.calls), 1)
        state = json.loads((self.root / "state" / "bridge-login.json").read_text())
        self.assertEqual(state["last_result"], "ok")

    async def test_recent_failure_blocks_before_any_subprocess(self) -> None:
        state_dir = self.root / "state"
        state_dir.mkdir()
        (state_dir / "bridge-login.json").write_text(
            json.dumps({"next_allowed_at": int(time.time()) + 300, "last_result": "failed"})
        )

        async def _fail_exec(*args, **kwargs):  # noqa: ANN002, ANN003
            self.calls.append(args)
            raise AssertionError("subprocess must not start during cooldown")

        with patch.object(arena_vault, "_spawn", _fail_exec):
            got = await arena_vault.login_via_vault({})

        self.assertIsNone(got)
        self.assertEqual(self.calls, [])

    async def test_vault_unavailable_without_a_password(self) -> None:
        (self.account / "google-password").unlink()

        async def _fail_exec(*args, **kwargs):  # noqa: ANN002, ANN003
            raise AssertionError("subprocess must not start")

        with patch.object(arena_vault, "_spawn", _fail_exec):
            got = await arena_vault.login_via_vault({})

        self.assertIsNone(got)
        self.assertFalse(arena_vault.vault_available())

    async def test_helper_failure_arms_the_cooldown(self) -> None:
        async def _needs_human(*args, **kwargs):  # noqa: ANN002, ANN003
            self.calls.append(args)
            return _FakeProc(self.token_path, "", rc=5)

        with patch.object(arena_vault, "_spawn", _needs_human):
            got = await arena_vault.login_via_vault({})

        self.assertIsNone(got)
        state = json.loads((self.root / "state" / "bridge-login.json").read_text())
        self.assertEqual(state["last_result"], "needs_human")
        self.assertGreaterEqual(state["next_allowed_at"], int(time.time()) + 1700)


if __name__ == "__main__":
    unittest.main()
