import time
from types import SimpleNamespace

from tests._stream_test_utils import BaseBridgeTest


class TestInMemoryStateBounds(BaseBridgeTest):
    async def asyncSetUp(self) -> None:
        await super().asyncSetUp()
        self._orig_max_sessions = self.main.MAX_CHAT_SESSIONS_PER_KEY
        self._orig_max_messages = self.main.MAX_MESSAGES_PER_SESSION
        self._orig_dashboard_ttl = self.main.DASHBOARD_SESSION_TTL_SECONDS
        self._dashboard_snapshot = dict(self.main.dashboard_sessions)

    async def asyncTearDown(self) -> None:
        self.main.MAX_CHAT_SESSIONS_PER_KEY = self._orig_max_sessions
        self.main.MAX_MESSAGES_PER_SESSION = self._orig_max_messages
        self.main.DASHBOARD_SESSION_TTL_SECONDS = self._orig_dashboard_ttl
        self.main.dashboard_sessions.clear()
        self.main.dashboard_sessions.update(self._dashboard_snapshot)
        await super().asyncTearDown()

    def test_chat_sessions_are_bounded(self) -> None:
        self.main.MAX_CHAT_SESSIONS_PER_KEY = 2
        self.main.MAX_MESSAGES_PER_SESSION = 3
        sessions = {
            "a": {"messages": []},
            "b": {"messages": []},
            "c": {"messages": [{"content": str(i)} for i in range(6)]},
        }

        self.main._prune_chat_sessions(sessions)

        self.assertEqual(set(sessions), {"b", "c"})
        self.assertEqual([m["content"] for m in sessions["c"]["messages"]], ["3", "4", "5"])

    def test_chat_session_prune_keeps_short_histories_intact(self) -> None:
        self.main.MAX_CHAT_SESSIONS_PER_KEY = 10
        self.main.MAX_MESSAGES_PER_SESSION = 10
        sessions = {"a": {"messages": [{"content": "one"}]}}

        self.main._prune_chat_sessions(sessions)

        self.assertEqual(sessions["a"]["messages"], [{"content": "one"}])

    async def test_dashboard_sessions_expire_after_ttl(self) -> None:
        self.main.DASHBOARD_SESSION_TTL_SECONDS = 60
        now = time.time()
        self.main.dashboard_sessions.clear()
        self.main.dashboard_sessions["fresh"] = {"user": "admin", "created": now}
        self.main.dashboard_sessions["stale"] = {"user": "admin", "created": now - 120}
        self.main.dashboard_sessions["legacy"] = "admin"

        request = SimpleNamespace(cookies={"session_id": "fresh"})
        session = await self.main.get_current_session(request)

        self.assertEqual(session, {"user": "admin", "created": now})
        self.assertNotIn("stale", self.main.dashboard_sessions)
        self.assertIn("legacy", self.main.dashboard_sessions)

    def test_worker_backoff_is_bounded_and_increasing(self) -> None:
        from src.transport import _worker_backoff_seconds

        self.assertEqual(_worker_backoff_seconds(0), 5.0)
        self.assertEqual(_worker_backoff_seconds(1), 10.0)
        self.assertEqual(_worker_backoff_seconds(3), 40.0)
        self.assertEqual(_worker_backoff_seconds(100), 300.0)
        self.assertEqual(_worker_backoff_seconds(-5), 5.0)
