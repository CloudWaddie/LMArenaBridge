"""chat_sessions is capped per API key, evicting least-recently-used first."""

from unittest.mock import patch

from tests._stream_test_utils import BaseBridgeTest


class TestChatSessionLru(BaseBridgeTest):
    async def test_prune_evicts_least_recently_used(self) -> None:
        with patch.object(self.main.constants, "MAX_CHAT_SESSIONS_PER_KEY", 2):
            per_key: dict[str, dict] = {}
            for i in range(4):
                per_key[f"conv-{i}"] = {"conversation_id": f"conv-{i}", "last_used": float(i)}
            self.main._prune_chat_sessions(per_key)
            self.assertEqual(sorted(per_key), ["conv-2", "conv-3"])

            # Sessions without a timestamp count as coldest.
            per_key = {
                "old": {"conversation_id": "old"},
                "mid": {"conversation_id": "mid", "last_used": 1.0},
                "new": {"conversation_id": "new", "last_used": 2.0},
            }
            self.main._prune_chat_sessions(per_key)
            self.assertEqual(sorted(per_key), ["mid", "new"])

    async def test_prune_is_a_noop_under_the_cap(self) -> None:
        per_key = {f"conv-{i}": {"conversation_id": f"conv-{i}"} for i in range(3)}
        self.main._prune_chat_sessions(per_key)
        self.assertEqual(len(per_key), 3)

    async def test_touch_refreshes_the_timestamp(self) -> None:
        session = {"conversation_id": "c", "last_used": 1.0}
        with patch.object(self.main.time, "time", return_value=1234.5):
            self.main._touch_chat_session(session)
        self.assertEqual(session["last_used"], 1234.5)
