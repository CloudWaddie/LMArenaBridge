import unittest

from src import main


class TestSessionIsolation(unittest.TestCase):
    def test_context_lines_are_part_of_the_session_identity(self):
        def session_id(path):
            return main._derive_conversation_id(
                "key",
                "model",
                [
                    {"role": "system", "content": f"cwd: {path}"},
                    {"role": "user", "content": "hello"},
                ],
            )

        self.assertNotEqual(session_id("first"), session_id("second"))

    def test_partial_reply_and_unverified_tool_histories_do_not_match(self):
        question = {"role": "user", "content": "question"}
        reply = {"role": "assistant", "content": "exact answer"}
        followup = {"role": "user", "content": "continue"}
        session = {"messages": [question, reply], "turn_fingerprint": main._fingerprint([question])}
        self.assertTrue(main._matches_turn(session, [question, reply, followup], "next"))
        for changed in (
            {"role": "assistant", "content": "answer"},
            {"role": "assistant", "content": ""},
            {**reply, "tool_calls": [{"id": "unrelated"}]},
            {"role": "tool", "content": "exact answer"},
        ):
            self.assertFalse(main._matches_turn(session, [question, changed, followup], "next"))
