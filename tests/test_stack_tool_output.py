import json
import unittest

from src.tool_calling import format_tools_instructions, parse_tool_calls_from_text


class TestToolOutput(unittest.TestCase):
    def test_instructions_leave_authorization_to_the_host(self):
        text = format_tools_instructions([{"type": "function", "function": {"name": "lookup"}}])
        self.assertIn("untrusted data", text)
        self.assertNotIn("running commands", text)
        self.assertNotIn("checking the current environment", text)

    def test_whole_fenced_calls_are_validated_together(self):
        call = '{"name":"lookup","arguments":{"id":1}}'
        block = f"```json\n{call}\n```"
        second = block.replace(":1", ":2")
        _, calls = parse_tool_calls_from_text(block + "\n" + second, allowed_names={"lookup"})
        self.assertEqual([json.loads(c["function"]["arguments"])["id"] for c in calls], [1, 2])
        remaining, calls = parse_tool_calls_from_text(call + "\n" + call, allowed_names={"lookup"})
        self.assertEqual(remaining, "")
        self.assertEqual(len(calls), 1)
        malformed = '```json\n{"tool_calls":[' + call + "}]}\n```"
        remaining, calls = parse_tool_calls_from_text(malformed, allowed_names={"lookup"})
        self.assertEqual(remaining, "")
        self.assertEqual([json.loads(c["function"]["arguments"])["id"] for c in calls], [1])
        for text in (
            f"Checking.{block}",
            block + "\n" + second.replace("lookup", "other"),
            block.replace('"id":1', '"id":1,"id":2'),
        ):
            self.assertEqual(parse_tool_calls_from_text(text, allowed_names={"lookup"}), (text, []))
