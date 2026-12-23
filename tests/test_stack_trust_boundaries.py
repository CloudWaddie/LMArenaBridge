import json
import os
import unittest
from unittest.mock import patch

from src import arena_vault, main
from src.tool_calling import parse_tool_calls_from_text


class TestTrustBoundaries(unittest.TestCase):
    def test_external_helpers_are_opt_in(self):
        with patch.dict(os.environ, {}, clear=True):
            self.assertIsNone(main._ffmpeg_exe())
            self.assertFalse(arena_vault.vault_available())

    def test_reject_undeclared_or_ambiguous_tool_output(self):
        item = {"name": "lookup", "arguments": {"value": "ok"}}
        valid = json.dumps({"tool_calls": [item]})
        xml = f"<tool_call>{json.dumps(item)}</tool_call>"
        for text, mode, allowed in [
            (valid, "json", set()),
            (valid, "json", {"other.lookup"}),
            (xml, "json", {"lookup"}),
            (xml.removesuffix("</tool_call>"), "xml", {"lookup"}),
            (f"Example:\n```json\n{valid}\n```", "json", {"lookup"}),
            (json.dumps({"tool_calls": [item, {"name": "other", "arguments": {}}]}), "json", {"lookup"}),
            (str({"tool_calls": [item]}), "json", {"lookup"}),
            (valid + " followed by prose", "json", {"lookup"}),
        ]:
            with self.subTest(text=text, mode=mode):
                self.assertEqual(parse_tool_calls_from_text(text, mode=mode, allowed_names=allowed), (text, []))
