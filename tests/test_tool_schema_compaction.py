import json
import unittest

from src.tool_calling import _compact_tool_block, format_tools_instructions


class TestToolSchemaCompaction(unittest.TestCase):
    def test_metadata_names_survive_nested_schema_compaction(self):
        names = ["description", "examples", "default"]
        value = {"description": "x" * 300, "default": 42}
        schema = {
            "type": "object",
            "properties": {
                "description": {"type": "string", "description": "remove"},
                "examples": {"type": "array", "items": {"enum": [value], "examples": [1]}},
                "default": {
                    "oneOf": [{"properties": {"description": {"const": value, "default": 1}}}]
                },
            },
            "required": names,
            "$defs": {"examples": {"type": "number", "description": "remove"}},
        }
        tool = {"name": "probe", "description": "y" * 300, "parameters": schema}
        prompt = format_tools_instructions([{"type": "function", "function": tool}], mode="json")
        compact = _compact_tool_block(_compact_tool_block(prompt, level=1), level=2)
        spec = json.loads(compact.splitlines()[1])[0]
        self.assertEqual(spec["description"], "y" * 240 + "…")
        params = spec["parameters"]
        self.assertEqual(params["required"], names)
        self.assertEqual(params["$defs"], {"examples": {"type": "number"}})
        self.assertEqual(
            params["properties"],
            {
                "description": {"type": "string"},
                "examples": {"type": "array", "items": {"enum": [value]}},
                "default": {"oneOf": [{"properties": {"description": {"const": value}}}]},
            },
        )
