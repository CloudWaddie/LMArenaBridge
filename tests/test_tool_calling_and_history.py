import json
from unittest.mock import AsyncMock, patch

import cloudscraper
import httpx
import requests

from tests._stream_test_utils import BaseBridgeTest, FakeStreamContext, FakeStreamResponse


def _resp(body: str, status: int = 200) -> requests.Response:
    r = requests.Response()
    r.status_code = status
    r._content = body.encode("utf-8")
    r.url = "https://arena.ai/nextjs-api/stream/create-evaluation"
    return r


class TestToolCallingAndHistory(BaseBridgeTest):
    async def test_followup_uses_current_host_tool_definitions(self) -> None:
        from src.tool_calling import build_prompt_from_messages

        messages = [
            {"role": "user", "content": "Inspect the repository."},
            {"role": "assistant", "content": "I have no shell."},
            {"role": "user", "content": "Continue."},
        ]
        tools = [
            {
                "type": "function",
                "function": {"name": "exec", "parameters": {"type": "object"}},
            }
        ]
        prompt = build_prompt_from_messages(
            messages, "Continue.", is_followup_session=True, tools=tools, tool_choice="required"
        )
        self.assertIn('"name": "exec"', prompt)
        self.assertIn("external host agent", prompt)
        self.assertIn("MUST invoke at least one tool", prompt)
        self.assertTrue(prompt.endswith("Continue."))

    async def test_openai_shaped_tool_calls_are_normalized(self) -> None:
        from src.tool_calling import parse_tool_calls_from_text

        call = {
            "type": "function",
            "function": {"name": "exec", "arguments": '{"command":"show status"}'},
        }
        for text in (json.dumps(call), f"```json\n{json.dumps({'tool_calls': [call]})}\n```"):
            remaining, calls = parse_tool_calls_from_text(text, allowed_names={"exec"})
            self.assertEqual(remaining, "")
            self.assertEqual(calls[0]["function"], call["function"])
            self.assertEqual(parse_tool_calls_from_text(text, allowed_names=set())[1], [])

    async def test_malformed_batch_stays_text(self) -> None:
        from src.tool_calling import parse_tool_calls_from_text

        text = (
            '```json\n{"tool_calls":[{"name":"lookup","arguments":{"id":1}},'
            '{"name":"lookup","arguments":{"id":2}}}]}\n```'
        )
        self.assertEqual(parse_tool_calls_from_text(text, allowed_names={"lookup"}), (text, []))

    async def test_bare_tool_lines_are_validated(self) -> None:
        from src.tool_calling import parse_tool_calls_from_text

        first = '{"name":"shell","arguments":{"command":"inspect tree","workdir":"/tmp"}}'
        second = '{"name":"shell","arguments":{"command":"show status","workdir":"/tmp"}}'
        remaining, calls = parse_tool_calls_from_text(f"{first}\n{second}", allowed_names={"shell"})
        self.assertEqual(remaining, "")
        self.assertEqual(
            [json.loads(call["function"]["arguments"]) for call in calls],
            [
                {"command": "inspect tree", "workdir": "/tmp"},
                {"command": "show status", "workdir": "/tmp"},
            ],
        )

    async def test_bare_tool_lines_reject_mixed_or_undeclared_content(self) -> None:
        from src.tool_calling import parse_tool_calls_from_text

        call = '{"name":"lookup","arguments":{}}'
        for suffix in ('{"name":"other","arguments":{}}', "not a call"):
            text = f"{call}\n{suffix}"
            self.assertEqual(parse_tool_calls_from_text(text, allowed_names={"lookup"}), (text, []))

    async def test_repeated_bare_tool_line_stays_text(self) -> None:
        from src.tool_calling import parse_tool_calls_from_text

        call = '{"name":"lookup","arguments":{"id":1}}'
        text = f"{call}\n{call}"
        self.assertEqual(parse_tool_calls_from_text(text, allowed_names={"lookup"}), (text, []))

    async def test_equivalent_bare_calls_stay_text_across_spacing_and_key_order(self) -> None:
        from src.stream_parse import ArenaStreamCollector, StreamEvent
        from src.tool_calling import parse_tool_calls_from_text

        variants = (
            '{"name":"lookup","arguments":{"id":1,"filter":{"active":true}}}',
            '{ "arguments" : { "filter" : { "active" : true }, "id" : 1 }, "name" : "lookup" }',
        )
        text = "\n".join(variants)
        self.assertEqual(parse_tool_calls_from_text(text, allowed_names={"lookup"}), (text, []))

        collector = ArenaStreamCollector(tools_active=True, tool_mode="json", tool_names={"lookup"})
        self.assertEqual(collector.feed(f"a0:{json.dumps(text)}"), [])
        events = collector.feed('ad:{"finishReason":"stop"}')
        self.assertEqual(
            [event.kind for event in events], [StreamEvent.CONTENT, StreamEvent.FINISH]
        )
        self.assertEqual(events[0].value, text)

    async def test_equivalent_calls_in_fenced_blocks_stay_text(self) -> None:
        from src.tool_calling import parse_tool_calls_from_text

        calls = (
            '{"name":"lookup","arguments":{"id":1,"filter":{"active":true}}}',
            '{"arguments":{"filter":{"active":true},"id":1},"name":"lookup"}',
        )
        text = "\n".join(f"```json\n{call}\n```" for call in calls)
        self.assertEqual(parse_tool_calls_from_text(text, allowed_names={"lookup"}), (text, []))

    async def test_equivalent_numeric_arguments_stay_text(self) -> None:
        from src.stream_parse import ArenaStreamCollector, StreamEvent
        from src.tool_calling import parse_tool_calls_from_text

        for first, second in (
            ("1", "1.0"),
            ("1", "1e0"),
            ("-0.0", "0"),
            ("100000000000000000000000", "1e23"),
        ):
            with self.subTest(first=first, second=second):
                # Insert JSON number literals so their original spelling reaches the parser.
                calls = [
                    f'{{"name":"lookup","arguments":{{"filter":{{"ids":[{number}]}}}}}}'
                    for number in (first, second)
                ]
                text = "\n".join(calls)
                self.assertEqual(
                    parse_tool_calls_from_text(text, allowed_names={"lookup"}), (text, [])
                )

                collector = ArenaStreamCollector(
                    tools_active=True, tool_mode="json", tool_names={"lookup"}
                )
                for chunk in (calls[0] + "\n", calls[1]):
                    self.assertEqual(collector.feed(f"a0:{json.dumps(chunk)}"), [])
                self.assertEqual(
                    [(event.kind, event.value) for event in collector.finish()],
                    [(StreamEvent.CONTENT, text), (StreamEvent.FINISH, "stop")],
                )

    async def test_distinct_json_argument_types_and_values_still_emit_calls(self) -> None:
        from src.tool_calling import parse_tool_calls_from_text

        values = (True, 1.0, "1", 2, [1, 2], [2, 1])
        text = "\n".join(
            json.dumps({"name": "lookup", "arguments": {"id": value}}) for value in values
        )
        remaining, calls = parse_tool_calls_from_text(text, allowed_names={"lookup"})
        self.assertEqual(remaining, "")
        self.assertEqual(
            [call["function"]["arguments"] for call in calls],
            [json.dumps({"id": value}) for value in values],
        )

    async def test_prose_examples_stay_text(self) -> None:
        from src.tool_calling import parse_tool_calls_from_text

        call = '{"name":"lookup","arguments":{"id":1}}'
        for text in (
            f"Example call: {call}",
            f"Here is an example.\n```json\n{call}\n```",
            f"{call}\nThis is an example, not a request.",
        ):
            self.assertEqual(parse_tool_calls_from_text(text, allowed_names={"lookup"}), (text, []))

    async def test_separate_json_blocks_are_parsed_in_order(self) -> None:
        from src.tool_calling import parse_tool_calls_from_text

        text = (
            '```json\n{"name":"lookup","arguments":{"id":1}}\n```\n'
            '```json\n{"name":"lookup","arguments":{"id":2}}\n```'
        )
        remaining, calls = parse_tool_calls_from_text(text, allowed_names={"lookup"})
        self.assertEqual(remaining, "")
        self.assertEqual(
            [json.loads(c["function"]["arguments"]) for c in calls], [{"id": 1}, {"id": 2}]
        )

    async def test_invalid_tool_arguments_and_unlisted_tools_are_not_recovered(self) -> None:
        from src.tool_calling import parse_tool_calls_from_text

        blocks = (
            '{"tool_calls":[{"name":"lookup","arguments":{"id":}}}]}',
            '{"tool_calls":[{"name":"unlisted","arguments":{"id":1}}}]}',
        )
        for block in blocks:
            text = f"```json\n{block}\n```"
            self.assertEqual(parse_tool_calls_from_text(text, allowed_names={"lookup"}), (text, []))

    async def test_bare_tool_lines_stream_when_chunks_split_calls(self) -> None:
        from src.stream_parse import ArenaStreamCollector, StreamEvent

        collector = ArenaStreamCollector(tools_active=True, tool_mode="json", tool_names={"shell"})
        call = '{"name":"shell","arguments":{"command":"inspect tree","workdir":"/tmp"}}'
        next_call = '{"name":"shell","arguments":{"command":"show status","workdir":"/tmp"}}'
        for chunk in (call[:40], call[40:] + "\n", next_call):
            self.assertEqual(collector.feed(f"a0:{json.dumps(chunk)}"), [])

        events = collector.feed('ad:{"finishReason":"stop"}')
        self.assertEqual(
            [event.kind for event in events], [StreamEvent.TOOL_CALLS, StreamEvent.FINISH]
        )
        self.assertEqual(events[1].value, "tool_calls")
        self.assertEqual(
            [json.loads(call["function"]["arguments"]) for call in events[0].value],
            [
                {"command": "inspect tree", "workdir": "/tmp"},
                {"command": "show status", "workdir": "/tmp"},
            ],
        )

    async def test_bare_tool_lines_must_all_be_valid_and_allowed(self) -> None:
        from src.tool_calling import parse_tool_calls_from_text

        call = '{"name":"lookup","arguments":{}}'
        for second_line in (
            '{"name":"other","arguments":{}}',
            '{"name":"lookup","arguments":[]}',
            '{"name":"lookup"}',
            'These are examples.\n{"name":"lookup","arguments":{}}',
        ):
            text = f"{call}\n{second_line}"
            self.assertEqual(parse_tool_calls_from_text(text, allowed_names={"lookup"}), (text, []))

    def _cfg(self, mode: str = "json") -> None:
        self.setup_config(
            {
                "password": "admin",
                "cf_clearance": "",
                "auth_tokens": ["tok1"],
                "bid_dodge_turns": 0,
                "tool_calling_mode": mode,
                "api_keys": [{"name": "k", "key": "test-key", "rpm": 999}],
            }
        )

    def _models(self) -> list[dict]:
        return [
            {
                "id": "m-1",
                "publicName": "test-model",
                "organization": "test",
                "capabilities": {
                    "inputCapabilities": {"text": True},
                    "outputCapabilities": {"text": True},
                },
            }
        ]

    async def test_sentinel_history_and_tools_preserved_in_upstream_payload(self) -> None:
        self._cfg("json")
        captured: dict = {}

        class FakeScraper:
            def post(self, url, json=None, headers=None, timeout=None):  # noqa: A002
                captured["payload"] = json
                return _resp(
                    'a0:"```json\\n{\\"tool_calls\\": [{\\"name\\": \\"probe_tool\\", \\"arguments\\": {\\"x\\": \\"42\\"}}]}\\n```"\nad:{"finishReason":"stop"}\n'
                )

        with (
            patch.object(self.main, "get_models", return_value=self._models()),
            patch.object(self.main, "refresh_recaptcha_token", new=AsyncMock(return_value="rc")),
            patch.object(self.main, "get_cached_recaptcha_token", return_value="rc"),
            patch.object(cloudscraper, "create_scraper", return_value=FakeScraper()),
            patch.object(self.main, "debug_print") as debug_log,
        ):
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=self.main.app), base_url="http://test"
            ) as client:
                res = await client.post(
                    "/api/v1/chat/completions",
                    headers={"Authorization": "Bearer test-key"},
                    json={
                        "model": "test-model",
                        "messages": [
                            {"role": "system", "content": "SYSTEM_SENTINEL_7F3A"},
                            {"role": "user", "content": "FIRST_USER_SENTINEL_7F3A"},
                            {"role": "assistant", "content": "ASSISTANT_HISTORY_SENTINEL_7F3A"},
                            {"role": "user", "content": "LAST_USER_SENTINEL_7F3A"},
                        ],
                        "tools": [
                            {
                                "type": "function",
                                "function": {
                                    "name": "probe_tool",
                                    "description": "probe",
                                    "parameters": {
                                        "type": "object",
                                        "properties": {"x": {"type": "string"}},
                                    },
                                },
                            }
                        ],
                        "stream": False,
                    },
                )

        self.assertEqual(res.status_code, 200)
        logged = "\n".join(str(call.args[0]) for call in debug_log.call_args_list if call.args)
        self.assertNotIn("test-key", logged)
        self.assertNotIn("SENTINEL_7F3A", logged)
        outgoing = captured["payload"]["userMessage"]["content"]
        for sentinel in (
            "SYSTEM_SENTINEL_7F3A",
            "FIRST_USER_SENTINEL_7F3A",
            "ASSISTANT_HISTORY_SENTINEL_7F3A",
            "LAST_USER_SENTINEL_7F3A",
            "probe_tool",
        ):
            self.assertIn(sentinel, outgoing)

        data = res.json()
        choice = data["choices"][0]
        self.assertEqual(choice["finish_reason"], "tool_calls")
        self.assertEqual(choice["message"]["tool_calls"][0]["function"]["name"], "probe_tool")
        self.assertEqual(
            json.loads(choice["message"]["tool_calls"][0]["function"]["arguments"]), {"x": "42"}
        )

    async def test_xml_off_and_error_tool_modes(self) -> None:
        tools = [
            {"type": "function", "function": {"name": "ping", "parameters": {"type": "object"}}}
        ]

        self._cfg("xml")
        captured: dict = {}

        class FakeXmlScraper:
            def post(self, url, json=None, headers=None, timeout=None):  # noqa: A002
                captured["content"] = json["userMessage"]["content"]
                return _resp(
                    'a0:"<tool_call>{\\"name\\": \\"ping\\", \\"arguments\\": {\\"v\\": 1}}</tool_call>"\nad:{"finishReason":"stop"}\n'
                )

        with (
            patch.object(self.main, "get_models", return_value=self._models()),
            patch.object(self.main, "refresh_recaptcha_token", new=AsyncMock(return_value="rc")),
            patch.object(self.main, "get_cached_recaptcha_token", return_value="rc"),
            patch.object(cloudscraper, "create_scraper", return_value=FakeXmlScraper()),
        ):
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=self.main.app), base_url="http://test"
            ) as client:
                res = await client.post(
                    "/api/v1/chat/completions",
                    headers={"Authorization": "Bearer test-key"},
                    json={
                        "model": "test-model",
                        "messages": [{"role": "user", "content": "hi"}],
                        "tools": tools,
                        "stream": False,
                    },
                )
        self.assertIn("<tool_call>", captured["content"])
        self.assertEqual(res.json()["choices"][0]["finish_reason"], "tool_calls")
        self.assertEqual(
            res.json()["choices"][0]["message"]["tool_calls"][0]["function"]["name"], "ping"
        )

        self._cfg("off")
        with (
            patch.object(self.main, "get_models", return_value=self._models()),
            patch.object(self.main, "refresh_recaptcha_token", new=AsyncMock(return_value="rc")),
            patch.object(self.main, "get_cached_recaptcha_token", return_value="rc"),
            patch.object(cloudscraper, "create_scraper", return_value=FakeXmlScraper()),
        ):
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=self.main.app), base_url="http://test"
            ) as client:
                res = await client.post(
                    "/api/v1/chat/completions",
                    headers={"Authorization": "Bearer test-key"},
                    json={
                        "model": "test-model",
                        "messages": [{"role": "user", "content": "hi"}],
                        "tools": tools,
                        "stream": False,
                    },
                )
        self.assertNotIn("ping", captured["content"])
        self.assertNotIn("tool_calls", res.json()["choices"][0]["message"])

        self._cfg("error")
        with patch.object(self.main, "get_models", return_value=self._models()):
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=self.main.app), base_url="http://test"
            ) as client:
                res = await client.post(
                    "/api/v1/chat/completions",
                    headers={"Authorization": "Bearer test-key"},
                    json={
                        "model": "test-model",
                        "messages": [{"role": "user", "content": "hi"}],
                        "tools": tools,
                        "stream": False,
                    },
                )
        self.assertEqual(res.status_code, 400)

    async def test_anthropic_messages_tool_use_and_tool_result_roundtrip(self) -> None:
        self._cfg("json")
        seen_prompts: list[str] = []

        class FakeScraper:
            def post(self, url, json=None, headers=None, timeout=None):  # noqa: A002
                seen_prompts.append(json["userMessage"]["content"])
                if len(seen_prompts) == 1:
                    return _resp(
                        'a0:"```json\\n{\\"tool_calls\\": [{\\"name\\": \\"get_weather\\", \\"arguments\\": {\\"city\\": \\"HK\\"}}]}\\n```"\nad:{"finishReason":"stop"}\n'
                    )
                return _resp('a0:"It is 24C in HK."\nad:{"finishReason":"stop"}\n')

        with (
            patch.object(self.main, "get_models", return_value=self._models()),
            patch.object(self.main, "refresh_recaptcha_token", new=AsyncMock(return_value="rc")),
            patch.object(self.main, "get_cached_recaptcha_token", return_value="rc"),
            patch.object(cloudscraper, "create_scraper", return_value=FakeScraper()),
        ):
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=self.main.app), base_url="http://test"
            ) as client:
                r1 = await client.post(
                    "/api/v1/messages",
                    headers={"x-api-key": "test-key"},
                    json={
                        "model": "test-model",
                        "max_tokens": 64,
                        "system": [{"type": "text", "text": "SYS_BLOCK"}],
                        "tools": [
                            {
                                "name": "get_weather",
                                "description": "weather",
                                "input_schema": {
                                    "type": "object",
                                    "properties": {"city": {"type": "string"}},
                                },
                            }
                        ],
                        "messages": [{"role": "user", "content": "Weather in HK?"}],
                    },
                )
                self.assertEqual(r1.status_code, 200)
                d1 = r1.json()
                self.assertEqual(d1["stop_reason"], "tool_use")
                tool_block = next(b for b in d1["content"] if b["type"] == "tool_use")
                self.assertEqual(tool_block["name"], "get_weather")
                self.assertEqual(tool_block["input"], {"city": "HK"})

                r2 = await client.post(
                    "/api/v1/messages",
                    headers={"x-api-key": "test-key"},
                    json={
                        "model": "test-model",
                        "max_tokens": 64,
                        "system": [{"type": "text", "text": "SYS_BLOCK"}],
                        "tools": [
                            {
                                "name": "get_weather",
                                "description": "weather",
                                "input_schema": {"type": "object"},
                            }
                        ],
                        "messages": [
                            {"role": "user", "content": "Weather in HK?"},
                            {"role": "assistant", "content": [tool_block]},
                            {
                                "role": "user",
                                "content": [
                                    {
                                        "type": "tool_result",
                                        "tool_use_id": tool_block["id"],
                                        "content": "24C sunny",
                                    }
                                ],
                            },
                        ],
                    },
                )
                self.assertEqual(r2.status_code, 200)
                self.assertEqual(r2.json()["stop_reason"], "end_turn")
                self.assertIn("24C", r2.json()["content"][0]["text"])
                self.assertIn("24C sunny", seen_prompts[1])
                self.assertIn("Available tools:", seen_prompts[1])

    async def test_streaming_tool_calls_emitted_as_delta_tool_calls(self) -> None:
        self._cfg("json")

        payload_str = json.dumps(
            "```json\n"
            '{"tool_calls":[{"name":"probe_tool","arguments":{"x":"ok"}},'
            '{"name":"probe_tool","arguments":{"x":"last"},"title":"Probe"}]}\n'
            "```"
        )

        def fake_stream(self_client, method, url, *args, **kwargs):
            return FakeStreamContext(
                FakeStreamResponse(200, text=f'a0:{payload_str}\nad:{{"finishReason":"stop"}}\n')
            )

        with (
            patch.object(self.main, "get_models", return_value=self._models()),
            patch.object(self.main, "refresh_recaptcha_token", new=AsyncMock(return_value="rc")),
            patch.object(self.main, "get_cached_recaptcha_token", return_value="rc"),
            patch.object(
                self.main, "maybe_refresh_expired_auth_tokens", new=AsyncMock(return_value=None)
            ),
            patch.object(httpx.AsyncClient, "stream", fake_stream),
        ):
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=self.main.app), base_url="http://test"
            ) as client:
                res = await client.post(
                    "/api/v1/chat/completions",
                    headers={"Authorization": "Bearer test-key"},
                    json={
                        "model": "test-model",
                        "messages": [{"role": "user", "content": "call probe"}],
                        "tools": [
                            {
                                "type": "function",
                                "function": {
                                    "name": "probe_tool",
                                    "parameters": {"type": "object"},
                                },
                            }
                        ],
                        "stream": True,
                        "stream_options": {"include_usage": True},
                    },
                )

        self.assertEqual(res.status_code, 200)
        events = [
            json.loads(line[6:])
            for line in res.text.splitlines()
            if line.startswith("data: ") and line != "data: [DONE]"
        ]
        tool_deltas = [
            e["choices"][0]["delta"]["tool_calls"]
            for e in events
            if e.get("choices") and e["choices"][0].get("delta", {}).get("tool_calls")
        ]
        self.assertTrue(tool_deltas)
        self.assertEqual(events[0]["choices"][0]["delta"]["role"], "assistant")
        self.assertEqual(len({event["id"] for event in events}), 1)
        self.assertEqual(
            [call["function"]["name"] for call in tool_deltas[0]], ["probe_tool", "probe_tool"]
        )
        self.assertEqual(
            [json.loads(call["function"]["arguments"]) for call in tool_deltas[0]],
            [{"x": "ok"}, {"x": "last"}],
        )
        self.assertEqual(events[-2]["choices"][0]["finish_reason"], "tool_calls")
        self.assertEqual(events[-1]["choices"], [])
        self.assertGreater(events[-1]["usage"]["total_tokens"], 0)
        self.assertTrue(all(event["usage"] is None for event in events[:-1]))
