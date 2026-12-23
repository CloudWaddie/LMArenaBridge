import json
from unittest.mock import AsyncMock, patch

import httpx

from src.api_compat import sse, stream_response
from tests._stream_test_utils import BaseBridgeTest

CHAT_USAGE = {"prompt_tokens": 10, "completion_tokens": 4, "total_tokens": 14}
MESSAGES = [{"role": "user", "content": "Hello"}]


class TestInferenceCompatibility(BaseBridgeTest):
    def client(self, *, anthropic=False):
        headers = (
            {"x-api-key": "test-key", "anthropic-version": "2023-06-01"}
            if anthropic
            else {"Authorization": "Bearer test-key"}
        )
        return httpx.AsyncClient(
            transport=httpx.ASGITransport(app=self.main.app),
            base_url="http://test",
            headers=headers,
        )

    @staticmethod
    def _events(response):
        return [
            json.loads(line[6:]) for line in response.text.splitlines() if line.startswith("data: ")
        ]

    def _stream(self, *chunks):
        async def fake(*args, **kwargs):
            async def body():
                for chunk in chunks:
                    yield sse(chunk)
                yield "data: [DONE]\n\n"

            result = stream_response(body())
            result.bridge_input_tokens = CHAT_USAGE["prompt_tokens"]
            return result

        return fake

    async def test_messages_stream_reports_error_without_success(self):
        upstream = {"error": {"message": "Arena denied the request", "code": 403}}
        with patch.object(self.main, "_complete_chat", self._stream(upstream)):
            async with self.client(anthropic=True) as client:
                response = await client.post(
                    "/v1/messages",
                    json={
                        "model": "m",
                        "messages": MESSAGES,
                        "max_tokens": 16,
                        "stream": True,
                    },
                )
        events = self._events(response)
        self.assertEqual([e["type"] for e in events], ["message_start", "error"])
        self.assertEqual(events[-1]["error"]["type"], "permission_error")

    async def test_messages_stream_combines_tool_arguments(self):
        fragments = (
            {"index": 0, "id": "call_1", "function": {"name": "lookup", "arguments": '{"key":'}},
            {"index": 0, "function": {"arguments": '"value"}'}},
        )
        chunks = [
            {"choices": [{"delta": {"tool_calls": [part]}, "finish_reason": None}]}
            for part in fragments
        ]
        chunks.extend(
            (
                {"choices": [{"delta": {}, "finish_reason": "tool_calls"}]},
                {"choices": [], "usage": CHAT_USAGE},
            )
        )
        with patch.object(self.main, "_complete_chat", self._stream(*chunks)):
            async with self.client(anthropic=True) as client:
                response = await client.post(
                    "/v1/messages",
                    json={
                        "model": "m",
                        "messages": MESSAGES,
                        "max_tokens": 16,
                        "stream": True,
                    },
                )
        events = self._events(response)
        self.assertEqual(events[1]["content_block"]["id"], "call_1")
        self.assertEqual(events[2]["delta"]["partial_json"], '{"key":"value"}')
        self.assertEqual(events[-2]["delta"]["stop_reason"], "tool_use")
        self.assertEqual(events[-2]["usage"]["output_tokens"], 4)
        self.assertEqual(events[-1]["type"], "message_stop")

    async def test_upstream_http_status_and_retry_after(self):
        result = {
            "error": {"message": "Slow down", "type": "rate_limit_error", "code": "http_429"},
            "retry_after": "12",
        }
        with patch.object(self.main, "_complete_chat", AsyncMock(return_value=result)):
            async with self.client() as client:
                response = await client.post("/v1/chat/completions", json={})
            async with self.client(anthropic=True) as client:
                anthropic = await client.post(
                    "/v1/messages",
                    json={
                        "model": "m",
                        "messages": MESSAGES,
                        "max_tokens": 16,
                        "stream": True,
                    },
                )
        self.assertEqual(response.status_code, 429)
        self.assertEqual(response.headers["Retry-After"], "12")
        self.assertEqual(response.json()["error"]["type"], "rate_limit_error")
        self.assertEqual(anthropic.status_code, 429)
        self.assertEqual(anthropic.json()["type"], "error")
        self.assertEqual(anthropic.json()["error"]["type"], "rate_limit_error")

    async def test_responses_round_trip_with_function_output(self):
        result = {
            "choices": [{"message": {"content": "Found it"}, "finish_reason": "stop"}],
            "usage": CHAT_USAGE,
        }

        async def complete(request, api_key, *, stateless=False):
            self.assertTrue(stateless)
            chat = await request.json()
            self.assertEqual(chat["messages"][0]["role"], "developer")
            self.assertEqual(chat["messages"][-2]["tool_calls"][0]["id"], "call_1")
            self.assertEqual(
                chat["messages"][-1],
                {
                    "role": "tool",
                    "content": "result",
                    "tool_call_id": "call_1",
                },
            )
            return result

        with patch.object(self.main, "_complete_chat", complete):
            async with self.client() as client:
                response = await client.post(
                    "/api/v1/responses",
                    json={
                        "model": "m",
                        "instructions": "Be concise.",
                        "store": False,
                        "input": [
                            {
                                "role": "user",
                                "content": [{"type": "input_text", "text": "Find it"}],
                            },
                            {
                                "type": "function_call",
                                "name": "lookup",
                                "arguments": "{}",
                                "call_id": "call_1",
                            },
                            {
                                "type": "function_call_output",
                                "call_id": "call_1",
                                "output": "result",
                            },
                        ],
                    },
                )
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertEqual(data["object"], "response")
        self.assertEqual(data["output"][0]["content"][0]["text"], "Found it")
        self.assertEqual(data["usage"]["input_tokens"], 10)

    async def test_responses_stream_ends_with_incomplete_on_length(self):
        chunks = (
            {"choices": [{"delta": {"content": "Partial"}, "finish_reason": None}]},
            {"choices": [{"delta": {}, "finish_reason": "length"}]},
            {"choices": [], "usage": CHAT_USAGE},
        )
        with patch.object(self.main, "_complete_chat", self._stream(*chunks)):
            async with self.client() as client:
                response = await client.post(
                    "/v1/responses",
                    json={
                        "model": "m",
                        "input": "Hello",
                        "stream": True,
                        "store": False,
                    },
                )
        events = self._events(response)
        self.assertEqual(events[0]["type"], "response.created")
        self.assertEqual(
            next(e["delta"] for e in events if e["type"] == "response.output_text.delta"), "Partial"
        )
        self.assertEqual(events[-1]["type"], "response.incomplete")
        self.assertEqual(
            events[-1]["response"]["incomplete_details"], {"reason": "max_output_tokens"}
        )
        self.assertEqual([e["sequence_number"] for e in events], list(range(len(events))))

    async def test_responses_stream_surfaces_upstream_failure(self):
        upstream = {"error": {"message": "Arena denied the request", "code": 403}}
        with patch.object(self.main, "_complete_chat", self._stream(upstream)):
            async with self.client() as client:
                response = await client.post(
                    "/v1/responses", json={"model": "m", "input": "Hello", "stream": True}
                )
        events = self._events(response)
        self.assertEqual(events[-1]["type"], "response.failed")
        self.assertEqual(events[-1]["response"]["error"]["message"], upstream["error"]["message"])

    async def test_validation_errors_use_each_protocol_envelope(self):
        async with self.client() as client:
            invalid_chat = await client.post("/v1/chat/completions", json=["not an object"])
        async with self.client(anthropic=True) as client:
            invalid_message = await client.post("/v1/messages", json={"model": "m"})
        self.assertEqual(invalid_chat.status_code, 400)
        self.assertEqual(invalid_chat.json()["error"]["type"], "invalid_request_error")
        self.assertEqual(invalid_message.status_code, 400)
        self.assertEqual(invalid_message.json()["type"], "error")

    async def test_models_and_count_tokens_from_anthropic_client(self):
        model = {
            "publicName": "m",
            "organization": "org",
            "capabilities": {"outputCapabilities": {"text": True}},
        }
        with patch.object(self.main, "get_models", return_value=[model, model]):
            async with self.client(anthropic=True) as client:
                catalog = await client.get("/v1/models")
                info = await client.get("/v1/models/m")
                result = await client.post(
                    "/v1/messages/count_tokens",
                    json={
                        "model": "m",
                        "messages": MESSAGES,
                    },
                )
        self.assertEqual(len(catalog.json()["data"]), 1)
        self.assertEqual(info.json()["type"], "model")
        self.assertGreater(result.json()["input_tokens"], 0)
        self.assertEqual(result.headers["X-LMArenaBridge-Usage"], "estimated")
