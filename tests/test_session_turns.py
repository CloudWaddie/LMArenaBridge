from unittest.mock import AsyncMock, patch

import httpx
import requests

from tests._stream_test_utils import BaseBridgeTest, FakeStreamContext, FakeStreamResponse


class TestSessionTurns(BaseBridgeTest):
    async def asyncSetUp(self):
        await super().asyncSetUp()
        self.setup_config({"bid_dodge_turns": 0, "upstream_rate_limit": {"enabled": False}})

    async def _complete(self, messages, *replies, stream):
        calls = []
        model = {
            "publicName": "test-model",
            "id": "model-id",
            "organization": "test-org",
            "capabilities": {
                "inputCapabilities": {"text": True},
                "outputCapabilities": {"text": True},
            },
        }

        def upstream(method, url, payload):
            body = replies[len(calls)]
            calls.append((method, url, dict(payload)))
            return body

        def fake_stream(client, method, url, **kwargs):
            body = upstream(method, url, kwargs["json"])
            return FakeStreamContext(FakeStreamResponse(200, text=body))

        def fake_request(url, *, http_method, payload, **kwargs):
            response = requests.Response()
            response.status_code = 200
            response.url = url
            response._content = upstream(http_method, url, payload).encode()
            return response

        with (
            patch.object(self.main, "get_models", return_value=[model]),
            patch.object(self.main, "refresh_expiring_auth_tokens", AsyncMock(return_value=[])),
            patch.object(self.main, "refresh_recaptcha_token", AsyncMock(return_value="rc")),
            patch.object(self.main, "_cloudscraper_request", fake_request),
            patch.object(httpx.AsyncClient, "stream", fake_stream),
        ):
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=self.main.app), base_url="http://test"
            ) as client:
                response = await client.post(
                    "/api/v1/chat/completions",
                    headers={"Authorization": "Bearer test-key"},
                    json={"model": "test-model", "messages": messages, "stream": stream},
                )
        self.assertEqual(response.status_code, 200, response.text)
        self.assertNotIn('"error"', response.text)
        if stream:
            self.assertIn("[DONE]", response.text)
        self.assertEqual(len(calls), len(replies))
        return calls

    async def test_completed_retry_replaces_reply_and_keeps_both_ids(self):
        for stream in (False, True):
            with self.subTest(stream=stream):
                self.main.chat_sessions.clear()
                messages = [{"role": "user", "content": "question"}]
                first = await self._complete(
                    messages, 'ag:"thought"\na0:"old"\nad:{"finishReason":"stop"}\n', stream=stream
                )
                payload = first[0][2]
                retry = await self._complete(
                    messages, 'a0:"new"\nad:{"finishReason":"stop"}\n', stream=stream
                )
                method, url, _ = retry[0]
                self.assertEqual(method, "PUT")
                self.assertTrue(
                    url.endswith(
                        f"/retry-evaluation-session-message/{payload['id']}"
                        f"/messages/{payload['modelAMessageId']}"
                    )
                )
                (session,) = self.main.chat_sessions["test-key"].values()
                user, assistant = session["messages"]
                self.assertEqual(user["id"], payload["userMessageId"])
                self.assertEqual(user["content"], "question")
                self.assertEqual(
                    assistant,
                    {"id": payload["modelAMessageId"], "role": "assistant", "content": "new"},
                )
                messages += [
                    {"role": "assistant", "content": "new"},
                    {"role": "user", "content": "question"},
                ]
                followup = await self._complete(
                    messages, 'a0:"again"\nad:{"finishReason":"stop"}\n', stream=stream
                )
                self.assertEqual(followup[0][0], "POST")
                self.assertIn(f"/post-to-evaluation/{payload['id']}", followup[0][1])
                self.assertEqual(len(session["messages"]), 4)

    async def test_forced_create_replaces_session_with_successful_attempt(self):
        for stream in (False, True):
            with self.subTest(stream=stream):
                self.main.chat_sessions.clear()
                messages = [{"role": "user", "content": "question"}]
                first = await self._complete(
                    messages, 'a0:"old"\nad:{"finishReason":"stop"}\n', stream=stream
                )
                messages += [
                    {"role": "assistant", "content": "old"},
                    {"role": "user", "content": "missing question"},
                    {"role": "assistant", "content": "missing reply"},
                    {"role": "user", "content": "new question"},
                ]
                replies = ['a0:"new"\nad:{"finishReason":"stop"}\n']
                if stream:
                    replies.insert(0, 'a3:"Resource exhausted. Please try again later."\n')
                calls = await self._complete(messages, *replies, stream=stream)
                for method, url, payload in calls:
                    self.assertEqual(method, "POST")
                    self.assertIn(self.main.STREAM_CREATE_EVALUATION_PATH, url)
                    self.assertIn("missing reply", payload["userMessage"]["content"])
                for key in ("id", "userMessageId", "modelAMessageId"):
                    ids = [call[2][key] for call in first + calls]
                    self.assertEqual(len(ids), len(set(ids)))
                (session,) = self.main.chat_sessions["test-key"].values()
                self.assertEqual(session["conversation_id"], calls[-1][2]["id"])
                user, assistant = session["messages"]
                self.assertEqual(user["id"], calls[-1][2]["userMessageId"])
                self.assertEqual(assistant["id"], calls[-1][2]["modelAMessageId"])
                self.assertEqual(assistant["content"], "new")
                followup = await self._complete(
                    [
                        messages[0],
                        {"role": "assistant", "content": "new"},
                        {"role": "user", "content": "continue"},
                    ],
                    'a0:"continued"\nad:{"finishReason":"stop"}\n',
                    stream=stream,
                )
                self.assertIn(f"/post-to-evaluation/{calls[-1][2]['id']}", followup[0][1])
