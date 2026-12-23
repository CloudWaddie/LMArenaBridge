import asyncio
import base64
import io
import json
import os
import unittest
import zipfile
from unittest.mock import AsyncMock, patch

from src import arena_vault, main, recaptcha
from src.chrome_pool import ChromePool, ChromePoolBusyError
from src.tool_calling import build_prompt_from_messages, parse_tool_calls_from_text


class TestTrustBoundaries(unittest.TestCase):
    def test_reject_oversize_instead_of_editing_instructions(self):
        policy = "<skills>\n- protect: do not modify permissions\n</skills>"
        messages = [{"role": "system", "content": policy}, {"role": "user", "content": "hi"}]
        with self.assertRaises(ValueError):
            build_prompt_from_messages(messages, "hi", is_followup_session=False, max_length=24)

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
            (
                json.dumps({"tool_calls": [item, {"name": "other", "arguments": {}}]}),
                "json",
                {"lookup"},
            ),
            (str({"tool_calls": [item]}), "json", {"lookup"}),
            (valid + " followed by prose", "json", {"lookup"}),
        ]:
            with self.subTest(text=text, mode=mode):
                self.assertEqual(
                    parse_tool_calls_from_text(text, mode=mode, allowed_names=allowed), (text, [])
                )


class TestSharedResources(unittest.IsolatedAsyncioTestCase):
    async def test_streamed_body_is_capped_without_length_header(self):
        async def read_body(scope, receive, send):
            await receive()
            await receive()

        receive = AsyncMock(side_effect=[{"body": b"123"}, {"body": b"45"}])
        scope = {"type": "http", "method": "POST", "path": "/api/v1/chat/completions"}
        with self.assertRaises(main.HTTPException) as caught:
            await main._BodySizeLimitMiddleware(read_body, 4)(scope, receive, AsyncMock())
        self.assertEqual(caught.exception.status_code, 413)

    async def test_nested_zip_uses_remaining_request_budget(self):
        def archive(name, data):
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
                z.writestr(name, data)
            return buf.getvalue()

        inner = archive("message.txt", b"x" * 1000)
        data = base64.b64encode(archive("inner.zip", inner)).decode()
        budget = main._ArchiveBudget()
        budget.remaining_bytes = len(inner) + 1
        with patch.object(main, "upload_image_to_lmarena", AsyncMock()) as upload:
            _, attachments = await main.process_message_content(
                [{"type": "file", "file": {"filename": "sample.zip", "file_data": data}}],
                {"inputCapabilities": {"file": True}},
                budget,
            )
        upload.assert_not_awaited()
        self.assertEqual(attachments, [])
        self.assertEqual(budget.remaining_bytes, 1)

    def test_watchdog_strips_sse_framing(self):
        self.assertTrue(main._is_stream_content_line('data: a0:"ok"'))
        self.assertFalse(main._is_stream_content_line("data: : heartbeat"))

    async def test_network_wait_does_not_own_session_lock(self):
        entered = asyncio.Event()
        proceed = asyncio.Event()

        async def wait_for_headers():
            entered.set()
            await proceed.wait()

        transport = AsyncMock()
        transport.__aenter__.side_effect = wait_for_headers

        async def send():
            async with main.SessionSendGuard(transport, before_enter=AsyncMock()):
                pass

        task = asyncio.create_task(send())
        try:
            await asyncio.wait_for(entered.wait(), 2)
            self.assertFalse(main.ARENA_SESSION_LOCK.locked())
        finally:
            proceed.set()
            await task

    async def test_browser_contention_is_not_an_upstream_rejection(self):
        pool = ChromePool()
        async with pool._locks()[1]:
            with (
                patch("src.chrome_pool.MINT_QUEUE_TIMEOUT_SECONDS", 0.01),
                self.assertRaises(ChromePoolBusyError),
            ):
                await pool.acquire("mint")
            self.assertTrue(pool._locks()[1].locked())
        with (
            patch.dict(os.environ, {"PYTEST_CURRENT_TEST": ""}),
            patch.object(main, "RECAPTCHA_TOKEN", None),
            patch.object(recaptcha, "_recaptcha_retry_not_before", 0),
            patch.object(recaptcha, "_recaptcha_consecutive_failures", 0),
            patch.object(
                recaptcha, "get_recaptcha_v3_token", side_effect=ChromePoolBusyError
            ) as busy,
        ):
            self.assertIsNone(await recaptcha._refresh_recaptcha_token_locked())
            busy.assert_awaited_once()
            self.assertEqual(recaptcha._recaptcha_consecutive_failures, 0)
            self.assertEqual(recaptcha._recaptcha_retry_not_before, 0)
