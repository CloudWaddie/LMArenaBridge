"""Tests for the stream watchdog (first-token / inactivity timeout).

The watchdog must fail fast when the upstream stops producing *content*:
keep-alive comments and metadata-only lines are signs of a live socket, not
of progress, and must not refresh the deadline.
"""

import asyncio
import os
import time
import unittest
from unittest import mock

from src.main import (
    _StreamWatchdogTimeout,
    _aiter_with_stream_watchdog,
    _is_stream_content_line,
    _stream_watchdog_timeout,
)


async def _trickle(lines, *, delay: float = 0.02, count: int = 100):
    for i in range(count):
        await asyncio.sleep(delay)
        yield lines[i % len(lines)]


async def _collect(iterator, **kwargs):
    out = []
    async for item in _aiter_with_stream_watchdog(iterator, **kwargs):
        out.append(item)
    return out


class TestIsStreamContentLine(unittest.TestCase):
    def test_keepalive_and_metadata_are_not_content(self) -> None:
        for line in (
            "",
            "   ",
            ": keep-alive",
            ": ping",
            "a1:{\"model\":\"x\"}",
            "a0:\"\"",
            "ag:\"\"",
            "a0:",
            "not a stream line",
        ):
            self.assertFalse(_is_stream_content_line(line), line)

    def test_real_output_is_content(self) -> None:
        for line in (
            "a0:\"hello\"",
            "ag:\"thinking\"",
            "a2:{\"url\":\"https://example.com/i.png\"}",
            "ak:{\"url\":\"https://example.com/f.mp4\"}",
            "ac:[{\"url\":\"https://example.com\"}]",
            "a3:{\"error\":\"boom\"}",
            "ad:{\"finishReason\":\"stop\"}",
            '{"choices":[{"delta":{"content":"hi"}}]}',
        ):
            self.assertTrue(_is_stream_content_line(line), line)


class TestWatchdogTimeoutResolution(unittest.TestCase):
    def test_env_overrides_config(self) -> None:
        with mock.patch.dict(os.environ, {"LM_TEST_TIMEOUT": "42"}):
            with mock.patch(
                "src.main.get_config",
                return_value={"stream_first_delta_timeout_seconds": 99},
            ):
                self.assertEqual(
                    _stream_watchdog_timeout(
                        "LM_TEST_TIMEOUT",
                        120,
                        config_key="stream_first_delta_timeout_seconds",
                    ),
                    42,
                )

    def test_config_used_when_env_missing(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("LM_TEST_TIMEOUT", None)
            with mock.patch(
                "src.main.get_config",
                return_value={"stream_first_delta_timeout_seconds": 99},
            ):
                self.assertEqual(
                    _stream_watchdog_timeout(
                        "LM_TEST_TIMEOUT",
                        120,
                        config_key="stream_first_delta_timeout_seconds",
                    ),
                    99,
                )

    def test_invalid_values_fall_back_and_clamp(self) -> None:
        with mock.patch.dict(os.environ, {"LM_TEST_TIMEOUT": "nonsense"}):
            self.assertEqual(_stream_watchdog_timeout("LM_TEST_TIMEOUT", 120), 120)
        with mock.patch.dict(os.environ, {"LM_TEST_TIMEOUT": "2"}):
            self.assertEqual(_stream_watchdog_timeout("LM_TEST_TIMEOUT", 120), 5)
        with mock.patch.dict(os.environ, {"LM_TEST_TIMEOUT": "99999"}):
            self.assertEqual(_stream_watchdog_timeout("LM_TEST_TIMEOUT", 120), 600)


class TestStreamWatchdog(unittest.IsolatedAsyncioTestCase):
    async def test_keepalive_comments_do_not_mask_stall(self) -> None:
        with self.assertRaises(_StreamWatchdogTimeout) as ctx:
            await _collect(
                _trickle([": keep-alive", ""]),
                first_token_timeout=0.3,
                idle_timeout=0.3,
            )
        self.assertIn("first-token", str(ctx.exception))

    async def test_metadata_trickle_does_not_mask_stall(self) -> None:
        with self.assertRaises(_StreamWatchdogTimeout) as ctx:
            await _collect(
                _trickle(["a1:{\"model\":\"x\"}"]),
                first_token_timeout=0.3,
                idle_timeout=0.3,
            )
        self.assertIn("first-token", str(ctx.exception))

    async def test_idle_timeout_after_content(self) -> None:
        async def _once_then_metadata():
            yield "a0:\"hi\""
            for _ in range(100):
                await asyncio.sleep(0.02)
                yield "a1:{\"seq\":1}"

        with self.assertRaises(_StreamWatchdogTimeout) as ctx:
            await _collect(
                _once_then_metadata(),
                first_token_timeout=0.5,
                idle_timeout=0.3,
            )
        self.assertIn("idle", str(ctx.exception))

    async def test_content_stream_completes(self) -> None:
        async def _stream():
            for line in ("a0:\"hel\"", "a0:\"lo\"", "ad:{\"finishReason\":\"stop\"}"):
                await asyncio.sleep(0.01)
                yield line

        out = await _collect(
            _stream(), first_token_timeout=0.5, idle_timeout=0.5
        )
        self.assertEqual(
            out, ["a0:\"hel\"", "a0:\"lo\"", "ad:{\"finishReason\":\"stop\"}"]
        )

    async def test_slow_but_alive_content_is_not_killed(self) -> None:
        async def _slow():
            for _ in range(4):
                await asyncio.sleep(0.1)
                yield "a0:\"x\""

        out = await _collect(_slow(), first_token_timeout=0.3, idle_timeout=0.3)
        self.assertEqual(len(out), 4)

    async def test_overall_deadline_caps_one_attempt(self) -> None:
        """Metadata trickle cannot extend an attempt past the request deadline."""

        async def _metadata_forever():
            while True:
                await asyncio.sleep(0.02)
                yield "a1:{\"seq\":1}"

        deadline = time.monotonic() + 0.4
        with self.assertRaises(_StreamWatchdogTimeout) as ctx:
            await _collect(
                _metadata_forever(),
                first_token_timeout=30,
                idle_timeout=30,
                overall_deadline=deadline,
            )
        self.assertIn("stream deadline", str(ctx.exception))
        self.assertLess(time.monotonic() - deadline, 1.0)

    async def test_overall_deadline_stops_applying_after_content(self) -> None:
        """Once content arrives, a long answer is bounded by idle, not the deadline."""

        async def _stream():
            yield "a0:\"hel\""
            for _ in range(4):
                await asyncio.sleep(0.15)
                yield "a0:\"lo\""

        out = await _collect(
            _stream(),
            first_token_timeout=0.5,
            idle_timeout=0.5,
            overall_deadline=time.monotonic() + 0.2,
        )
        self.assertEqual(len(out), 5)


if __name__ == "__main__":
    unittest.main()
