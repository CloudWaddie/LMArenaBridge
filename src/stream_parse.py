"""Parsing of LMArena's line-delimited stream format.

Arena streams one JSON-ish record per line, tagged with a two-character prefix:

- ``ag:`` — reasoning / thinking text
- ``a0:`` — answer text
- ``a2:`` / ``ak:`` — generated image or video
- ``ac:`` — citation source tool-call delta
- ``a3:`` — upstream error detail
- ``ad:`` — metadata, including ``finishReason``

This module turns those lines into structured events so the request handlers do not
each carry their own copy of the format.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator, Callable
from typing import Any

from .tool_calling import parse_tool_calls_from_text


def parse_citation_sources(data: str) -> list[dict]:
    """Extract citation sources from an ``ac:`` tool-call delta payload."""
    try:
        delta = json.loads(data)
        if not isinstance(delta, dict) or delta.get("toolCallId") != "citation-source":
            return []
        args_text = delta.get("argsTextDelta")
        if not isinstance(args_text, str):
            return []
        args = json.loads(args_text)
    except json.JSONDecodeError:
        return []

    source = args.get("source") if isinstance(args, dict) else None
    if isinstance(source, dict):
        return [source]
    if isinstance(source, list):
        return [item for item in source if isinstance(item, dict)]
    return []


def extract_media_markdown(line: str) -> str:
    """Parse ``a2:`` (data) and ``ak:`` (file) media lines into markdown."""
    if line.startswith("a2:"):
        try:
            items = json.loads(line[3:])
        except json.JSONDecodeError:
            return ""
        if not isinstance(items, list) or not items or not isinstance(items[0], dict):
            return ""
        media_obj = items[0]
        mime_type = str(media_obj.get("mimeType") or "")
        if media_obj.get("type") == "video" or mime_type.startswith("video/"):
            video_url = media_obj.get("url") or media_obj.get("image", "")
            return f"![Generated Video]({video_url})" if video_url else ""
        if media_obj.get("type") == "image":
            image_url = media_obj.get("image", "")
            if not image_url and isinstance(media_obj.get("data"), str) and media_obj["data"]:
                image_url = f"data:{mime_type or 'image/png'};base64,{media_obj['data']}"
            return f"![Generated Image]({image_url})" if image_url else ""
        return ""

    if line.startswith("ak:"):
        try:
            file_obj = json.loads(line[3:])
        except json.JSONDecodeError:
            return ""
        if not isinstance(file_obj, dict):
            return ""
        mime_type = str(file_obj.get("mimeType") or "")
        data = file_obj.get("data")
        if mime_type.startswith("image") and isinstance(data, str) and data:
            return f"![Generated Image](data:{mime_type or 'image/png'};base64,{data})"
        return ""

    return ""


def normalize_line(raw: Any) -> str:
    """Strip SSE framing and whitespace from one upstream line."""
    line = str(raw).strip()
    if line.startswith("data:"):
        line = line[5:].lstrip()
    return line


class StreamEvent:
    """One thing the caller should emit, plus its payload."""

    __slots__ = ("kind", "value")

    CONTENT = "content"
    REASONING = "reasoning"
    TOOL_CALLS = "tool_calls"
    FINISH = "finish"

    def __init__(self, kind: str, value: Any = None) -> None:
        self.kind = kind
        self.value = value

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"StreamEvent({self.kind!r}, {self.value!r})"


class ArenaStreamCollector:
    """Accumulates one Arena response stream and reports the events to emit.

    ``feed`` is synchronous and side-effect free beyond the collector's own state, so it
    can be unit tested against individual lines.
    """

    def __init__(
        self,
        *,
        tools_active: bool = False,
        tool_mode: str = "off",
        tool_names: set[str] | None = None,
        parallel_tools: bool = True,
        require_tool: bool = False,
    ) -> None:
        self.text = ""
        self.reasoning = ""
        self.citations: list[dict] = []
        self.finish_reason: str | None = None
        self.unhandled_preview: list[str] = []
        self.raw_tail: list[str] = []
        self.errors: list[Any] = []
        self.lines_seen = 0
        self.text_chunks = 0
        self.reasoning_chunks = 0
        self.citation_chunks = 0
        self.metadata_entries = 0
        self.tools_active = tools_active
        self.tool_mode = tool_mode
        self.tool_names = tool_names
        self.parallel_tools = parallel_tools
        self.require_tool = require_tool

    def feed(self, raw_line: Any) -> list[StreamEvent]:
        """Consume one raw line and return the events it produced."""
        self.lines_seen += 1
        line = normalize_line(raw_line)
        if not line:
            return []
        # Bounded raw tail for diagnosing empty/odd upstream completions.
        self.raw_tail.append(line[:300])
        if len(self.raw_tail) > 40:
            del self.raw_tail[:-40]

        if line.startswith("ag:"):
            try:
                chunk = json.loads(line[3:])
            except json.JSONDecodeError:
                return []
            self.reasoning += chunk
            self.reasoning_chunks += 1
            return [StreamEvent(StreamEvent.REASONING, chunk)]

        if line.startswith("a0:"):
            try:
                chunk = json.loads(line[3:])
            except json.JSONDecodeError:
                return []
            self.text += chunk
            self.text_chunks += 1
            return [] if self.tools_active else [StreamEvent(StreamEvent.CONTENT, chunk)]

        if line.startswith(("a2:", "ak:")):
            media_text = extract_media_markdown(line)
            if not media_text:
                return []
            self.text += media_text
            return [] if self.tools_active else [StreamEvent(StreamEvent.CONTENT, media_text)]

        if line.startswith("ac:"):
            sources = parse_citation_sources(line[3:])
            if sources:
                self.citations.extend(sources)
                self.citation_chunks += 1
            return []

        if line.startswith("a3:"):
            try:
                error = json.loads(line[3:])
            except json.JSONDecodeError:
                error = line[3:]
            self.errors.append(error)
            print(f"  ❌ Error in stream: {error}")
            return []

        if line.startswith("ad:"):
            return self._finish(line)

        if line.startswith("{"):
            return self._openai_chunk(line)

        if len(self.unhandled_preview) < 5:
            self.unhandled_preview.append(line)
        return []

    def _finish(self, line: str) -> list[StreamEvent]:
        try:
            finish_reason = json.loads(line[3:]).get("finishReason", "stop")
        except json.JSONDecodeError:
            return []
        self.metadata_entries += 1
        return self.finish(finish_reason)

    def finish(self, finish_reason: str = "stop") -> list[StreamEvent]:
        """Finalize buffered content once, including on an upstream EOF."""
        if self.finish_reason is not None:
            return []
        events: list[StreamEvent] = []
        if self.tools_active:
            rem_text, parsed_calls = parse_tool_calls_from_text(
                self.text,
                mode=self.tool_mode,
                allowed_names=self.tool_names,
            )
            if self.require_tool and not parsed_calls:
                rem_text = ""
            if rem_text:
                events.append(StreamEvent(StreamEvent.CONTENT, rem_text))
            if parsed_calls:
                events.append(
                    StreamEvent(
                        StreamEvent.TOOL_CALLS,
                        parsed_calls if self.parallel_tools else parsed_calls[:1],
                    )
                )
                finish_reason = "tool_calls"
        self.finish_reason = finish_reason
        events.append(StreamEvent(StreamEvent.FINISH, finish_reason))
        return events

    def finalize(self) -> list[StreamEvent]:
        """Flush at EOF when no ``ad:`` finish line ever arrived.

        Without this, a stream that ends (or is abandoned by the watchdog)
        before the metadata line loses all buffered content/tool calls:
        the client sees keep-alives + [DONE] and the turn ends idle.
        Idempotent: returns [] once finish_reason is set.
        """
        return self.finish()

    def _openai_chunk(self, line: str) -> list[StreamEvent]:
        """Some proxies and newer endpoints send plain OpenAI-style JSON chunks."""
        try:
            chunk_obj = json.loads(line)
        except Exception:
            return []
        if not isinstance(chunk_obj, dict):
            return []
        choices = chunk_obj.get("choices")
        if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
            return []

        events: list[StreamEvent] = []
        delta = choices[0].get("delta")
        # `delta` is sometimes omitted or null; any other shape is not something we parse.
        if not isinstance(delta, dict):
            delta = {}
        if "reasoning_content" in delta:
            chunk = str(delta["reasoning_content"] or "")
            self.reasoning += chunk
            events.append(StreamEvent(StreamEvent.REASONING, chunk))
        if "content" in delta:
            chunk = str(delta["content"] or "")
            self.text += chunk
            if not self.tools_active:
                events.append(StreamEvent(StreamEvent.CONTENT, chunk))
        if reason := choices[0].get("finish_reason"):
            events.extend(self.finish(reason))
        return events


async def collect_stream(iterator: AsyncIterator[Any], collector: ArenaStreamCollector):
    """Feed the collector and flush buffered content at EOF."""
    async for line in aiter_with_keepalive(iterator):
        if line is None:
            yield None
        else:
            for event in collector.feed(line):
                yield event
    if not collector.errors:
        for event in collector.finish():
            yield event


async def aiter_with_keepalive(
    iterator: AsyncIterator[Any],
    *,
    timeout: float = 1.0,
    on_tick: Callable[[], None] | None = None,
) -> AsyncIterator[Any]:
    """Yield items from ``iterator``, emitting ``None`` whenever ``timeout`` elapses.

    The caller turns ``None`` into an SSE keep-alive so idle upstream connections do not
    look like a hung request to the client.
    """
    pending: asyncio.Task | None = asyncio.create_task(iterator.__anext__())
    try:
        while True:
            done, _ = await asyncio.wait({pending}, timeout=timeout)
            if pending not in done:
                if on_tick is not None:
                    on_tick()
                yield None
                continue
            try:
                item = pending.result()
            except StopAsyncIteration:
                break
            pending = asyncio.create_task(iterator.__anext__())
            yield item
    finally:
        if pending is not None and not pending.done():
            pending.cancel()
