import asyncio

from src.stream_parse import (
    ArenaStreamCollector,
    StreamEvent,
    aiter_with_keepalive,
    extract_media_markdown,
    normalize_line,
    parse_citation_sources,
)


class TestNormalizeLine:
    def test_strips_sse_framing_and_whitespace(self) -> None:
        assert normalize_line('  data: a0:"hi"  ') == 'a0:"hi"'

    def test_leaves_plain_lines_alone(self) -> None:
        assert normalize_line("ad:{}") == "ad:{}"


class TestArenaStreamCollector:
    def test_text_chunks_accumulate_and_emit_content(self) -> None:
        collector = ArenaStreamCollector()

        events = collector.feed('a0:"Hello "') + collector.feed('a0:"world"')

        assert [e.kind for e in events] == [StreamEvent.CONTENT, StreamEvent.CONTENT]
        assert [e.value for e in events] == ["Hello ", "world"]
        assert collector.text == "Hello world"

    def test_reasoning_chunks_emit_reasoning_events(self) -> None:
        collector = ArenaStreamCollector()

        events = collector.feed('ag:"thinking"')

        assert events[0].kind == StreamEvent.REASONING
        assert collector.reasoning == "thinking"

    def test_metadata_line_sets_finish_reason(self) -> None:
        collector = ArenaStreamCollector()

        events = collector.feed('ad:{"finishReason":"stop"}')

        assert [e.kind for e in events] == [StreamEvent.FINISH]
        assert events[0].value == "stop"
        assert collector.finish_reason == "stop"

    def test_citations_are_collected_and_not_emitted(self) -> None:
        collector = ArenaStreamCollector()
        payload = (
            '{"toolCallId":"citation-source","argsTextDelta":'
            '"{\\"source\\":{\\"title\\":\\"One\\",\\"url\\":\\"https://example.com/one\\"}}"}'
        )

        events = collector.feed("ac:" + payload)

        assert events == []
        assert collector.citations == [{"title": "One", "url": "https://example.com/one"}]

    def test_tool_mode_withholds_text_until_finish(self) -> None:
        collector = ArenaStreamCollector(
            tools_active=True,
            tool_mode="json",
            tool_names={"get_weather"},
        )

        assert collector.feed('a0:"{\\"tool_calls\\":"') == []
        events = collector.feed('a0:"[]}"') + collector.feed('ad:{"finishReason":"stop"}')

        assert StreamEvent.FINISH in [e.kind for e in events]

    def test_media_line_emits_markdown(self) -> None:
        collector = ArenaStreamCollector()

        events = collector.feed('a2:[{"type":"image","image":"https://example.com/a.png"}]')

        assert events[0].kind == StreamEvent.CONTENT
        assert events[0].value == "![Generated Image](https://example.com/a.png)"
        assert collector.text == events[0].value

    def test_openai_style_chunk_is_understood(self) -> None:
        collector = ArenaStreamCollector()

        events = collector.feed('{"choices":[{"delta":{"content":"hi"}}]}')

        assert events[0].kind == StreamEvent.CONTENT
        assert collector.text == "hi"

    def test_null_or_non_object_delta_is_skipped(self) -> None:
        """An upstream null delta must not abort the stream (regression)."""
        collector = ArenaStreamCollector()

        assert collector.feed('{"choices":[{"delta":null}]}') == []
        assert collector.feed('{"choices":[{"delta":42}]}') == []
        assert collector.feed('{"choices":[]}') == []
        assert collector.feed('{"choices":"nope"}') == []

        assert collector.feed('{"choices":[{"delta":{"content":"ok"}}]}')[0].value == "ok"

    def test_unhandled_lines_are_kept_for_diagnostics(self) -> None:
        collector = ArenaStreamCollector()

        assert collector.feed("zz: something new") == []

        assert collector.unhandled_preview == ["zz: something new"]

    def test_malformed_payloads_do_not_raise(self) -> None:
        collector = ArenaStreamCollector()

        assert collector.feed("a0:not json") == []
        assert collector.feed("ad:{oops") == []
        assert collector.feed("") == []


class TestHelpers:
    def test_citation_payload_for_other_tools_is_ignored(self) -> None:
        assert parse_citation_sources('{"toolCallId":"other","argsTextDelta":"{}"}') == []

    def test_file_media_becomes_data_uri_markdown(self) -> None:
        assert (
            extract_media_markdown('ak:{"mimeType":"image/png","data":"abc"}')
            == "![Generated Image](data:image/png;base64,abc)"
        )


class TestAiterWithKeepalive:
    async def test_emits_keepalive_while_upstream_is_idle(self) -> None:
        async def slow():
            await asyncio.sleep(0.05)
            yield "line"

        seen = []
        async for item in aiter_with_keepalive(slow(), timeout=0.01):
            seen.append(item)

        assert None in seen
        assert seen[-1] == "line"
