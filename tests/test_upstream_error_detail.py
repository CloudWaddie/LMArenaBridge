"""A bare `LMArena API error: 422` is not something a operator can act on."""

from tests._stream_test_utils import BaseBridgeTest


class _FakeResponse:
    def __init__(self, status_code: int, body: bytes | None) -> None:
        self.status_code = status_code
        self._body = body

    async def aread(self) -> bytes:
        if self._body is None:
            raise RuntimeError("body already consumed")
        return self._body


class _FakeError(Exception):
    def __init__(self, response: _FakeResponse) -> None:
        super().__init__("upstream error")
        self.response = response


class TestUpstreamStreamErrorDetail(BaseBridgeTest):
    async def test_body_survives_when_it_can_be_read(self) -> None:
        detail = await self.main._upstream_stream_error_detail(
            _FakeError(_FakeResponse(503, b'{"error":"upstream down"}'))
        )
        self.assertEqual(detail, '{"error":"upstream down"}')

    async def test_consumed_422_body_falls_back_to_the_likely_cause(self) -> None:
        # The transport chain has usually consumed the body by the time the
        # error reaches the handler; arena's 422s are almost always its ToS
        # content filter.
        detail = await self.main._upstream_stream_error_detail(
            _FakeError(_FakeResponse(422, None))
        )
        self.assertIn("Content violates arena.ai's terms of use", detail)

    async def test_consumed_body_of_other_statuses_stays_brief(self) -> None:
        detail = await self.main._upstream_stream_error_detail(
            _FakeError(_FakeResponse(500, None))
        )
        self.assertEqual(detail, "")
