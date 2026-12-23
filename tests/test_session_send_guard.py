"""SessionSendGuard: the Arena session lock must span mint-check -> send."""

from tests._stream_test_utils import BaseBridgeTest


class _FakeCM:
    def __init__(self, value: str = "response", *, enter_error: Exception | None = None) -> None:
        self.value = value
        self.enter_error = enter_error
        self.entered = 0
        self.exited = []

    async def __aenter__(self):
        self.entered += 1
        if self.enter_error is not None:
            raise self.enter_error
        return self.value

    async def __aexit__(self, exc_type, exc, tb):
        self.exited.append((exc_type, exc, tb))
        return False


class TestSessionSendGuard(BaseBridgeTest):
    async def test_lock_is_held_for_enter_and_released_after(self) -> None:
        lock = self.main.ARENA_SESSION_LOCK
        cm = _FakeCM()
        seen_locked_during_before = []

        async def before_enter() -> None:
            seen_locked_during_before.append(lock.locked())

        self.assertFalse(lock.locked())
        async with self.main.SessionSendGuard(cm, before_enter=before_enter) as response:
            self.assertEqual(response, "response")
            # Once the request is in flight the lock is free again.
            self.assertFalse(lock.locked())
        self.assertEqual(seen_locked_during_before, [True])
        self.assertEqual(cm.entered, 1)
        self.assertEqual(len(cm.exited), 1)

    async def test_lock_released_when_enter_raises(self) -> None:
        lock = self.main.ARENA_SESSION_LOCK
        cm = _FakeCM(enter_error=RuntimeError("boom"))
        with self.assertRaises(RuntimeError):
            async with self.main.SessionSendGuard(cm):
                pass
        self.assertFalse(lock.locked())

    async def test_lock_released_when_before_enter_raises(self) -> None:
        lock = self.main.ARENA_SESSION_LOCK
        cm = _FakeCM()

        async def before_enter() -> None:
            raise RuntimeError("mint failed")

        with self.assertRaises(RuntimeError):
            async with self.main.SessionSendGuard(cm, before_enter=before_enter):
                pass
        self.assertFalse(lock.locked())
        self.assertEqual(cm.entered, 0)

    async def test_exit_delegates_exception(self) -> None:
        cm = _FakeCM()
        with self.assertRaises(ValueError):
            async with self.main.SessionSendGuard(cm):
                raise ValueError("inside")
        ((exc_type, _exc, _tb),) = cm.exited
        self.assertIs(exc_type, ValueError)
