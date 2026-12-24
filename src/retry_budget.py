"""Counters that decide when a streaming request has failed often enough to give up.

The retry policy used to be expressed as bare integers incremented inline through a
1,000-line request handler. Keeping it here means the thresholds are readable in one
place and can be tested without an HTTP request.
"""

from __future__ import annotations

MAX_429_RETRIES = 3
MAX_401_RETRIES = 3
MAX_403_RETRIES = 5
MAX_RECAPTCHA_403_FAILURES = 5
MAX_NO_DELTA_FAILURES = 10


class StreamRetryBudget:
    """Tracks repeated upstream failures for one streaming request."""

    __slots__ = ("retry_429", "retry_401", "retry_403", "recaptcha_403", "no_delta")

    def __init__(self) -> None:
        self.retry_429 = 0
        self.retry_401 = 0
        self.retry_403 = 0
        self.recaptcha_403 = 0
        self.no_delta = 0

    def note_429(self) -> bool:
        """Record a 429. Returns True when retries are exhausted."""
        self.retry_429 += 1
        return self.retry_429 > MAX_429_RETRIES

    def note_401(self) -> bool:
        """Record a 401 that rotated to another token. True when exhausted.

        Token rotation can succeed forever when every pooled token is an
        expired session: each 401 marks one failed and hands out the next.
        Without this budget a request cycles 401s until the overall stream
        deadline, holding the client open with keep-alives.
        """
        self.retry_401 += 1
        return self.retry_401 > MAX_401_RETRIES

    def note_403(self) -> bool:
        """Record a 403. Returns True when retries are exhausted."""
        self.retry_403 += 1
        return self.retry_403 > MAX_403_RETRIES

    def note_recaptcha_failure(self) -> bool:
        """Record a reCAPTCHA-related 403. Returns True when it should fail fast."""
        self.recaptcha_403 += 1
        return self.recaptcha_403 >= MAX_RECAPTCHA_403_FAILURES

    def note_no_delta(self) -> bool:
        """Record a stream that produced no usable deltas. Returns True when giving up."""
        self.no_delta += 1
        return self.no_delta >= MAX_NO_DELTA_FAILURES

    def reset_no_delta(self) -> None:
        self.no_delta = 0
