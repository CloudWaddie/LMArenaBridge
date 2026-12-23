"""Tests for the per-request retry budget.

The budget is what stops a single client request from cycling the same
upstream failure forever (a 401 for every expired token in the pool, a 429
storm, ...). Exhaustion must be reported exactly once, after the configured
number of retries, so the request can fail with an honest SSE error instead
of holding the client open.
"""

import unittest

from src.retry_budget import (
    MAX_401_RETRIES,
    MAX_429_RETRIES,
    StreamRetryBudget,
)


class TestStreamRetryBudget(unittest.TestCase):
    def test_401_is_exhausted_after_max_retries(self) -> None:
        budget = StreamRetryBudget()
        results = [budget.note_401() for _ in range(MAX_401_RETRIES + 1)]
        self.assertEqual(results, [False] * MAX_401_RETRIES + [True])

    def test_401_and_429_budgets_are_independent(self) -> None:
        budget = StreamRetryBudget()
        for _ in range(MAX_401_RETRIES + 1):
            budget.note_401()
        # The auth budget does not consume the rate-limit budget.
        self.assertFalse(budget.note_429())

    def test_429_is_exhausted_after_max_retries(self) -> None:
        budget = StreamRetryBudget()
        results = [budget.note_429() for _ in range(MAX_429_RETRIES + 1)]
        self.assertEqual(results, [False] * MAX_429_RETRIES + [True])

    def test_no_delta_budget_resets(self) -> None:
        budget = StreamRetryBudget()
        for _ in range(9):
            budget.note_no_delta()
        budget.reset_no_delta()
        self.assertFalse(budget.note_no_delta())


if __name__ == "__main__":
    unittest.main()
