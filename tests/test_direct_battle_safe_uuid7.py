import re
import time
import unittest
from unittest.mock import patch

from src import main


class TestDirectBattleSafeUuid7(unittest.TestCase):
    def test_seedrandom_arc4_deterministic_and_in_unit_interval(self) -> None:
        seed = "019e293e-7db4-7329-9676-fba5d0182804"
        r1 = main._seedrandom_arc4(seed)
        r2 = main._seedrandom_arc4(seed)
        seq1 = [r1() for _ in range(30)]
        seq2 = [r2() for _ in range(30)]
        self.assertEqual(seq1, seq2)
        self.assertTrue(all(0.0 <= x < 1.0 for x in seq1))

    def test_optimized_counter_matches_reference_for_random_uuid7_ids(self) -> None:
        for _ in range(2000):
            session_id = str(main.uuid7())
            rng = main._seedrandom_arc4(session_id)
            rng()
            rng()
            reference_safe = 0
            for _ in range(200):
                if rng() < 0.1:
                    break
                reference_safe += 1
            self.assertEqual(
                main.count_safe_direct_battle_turns(session_id, max_turns=200),
                reference_safe,
                session_id,
            )

    def test_js_verified_seedrandom_fixture(self) -> None:
        session_id = "01a22fdd-94f7-7e6d-9613-4dd8eb0cea9f"
        self.assertEqual(main.count_safe_direct_battle_turns(session_id, max_turns=300), 178)

    def test_generate_direct_battle_safe_session_id_avoids_battle_rolls(self) -> None:
        sid = main.generate_direct_battle_safe_session_id(target_turns=50, max_candidates=2000)
        self.assertRegex(
            sid,
            r"^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$",
        )
        safe = main.count_safe_direct_battle_turns(sid, max_turns=50, threshold=0.1)
        self.assertEqual(safe, 50)

    def test_generate_handles_constant_mocked_uuid7(self) -> None:
        fixed = "019e293e-7db4-7329-9676-fba5d0182804"
        with patch.object(main, "uuid7", return_value=fixed) as mock_u7:
            sid = main.generate_direct_battle_safe_session_id(target_turns=60, max_candidates=500)
        self.assertEqual(sid, fixed)
        # Should stop immediately once it sees a duplicate UUID rather than spinning max_candidates times
        self.assertLessEqual(mock_u7.call_count, 2)

    def test_picker_target_zero_skips_search_and_returns_uuid7(self) -> None:
        session_id, stats = main.pick_direct_battle_safe_session_id(target_turns=0)
        self.assertRegex(
            session_id,
            r"^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$",
        )
        self.assertEqual(stats["candidates"], 0)

    def test_picker_hits_target(self) -> None:
        session_id, stats = main.pick_direct_battle_safe_session_id(target_turns=40)
        self.assertTrue(stats["hit_target"])
        self.assertGreaterEqual(stats["safe_turns"], 40)
        self.assertEqual(
            stats["safe_turns"],
            main.count_safe_direct_battle_turns(session_id, max_turns=main.BID_DODGE_MEASURE_CAP),
        )
        self.assertEqual(stats["session_id"], session_id)

    def test_picker_reports_full_run_beyond_target(self) -> None:
        fixture = "01a22fdd-94f7-7e6d-9613-4dd8eb0cea9f"
        with patch.object(main, "uuid7", return_value=fixture):
            session_id, stats = main.pick_direct_battle_safe_session_id(target_turns=80)
        self.assertEqual(session_id, fixture)
        self.assertTrue(stats["hit_target"])
        self.assertEqual(stats["target_turns"], 80)
        self.assertEqual(stats["safe_turns"], 178)

    def test_picker_stops_at_budget_and_returns_best_seen(self) -> None:
        started_at = time.perf_counter()
        _, stats = main.pick_direct_battle_safe_session_id(target_turns=150, budget_s=0.05)
        self.assertLess(time.perf_counter() - started_at, 1.0)
        self.assertFalse(stats["hit_target"])
        self.assertLess(stats["safe_turns"], 150)

    def test_config_default_and_target_coercion(self) -> None:
        config = {}
        main._config_module._apply_config_defaults(config)
        self.assertEqual(config["bid_dodge_turns"], 80)
        self.assertEqual(main._bid_dodge_target({}), 80)
        self.assertEqual(main._bid_dodge_target({"bid_dodge_turns": "999"}), 150)
        self.assertEqual(main._bid_dodge_target({"bid_dodge_turns": "bad"}), 80)


if __name__ == "__main__":
    unittest.main()
