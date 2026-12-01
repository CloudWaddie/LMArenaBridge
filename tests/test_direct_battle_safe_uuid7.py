import re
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


if __name__ == "__main__":
    unittest.main()
