"""Additional student unit tests for the Phase 2 Bombe-inspired simulator."""

import unittest

from bombe_starter_simplified import (
    BombeSimulator,
    CandidateChecker,
    CribMenu,
    crib_alignments,
)
from enigma_starter_simplified import make_machine

ORDER = ("I", "II", "III")


class TestBombeStudent(unittest.TestCase):
    """Independent tests for invalid inputs, contradictions, and ambiguity."""

    def test_01_invalid_crib_and_bad_menu_offset(self):
        """Reject empty/oversized cribs and invalid menu offsets."""
        with self.assertRaises(ValueError):
            BombeSimulator("ABCDEF", "   ")

        # Crib longer than ciphertext yields no valid alignments
        self.assertEqual(crib_alignments("SHORT", "LONGERCRIB"), [])

        # Offset with a self-encryption match cannot form a CribMenu
        with self.assertRaises(ValueError):
            CribMenu("QAXD", "AB", 1)

    def test_02_contradiction_and_max_pairs_limit(self):
        """Raise ValueError on conflicting deductions or exceeding pair cap."""
        attack = BombeSimulator("ICXMSKDITVZQCTWTMBOYI", "CRYPTOGRAPHYANDCODING")
        menu = attack.menu(0)

        # Conflicting plugboard assignment at test letter
        with self.assertRaises(ValueError):
            attack.propagate(menu, ORDER, "ABC", "C", "A")

        # Rejecting hypotheses that require more than max_pairs pairs
        with self.assertRaises(ValueError):
            attack.propagate(menu, ORDER, "ABC", "C", "M", max_pairs=2)

    def test_03_short_crib_nonunique_candidates_and_checker(self):
        """Verify short cribs can produce multiple matches and checker filters them."""
        plaintext = "WEATHERREPORTFORECAST"
        ciphertext = make_machine(positions="QWE", pairs=(), order=ORDER).process_text(plaintext)
        attack = BombeSimulator(ciphertext, "WE")

        matches = attack.search_no_plugboard(orders=[ORDER], offsets=[0])
        self.assertGreaterEqual(len(matches), 1)
        self.assertIn((ORDER, "QWE", 0), matches)

        checker = CandidateChecker(ciphertext, "WETTER", 0)
        valid = checker.check(ORDER, "QWE", ())
        invalid = checker.check(ORDER, "AAA", ())
        self.assertTrue(valid["matches_crib"])
        self.assertFalse(invalid["matches_crib"])


if __name__ == "__main__":
    unittest.main()