"""Student unit tests for the simplified three-rotor Enigma I simulator."""

import unittest

from enigma_starter_simplified import (
    ALPHABET,
    REFLECTOR_B,
    ROTOR_SPECS,
    Plugboard,
    Reflector,
    Rotor,
    make_machine,
)


class TestEnigmaStudent(unittest.TestCase):
    """Independent student tests covering invariants, stepping, and round-trips."""

    def test_01_plugboard_rejects_invalid_and_excess_pairs(self):
        """Reject duplicate letters, self-pairs, bad lengths, and >10 pairs."""
        # Overlapping letter across pairs
        with self.assertRaises(ValueError):
            Plugboard(("AB", "BC"))

        # Self-swap pair
        with self.assertRaises(ValueError):
            Plugboard(("AA",))

        # Malformed pair length
        with self.assertRaises(ValueError):
            Plugboard(("ABC",))

        # More than 10 plugboard pairs
        ten_valid_pairs = ("AB", "CD", "EF", "GH", "IJ", "KL", "MN", "OP", "QR", "ST")
        board = Plugboard(ten_valid_pairs)
        self.assertEqual(len(board.pairs), 10)

        with self.assertRaises(ValueError):
            Plugboard(ten_valid_pairs + ("UV",))

    def test_02_plugboard_pairs_property_is_immutable(self):
        """Ensure pairs property returns an immutable tuple and normalizes order."""
        board = Plugboard(("zy", "ba"))
        self.assertEqual(board.pairs, ("AB", "YZ"))
        self.assertIsInstance(board.pairs, tuple)

    def test_03_rotor_position_validation_and_wraparound(self):
        """Validate window setter inputs and verify Z-to-A wraparound on advance."""
        wiring, notch = ROTOR_SPECS["III"]
        rotor = Rotor("III", wiring, notch, position="z")
        self.assertEqual(rotor.position, "Z")

        rotor.advance()
        self.assertEqual(rotor.position, "A")

        for bad_value in ("", "AA", "1", "a1", None, 0):
            with self.assertRaises(ValueError):
                rotor.position = bad_value

    def test_04_rotor_forward_and_backward_inverse_across_windows(self):
        """Verify backward(forward(x)) == x across multiple rotors and positions."""
        for name, (wiring, notch) in ROTOR_SPECS.items():
            for pos in ("A", "E", "Q", "V", "Z"):
                rotor = Rotor(name, wiring, notch, position=pos)
                for idx in range(26):
                    encoded = rotor.forward(idx)
                    decoded = rotor.backward(encoded)
                    self.assertEqual(decoded, idx)

    def test_05_reflector_rejects_self_mapping_or_asymmetry(self):
        """Reject reflector wirings with self-loops or non-reciprocal pairs."""
        # Self-mapping wiring
        with self.assertRaises(ValueError):
            Reflector(ALPHABET)

        # Non-reciprocal wiring (A -> B, but B -> C)
        asymmetric = list(ALPHABET)
        asymmetric[0], asymmetric[1], asymmetric[2] = "B", "C", "A"
        with self.assertRaises(ValueError):
            Reflector("".join(asymmetric))

        # Valid Reflector B check
        refl = Reflector(REFLECTOR_B)
        for idx in range(26):
            partner = refl.reflect(idx)
            self.assertNotEqual(partner, idx)
            self.assertEqual(refl.reflect(partner), idx)

    def test_06_double_stepping_and_non_letter_filtering(self):
        """Verify ADU -> ADV -> AEW -> BFX stepping and ignored non-letters."""
        machine = make_machine(positions="ADU", order=("I", "II", "III"))

        # Ignored characters should not advance rotors or emit output
        self.assertEqual(machine.process_text("123 - !@#"), "")
        self.assertEqual(machine.positions, "ADU")

        # Three single-letter encryptions trigger double-stepping from ADU to BFX
        expected_positions = ("ADV", "AEW", "BFX")
        for expected_pos in expected_positions:
            out = machine.encipher_letter("A")
            self.assertIn(out, ALPHABET)
            self.assertEqual(machine.positions, expected_pos)

    def test_07_fresh_machine_round_trip_and_reference_vector(self):
        """Check known reference ciphertext and fresh-machine decryption round-trip."""
        self.assertEqual(make_machine().process_text("HELLOWORLD"), "ILBDAAMTAZ")

        settings = {
            "positions": "MCK",
            "pairs": ("AB", "CD", "EF"),
            "order": ("II", "I", "III"),
        }
        plaintext = "ATTACK AT DAWN, 0600 HOURS!"
        ciphertext = make_machine(**settings).process_text(plaintext)
        decrypted = make_machine(**settings).process_text(ciphertext)
        self.assertEqual(decrypted, "ATTACKATDAWNHOURS")


if __name__ == "__main__":
    unittest.main()
    