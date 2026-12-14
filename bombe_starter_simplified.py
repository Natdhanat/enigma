"""Phase 2 STUDENT STARTER: simplified, Bombe-inspired Enigma cryptanalysis.

Uses the historical Enigma I rotor wirings and Phase 1's *simplified* model:
all rings fixed at A, three rotors I/II/III, Reflector B, correct double-stepping.

Important historical distinction: this is a SOFTWARE TEACHING MODEL, not an
accurate electrical/emulation model of a Turing-Welchman Bombe. In particular
its full-stepping rotor core and partial plugboard propagation are pedagogical
choices. A returned stop is a HYPOTHESIS, not a proven complete Enigma key.

Complete TODOs 1-7. This depends on your COMPLETED Phase 1 starter module.

Run public tests:
    python -m unittest -v test_bombe_public_simplified.py

Examples in docstrings describe expected results and may fail until TODOs
have been completed. Python 3.10+; standard library only.
"""
from __future__ import annotations

from collections import Counter
from itertools import permutations, product

from enigma_starter_simplified import (
    ALPHABET, ROTOR_SPECS, REFLECTOR_B,
    Rotor, Reflector, make_machine,
)


def normalize(text: str) -> str:
    """Uppercase and keep ASCII A-Z only.

    >>> normalize('Weather report: 06:30!')
    'WEATHERREPORT'
    """
    if not isinstance(text, str):
        raise ValueError('Expected text')
    return ''.join(c for c in text.upper() if c in ALPHABET)


def crib_alignments(ciphertext: str, crib: str) -> list[int]:
    """Return zero-based crib offsets without a same-letter collision.

    >>> crib_alignments('QAXD', 'AB')
    [0, 2]
    >>> crib_alignments('AXYZ', 'A')
    [1, 2, 3]
    """
    # TODO 1: Slide the crib over the ciphertext. Discard every offset
    # with any plaintext/ciphertext letter collision (Enigma never
    # enciphers a letter to itself). Return sorted zero-based offsets.
    cipher_norm = normalize(ciphertext)
    crib_norm = normalize(crib)
    if not crib_norm or len(crib_norm) > len(cipher_norm):
        return []
    valid_offsets = []
    for offset in range(len(cipher_norm) - len(crib_norm) + 1):
        window = cipher_norm[offset:offset + len(crib_norm)]
        if all(p != c for p, c in zip(crib_norm, window)):
            valid_offsets.append(offset)
    return valid_offsets


class CribMenu:
    """A crib aligned against intercepted ciphertext, stored as letter edges.

    Each edge is (absolute_message_index, plaintext_letter, ciphertext_letter).
    The graph links plaintext and ciphertext letters, but edge labels preserve
    message position because each position has a DIFFERENT rotor permutation.

    >>> m = CribMenu('QAZB', 'HI', 1)
    >>> m.edges
    ((1, 'H', 'A'), (2, 'I', 'Z'))
    """
    def __init__(self, ciphertext: str, crib: str, offset: int):
        self._ciphertext = normalize(ciphertext)
        self._crib = normalize(crib)
        if not self._crib:
            raise ValueError('Crib must contain letters')
        if not isinstance(offset, int) or offset not in crib_alignments(self._ciphertext, self._crib):
            raise ValueError('Offset out of bounds or self-encryption collision')
        self._offset = offset
        self._edges = tuple((offset+j, p, c)
                            for j, (p, c) in enumerate(zip(self._crib, self._ciphertext[offset:offset+len(self._crib)])))

    @property
    def offset(self) -> int:
        return self._offset

    @property
    def edges(self) -> tuple[tuple[int, str, str], ...]:
        return self._edges

    @property
    def crib(self) -> str:
        return self._crib

    def degrees(self) -> dict[str, int]:
        """Count incident edges; a repeated letter may make a useful test letter."""
        # TODO 2: Return the incident edge count for each letter.
        counts: Counter[str] = Counter()
        for _, p, c in self._edges:
            counts[p] += 1
            counts[c] += 1
        return dict(counts)

    def suggested_test_letter(self) -> str:
        """Choose a frequently occurring letter in the menu (ties alphabetical)."""
        # TODO 2: Prefer the highest-degree letter; alphabetically on ties.
        deg_map = self.degrees()
        if not deg_map:
            raise ValueError('Menu has no edges')
        highest = max(deg_map.values())
        return min(letter for letter, deg in deg_map.items() if deg == highest)


def _core_tables(order: tuple[str, str, str], positions: str, last_index: int) -> list[tuple[int, ...]]:
    """Compute electrical core permutation for *every* absolute message index.

    No plugboard. Rotor stepping occurs once BEFORE each table is sampled.
    It reuses Phase 1's public Rotor interface, not private machine fields.
    """
    # TODO 4: Construct three Phase 1 Rotor objects and a Reflector.
    # For i in range(last_index + 1):
    #   * check notch states BEFORE movement
    #   * advance the necessary rotors
    #   * for every contact x=0..25, calculate rotor-only transformation
    #     R_i(x) using forward rotor trip, reflector, backward rotor trip
    # Return a list of length last_index+1, each a tuple of 26 indices.
    if last_index < 0:
        return []
    if not isinstance(order, (tuple, list)) or len(order) != 3 or len(set(order)) != 3:
        raise ValueError('Order must specify three distinct rotor names')
    if not isinstance(positions, str) or len(positions) != 3:
        raise ValueError('Positions must be three letters')
    pos_upper = positions.upper()
    rotors = []
    for name, ch in zip(order, pos_upper):
        if name not in ROTOR_SPECS:
            raise ValueError(f'Unknown rotor: {name}')
        wiring, notch = ROTOR_SPECS[name]
        rotors.append(Rotor(name, wiring, notch, position=ch))
    left, middle, right = rotors
    reflector = Reflector(REFLECTOR_B)

    tables: list[tuple[int, ...]] = []
    for _ in range(last_index + 1):
        right_at_notch = right.at_notch
        middle_at_notch = middle.at_notch
        right.advance()
        if right_at_notch or middle_at_notch:
            middle.advance()
        if middle_at_notch:
            left.advance()

        row = []
        for x in range(26):
            sig = left.forward(middle.forward(right.forward(x)))
            sig = reflector.reflect(sig)
            sig = right.backward(middle.backward(left.backward(sig)))
            row.append(sig)
        tables.append(tuple(row))
    return tables


def _assign(mapping: dict[str, str], a: str, b: str) -> bool:
    """Try to extend an involution with a <-> b; raise on contradiction."""
    if mapping.get(a, b) != b or mapping.get(b, a) != a:
        raise ValueError('Contradictory plugboard assignment')
    changed = (a not in mapping or b not in mapping)
    mapping[a] = b
    mapping[b] = a
    return changed


def _pair_count(mapping: dict[str, str]) -> int:
    return sum(a < b for a, b in mapping.items())


class BombeSimulator:
    """Search rotor settings and propagate crib-derived plugboard constraints.

    Core search is exhaustive only when the plugboard is disabled. The
    Bombe-inspired method tests ONE guessed plugboard partner for a letter in
    the menu and propagates deductions; it does NOT search every still-unknown
    plugboard connection. Therefore 'stops' are *partial* hypotheses.
    """
    def __init__(self, ciphertext: str, crib: str):
        self._ciphertext = normalize(ciphertext)
        self._crib = normalize(crib)
        if not self._crib:
            raise ValueError('Crib must contain at least one letter')

    @property
    def ciphertext(self) -> str:
        return self._ciphertext

    @property
    def crib(self) -> str:
        return self._crib

    def alignments(self) -> list[int]:
        return crib_alignments(self._ciphertext, self._crib)

    def menu(self, offset: int) -> CribMenu:
        return CribMenu(self._ciphertext, self._crib, offset)

    def search_no_plugboard(self, orders=None, offsets=None, positions=None) -> list[tuple[tuple[str, str, str], str, int]]:
        """Exhaustive exact search for a DISABLED plugboard.

        Returns ALL matches as (order, initial windows, crib offset), sorted
        in order of exploration. Candidates can be nonunique for short cribs.

        >>> c = make_machine(positions='ABC').process_text('HELLOWORLD')
        >>> ('I', 'II', 'III'), 'ABC', 0  # doctest: +SKIP
        """
        # TODO 3: Exhaustively try each allowed rotor order, three-letter
        # starting windows, and valid crib offset using make_machine(...).
        # Decrypt from index 0, since stepping before the crib still matters.
        # Return ALL matches as (order_tuple, windows, offset), in exploration
        # order, not just the first match.
        order_candidates = (
            list(permutations(ROTOR_SPECS.keys(), 3))
            if orders is None
            else [tuple(o) for o in orders]
        )
        position_candidates = (
            [''.join(p) for p in product(ALPHABET, repeat=3)]
            if positions is None
            else [p.upper() for p in positions]
        )
        offset_candidates = (
            self.alignments()
            if offsets is None
            else list(offsets)
        )

        crib_len = len(self._crib)
        matches: list[tuple[tuple[str, str, str], str, int]] = []
        for order_tuple in order_candidates:
            for pos_str in position_candidates:
                for off in offset_candidates:
                    if not isinstance(off, int) or off < 0 or off + crib_len > len(self._ciphertext):
                        continue
                    machine = make_machine(positions=pos_str, pairs=(), order=order_tuple)
                    decoded = machine.process_text(self._ciphertext[:off + crib_len])
                    if decoded[off:off + crib_len] == self._crib:
                        matches.append((order_tuple, pos_str, off))
        return matches

    def propagate(self, menu: CribMenu, order: tuple[str, str, str], positions: str,
                  test_letter: str, guessed_partner: str, max_pairs: int = 10) -> dict:
        """Propagate one hypothesis S(test_letter)=guessed_partner across menu edges.

        At index i, S(C_i) = R_i(S(P_i)). A deduced S(x)=y *also* requires
        S(y)=x (reciprocal plugboard). Return partial mapping and checked-edge
        counts; raise ValueError for contradiction or too many pairs.

        An unvisited edge remains UNCHECKED; a success is a *possible* stop,
        not proof that a complete plugboard consistent with the crib exists.
        """
        # TODO 5: Build rotor-only permutation tables with _core_tables.
        # Let S be the unknown reciprocal plugboard, R_i the rotor+reflector
        # core at absolute index i: S(C_i) = R_i(S(P_i)).
        # Begin with S(test_letter)=guessed_partner and its reciprocal.
        # Propagate until nothing new is learned. Contradictions must raise
        # ValueError. Reject > max_pairs nontrivial swaps.
        # Return partial mapping, pair list, fixed letters, and counts of
        # checked / unresolved menu edges (see instructor specification).
        if not isinstance(test_letter, str) or len(test_letter) != 1 or test_letter.upper() not in ALPHABET:
            raise ValueError('Test letter must be a single A-Z letter')
        if not isinstance(guessed_partner, str) or len(guessed_partner) != 1 or guessed_partner.upper() not in ALPHABET:
            raise ValueError('Guessed partner must be a single A-Z letter')

        t_let = test_letter.upper()
        g_let = guessed_partner.upper()
        pos_upper = positions.upper()

        max_idx = max((edge[0] for edge in menu.edges), default=-1)
        tables = _core_tables(order, pos_upper, max_idx) if max_idx >= 0 else []

        mapping: dict[str, str] = {}

        def assign_pair(a: str, b: str) -> bool:
            did_change = _assign(mapping, a, b)
            if _pair_count(mapping) > max_pairs:
                raise ValueError('Exceeded maximum plugboard pairs')
            return did_change

        assign_pair(t_let, g_let)

        while True:
            progressed = False
            for idx, p_let, c_let in menu.edges:
                r_perm = tables[idx]
                if p_let in mapping:
                    sp = mapping[p_let]
                    sc = ALPHABET[r_perm[ALPHABET.index(sp)]]
                    if assign_pair(c_let, sc):
                        progressed = True
                if c_let in mapping:
                    sc = mapping[c_let]
                    sp = ALPHABET[r_perm[ALPHABET.index(sc)]]
                    if assign_pair(p_let, sp):
                        progressed = True
            if not progressed:
                break

        checked_edges = sum(
            1 for _, p_let, c_let in menu.edges
            if p_let in mapping and c_let in mapping
        )
        unresolved_edges = len(menu.edges) - checked_edges
        pairs = tuple(sorted(f'{a}{b}' for a, b in mapping.items() if a < b))
        fixed = tuple(sorted(k for k, v in mapping.items() if k == v))

        return {
            'positions': pos_upper,
            'test_letter': t_let,
            'guessed_partner': g_let,
            'mapping': dict(mapping),
            'pairs': pairs,
            'fixed': fixed,
            'pair_count': _pair_count(mapping),
            'checked_edges': checked_edges,
            'unresolved_edges': unresolved_edges,
        }

    def run_menu(self, menu: CribMenu, order: tuple[str, str, str],
                 positions_to_try, test_letter: str | None = None,
                 partners: str = ALPHABET, max_pairs: int = 10) -> list[dict]:
        """Generate partial Bombe-inspired stops for the supplied rotor candidates.

        Recommended initial exercise: supply 2-5 possible initial windows, NOT
        all 17,576. The optional partner list enables a classroom hypothesis.
        """
        # TODO 6: For each candidate starting window and each hypothesized
        # partner, call propagate(). Discard contradictions and report all
        # surviving partial hypotheses. Never claim they are complete keys.
        chosen_test = menu.suggested_test_letter() if test_letter is None else test_letter.upper()
        stops: list[dict] = []
        for pos in positions_to_try:
            for partner in partners:
                try:
                    result = self.propagate(
                        menu,
                        order,
                        pos,
                        chosen_test,
                        partner,
                        max_pairs=max_pairs,
                    )
                except ValueError:
                    continue
                stops.append(result)
        return stops


class CandidateChecker:
    """Verify FULL candidate configurations using the completed Phase 1 Enigma.

    A Bombe stop usually has only PARTIAL plugboard wiring; this checker
    requires a full hypothesized set of pairs before a conclusive crib test.
    """
    def __init__(self, ciphertext: str, crib: str, offset: int):
        self.menu = CribMenu(ciphertext, crib, offset)
        self._ciphertext = normalize(ciphertext)

    def check(self, order: tuple[str, str, str], positions: str, pairs=()) -> dict:
        # TODO 7: Build a fresh completed Phase 1 machine with ALL proposed
        # plugboard pairs, decrypt the ciphertext, and check its crib slice.
        # Return a dict matching the documented instructor interface.
        order_tuple = tuple(order)
        pos_upper = positions.upper()
        pair_tuple = tuple(pairs)
        machine = make_machine(positions=pos_upper, pairs=pair_tuple, order=order_tuple)
        plaintext = machine.process_text(self._ciphertext)
        off = self.menu.offset
        crib_text = self.menu.crib
        matches_crib = (plaintext[off:off + len(crib_text)] == crib_text)
        return {
            'order': order_tuple,
            'positions': pos_upper,
            'pairs': pair_tuple,
            'plaintext': plaintext,
            'matches_crib': matches_crib,
        }


def main():
    """Run the classroom exercise after completing the TODO methods."""
    ciphertext = 'CLLRHUOGSYSDBJNMEBPBEVSGHYBSB'
    attack = BombeSimulator(ciphertext, 'WETTERVORHERSAGE')
    print('Phase 2 classroom intercept (synthetic data)')
    print('Ciphertext:', ciphertext)
    print('Plausible alignments:', attack.alignments())
    print('Use search_no_plugboard to recover all matching rotor positions.')


if __name__ == '__main__':
    main()
    