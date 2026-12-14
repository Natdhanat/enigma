Enigma I Text-Based Simulator (Phase 1)
========================================

Overview
--------
This project implements a simplified text-based three-rotor Enigma I simulator
in Python (3.10+, standard library only) using object-oriented design. It uses
historical wirings for rotors I, II, and III and Reflector B, along with a
plugboard and pre-keypress rotor stepping including middle-rotor double-stepping.

Files in Phase 1
----------------
- enigma.py (completed from enigma_starter_simplified.py after TODOs 1-8)
- test_enigma_public_simplified.py (provided public unit tests)
- test_enigma_student.py (student unit tests)
- README.txt (this file)

How to Run
----------
1. Interactive command-line simulator:
   python enigma.py

2. Doctests:
   python -m doctest -v enigma.py

3. Public unit tests:
   python -m unittest -v test_enigma_public_simplified.py

4. Student unit tests:
   python -m unittest -v test_enigma_student.py

Project Limitations and Assumptions
-----------------------------------
- Ring settings (Ringstellung) are fixed at A throughout the entire project;
  there is no ring-setting attribute, constructor option, or CLI prompt.
- Only uppercase English letters A-Z are processed; spaces, digits, and
  punctuation are discarded without advancing rotors.
- Plugboard supports up to 10 non-overlapping, reciprocal letter pairs.
- No GUI, network protocol, or Bombe/cryptanalysis solver is part of Phase 1.
- Decryption requires initializing a fresh machine with the exact same starting
  rotor order, starting window positions, and plugboard pairs.