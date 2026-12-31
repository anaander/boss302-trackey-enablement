#!/usr/bin/env python3
"""Ford PCM diagnostic SecurityAccess (UDS service 0x27) seed -> key.

Transcribed from the Boss 302 PCM firmware (SecurityAccess core at PCM
address 0x57420 in the DR3A-SEMABM-5BA image). The routine and its
constants are byte-identical across the 2012/2013 stock and TracKey
strategies (5BB, 5BA, ABB, ZC), so this is Ford's generic PCM diagnostic
security level, not a TracKey-specific gate.

Levels: requestSeed 0x03/0x05/0x39/0x3B, sendKey 0x04/0x06/0x3A/0x3C.
Level 3/4 use seed tag 0x44000000 and constant 0x45444F49;
level 5/6 use seed tag 0x48000000 and constant 0x42231615.
Seed is a 24-bit value from the PCM RNG; seed 0 means already unlocked.

NOT YET VALIDATED against a live seed/key pair. The transcription is
faithful to the disassembly, but confirm it with one real exchange
(log an IDS SecurityAccess, feed the seed here, compare the key) before
relying on it.
"""
import sys


def _rol(v, n):
    n &= 31
    return ((v << n) | (v >> (32 - n))) & 0xFFFFFFFF


def seed_to_key(seed24, level=3):
    """Return the 24-bit key the PCM expects for a 24-bit seed at `level`."""
    if level in (3, 4):
        tag, const = 0x44000000, 0x45444F49
    elif level in (5, 6):
        tag, const = 0x48000000, 0x42231615
    else:
        raise ValueError("level must be 3/4 (0x27 01/02-style) or 5/6")

    message = [(seed24 | tag) & 0xFFFFFFFF, const]

    reg = 0x00C541A9                      # LFSR seed
    for word in message:                  # process word0 then word1, LSB first
        for _ in range(32):
            feedback = (word & 1) ^ (reg & 1)
            reg = ((feedback << 23) | (reg >> 1)) & 0xFFFFFFFF
            if reg & 0x00800000:
                reg ^= 0x00109028         # Galois feedback polynomial
            word >>= 1

    # Final bit permutation of the 24-bit LFSR state into the key.
    key  = _rol(reg, 12) & 0x00FF0000     # -> key bits 8..15
    key |= reg           & 0x0000F000     # -> key bits 16..19
    key |= _rol(reg, 20) & 0x00000F00     # -> key bits 20..23
    key |= _rol(reg, 4)  & 0x000000F0     # -> key bits 24..27
    key |= _rol(reg, 16) & 0x0000000F     # -> key bits 28..31
    return key & 0xFFFFFF


def _parse(s):
    return int(s, 16)


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("usage: pcm_seedkey.py <seed-hex> [level]\n"
              "       seed is 24-bit, e.g. 123456; level defaults to 3",
              file=sys.stderr)
        sys.exit(2)
    seed = _parse(sys.argv[1]) & 0xFFFFFF
    lvl = int(sys.argv[2]) if len(sys.argv) > 2 else 3
    key = seed_to_key(seed, lvl)
    print(f"level {lvl}  seed {seed:06X}  key {key:06X}")
