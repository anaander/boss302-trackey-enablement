#!/usr/bin/env python3
"""Cluster SecurityAccess (0x27) key math, transcribed from the firmware.

Two distinct levels are relevant (project.md §8):

GENERIC level
    A 24-bit Galois LFSR (init 0xC541A9, poly 0x109028) over [seed|tag] --
    identical to the PCM. Use ../pcm_seedkey.py for that one.

TRACK-KEY (0x55-gated) level -- THIS file
    A Ford incode/outcode scheme, NOT a seed->key the tester computes on the
    fly. The cluster holds a fixed 3-byte per-cluster secret in NVM
    (DAT_4000103c[0], DAT_4000103c[1], and the byte at 0x40001024). The
    expected key is a fixed bit-permutation + three two's-complement negations
    of that secret (firmware FUN_000785f0), and the cluster compares the
    tester's first two key bytes against output bytes [1] and [2]. The session
    "seed"/outcode the cluster returns (FUN_000799e0 = permute of a *different*
    stored pair DAT_40001040 + a HW register) does NOT feed the key check, so
    you cannot derive the key from the seed alone -- you need the secret.

Consequence: unlocking the track-key level requires reading the 3-byte secret
from the cluster (an NVM/EEPROM read, or an EEPROM dump), then running
gated_level_key() on it. That is the honest state: the algorithm is recovered;
the per-cluster secret is an input you must obtain.

NOT YET VALIDATED against a live outcode/incode pair. The transcription is
faithful to the disassembly; confirm it against one real exchange before use.
"""


def _neg(x):
    """Two's-complement negate of a byte (firmware `~x + 1`)."""
    return (-x) & 0xFF


def permute_785f0(s0, s1, s2):
    """Exact transcription of cluster FUN_000785f0: 3 bytes in, 3 bytes out."""
    s0 &= 0xFF
    s1 &= 0xFF
    s2 &= 0xFF
    b4 = _neg((((s0 & 0x1E) >> 1) | (s2 & 0x30) | ((s1 & 0x60) << 1)) & 0xFF)
    b3 = _neg((((s2 & 0xC0) >> 1) | (s1 & 0x1F) | ((s0 << 7) & 0xFF)) & 0xFF)
    u5 = _neg((((s2 & 0x0F) << 1) | (s0 & 0xE0) | (s1 >> 7)) & 0xFF)
    out0 = ((b4 << 5) | (b3 >> 3)) & 0xFF
    out1 = ((u5 << 5) | (b4 >> 3)) & 0xFF
    out2 = ((b3 << 5) | (u5 >> 3)) & 0xFF
    return bytes((out0, out1, out2))


def gated_level_key(secret3):
    """Key the cluster expects at the 0x55-gated level, from the 3-byte secret.

    secret3 = (DAT_4000103c[0], DAT_4000103c[1], byte@0x40001024), read from the
    cluster's NVM. Returns the 2 key bytes the cluster checks (output bytes
    [1],[2] of the permutation of the secret).
    """
    secret3 = bytes(secret3)
    if len(secret3) != 3:
        raise ValueError("secret3 must be exactly 3 bytes (0x103c,0x103d,0x1024)")
    expected = permute_785f0(secret3[0], secret3[1], secret3[2])
    return expected[1:3]


def outcode_from_store(pair2, hwreg_byte):
    """The outcode the cluster returns at requestSeed (FUN_000799e0).

    Shown for completeness only -- it is NOT an input to the key. pair2 =
    DAT_40001040[0..1]; hwreg_byte = the byte from FUN_0007ec3e (HW reg
    0xFFF3C004).
    """
    pair2 = bytes(pair2)
    return permute_785f0(pair2[0], pair2[1], hwreg_byte & 0xFF)


if __name__ == "__main__":
    # Self-consistency checks (not a validation against the car):
    # permutation is deterministic and byte-ranged; spot values are stable.
    assert permute_785f0(0, 0, 0) == bytes((0, 0, 0))
    for s in ((0x12, 0x34, 0x56), (0xFF, 0xFF, 0xFF), (0xA9, 0x41, 0xC5)):
        out = permute_785f0(*s)
        assert len(out) == 3 and all(0 <= b <= 0xFF for b in out)
        print(f"permute_785f0{s} = {out.hex()}  "
              f"gated_key = {gated_level_key(bytes(s)).hex()}")
    print("self-consistency OK (NOT validated against a live pair)")
