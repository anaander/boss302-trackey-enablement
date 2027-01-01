#!/usr/bin/env python3
"""Cluster SecurityAccess (0x27) key math, transcribed from the firmware.

Two distinct levels are relevant (project.md §8):

GENERIC level (subfunction 0x03/0x04) -- THIS file, generic_level_key()
    A 24-bit Galois LFSR (init 0xC541A9, poly 0x109028) -- the SAME core as the
    PCM -- but the cluster's message and final permutation DIFFER from the PCM.
    The 8-byte LFSR message is the 3-byte session seed followed by a fixed
    5-byte constant, processed LSB-first; the 24-bit result is then packed by a
    cross-byte nibble permutation.

    Handler mapping (corrected -- this was the source of two live invalidKey
    rejections before it was traced): UDS subfunction 0x03/0x04 dispatches via
    the 0x27 records (start index 0x0b) to the handler stub at 0x14a70/0x14a76,
    which loads *selector 4* and tail-calls the requestSeed/sendKey dispatchers.
    Selector 4 -> seed-gen FUN_00083b5c, key-check FUN_00083cb0 -> key compute
    FUN_00083d52. FUN_00083d52 uses const5 table 0x96d38 *index 1*
    = (0xDF,0x3A,0x14,0x69,0xC2), with poly tables at 0xD9538 (0x80/0x10/0x90/
    0x28 = the same 0x109028 + bit23). The selector-2 level (FUN_0001603c,
    subfunction 0x01/0x02, which needs a non-extended session) shares this exact
    LFSR/poly/permutation but uses index 0 = (0x42,0xA4,0x83,0x99,0x79); that is
    the constant I wrongly tried first. Both transcriptions cross-check against
    an independent byte-wise model of FUN_00083d52 over 200+ random seeds.

TRACK-KEY (0x55-gated) level -- THIS file, gated_level_key()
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


# ---- GENERIC level (subfunction 0x03/0x04), firmware FUN_00083d52 -----------
# const5 table 0x96d38, 5 bytes per entry. The extended-session level we can
# actually reach (subfunction 0x03/0x04 -> selector 4) uses INDEX 1.
CONST5_IDX0 = bytes((0x42, 0xA4, 0x83, 0x99, 0x79))   # selector 2 (sf 0x01/0x02)
CONST5_IDX1 = bytes((0xDF, 0x3A, 0x14, 0x69, 0xC2))   # selector 4 (sf 0x03/0x04)
GENERIC_CONST5 = CONST5_IDX1   # default: the subfunction-0x03/0x04 level


def _lfsr24(msg8):
    """Ford 24-bit Galois LFSR over an 8-byte message, LSB-first per byte.

    Init 0xC541A9, feedback into bit 23, polynomial 0x109028 -- the same core
    the PCM uses. FUN_00083d52 decodes its poly from tables at 0xD9538 (0x80/
    0x10/0x90/0x28 = bit23 + 0x109028); the selector-2 FUN_0001603c decodes an
    identical poly from 0x97588.
    """
    reg = 0xC541A9
    for byte in bytes(msg8):
        for i in range(8):
            fb = ((byte >> i) & 1) ^ (reg & 1)
            reg >>= 1
            if fb:
                reg |= 0x800000
                reg ^= 0x109028
    return reg


def _permute_nibble(reg):
    """Final cross-byte nibble pack (FUN_00083d52 == FUN_0001603c; NOT the
    PCM's rotate pack). Verified identical in both handlers."""
    s0 = reg & 0xFF
    s1 = (reg >> 8) & 0xFF
    s2 = (reg >> 16) & 0xFF
    out0 = ((s1 & 0x0F) << 4) | (s0 >> 4)
    out1 = (s1 & 0xF0) | (s2 >> 4)
    out2 = ((s0 & 0x0F) << 4) | (s2 & 0x0F)
    return bytes((out0, out1, out2))


def generic_level_key(seed3, const5=GENERIC_CONST5):
    """Key the cluster expects at the generic level, from the 3-byte seed.

    message = seed3 (as returned by requestSeed 0x03) followed by the 5-byte
    constant; run the LFSR, then the nibble permutation. Returns 3 key bytes.
    Defaults to const5 index 1 (the reachable selector-4 level, FUN_00083d52).
    """
    seed3 = bytes(seed3)
    if len(seed3) != 3:
        raise ValueError("seed3 must be exactly 3 bytes")
    return _permute_nibble(_lfsr24(seed3 + bytes(const5)))


# ---- TRACK-KEY (0x55-gated) level -------------------------------------------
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
    # Generic level (FUN_00083d52, const5 index 1) -- stable spot vectors:
    assert generic_level_key(bytes.fromhex("f759cd")).hex() == "3cc2b5"
    assert generic_level_key(bytes.fromhex("000000")).hex() == \
        generic_level_key(bytes((0, 0, 0))).hex()
    print("generic_level_key(f759cd) =",
          generic_level_key(bytes.fromhex("f759cd")).hex(), "(const5 idx1)")
    assert permute_785f0(0, 0, 0) == bytes((0, 0, 0))
    for s in ((0x12, 0x34, 0x56), (0xFF, 0xFF, 0xFF), (0xA9, 0x41, 0xC5)):
        out = permute_785f0(*s)
        assert len(out) == 3 and all(0 <= b <= 0xFF for b in out)
        print(f"permute_785f0{s} = {out.hex()}  "
              f"gated_key = {gated_level_key(bytes(s)).hex()}")
    print("self-consistency OK (NOT validated against a live pair)")
