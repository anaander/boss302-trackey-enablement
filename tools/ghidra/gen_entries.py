#!/usr/bin/env python3
"""Extract PowerPC VLE function-entry addresses from a flat cluster app image.

VLE functions are reached by `e_bl` (32-bit branch-and-link). This scans the
image for `e_bl` instructions, computes their targets, and emits the set of
distinct target addresses (one per line, 0x-prefixed) to seed Ghidra disassembly
via MakeFuncs.java.

Usage: gen_entries.py <app.bin> <base_hex> [out.txt]
  e.g. gen_entries.py cg_app.bin 0x8000 entries.txt
"""
import struct
import sys
from collections import Counter


def main():
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    path = sys.argv[1]
    base = int(sys.argv[2], 16)
    out = sys.argv[3] if len(sys.argv) > 3 else "entries.txt"

    data = open(path, "rb").read()
    n = len(data)
    words = [struct.unpack_from(">I", data, i * 4)[0] for i in range(n // 4)]

    hist = Counter()
    for i, x in enumerate(words):
        # VLE e_bl: primary opcode 0b011110 (top 6 bits), LK bit (bit 0) = 1
        if (x >> 26) == 0x1E and (x & 1) == 1:
            bd = (x >> 1) & 0xFFFFFF          # 24-bit signed word displacement
            if bd & 0x800000:
                bd -= 0x1000000
            tgt = (base + i * 4) + bd * 2
            if base <= tgt < base + n and tgt % 2 == 0:
                hist[tgt] += 1

    entries = sorted(hist)
    with open(out, "w") as f:
        for a in entries:
            f.write("0x%X\n" % a)
    print("wrote %d entries to %s" % (len(entries), out))


if __name__ == "__main__":
    main()
