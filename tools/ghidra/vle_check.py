#!/usr/bin/env python3
"""Standalone PowerPC VLE evidence check for the cluster app image (no Ghidra).

Reproduces the two structural signatures that identify the image as PowerPC VLE:

  1. e_bl call-target clustering -- VLE `e_bl` (32-bit branch-and-link) targets
     collapse onto a small set of function entries with a power-law call
     distribution (real code), not a uniform scatter (data noise).
  2. e_stwu prologue -- the majority of those distinct call targets begin with the
     halfword 0x1821 = VLE `e_stwu r1,-X(r1)`, the stack-frame-creating prologue.

Usage: vle_check.py <app.bin> <base_hex>
  e.g. vle_check.py cg_app.bin 0x8000
"""
import struct
import sys
from collections import Counter


def main():
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    data = open(sys.argv[1], "rb").read()
    base = int(sys.argv[2], 16)
    n = len(data)

    words = [struct.unpack_from(">I", data, i * 4)[0] for i in range(n // 4)]

    hist = Counter()
    for i, x in enumerate(words):
        if (x >> 26) == 0x1E and (x & 1) == 1:       # VLE e_bl, LK=1
            bd = (x >> 1) & 0xFFFFFF
            if bd & 0x800000:
                bd -= 0x1000000
            tgt = (base + i * 4) + bd * 2
            if base <= tgt < base + n and tgt % 2 == 0:
                hist[tgt] += 1

    total_calls = sum(hist.values())
    distinct = len(hist)
    multi = sum(1 for v in hist.values() if v >= 2)
    top = hist.most_common(10)
    print("e_bl calls (in-range, even targets): %d" % total_calls)
    print("distinct target functions: %d  (hit >=2x: %d = %.1f%%)"
          % (distinct, multi, 100.0 * multi / max(distinct, 1)))
    print("top target call-counts: %s" % [v for _, v in top])

    def hw(addr):
        return struct.unpack_from(">H", data, addr - base)[0]

    prologue = sum(1 for t in hist if hw(t) == 0x1821)
    print("distinct targets starting with e_stwu r1 (0x1821): %d = %.1f%%"
          % (prologue, 100.0 * prologue / max(distinct, 1)))


if __name__ == "__main__":
    main()
