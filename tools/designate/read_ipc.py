#!/usr/bin/env python3
"""Read-only IPC readback / validation tool (OBDLink EX).

Reads the cluster's PATS state over UDS ReadMemoryByAddress (0x23) and prints
the fields that matter for the three open items (project.md §8). It is strictly
READ-ONLY: it issues only DiagnosticSessionControl, SecurityAccess (generic
level, to satisfy read gating) and ReadMemoryByAddress. It never writes -- and
the cluster does not even expose WriteMemoryByAddress (0x3D is unsupported), so
there is no write primitive here to misuse.

What it reads (all inside the 0x23 whitelist range 0x40001008..0x400010e7):
  item 1  the gated-level (incode/outcode) SECRET:
            0x4000103c[0], 0x4000103c[1], 0x40001024   -> 3-byte secret
          plus the gate pair 0x40001040 and the key count 0x40001038.
          It then computes the gated-level key with cluster_seedkey, so you can
          compare it against a real SecurityAccess exchange later.
  item 2  the 8-slot key table at 0x40001048 (8 bytes/slot; byte0 = type in
          0x50..0x57 for a programmed key) -- shows which slot types exist and
          flags the track-key candidate (type 0x55).
  item 3  (partial) the same PATS state block also holds the flags that drive
          the cluster->PCM status; this reads that state. The actual broadcast
          frame to the PCM is a separate passive-capture task (its arbitration
          id is not yet traced).

Read gating: 0x23 needs a session/security level (not the track-key one). This
tool escalates automatically: default session -> extended session -> generic
SecurityAccess unlock, retrying the read at each step and reporting what worked.

Usage:
    python3 read_ipc.py --port /dev/cu.usbserial-XXXX [--debug]
Requires pyserial.
"""
import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from obdlink import OBDLink, UdsError          # noqa: E402
from cluster_seedkey import gated_level_key     # noqa: E402
from trackey_designate import (                 # noqa: E402
    start_session, security_access_generic)

SID_RMBA = 0x23
# ALFID 0x14 = 4-byte address + 1-byte length. This keeps the request to 7 bytes
# (one CAN frame); ALFID 0x24's 2-byte length makes it 8 bytes, which needs a
# multi-frame ISO-TP transmit that the adapter's ELM-compat mode rejects ('?').
# 1-byte length caps a single read at 255 B; read_block chunks well under that.
ALFID = 0x14

PATS_BLOCK = (0x40001008, 0xE0)         # the whole readable PATS state block (224 B)
A_SECRET_PAIR = 0x4000103C              # secret bytes 0,1
A_SECRET_BYTE = 0x40001024              # secret byte 2
A_GATE_PAIR = 0x40001040                # gate pair (FUN_00079bf6 requires nonzero)
A_KEYCOUNT = 0x40001038                 # persisted key count
A_SLOTS = 0x40001048                    # 8 slots x 8 bytes; byte0 = type 0x50..0x57
TRACKKEY_TYPE_CANDIDATE = 0x55

# The cluster's 0x23 address whitelist (firmware FUN_00027710, table at 0xd3e90):
# addresses outside these [start, end] ranges are rejected with NRC 0x31. Checked
# locally so a bad --addr does not drive a pointless session change + unlock on the
# car before the read is refused.
RMBA_WHITELIST = (
    (0x00000000, 0x40000B4F),
    (0x40001008, 0x400010E7),
    (0x40001248, 0x4000126F),
    (0x40001388, 0x4000139F),
    (0x4000C000, 0xFFFFFFFF),
)


def in_whitelist(addr, length):
    """True iff [addr, addr+length-1] lies wholly within one whitelist range."""
    last = addr + max(length, 1) - 1
    return any(lo <= addr and last <= hi for lo, hi in RMBA_WHITELIST)


def rmba(dev, addr, length):
    """One ReadMemoryByAddress (0x23, ALFID 0x14). Returns the data bytes."""
    req = [SID_RMBA, ALFID,
           (addr >> 24) & 0xFF, (addr >> 16) & 0xFF, (addr >> 8) & 0xFF, addr & 0xFF,
           length & 0xFF]
    return dev.uds(req)[1:]     # strip the 0x63 positive-response SID


def establish_read_access(dev, probe=PATS_BLOCK):
    """Escalate session/security until a probe RMBA succeeds. Read-only."""
    for step in ("default", "extended", "generic-security"):
        try:
            rmba(dev, probe[0], 1)
            print(f"[access] reads allowed at: {step}")
            return True
        except UdsError as e:
            print(f"[access] {step}: read refused ({e})")
            if step == "default":
                try:
                    start_session(dev)
                except UdsError as e2:
                    print(f"[access] could not enter extended session: {e2}")
                    return False
            elif step == "extended":
                try:
                    if security_access_generic(dev) is not True:
                        raise UdsError("Generic access was not confirmed")
                except UdsError as e2:
                    print(f"[access] generic unlock failed: {e2}")
                    return False
            # step == "generic-security": the probe above was the post-unlock
            # attempt; if it failed we have exhausted every escalation.
    print("[access] still refused after all steps.")
    return False


def read_block(dev, addr, length, chunk=0x40):
    out = bytearray()
    off = 0
    while off < length:
        n = min(chunk, length - off)
        data = rmba(dev, addr + off, n)
        if len(data) != n:
            # A short ISO-TP reassembly would desync every later offset and make
            # report() slice the wrong fields silently. Fail loudly instead.
            raise UdsError(f"short read at 0x{addr + off:08x}: asked {n} B, "
                           f"got {len(data)} B")
        out += data
        off += n
    return bytes(out)


def at(block, base, addr, n=1):
    """Slice n bytes at absolute addr out of a block read from base."""
    i = addr - base
    return block[i:i + n]


def report(block, base):
    secret = bytes(at(block, base, A_SECRET_PAIR, 2) + at(block, base, A_SECRET_BYTE, 1))
    gate = at(block, base, A_GATE_PAIR, 2)
    count = at(block, base, A_KEYCOUNT, 1)[0]
    print("\n=== item 1: gated-level (incode/outcode) secret ===")
    print(f"  secret (0x103c,0x103d,0x1024) = {secret.hex()}")
    print(f"  gate pair (0x40001040)        = {gate.hex()}"
          f"  {'(programmed)' if any(gate) else '(ZERO -> level not armed)'}")
    print(f"  key count (0x40001038)        = {count}")
    if any(secret):
        key = gated_level_key(secret)
        print(f"  => expected gated-level KEY    = {key.hex()}  "
              f"(compare to a real 0x27 sendKey to validate FUN_000785f0)")
    else:
        print("  secret reads as zero -> this level not provisioned on this cluster")

    print("\n=== item 2: key-slot table (0x40001048, 8 x 8) ===")
    slots = at(block, base, A_SLOTS, 8 * 8)
    for s in range(8):
        rec = slots[s * 8:s * 8 + 8]
        t = rec[0]
        programmed = 0x50 <= t <= 0x57
        tag = ""
        if t == TRACKKEY_TYPE_CANDIDATE:
            tag = "  <-- type 0x55 (track-key candidate)"
        elif programmed:
            tag = "  (programmed key)"
        print(f"  slot {s}: type=0x{t:02x} data={rec[1:].hex()}{tag}")

    print("\n=== item 3 (partial): PATS state block ===")
    print(f"  0x{base:08x}: {block.hex()}")
    print("  (the cluster->PCM broadcast frame itself needs a passive CAN capture;"
          " its arbitration id is not yet traced.)")


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--port", required=True)
    ap.add_argument("--baud", type=int, default=115200)
    ap.add_argument("--tx", type=lambda x: int(x, 0), default=0x720)
    ap.add_argument("--rx", type=lambda x: int(x, 0), default=0x728)
    ap.add_argument("--addr", type=lambda x: int(x, 0), default=None,
                    help="optional: read this address instead of the PATS block")
    ap.add_argument("--len", type=lambda x: int(x, 0), default=1,
                    help="length for --addr (<=999)")
    ap.add_argument("--debug", action="store_true")
    args = ap.parse_args()

    if args.addr is not None:
        if not 1 <= args.len <= 999:
            ap.error("--len must be between 1 and 999")
        if not in_whitelist(args.addr, args.len):
            ap.error(f"0x{args.addr:08x}+{args.len} is outside the cluster's 0x23 "
                     f"read whitelist; the cluster would reject it (NRC 0x31)")

    with OBDLink(args.port, args.baud, args.tx, args.rx, debug=args.debug) as dev:
        dev.init()
        print(f"[init] adapter up; addressing tx=0x{args.tx:03x} rx=0x{args.rx:03x}")
        if args.addr is not None:
            if not establish_read_access(dev, (args.addr, args.len)):
                return
            data = read_block(dev, args.addr, args.len)
            print(f"\n0x{args.addr:08x} ({args.len} B): {data.hex()}")
            return
        if not establish_read_access(dev):
            print("[access] could not gain read access; nothing read (read-only tool).")
            return
        block = read_block(dev, *PATS_BLOCK)
        report(block, PATS_BLOCK[0])


if __name__ == "__main__":
    try:
        main()
    except UdsError as e:
        print(f"UDS error: {e}", file=sys.stderr)
        sys.exit(1)
