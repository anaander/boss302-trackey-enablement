#!/usr/bin/env python3
"""Track-key designation framework (instrument cluster, over OBDLink EX).

This drives the designation sequence derived from the cluster firmware
(project.md §8). The crypto is fully recovered; the remaining inputs are a
per-car secret and (ideally) one capture to confirm before writing:

  RUNNABLE          - transport, DiagnosticSessionControl, SecurityAccess at the
                      GENERIC level (Ford 24-bit LFSR, tools/pcm_seedkey.py) and
                      at the 0x55-GATED (track-key) level (firmware FUN_000785f0,
                      tools/cluster_seedkey.py) -- the gated level needs the
                      cluster's 3-byte NVM secret via --secret.
  NO SECOND CRYPTO  - the PATS routines 0x716b/0x716c are NOT a challenge-
                      response; they are a key-programming state machine gated
                      solely by the gated-level unlock (NRC 0x33 if not
                      unlocked). Their "6 bytes" is a status read.
  HARD-GATED        - the programming writes (startRoutine 0x716b/0x716c) are
                      refused unless you pass --crypto-validated: you have the
                      NVM secret, confirmed the gated key against one live pair,
                      and understand the procedure. A wrong PATS/immobiliser
                      write can immobilise the car (project.md §7).

Out of the box (no --secret, disarmed) it establishes a session, unlocks the
generic level, and PRINTS the steps it would take -- the safe default.

Usage:
    python3 trackey_designate.py --port /dev/cu.usbserial-XXXX \
        [--secret AABBCC] [--crypto-validated] [--debug]

The physical key to be designated must be in the ignition / at the cluster's
transponder antenna; no command substitutes for the key being present.
"""
import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from obdlink import OBDLink, UdsError  # noqa: E402

# Cluster SecurityAccess key math. The generic level shares the PCM's LFSR core
# but uses its own message constant + final permutation (validated on-car); see
# cluster_seedkey.generic_level_key. The 0x55-gated level is gated_level_key.
from cluster_seedkey import gated_level_key, generic_level_key  # noqa: E402

# ---- UDS service / subfunction constants (from project.md §8) -------------
SID_SESSION = 0x10
SID_SECURITY = 0x27
SID_ROUTINE = 0x31

SESSION_EXTENDED = 0x03

# PATS programming routines (RoutineControl RIDs): 0x716b enters programming,
# 0x716c commits. Both gated by the gated-level SecurityAccess unlock.
ROUTINE_START = 0x01
ROUTINE_RESULTS = 0x03

# SecurityAccess levels. requestSeed = odd subfunction, sendKey = even.
# Generic level confirmed on-car: requestSeed 0x03 returns a 3-byte seed in the
# extended session; it maps to Ford "level 3" in pcm_seedkey (tag 0x44000000,
# const 0x45444F49, the shared 24-bit LFSR). (0x01 exists only in another
# session; 0x05-0x13 are subFunctionNotSupported.)
GENERIC_REQUEST, GENERIC_SEND = 0x03, 0x04
# The 0x55-gated (track-key) level: its UDS subfunction pair is selected via the
# firmware match table at 0x96cb8. These defaults are a starting point; confirm
# the exact pair on the car -- the requestSeed that answers `67 3B <3-byte seed>`
# and sets the 0x55 state is the track-key level (project.md §8).
GATED_REQUEST, GATED_SEND = 0x3B, 0x3C


# ---- remaining crypto hook (fill in, then validate against a capture) ------
# gated_level_key() is now implemented (cluster_seedkey.py, firmware FUN_000785f0)
# but it needs the cluster's 3-byte NVM secret as input -- see security_access_gated.
# NOTE on the PATS routines (0x716b/0x716c): these are NOT a crypto
# challenge-response. The firmware confirms (project.md §8) that they are a
# key-programming state machine gated solely by the SecurityAccess unlock above
# (FUN_00079be4 checks the gated-level unlock is active; else NRC 0x33). The
# requestResults "6 bytes" is a STATUS read [state, key_count, 0,0,0,0], not a
# challenge. So there is no second crypto to transcribe -- once the gated level
# is unlocked, you drive the routines in sequence and present the physical key.


# ---- sequence steps -------------------------------------------------------
def start_session(dev):
    r = dev.uds([SID_SESSION, SESSION_EXTENDED])
    print(f"[session] extended OK ({r.hex()})")


def security_access_generic(dev):
    """Unlock the generic level (runnable, validates the transport end-to-end)."""
    # uds() returns the full response: [0x67, subfunction, seed...]. Strip both
    # the response SID and the subfunction echo to get the raw 3-byte seed.
    seed = dev.uds([SID_SECURITY, GENERIC_REQUEST])[2:]
    if len(seed) < 3:
        raise UdsError(f"generic requestSeed returned a short seed "
                       f"({len(seed)} B, expected 3): {seed.hex()}")
    seed3 = seed[:3]
    print(f"[security] generic seed = {seed3.hex()}")
    if not any(seed3):
        print("[security] already unlocked")
        return True
    key = generic_level_key(seed3)     # cluster LFSR + const5 + permutation
    dev.uds([SID_SECURITY, GENERIC_SEND] + list(key))
    print(f"[security] generic unlock OK (key {key.hex()})")
    return True


def security_access_gated(dev, secret3):
    """Unlock the 0x55-gated (track-key) level using the cluster's NVM secret.

    secret3 = the 3 stored bytes (DAT_4000103c[0], DAT_4000103c[1],
    byte@0x40001024), read from the cluster. The cluster's expected key is a
    fixed function of this secret (NOT of the session seed), so the requestSeed
    here is only to satisfy the sequence/0x55 state; the key comes from secret3.
    """
    # [0x67, subfunction, outcode...]; strip SID + subfunction echo.
    seed = dev.uds([SID_SECURITY, GATED_REQUEST])[2:]
    print(f"[security] gated requestSeed -> {seed.hex()} "
          f"(outcode; not used for the key)")
    key = gated_level_key(secret3)
    dev.uds([SID_SECURITY, GATED_SEND] + list(key))
    print(f"[security] gated unlock OK (key {key.hex()})")
    return True


def read_pats_status(dev, rid):
    """requestResults -> [state, key_count, 0,0,0,0] (a status read, not a seed)."""
    res = dev.uds([SID_ROUTINE, ROUTINE_RESULTS, rid >> 8, rid & 0xFF])
    status = res[4:10]           # 31 03 <rid hi><rid lo> <6 status bytes>
    if len(status) >= 2:
        print(f"[routine 0x{rid:04x}] status: state=0x{status[0]:02x} "
              f"key_count={status[1]}")
    else:
        print(f"[routine 0x{rid:04x}] status raw: {status.hex()}")
    return status


def designate(dev, *, armed, gated_access):
    """Drive the PATS programming routines. Writes are the irreversible step.

    Flow (no crypto beyond the unlock): startRoutine 0x716b enters programming
    (NRC 0x33 if the gated level is not unlocked, 0x13 if 8 keys already); read
    status; *present/cycle the physical key at the antenna to learn it*;
    startRoutine 0x716c commits. The startRoutine calls are what change cluster
    state, so they require explicit arming and confirmed access in this session.

    WARNING: entering PATS programming can reset/relearn the key set. Do not arm
    this without understanding the procedure and having every key on hand.
    """
    enter = [SID_ROUTINE, ROUTINE_START, 0x71, 0x6B]
    commit = [SID_ROUTINE, ROUTINE_START, 0x71, 0x6C]
    if not armed:
        print(f"[designate] DRY RUN -- would: "
              f"start 0x716b ({' '.join(f'{b:02X}' for b in enter)}), "
              f"read status, [present key], start 0x716c "
              f"({' '.join(f'{b:02X}' for b in commit)})")
        print("[designate] not sent (need --crypto-validated; see project.md §7).")
        return
    if gated_access is not True:
        raise UdsError("Programming refused: gated access was not confirmed")
    print("[designate] start 0x716b (enter programming)")
    dev.uds(enter)
    read_pats_status(dev, 0x716B)
    print("[designate] >>> present / cycle the key to designate at the antenna now <<<")
    input("[designate] press Enter once the key has been presented... ")
    print("[designate] start 0x716c (commit)")
    dev.uds(commit)
    read_pats_status(dev, 0x716C)
    print("[designate] done. Verify the key now operates as the track key.")


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--port", required=True, help="adapter serial port")
    ap.add_argument("--baud", type=int, default=115200)
    ap.add_argument("--tx", type=lambda x: int(x, 0), default=0x720)
    ap.add_argument("--rx", type=lambda x: int(x, 0), default=0x728)
    ap.add_argument("--secret", type=lambda x: bytes.fromhex(x), default=None,
                    help="cluster 3-byte NVM secret (hex, e.g. A1B2C3) = "
                         "0x4000103c[0],[1] + byte@0x40001024; needed to unlock "
                         "the track-key level. Read it from the cluster's NVM.")
    ap.add_argument("--crypto-validated", action="store_true",
                    help="arm the programming writes; ONLY after you have the NVM "
                         "secret, confirmed the gated key against a live pair, "
                         "and understand the procedure (project.md §7)")
    ap.add_argument("--debug", action="store_true")
    args = ap.parse_args()

    if args.crypto_validated and args.secret is None:
        ap.error("Programming refused: missing required credential")
    if args.secret is not None and len(args.secret) != 3:
        ap.error("--secret must be exactly 3 bytes (6 hex chars)")

    with OBDLink(args.port, args.baud, args.tx, args.rx, debug=args.debug) as dev:
        dev.init()
        print(f"[init] adapter up; addressing tx=0x{args.tx:03x} rx=0x{args.rx:03x}")
        start_session(dev)
        if security_access_generic(dev) is not True:
            raise UdsError("Generic access was not confirmed")
        gated_access = False
        if args.secret is not None:
            gated_access = security_access_gated(dev, args.secret)
        else:
            print("[security] no --secret given; track-key level left locked "
                  "(generic unlock only). Supply the 3-byte NVM secret to unlock it.")
        print("\nNOTE: the key to designate must be at the cluster antenna.\n")
        designate(dev, armed=args.crypto_validated, gated_access=gated_access)


if __name__ == "__main__":
    try:
        main()
    except UdsError as e:
        print(f"UDS error: {e}", file=sys.stderr)
        sys.exit(1)
