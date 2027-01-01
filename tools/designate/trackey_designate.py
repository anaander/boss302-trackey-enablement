#!/usr/bin/env python3
"""Track-key designation framework (instrument cluster, over OBDLink EX).

This scaffolds the designation sequence derived from the cluster firmware
(project.md §8). It is a FRAMEWORK, not a finished, validated tool:

  RUNNABLE today      - transport, DiagnosticSessionControl, and SecurityAccess
                        at the GENERIC level (the Ford 24-bit LFSR shared with
                        the PCM, tools/pcm_seedkey.py). Also reads the PATS
                        routine's 6-byte challenge.
  HOOKS (not yet safe) - two crypto pieces are NOT yet transcribed to runnable
                        code and are left as explicit, raising hooks:
                          * gated_level_key()  <- firmware FUN_000785f0, the
                            0x55-gated SecurityAccess level's key transform.
                          * answer_pats_challenge() <- the response the cluster
                            expects to its 0x716b/0x716c 6-byte seed.
  HARD-GATED          - the irreversible designation write is refused unless you
                        pass --crypto-validated, i.e. you have confirmed the two
                        hooks against a real CAN capture. Writing PATS/immobiliser
                        data on an unvalidated transcription can immobilise the
                        car (project.md §7).

So out of the box this tool establishes a session, unlocks the generic level,
and reads the challenge -- and PRINTS the designation request it WOULD send,
without sending it. That is the safe, useful default until a capture confirms
the gaps.

Usage:
    python3 trackey_designate.py --port /dev/tty.usbserial-XXXX [--debug]

The physical key to be designated must be in the ignition / at the cluster's
transponder antenna; no command substitutes for the key being present.
"""
import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from obdlink import OBDLink, UdsError  # noqa: E402

# Generic-level seed->key (shared Ford LFSR). Reused from the PCM tool.
_PARENT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, _PARENT)
try:
    from pcm_seedkey import seed_to_key as _generic_seed_to_key
except Exception:
    _generic_seed_to_key = None

# ---- UDS service / subfunction constants (from project.md §8) -------------
SID_SESSION = 0x10
SID_SECURITY = 0x27
SID_ROUTINE = 0x31

SESSION_EXTENDED = 0x03

# PATS programming routines (RoutineControl RIDs). 0x716b / 0x716c are the
# challenge-response programming routines; which one IDS drives for track-key
# designation is the open item a capture settles.
RID_PATS = {0x716B: "PATS program A", 0x716C: "PATS program B"}
ROUTINE_START = 0x01
ROUTINE_RESULTS = 0x03

# SecurityAccess levels. requestSeed = odd subfunction, sendKey = even.
# The generic level is runnable now; the 0x55-gated level needs the hook.
GENERIC_REQUEST, GENERIC_SEND = 0x01, 0x02
GATED_REQUEST, GATED_SEND = 0x03, 0x04   # placeholder; confirm level via capture


# ---- crypto hooks (fill in, then validate against a capture) --------------
def gated_level_key(seed: bytes) -> bytes:
    """Key for the 0x55-gated SecurityAccess level (firmware FUN_000785f0).

    Not yet transcribed. FUN_000785f0 is a fixed bit-permutation / two's-
    complement transform over the seed and stored values (0x4000103c /
    0x40001024), guarded by the stored 0x55 ('U') enablement byte. Transcribe
    it from the disassembly, then confirm against one captured seed/key pair.
    """
    raise NotImplementedError(
        "gated_level_key: transcribe FUN_000785f0 and validate against a "
        "captured seed/key pair before use")


def answer_pats_challenge(seed6: bytes) -> bytes:
    """Response to the 0x716b/0x716c 6-byte challenge (PATS-crypto region).

    Not yet transcribed. The start routine verifies in the 0x78xxx/0x79xxx
    crypto block and requestResults returns this 6-byte seed; the cluster then
    expects a matching response to permit the key change. Recover it from the
    disassembly or a captured exchange.
    """
    raise NotImplementedError(
        "answer_pats_challenge: recover the 0x716b/0x716c response crypto and "
        "validate against a capture before use")


# ---- sequence steps -------------------------------------------------------
def start_session(dev):
    r = dev.uds([SID_SESSION, SESSION_EXTENDED])
    print(f"[session] extended OK ({r.hex()})")


def security_access_generic(dev):
    """Unlock the generic level (runnable, validates the transport end-to-end)."""
    if _generic_seed_to_key is None:
        print("[security] generic seed->key tool unavailable; skipping unlock")
        return False
    seed = dev.uds([SID_SECURITY, GENERIC_REQUEST])[1:]
    seed24 = int.from_bytes(seed[:3], "big")
    print(f"[security] generic seed = {seed[:3].hex()}")
    if seed24 == 0:
        print("[security] already unlocked")
        return True
    key = _generic_seed_to_key(seed24, level=3) & 0xFFFFFF
    dev.uds([SID_SECURITY, GENERIC_SEND] + list(key.to_bytes(3, "big")))
    print(f"[security] generic unlock OK (key {key:06x})")
    return True


def read_pats_challenge(dev, rid):
    dev.uds([SID_ROUTINE, ROUTINE_START, rid >> 8, rid & 0xFF])
    res = dev.uds([SID_ROUTINE, ROUTINE_RESULTS, rid >> 8, rid & 0xFF])
    # response: 31 03 <rid hi> <rid lo> <6-byte challenge ...>
    seed6 = res[4:10]
    print(f"[routine 0x{rid:04x}] challenge = {seed6.hex()}")
    return seed6


def designate(dev, rid, armed):
    """The irreversible step. Refuses to send unless armed + crypto validated."""
    seed6 = read_pats_challenge(dev, rid)
    try:
        answer = answer_pats_challenge(seed6)
    except NotImplementedError as e:
        answer = None
        print(f"[designate] challenge-response not available: {e}")
    req = [SID_ROUTINE, ROUTINE_START, rid >> 8, rid & 0xFF] + \
          (list(answer) if answer else ["<response>", "..."])
    pretty = " ".join(f"{b:02X}" if isinstance(b, int) else b for b in req)
    if not armed or answer is None:
        print(f"[designate] DRY RUN -- would send: {pretty}")
        print("[designate] not sent (need --crypto-validated and the hooks "
              "filled; see project.md §7).")
        return
    print(f"[designate] sending: {pretty}")
    dev.uds(req)
    print("[designate] sent. Verify the key now operates as the track key.")


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--port", required=True, help="adapter serial port")
    ap.add_argument("--baud", type=int, default=115200)
    ap.add_argument("--tx", type=lambda x: int(x, 0), default=0x720)
    ap.add_argument("--rx", type=lambda x: int(x, 0), default=0x728)
    ap.add_argument("--rid", type=lambda x: int(x, 0), default=0x716B,
                    help="PATS routine id (0x716b or 0x716c)")
    ap.add_argument("--crypto-validated", action="store_true",
                    help="arm the irreversible write; ONLY after both crypto "
                         "hooks are filled and confirmed against a capture")
    ap.add_argument("--debug", action="store_true")
    args = ap.parse_args()

    if args.rid not in RID_PATS:
        ap.error(f"--rid must be one of {[hex(k) for k in RID_PATS]}")

    with OBDLink(args.port, args.baud, args.tx, args.rx, debug=args.debug) as dev:
        dev.init()
        print(f"[init] adapter up; addressing tx=0x{args.tx:03x} rx=0x{args.rx:03x}")
        start_session(dev)
        security_access_generic(dev)
        print("\nNOTE: the key to designate must be at the cluster antenna.\n")
        designate(dev, args.rid, armed=args.crypto_validated)


if __name__ == "__main__":
    try:
        main()
    except UdsError as e:
        print(f"UDS error: {e}", file=sys.stderr)
        sys.exit(1)
