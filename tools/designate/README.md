# Track-key designation framework (OBDLink EX → instrument cluster)

A scaffold for issuing the track-key designation sequence to the instrument
cluster over an OBDLink EX, built on the firmware conclusions in `project.md`
§8. It is deliberately a **framework with safety gates**, not a press-the-button
tool — two crypto pieces are not yet transcribed, and the designation write is
irreversible.

## Files
- `obdlink.py` — transport. Initialises the adapter and sends one UDS request /
  reads one response over ISO-TP. Pure plumbing.
- `trackey_designate.py` — the designation sequence (session → SecurityAccess →
  RoutineControl challenge), with the irreversible step hard-gated.

Requires `pyserial` (`pip install pyserial`).

## The sequence it drives (from `project.md` §8)
1. **DiagnosticSessionControl** `0x10 03` — extended session.
2. **SecurityAccess** `0x27`. The generic level (requestSeed `01` / sendKey `02`)
   is fully runnable — it reuses the Ford 24-bit LFSR in `../pcm_seedkey.py`
   (init `0xC541A9`, poly `0x109028`). The actual track-key level is `0x55`-gated
   and uses `FUN_000785f0` — see the hook below.
3. **RoutineControl** `0x31` on RID `0x716b`/`0x716c` — start, then
   requestResults returns a **6-byte challenge**; the cluster expects a matching
   response to permit the key change.
4. The key at the antenna is typed into its record and committed
   (`FUN_0003554e`). **The physical key must be present at the cluster antenna.**

## What runs today vs. what is stubbed
| Piece | State |
|-------|-------|
| Transport, session, generic `0x27` unlock, reading the challenge | **runnable** |
| `gated_level_key()` — `0x55`-gated level key (`FUN_000785f0`) | **hook, raises** |
| `answer_pats_challenge()` — response to the `0x716b/c` 6-byte seed | **hook, raises** |
| The designation write | **hard-gated** behind `--crypto-validated` |

By default the tool establishes the session, unlocks the generic level, reads the
challenge, and **prints the designation request it would send without sending
it**. That is the safe, useful default until a capture confirms the two hooks.

## Running it
```
python3 trackey_designate.py --port /dev/tty.usbserial-XXXX --debug
```
Options: `--tx`/`--rx` (default `0x720`/`0x728`), `--rid` (`0x716b` or `0x716c`),
`--crypto-validated` (arms the write — only after the hooks are filled and
confirmed against a capture).

## Hardware / bus caveats — read first
- **Confirm the bus.** The Boss is S197 (pre-central-gateway), so HS-CAN modules
  are reachable directly at the OBD-II port (pins 6/14, 500 kbps), which the
  OBDLink EX uses. If on your car the cluster answers `0x720` only on MS-CAN
  (pins 3/11, 125 kbps), the EX on a stock cable will not reach it — use an
  MS-CAN-capable adapter. Verify which bus replies before anything else.
- **Addressing** (`0x720`/`0x728`) is from the firmware; confirm on your car.
- Response framing varies across ELM/STN firmware; run with `--debug` and adjust
  `obdlink.py`'s parser if replies look off.

## Closing the gaps (the honest TODO)
To turn this from a framework into a working tool, in order:
1. **Transcribe `FUN_000785f0`** (gated-level key) and **the `0x716b/c` challenge
   crypto** from the disassembly, filling the two hooks.
2. **Validate both against a real CAN capture** of an IDS designation — feed the
   captured seed/challenge through the hooks and confirm the bytes match. This is
   the same capture that resolves which RID + `0x27` level IDS actually uses.
3. Only then run with `--crypto-validated`. A wrong PATS/immobiliser write can
   immobilise the car (`project.md` §7) — never arm the write on an unvalidated
   transcription.
