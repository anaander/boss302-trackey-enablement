# Track-key designation framework (OBDLink EX → instrument cluster)

A scaffold for issuing the track-key designation sequence to the instrument
cluster over an OBDLink EX, built on the firmware conclusions in `project.md`
§8. It is deliberately a **framework with safety gates**, not a press-the-button
tool — two crypto pieces are not yet transcribed, and the designation write is
irreversible.

## Files
- `obdlink.py` — transport. Initialises the adapter and sends one UDS request /
  reads one response over ISO-TP. Pure plumbing.
- `cluster_seedkey.py` — the `0x55`-gated (track-key) level key math, transcribed
  from firmware `FUN_000785f0` (Ford incode/outcode). See "the gated level" below.
- `trackey_designate.py` — the designation sequence (session → SecurityAccess →
  RoutineControl programming), with the irreversible step hard-gated.
- `read_ipc.py` — **read-only** validation tool. Reads the PATS state over
  ReadMemoryByAddress (`0x23`) and prints the secret, key count, and key-slot
  types for the open items. See "Validating readback" below.

Requires `pyserial` (`pip install pyserial`).

## The sequence it drives (from `project.md` §8)
1. **DiagnosticSessionControl** `0x10 03` — extended session.
2. **SecurityAccess** `0x27`. The generic read-unlock level is requestSeed `03` /
   sendKey `04` (selector 4); its key comes from `cluster_seedkey.generic_level_key`
   — the Ford 24-bit LFSR (init `0xC541A9`, poly `0x109028`) over `seed|const5`
   with const5 index 1 = `df3a1469c2`, then a nibble permutation. (Not
   `../pcm_seedkey.py`: same LFSR core, different message and permutation.) The
   track-key level is `0x55`-gated and is a Ford **incode/outcode**
   scheme (see below): its key comes from a stored per-cluster secret, not the
   seed. Pass that secret with `--secret`.
3. **RoutineControl** `0x31` on RID `0x716b`/`0x716c` — **not** a challenge-
   response: a key-programming state machine gated by the unlock (NRC `0x33` if
   not unlocked). `0x716b` start enters programming, `0x716c` start commits;
   requestResults is a status read `[state, key_count, …]`.
4. The key at the antenna is learned into a slot and committed. **The physical key
   must be present at the cluster antenna.**

## What runs today vs. what is stubbed
| Piece | State |
|-------|-------|
| Generic access | **Unvalidated** — known response parsing issue affects both tools |
| `gated_level_key()` — `0x55`-gated level key (`FUN_000785f0`) | **recovered** — needs the 3-byte NVM secret (`--secret`) |
| `0x716b/0x716c` PATS routines | **recovered** — a programming state machine gated by the unlock; **no challenge crypto** |
| Programming writes | Refused unless explicitly armed with a credential and both access checks report success in the current session |

## The gated (track-key) level — incode/outcode
The track-key SecurityAccess level is Ford incode/outcode, **not** a seed→key the
tester computes on the fly. The cluster holds a fixed 3-byte secret in NVM
(`0x4000103c[0]`, `0x4000103c[1]`, byte@`0x40001024`); the expected key is a fixed
transform of *that secret* (recovered in `cluster_seedkey.py`) and the returned
"seed"/outcode does not feed the key check. So to unlock it you must first **read
the 3-byte secret from the cluster** (an NVM/EEPROM read or dump) and pass it with
`--secret AABBCC`. The algorithm is done; the per-car secret is an input you
obtain.

By default (no `--secret`, write disarmed) the tool establishes the session,
unlocks the generic level, and **prints the steps it would take without sending
the programming writes**.

## Running it
```
python3 trackey_designate.py --port /dev/cu.usbserial-XXXX --debug \
    [--secret AABBCC]
```
The routine sequence is fixed. The former `--rid` option was ignored and has been removed.
Arming is an operator assertion. The tool cannot verify prior validation.

Options: `--tx`/`--rx` (default `0x720`/`0x728`),
`--secret` (3-byte cluster NVM secret, to unlock the track-key level),
`--crypto-validated` (arms the programming writes — only after you have the NVM
secret, confirmed the gated key against a live pair, and understand the procedure).

## Validating readback (`read_ipc.py`)
Run this **before** anything that writes — it is the safe way to confirm the
transcription against the real cluster, and it needs no capture:

```
python3 read_ipc.py --port /dev/cu.usbserial-XXXX --debug
```

The cluster supports ReadMemoryByAddress (`0x23`); `read_ipc.py` uses ALFID `0x14`
(4-byte addr + 1-byte len, one CAN frame — the OBDLink EX's ELM firmware rejects
the 8-byte ALFID-`0x24` request as a multi-frame transmit). Its read
whitelist (firmware `FUN_00027710`) includes the range `0x40001008..0x400010e7`,
which holds the entire PATS state block. `read_ipc.py` reads that block and
prints: the 3-byte gated-level secret (`0x4000103c`+`0x40001024`) and the key it
implies, the gate pair, the key count, and the 8 key-slot types (flagging the
`0x55` track-key candidate). It escalates session/security only as far as needed
(default → extended → generic unlock) and never writes; `0x3D`
WriteMemoryByAddress is not even supported on this cluster.

Two payoffs: (1) it recovers the per-car secret needed for `--secret`, and (2)
reading a cluster that already has a designated track key shows which `0x50–0x57`
slot type marks it — resolving the last open questions without IDS or a capture.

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
The crypto is fully recovered. What remains is per-car input and confirmation:
1. **Read the 3-byte cluster NVM secret** (`0x4000103c[0]`,`[1]`, byte@`0x40001024`)
   — an EEPROM read/dump — and pass it with `--secret`.
2. **Confirm the gated key against one live outcode/incode pair** (and the exact
   `0x27` subfunction) — a single captured SecurityAccess exchange does this.
3. **Confirm the track-key slot type** (which `0x50`–`0x57` value; candidate
   `0x55`) by reading a cluster that already has a designated track key.
4. Only then run with `--crypto-validated`. Entering PATS programming can
   reset/relearn the key set, and a wrong PATS/immobiliser write can immobilise
   the car (`project.md` §7) — never arm the writes on an unvalidated procedure.
