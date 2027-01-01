# Boss 302 TracKey enablement — notes

Separate from the calibration/VBF project (*Boss302 Trackey*). This one is
about the **second half of TracKey**: designating one ignition key as the
"track key", the procedure Ford runs from IDS with a VCM/VCM II, and whether
it can be logged or emulated.

All addresses are **real PCM addresses**. The PCM firmware images referred to
(5BB/5BA TracKey, ABB/ZC stock) live in the other project; no binaries are
kept here.

---

## 1. Goal

Understand how the track-key designation is stored and set, and whether it can
be reproduced without Ford IDS — by logging the CAN bus during a real
designation, or by driving the UDS services directly.

---

## 2. What TracKey needs, beyond the flash

1. The PCM flash (the MBTK second calibration) — covered by the other project.
2. **Designating a specific key's PATS transponder as the track key.** Ford
   does this from IDS. It is stored in non-volatile memory and persists without
   touching the calibration image.

On the S197 Mustang, PATS enrolment lives in the instrument cluster (IPC). The
open question is whether the *track-key* designation is held in the PCM or in
the cluster.

---

## 3. Findings (from the PCM firmware)

### UDS stack
The PCM is a full UDS (ISO 14229) server. Diagnostic module ≈ `0x54000`–`0x57000`.

| Service | What | Handler (5BA) |
|---|---|---|
| `0x10` | DiagnosticSessionControl | — |
| `0x11` | ECUReset | — |
| `0x14` / `0x19` | Clear / ReadDTC | — |
| `0x22` | ReadDataByIdentifier | — |
| `0x27` | **SecurityAccess** | `0x56E18` → core `0x57514` |
| `0x28` | CommunicationControl | — |
| `0x2A` | ReadDataByPeriodicID | `0x58398` |
| `0x2C` | DynamicallyDefineDataID | `0x585E4` |
| `0x2E` | **WriteDataByIdentifier** | `0x5906C` |
| `0x2F` | **InputOutputControlByID** | `0x5995C` |
| `0x31` | **RoutineControl** | `0x58C00` |
| `0x23` / `0x3D` | **Read / WriteMemoryByAddress** | `0x56AAC` / `0x57184` |
| `0x34`–`0x37` | Download/Upload/Transfer (reflash) | — |
| `0x3E` | TesterPresent | — |
| `0x85` | ControlDTCSetting | — |

Full serviced set: `0x10 0x11 0x14 0x19 0x22 0x23 0x24 0x27 0x2A 0x2C 0x2E 0x2F
0x31 0x34 0x35 0x36 0x37 0x3D 0x3E 0x85`. Any write path (the designation) sits
behind SecurityAccess.

### Write-capable services and their IDs (all gated by `0x27`)
- **`0x2E` WriteDataByIdentifier** — DIDs `0xDE00`–`0xDEFF` (one block), plus
  config DIDs `0xC004`, `0xC199`, `0xC19E`, which additionally require an
  **extended** security level.
- **`0x31` RoutineControl** — routine IDs `0x0202`, `0x0282` (start/stop/results
  pair), `0x4061`, `0x4036`, `0x402A`, `0x040E`, `0x4044`.
- **`0x2F` InputOutputControlByIdentifier** — requires the extended level
  (`-0x5623` state).
- **`0x3D` WriteMemoryByAddress** — requires the extended level. Request format:
  ALFID `0x24` (4-byte address, 2-byte size), size high byte 0, size `1..0x28`
  (≤ 40 bytes), total length = size + 8. Calls the memory-write worker at
  `0x59644`. This is a direct write to an arbitrary address.

### The key record is not written by PCM code
Channel 2 (the hash-bound 128-byte key record) is **read-only from the PCM
application's side** — the firmware reads and shadow-checks it but never issues
a write to it with a literal channel. Combined with the presence of `0x3D`
WriteMemoryByAddress, this means the designation is almost certainly written
**externally by IDS** — a direct memory/EEPROM write (or an `0x2F`/`0x31`
operation) — rather than produced by PCM-internal logic that could be reversed
into a single fixed command. (Or it is written to the cluster; see §3 end.)

### SecurityAccess (0x27) seed → key
- Levels: requestSeed `0x03/0x05/0x39/0x3B`, sendKey `0x04/0x06/0x3A/0x3C`.
- Seed: 24-bit, from the PCM RNG (`0xC200C`); a seed of 0 means already unlocked.
- Expected key computed at `0x57420`: build a 64-bit message
  `[seed | tag, const]`, run a 24-bit Galois LFSR (init `0x00C541A9`, poly
  `0x00109028`) over all 64 bits LSB-first, then bit-permute the result.
  - level 3/4: tag `0x44000000`, const `0x45444F49`
  - level 5/6: tag `0x48000000`, const `0x42231615`
- **The routine and constants are byte-identical in 5BB, 5BA, ABB and ZC.**
  So this is Ford's generic PCM diagnostic security, shared by stock and
  TracKey — not the track-key gate itself. (LFSR core: 5BA/5BB `0x57480`,
  ABB `0x573C8`, ZC `0x573BC`.)
- Reference implementation: `tools/pcm_seedkey.py`. **Not yet validated against
  a live seed/key pair.**

### NVM channel system
EEPROM is organised into channels; request-read helper `0xBBE90(channel, offset,
length, dest)`. Records are 12-byte entries in a table at `0x4001xxxx`.

| Channel | Size | What |
|---|---|---|
| 0 | small | general DTC / freeze-frame storage (many reads) |
| 1 | 512 B | reflash-detection record (the `0x102A0`/`0x102A2` copies; item 2a of the other project) |
| 2 | 128 B | **dedicated block**, kept with a redundant shadow copy and byte-by-byte integrity repair (`0xBB8F0`+). **Byte 7 (= `0x55` in 5BA) is bound into the TracKey calibration's GOST hash.** |

Channel 2's profile — small, redundantly stored, hash-bound — is exactly what a
security/key designation record looks like. The PCM clearly has the machinery to
hold such a designation locally.

### Where the designation lives — not yet proven
- The PCM has the full UDS + SecurityAccess + IO/Routine machinery and a
  hash-bound 128-byte record, so it *can* hold the designation.
- The PCM image alone cannot show whether IDS writes the PCM or the cluster:
  the target module is set by the UDS addressing in the frames, visible only in
  a CAN capture or in the cluster firmware (not on hand).
- Standard S197 PATS gives the PCM only valid/invalid, not key identity, so it
  is genuinely open whether Ford added key identity to the PCM here.

---

## 4. Can it be logged / emulated?

- **CAN logging a real IDS designation is the decisive first step.** It shows
  the target module (PCM vs cluster, by UDS address), the session → `0x27` →
  `0x2E`/`0x31`/`0x2F` sequence, and the payload. Non-destructive.
- **Replay won't work:** `0x27` uses a per-session random seed; a log captures
  one dead seed/key pair.
- **To emulate the gate** you need the seed→key for the target module.
  `tools/pcm_seedkey.py` covers the PCM path. If the target is the cluster, its
  algorithm is different and not derivable from the PCM image. Note PATS-level /
  newer Ford security may be computed server-side.
- **If the designation is PCM-side**, reading/writing the channel-2 NVM record
  directly sidesteps `0x27` entirely.

---

## 5. Inferring the store command

The exact command(s) IDS sends to store the key identifier can be pinned down by
combining three sources. None alone is sufficient; together they are decisive.

1. **CAN capture of one real designation (authoritative).** Because the write is
   externally driven, the firmware does not contain a fixed "store key" command
   to read off — the bytes only exist in the live exchange. A log of one IDS
   designation gives, directly:
   - the target module (PCM vs cluster), by the UDS request CAN ID;
   - the session setup (`0x10`), the `0x27` seed/key, and then the write:
     which service (`0x3D` / `0x2E` / `0x2F` / `0x31`), the address or DID/RID,
     and the payload (the key identifier value and its format);
   - the ISO-TP framing for anything over 7 bytes.
2. **Firmware, to interpret and generalise the log.** Match each captured frame
   to the handler here: confirm the security level used, the address/DID/RID
   semantics, and the payload fields. This turns one captured example into a
   repeatable command (e.g. compute the key for any seed, vary the payload).
   Remaining firmware work that narrows it before a log exists:
   - resolve channel 2's EEPROM/RAM backing address (the likely `0x3D` target);
   - check whether a `0x22`/`0x2E` DID maps to the channel-2 block;
   - read the `0x3D` address-range validation (`0x59644`) for the allowed region.
3. **Replay test (confirmation).** With the seed/key in hand, re-issue the
   captured sequence with a fresh seed and confirm the PCM accepts it and the
   designation takes. Do this only on a vehicle the owner controls, with a
   restore path.

Most likely command shape, to be confirmed by a log: `0x10` → `0x27` (extended
level) → `0x3D` WriteMemoryByAddress of ≤ 40 bytes to the channel-2 region (or a
`0x2F`/`0x31` operation that learns the key internally).

---

## 6. Open items

| # | Item | Needs |
|---|---|---|
| 1 | CAN capture of one real IDS "designate track key" | A car being designated + VCM/VCM II or a J2534/CAN logger |
| 2 | Confirm PCM vs cluster as the designation store | Item 1, or the IPC (cluster) firmware |
| 3 | Validate `pcm_seedkey.py` against a live seed/key pair | One logged `0x27` exchange |
| 4 | Resolve channel 2's EEPROM/RAM backing address (likely `0x3D` target) and any DID that maps to it | Firmware trace of the NVM address table and `0x59644` range check |
| 5 | Decode the channel-2 128-byte block layout | Firmware trace of the block's consumers |

Write services and their IDs are now mapped (§3); what remains before a log is
the channel-2 address and block layout (items 4–5).

---

## 7. Caution

This is reverse-engineering for understanding a vehicle the owner controls.
SecurityAccess gates real writes; a wrong write to PATS/immobilizer data can
leave a car that won't start. Don't write to any module without knowing the
record layout and having a restore. Nothing here should be flashed or written
to a live module on the strength of an unvalidated transcription.
