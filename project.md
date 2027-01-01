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
  `0x59644`, which restricts the target to **`0x40000000`–`0x40011FFF` (RAM
  only)** — so a `0x3D` write is volatile and cannot persist by itself.

### The hash-bound byte is a fixed flag, not a per-car key ID
Earlier this block was read as the likely store for the track key's identity.
The hash evidence rules that out. The calibration's GOST hash only validates
when channel-2 byte 7 = `0x55`, so **every car running this calibration must
have `0x55` there** — the two-car match proved the calibration is identical
across cars, so this byte cannot be a per-car value. It is a fixed
**mode/enablement flag** the calibration is cryptographically bound to (plausibly
"TracKey calibration present / security state"), not the transponder identity.
The per-car track-key identity is therefore stored elsewhere — most likely the
**instrument cluster (PATS master)**.

### The key record is not written by PCM code; `0x3D` is RAM-only
Channel 2 is **read-only from the PCM application's side** — the firmware reads
and shadow-checks it but never writes it with a literal channel. And `0x3D`
WriteMemoryByAddress validates its target to **`0x40000000`–`0x40011FFF` only**
(worker `0x59644`): that is RAM, so a `0x3D` write is **volatile** and cannot by
itself persist a designation to EEPROM. So neither a `0x3D` RAM poke nor any
PCM-internal logic stores a persistent per-car designation that could be
reversed into a fixed command. This points the per-car identity at the cluster,
with the PCM side being the fixed `0x55` enablement flag.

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

Channel 2 is small, redundantly stored and hash-bound — but byte 7 is a fixed
`0x55` flag (above), so the block is enablement/security state, not the per-car
key store.

### Where the designation lives — leans cluster-side
- The hash-bound PCM byte is a fixed flag, not a per-car value, and the PCM has
  no persistent-write path to it that could encode a per-car identity (above).
- Standard S197 PATS gives the PCM only valid/invalid, not key identity, which
  already fits the PCM holding only an enablement flag.
- So the per-car track-key identity most likely lives in the **instrument
  cluster (PATS master)**. Not yet proven: the target module is set by the UDS
  addressing in the frames, visible only in a CAN capture or in the cluster
  firmware (not on hand).
- **Corroborating:** the 2013–2014 Mustang GT could take TracKey programming
  only if built in the **second half of the model year**, when it got a
  **revised instrument cluster**. A hardware gate in the cluster is exactly what
  a cluster-side designation implies — a PCM-only feature would not depend on
  which cluster was fitted. (The Boss 302 shipped TracKey-capable throughout, so
  its cluster already had the revision.)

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
3. **Replay test (confirmation).** With the seed/key in hand, re-issue the
   captured sequence with a fresh seed and confirm the target module accepts it
   and the designation takes. Do this only on a vehicle the owner controls, with
   a restore path.

Because the per-car identity most likely lives in the cluster (§3), the log's
first job is to confirm the target module. If it is the cluster, the PCM
seed/key here does not apply and the cluster's own security algorithm is needed.
If any PCM write is involved, expect it to set the enablement state rather than
store a per-car identity.

---

## 6. Open items

| # | Item | Needs |
|---|---|---|
| 1 | CAN capture of one real IDS "designate track key" | A car being designated + VCM/VCM II or a J2534/CAN logger |
| 2 | Confirm the target module (now leaning cluster) | Item 1, or the IPC (cluster) firmware |
| 3 | Instrument-cluster (PATS master) firmware + its security algorithm | **In hand** (`IPC/`, §8); **ISA = PowerPC VLE (MPC5xxx e200)**, disassembles in Ghidra (language `PowerPC:BE:64:VLE-32addr`, `vle` context = 1, base `0x8000`). No part number needed to read it |
| 4 | Validate `pcm_seedkey.py` against a live seed/key pair | One logged PCM `0x27` exchange |
| 5 | Find what sets the PCM's `0x55` enablement flag (and how it persists) | Firmware trace of the channel-2 EEPROM backing / NVM commit path |

Write services and their IDs are mapped (§3), `0x3D` is shown RAM-only, and the
hash-bound byte is a fixed flag — so the per-car identity most likely sits in
the cluster. A CAN capture (item 1) or a cluster dump (item 3) is now the
highest-value next step.

---

## 8. Cluster (IPC) firmware

The owner pulled the instrument-cluster strategy with FORScan. Two groups are on
hand, kept under `IPC/` (VBFs are git-ignored, not committed):

- **`DR33-10849-CG`** — the version **currently installed** on the 2013 Boss 302.
- **`DR33-10849-CH`** — an available **upgrade**, kept for comparison.

Each group is three VBF parts (VBF v2.2, Volvo/Visteon tooling, `ecu_address =
0x720`, `network = CAN_HS`):

| Part | Type | Where | What |
|---|---|---|---|
| `14C025-AA` | Secondary Bootloader (SBL) | RAM, `call = 0x40003600` | flash driver; **identical in CG and CH** |
| `14C026-BG` (CG) / `-BJ` (CH) | Executable | flash `0x08000`–`0xFFFFF` (~0xF8000) | **the cluster application — MyKey/TracKey/PATS logic lives here** |
| `14C088-AE` (CG) / `-AF` (CH) | "EXTERNAL ROM DATA" | ext. flash `0x80000000`, 16 MB | display bitmaps/fonts/graphics — **set aside** |

Facts established from the application block (`14C026`):

- **Byte order: big-endian.**
- **Memory map:** internal flash at `0x00000000` (app `0x08000`–`0xFFFFF`), RAM
  at `0x40000000` (SBL `call = 0x40003600`), 16 MB external graphics ROM at
  `0x80000000` (the `14C088` part). Flash-at-`0x0` + SRAM-at-`0x40000000` is the
  **MPC5xxx** memory map; the `0x80000000` window is its external bus (EBI).
- The app holds the **complete MyKey/TracKey/PATS menu and logic** — strings
  include `Trackey`, `TracKey Active`, `Track Use Only`, `Track Apps`,
  `Admin Key`, `Clear MyKey`, `Key Restricted`, in several languages. Roughly the
  first ~600 KB (`0x08000`–`0xA0000`) is code; the rest is data (multilanguage
  strings, gauge/config tables, pointer tables).
- **CG vs CH differ in ~57 %** of bytes — a broad revision with shifted string
  tables, **not** a surgical change; the CG↔CH diff will not by itself isolate the
  TracKey logic.

### CPU: PowerPC VLE — NXP/Freescale MPC5xxx (Power Architecture e200 core), big-endian

The core runs the **PowerPC VLE** (Variable Length Encoding) instruction set — the
code-dense PowerPC variant used by the automotive **MPC5xxx** family. Confirmed by
disassembling the `14C026` app in Ghidra: it decodes cleanly as VLE (~184 K
instructions, ~2,500 functions with well-formed prologues/epilogues and a coherent
call graph) and the decompiler produces readable C.

**Reproducing the disassembly (Ghidra 12.x):**

- Analyzed image: the flattened CG application (`14C026-BG`), base `0x08000`,
  1,015,808 bytes, SHA-256 `2cf2ba3bd076ed7abcda19511962472a05796d4db6fe6f29168e0f53dadff6c8`.
- Language: **`PowerPC:BE:64:VLE-32addr`** (the VLE/EVX variant; 32-bit
  addressing). Loader: raw Binary, base address `0x8000`.
- **Set the `vle` context register = 1 over the whole image before disassembling**
  — this language defaults to non-VLE PowerPC, which mis-decodes the image; `vle=1`
  switches the decoder to VLE. (Without it, disassembly is garbage.)
- Seed disassembly from the function entries (VLE `e_bl` call targets; the vast
  majority begin with the `e_stwu r1,-X(r1)` = halfword `0x1821` prologue), then
  let auto-analysis propagate.
- Alternatives: GNU binutils `powerpc-eabivle-objdump -Mvle`, or IDA's PPC
  processor with VLE. No physical chip part number is needed to read the code; it
  would only pin the exact MPC5xxx variant (peripheral map).

### Cluster SecurityAccess (`0x27`) — recovered from the disassembly

The UDS stack is a table-driven dispatcher, `FUN_000143ae` (the single
negative-response builder: SID `0x7F`, NRCs `0x11/0x12/0x13/0x22/0x31`). Routing:

- SID → service-index byte table at **`0x967b8`** (`idx = tbl[SID]`, `0xff` =
  unsupported). `0x27` → service index **6**.
- Service descriptor table at **`0x96800`** (8 B × 16). Subfunction → handler via
  a match table at `0x96cb8` into handler records at **`0x968aa`** (0x10 B each;
  handler pointer at record + `0xa`).
- Service 6 (`0x27`) owns records `0x0b`–`0x14`: odd records → **requestSeed**
  `FUN_00014bd2`, even records → **sendKey** `FUN_00014c52`. Five security levels;
  the level is carried as a bit selector (`se_li` 4 / 8 / 0x10 / 0x20 / default) in
  the 6-byte record thunks at `0x14a64`+.

**Generic/default level key = `FUN_0001603c`.** A 24-bit Galois LFSR: init
**`0xC541A9`** (loaded as bytes `a9 41 c5`), feedback polynomial **`0x109028`**
(step tables at `0x97588`–`0x97594`), 64 bits processed LSB-first over the
`[seed|tag]` message, output bit-permuted to 3 key bytes. **These are the same
constants as the PCM** — `tools/pcm_seedkey.py` computes this level's key. (This
corrects the earlier note claiming the cluster used different constants; the init
and poly are present, just as split immediates + step tables rather than stored
32-bit words, which a byte-search missed.)

**Higher, TracKey-relevant levels** gate on a stored **`0x55`** (`'U'`) enablement
byte — `FUN_00079ab4` (selector `0x10`) checks it, mirroring the PCM channel-2
byte-7 flag. Its key = `FUN_000785f0`, a fixed bit-permutation / two's-complement
transform over the seed and stored values at `0x4000103c` / `0x40001024` (not the
LFSR). On a valid key these levels run state resets (`FUN_000132e0`,
`FUN_00083b44`) and set cluster flags — the grant/designation path.

### Cluster RoutineControl (`0x31`) and the PATS key store

`0x31` → `FUN_0001500c`, a table-driven RoutineControl dispatcher: RID matched
against a table of 8 RIDs at `0x97338` (`FUN_0001510e`); per-RID session/security
masks at `0x97368`; `(subfunction, RID-index)` → handler via tables at `0x97348` /
`0x97350` into the handler table at `0x973b4` (`0x10`-byte records, same layout as
the UDS handlers). The 8 RIDs and their handlers:

| RID | start | requestResults |
|-----|-------|----------------|
| `0x0202` | `FUN_000158e8` | `FUN_00015910` (also stop) |
| `0x0301` | `FUN_00016b42` | — |
| `0x0304` | `FUN_00016b40` | — |
| **`0x716b`** | `FUN_00016e6c` | `FUN_00016ee2` |
| **`0x716c`** | `FUN_00016f7a` | `FUN_00016ffc` |
| `0xfd80` | `FUN_00017380` | — |
| `0xff00` | `FUN_00016b3e` | — |
| `0xff01` | `FUN_00017472` | — |

**`0x716b`/`0x716c` are the PATS programming routines** (the likely designation
path): `start` runs a verify in the `0x78xxx/0x79xxx` PATS-crypto region (same
subsystem as `0x27`) and sets a sequence flag; `requestResults` returns a **6-byte
seed/challenge** (`FUN_00079416`) — a challenge-response that gates key changes,
with NRCs `0x24`/`0x21`/`0x33`.

The **key store**: key records live in a structure at `DAT_000d5d00` (7 groups of
`0x40`-byte records: state / key-id / type / flag fields). `FUN_0003554e` is the
commit sequence; it calls `FUN_00034e1e`, which syncs valid records into the
active PATS slot tables (`0x400064c8`/`0x400064d8`, and the slot store at
`0x400053a8`) via the slot writers `FUN_00026508`/`FUN_000265b4`. Marking a key as
the track key is a field in its `0x40`-byte record, committed by this path.

**Firmware-derived designation command (hypothesis, pending CAN corroboration):**
extended session (`0x10`) → SecurityAccess `0x27` at the `0x55`-gated level
(`FUN_000785f0`) → RoutineControl `0x716b`/`0x716c` challenge-response → the key at
the antenna is typed into its record and committed by `FUN_0003554e`.

Still open — narrowed; each is best *confirmed* by a CAN capture rather than
discovered (capture hardware currently unavailable, so proceeding firmware-first):

1. **Exact selection:** which of `0x716b`/`0x716c` (and which `0x27` level) IDS
   actually drives, and the precise payload bytes.
2. **The track-key record field** — which value in the `0x40`-byte record marks
   the track (vs. ordinary) key, and the NVM commit.
3. **The signal the cluster sends the PCM** once a track key is recognised (what
   flips the PCM's `0x55`-flagged state at runtime).

## 9. S550 CAN reference (community work — different platform, useful method)

Three public S550 Mustang CAN projects. **Platform caveat up front:** these are
all **S550 (2015+)**; the Boss 302 is **S197 (2005–2014)**, a different cluster
generation. The S550 runs a hybrid analog-gauge + TFT cluster on **HS3-CAN**, and
a central gateway (GWM) sits between HS-CAN at the OBD port and the cluster bus —
neither of which matches the S197 wiring. So **the arbitration IDs and payloads
below do not transfer to the Boss car**; they are leads for *how* to read a
capture, not a decode of it.

Sources:
- **`EricTurner3/s550-canbus`** — the substantial one. A bench + in-car CAN
  reverse-engineering project on an S550 cluster, with a per-module ID database
  and Python tooling.
- **`v-ivanyshyn/parse_can_logs`** — a per-byte CAN-stream plotter (Python +
  matplotlib) plus a hand-written "Ford HS1 & HS3 CAN IDs (Mustang S550, GT,
  6R80)" summary. Most entries are the author's unverified guesses.
- **`ufnalski/ford_mustang_cluster_h503rb`** — a classroom CAN-training project.
  Note: **"H503RB" is the author's own STM32 test-node MCU, not a Ford part
  number** and not the cluster's processor; the repo never names the cluster's
  MCU, so it does **not** help identify our ISA (§8).

### The method worth copying
EricTurner3 combines three techniques — the same three §5 calls for:
1. **Passive logging** from real cars (plus shared GT/GT350 logs and a freeze
   frame).
2. **Firmware analysis** — he extracted the list of CAN IDs a cluster *receives*
   and *transmits* straight from its VBF (see the parallel below), catching IDs
   that never appeared in any live log.
3. **Active bench sweeps** — `interactive_brute_force.py` sweeps one signal/byte
   while holding everything else steady; `ipc_dtc_test.py` has scan/mute/watch
   modes to bisect which frame drives a function. Hardware is a CANable USB-CAN
   adapter, a 12 V bench supply, and `python-can`.

The load-bearing discovery for any cluster bench work: **`0x3B3` must be sent
first and kept going — it wakes the cluster** (byte 0 upper nibble = 4). Nothing
else responds until it is present.

### Parallel that matters to our firmware track (§8)
EricTurner's bench clusters are **`FR33-10890-AA`** and a firmware part
**`KR3T-14C026-AC`** — i.e. the S550 analog cluster app is **also a `14C026`
VBF**, the same Visteon part-numbering and container as our Boss `DR33-10849`
`14C026`. That strongly suggests both clusters are the **same Visteon IPC
platform/MCU family**. Consequences:
- If anyone has identified the **main IC on an S550 analog cluster board**, that
  part number is a strong candidate for the Boss cluster's MCU too — the §8
  blocker. Worth chasing in S550 teardown photos.
- His firmware-extracted "received/transmitted ID" method is a **template** for
  what to pull from our `DR33-10849` `14C026` once its ISA is known.

### Track Apps ≠ track-key designation (important)
These repos decode **Track Apps** — the acceleration/braking/g-force *display*
feature — driven by telemetry frames:
- `0x76` — steering angle + **Track Apps g-meter** (50 Hz; lateral g = `(b2−16)/8`,
  longitudinal from b3–b4); `0x3B2` — Track Apps + turn signals.

That is the cluster *drawing* the Track Apps screen. It is **not** the PATS
track-**key** *designation* we're after. On the PATS/security side the S550 data
is thin and explicitly different from S197: EricTurner's index lists
- `0x38D` — key/start + Track Apps; fields `immoMsgTxt_D_Rq`,
  `SecurityMsgTxt_D_Rq`, key-status text like "Key Program Successful" /
  "No Key Detected",

but both repos note **PATS and MyKey are essentially absent** from the S550
captures, and S550 security differs from the S197 PATS-master model in §3. So
these sources help with **cluster-comms method and the firmware-platform lead**,
not with the designation payload itself — that still needs a capture of a real
S197 IDS designation (item 1) or the disassembled Boss cluster (item 3).

Other IDs noted (S550, display/config, for orientation only): `0x3C8` drive
mode + MyColor (cluster TX), `0x40A` VIN in ASCII, `0x430` odometer (cluster TX),
`0x3B5` tire pressure, `0x3B4` TPMS.

---

## 7. Caution

This is reverse-engineering for understanding a vehicle the owner controls.
SecurityAccess gates real writes; a wrong write to PATS/immobilizer data can
leave a car that won't start. Don't write to any module without knowing the
record layout and having a restore. Nothing here should be flashed or written
to a live module on the strength of an unvalidated transcription.
