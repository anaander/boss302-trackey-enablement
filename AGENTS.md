# AGENTS.md — resume/handoff guide

Orientation for an AI agent (or engineer) picking up this project cold. It points
to the authoritative notes rather than duplicating them; read those next.

- **`project.md`** — the full, current findings (PCM UDS stack, NVM channels,
  seed/key, and §8 the cluster firmware + recovered SecurityAccess). Source of truth.
- **`tools/ghidra/README.md`** — how to rebuild the cluster disassembly.
- **`tools/pcm_seedkey.py`** — PCM (and cluster generic-level) 0x27 seed→key.

## Mission

Reverse-engineer how a Ford Boss 302 (S197, 2013) "TracKey" is **designated** —
the second half of TracKey beyond the PCM flash: marking one ignition key as the
track key. Determine how it is stored/set and whether it can be logged or driven
without Ford IDS (e.g. from an OBDLink/J2534 interface). This repo is research on
a vehicle the owner controls. A sibling repo holds the byte-identical factory tune
binaries and is not needed here.

## Status snapshot

**Done / established**
- PCM side is essentially complete (see §1–§6): the per-car identity is *not* in
  the PCM; the PCM holds a fixed `0x55` enablement flag (channel-2 byte 7), bound
  into the calibration hash. PCM `0x27` seed/key = Ford 24-bit LFSR, init
  `0xC541A9`, poly `0x109028` (`tools/pcm_seedkey.py`), not yet validated live.
- Per-car track-key identity most likely lives in the **instrument cluster (PATS
  master)** — corroborated by the 2013–2014 GT mid-year revised-cluster gate.
- **Cluster firmware ISA = PowerPC VLE** on an NXP/Freescale MPC5xxx (e200 core),
  big-endian. Confirmed by a clean Ghidra disassembly. See §8.
- **Cluster SecurityAccess recovered** (§8 "Cluster SecurityAccess"): UDS
  dispatcher `FUN_000143ae`; SID→index table `0x967b8` (`0x27`→service 6);
  descriptor table `0x96800`; handler records `0x968aa`. `0x27` → records
  `0x0b–0x14`: requestSeed `FUN_00014bd2`, sendKey `FUN_00014c52`, five levels.
  Generic level key = `FUN_0001603c` = the **same** Ford LFSR as the PCM
  (`0xC541A9`/`0x109028`). TracKey-gated levels check a stored `0x55` (`'U'`) byte
  (`FUN_00079ab4`) and use transform `FUN_000785f0`.
- **RoutineControl + PATS store mapped** (§8 "Cluster RoutineControl"): `0x31` →
  `FUN_0001500c`; 8 RIDs at `0x97338`; **`0x716b`/`0x716c` are the PATS
  programming routines** (6-byte challenge-response in the `0x78xxx/0x79xxx`
  crypto). Key records at `DAT_000d5d00` (7×`0x40`-byte); commit = `FUN_0003554e`
  → `FUN_00034e1e` → slot tables `0x400064c8`/`0x400064d8`/`0x400053a8`.
- **Firmware-derived designation command (hypothesis):** session `0x10` → `0x27`
  at the `0x55`-gated level → RoutineControl `0x716b`/`0x716c` challenge-response →
  key typed into its record + committed by `FUN_0003554e`.

**Open (narrowed — now confirmation, not discovery)**
1. Which of `0x716b`/`0x716c` (and which `0x27` level) IDS actually drives, and the
   exact payload bytes.
2. Which field in the `0x40`-byte key record marks the *track* (vs ordinary) key,
   and the NVM commit.
3. The runtime signal the cluster sends the PCM once a track key is recognised.

**The decisive unblock is a CAN capture** of one real IDS "designate track key"
session. Everything above is set up to exploit it immediately. Capture spec: a
full session key-on→done on the cluster HS-CAN bus; UDS request ID `0x720`,
response `0x728`; expect a `0x10` session change, a `0x27` seed/key pair (note the
subfunction/level), then the write that follows. Timestamps on.

## Reproducing the analysis environment

The firmware binaries are **not** in the repo (owner dumps; git-ignored). Supply
the flattened `14C026` cluster app yourself.

- Tooling: Ghidra 12.x (`analyzeHeadless`) + a JDK; Python 3.
- Reference image: CG group `14C026-BG`, base `0x08000`, 1,015,808 bytes,
  SHA-256 `2cf2ba3bd076ed7abcda19511962472a05796d4db6fe6f29168e0f53dadff6c8`.
- Language: **`PowerPC:BE:64:VLE-32addr`**. **Gotcha:** this language defaults to
  non-VLE PowerPC and mis-decodes the image — the `vle` context register must be
  set to `1` over the whole image before disassembly. `tools/ghidra/MakeFuncs.java`
  does this; `tools/ghidra/run_headless.sh` wires up the whole import+seed+analyze.
- Continue analysis with `Decompile.java` / `DecompileAt.java` (decompile by
  address), `FindNegResp.java` (find the UDS dispatcher), `DumpDispatch.java`,
  `FindJumps.java`. Start from the addresses in §8.

## Working agreements (carry these forward)

Privacy / safety — non-negotiable:
- **Never** put the VIN, a username, personal/local file paths, or the owner's
  email in notes, commit messages, or anything sent to an external service.
- Firmware dumps and any test/modified binaries are **not** committed and **not**
  named specifically in public docs; `IPC/`, `*.VBF`, `*.ZIP`, `*.bin` are
  git-ignored. Refer to PCM sources generically as "PCM backups."
- Exclude all 5BE data. No third-party tool-vendor file references in docs.
- This is reverse-engineering for understanding, on an owner-controlled vehicle.
  SecurityAccess gates real writes; never flash or write a live module on an
  unvalidated transcription. A wrong PATS/immobilizer write can immobilize the car.

Documentation:
- Keep `project.md` to accurate conclusions + still-used external references, not
  a blow-by-blow of the investigation.
- Correct the record when a prior conclusion turns out wrong, rather than leaving
  it to stand.

## Repo map

- `project.md` — findings (§1–§6 PCM/strategy, §8 cluster firmware, §7 caution)
- `tools/pcm_seedkey.py` — seed→key reference
- `tools/ghidra/` — VLE disassembly toolchain + README
- `tools/designate/` — OBDLink EX designation framework (scaffold; safety-gated)
- `AGENTS.md` — this file
- `IPC/` — owner cluster dumps (git-ignored; not in the repo)
