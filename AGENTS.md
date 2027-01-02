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
- See project.md §2 for Ford's functional checks. The cluster message can appear
  before PCM support is installed. The 2013 PCM's fixed calibration input has
  no established role in runtime selection. The two-car match concerns 2012.
- PCM `0x27` seed/key = Ford 24-bit LFSR, init
  `0xC541A9`, poly `0x109028` (`tools/pcm_seedkey.py`), not yet validated live.
- Per-car track-key identity most likely lives in the **instrument cluster (PATS
  master)** — corroborated by the 2013–2014 GT mid-year revised-cluster gate.
- **Cluster firmware ISA = PowerPC VLE** on an NXP/Freescale MPC5xxx (e200 core),
  big-endian. Confirmed by a clean Ghidra disassembly. See §8.
- **Cluster SecurityAccess recovered** (§8 "Cluster SecurityAccess"): UDS
  dispatcher `FUN_000143ae`; SID→index table `0x967b8` (`0x27`→service 6);
  descriptor table `0x96800`; handler records `0x968aa`. `0x27` → records
  `0x0b–0x14`: requestSeed `FUN_00014bd2`, sendKey `FUN_00014c52`, five levels
  whose handler stubs (`0x14a64`+) load one of five selectors `{2,4,8,0x10,0x20}`.
  **Reachable extended-session level = subfunction `0x03/0x04` → selector 4**
  (stubs `0x14a70`/`0x14a76`): seed-gen `FUN_00083b5c`, key `FUN_00083cb0`→
  `FUN_00083d52`, const5 table `0x96d38` **index 1** = `DF 3A 14 69 C2`. Selector 2
  (`FUN_0001603c`, subfunction `0x01/0x02`, needs a non-extended session) shares
  the identical LFSR/poly/permutation (`0xC541A9`/`0x109028`) but const5 index 0
  = `42 A4 83 99 79`. Key math = `cluster_seedkey.generic_level_key` (default
  const5 = index 1). TracKey-gated levels check a stored `0x55` (`'U'`) byte
  (`FUN_00079ab4`) and use transform `FUN_000785f0`.
- **Gated (track-key) `0x27` level cracked — Ford incode/outcode** (`cluster_seedkey.py`):
  key = `FUN_000785f0`(3-byte NVM secret `0x4000103c[0]`,`[1]`, byte@`0x40001024`),
  independent of the session seed. Unlocking needs that NVM secret read from the car.
- **RoutineControl + PATS mapped** (§8): `0x31` → `FUN_0001500c`; 8 RIDs at
  `0x97338`; **`0x716b`/`0x716c` are the key-programming routines — NOT a crypto
  challenge-response**; they are a state machine gated only by the gated-level
  unlock (`FUN_00079be4`, NRC `0x33` if not unlocked). requestResults = status
  `[state, key_count,…]`. Keys counted in NVM table `0x40001048` (type `0x50–0x57`).
- **Unverified designation hypothesis:** session `0x10` → `0x27` gated unlock (with NVM secret)
  → `0x716b` enter programming → present/cycle key at antenna → `0x716c` commit.
- **Generic `0x27` unlock VALIDATED live (2027-01-01)** — three fresh seeds each
  accepted (`67 04`); `cluster_seedkey.generic_level_key` is correct. See project.md §8.
- **Read-only path — partially blocked.** Cluster handler `FUN_000275d0` does `0x23`
  ReadMemoryByAddress (firmware doc: ALFID `0x24`; whitelist `FUN_00027710` covers
  `0x40001008–0x400010e7`); `0x3D` write unsupported. But **live, `0x23` is refused
  NRC `0x31` at default/extended/post-unlock and for every address** — security
  state is irrelevant, so it is not a security gate. Leading hypothesis: the cluster
  needs ALFID `0x24` (8-byte request, ISO-TP multi-frame TX) and rejects our
  single-frame ALFID `0x14`. Next: re-read `FUN_000275d0` ALFID/gate order offline +
  implement multi-frame TX (STN `STPX`). `read_ipc.py` is otherwise ready to recover
  the secret, key count and slot types once a read goes through.

**Open questions**
1. Track-key slot type value in `0x50–0x57` (candidate `0x55`; `0x40001048` is
   NVM-pointer-written, so confirm by reading a cluster with a track key).
2. ~~Exact `0x27` subfunction~~ RESOLVED: generic = subfunction `0x03/0x04`
   (selector 4, const5 idx 1); see above. Still open: one live outcode/incode
   pair to validate the **gated** `FUN_000785f0`.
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
- `tools/designate/` — OBDLink EX tools: transport, gated-level key
  (`cluster_seedkey.py`), designation (`trackey_designate.py`, writes gated), and
  **`read_ipc.py`** (read-only PATS readback via `0x23`)
- `AGENTS.md` — this file
- `IPC/` — owner cluster dumps (git-ignored; not in the repo)
