# On-car TracKey designation validation

## Status & cold-start
**Approval: APPROVED 2027-01-01**
**Authored at: d34efca5736fb8d5b2c4824a8295d80e9f09daa1**
Approved by the operator via the /plan approval question on 2027-01-01
(worktree sessions declined; `plan-worktree.enabled=false`). Planning-only: this
approval does not start execution, which is hardware-gated.
Current: p1 in progress, paused for AM resume. Hardware up (OBDLink EX on
`/dev/cu.usbserial-*`, cluster live). Transport fixed (ISO-TP reassembly).
GENERIC `0x27` UNLOCK VALIDATED LIVE (2027-01-01): three fresh seeds each
accepted (`67 04`). The fix was the handler identity —
subfunction 0x03/0x04 = selector 4 = `FUN_00083d52`, const5 index 1
(`df3a1469c2`), not the selector-2 `FUN_0001603c`/index-0 constant first tried.
NEW BLOCKER for the readback: `0x23` ReadMemoryByAddress is refused NRC 0x31 at
default/extended/post-unlock and for every address (incl. 0x00000000) — security
state is irrelevant, so not a security gate. Leading hypothesis: cluster needs
ALFID 0x24 (8-byte req, ISO-TP multi-frame TX) and rejects our single-frame
ALFID 0x14 (ISO-14229: unsupported ALFID → 0x31). read_ipc.py currently sends
ALFID 0x14.
Read: `plans/oncar-trackey-validation-p1.md`
Next (offline, then bench): (1) re-read `FUN_000275d0` ALFID parsing + the order
of its range/session/security checks; (2) implement ISO-TP multi-frame TX in
obdlink.py (STN `STPX`, or FF→FC→CF) so the 8-byte ALFID-0x24 request can be
sent; (3) retry read_ipc.py readback on the car.
Blockers: hardware access — OBDLink EX adapter and the owner's S197 cluster on a
powered bench/vehicle; Phase 1 additionally needs a cluster that already has a
designated track key to confirm the slot type. No phase can run until the adapter
reaches the cluster's diagnostic bus.
Validation: none yet; all evidence is produced on-car per phase.

## Goal
Turn the statically-recovered TracKey designation chain from "recovered" into
"confirmed" against the owner's real instrument cluster, and — only after the
read/validate phases pass and behind an explicit arming gate — perform a key
designation. Each phase produces observable evidence from the existing
`tools/designate/` tools run against the live cluster.

## Scope contract
- **Requested outcome:** Validate on the car that (1) the NVM secret is readable
  and the implied gated key is correct, (2) the gated `0x27` subfunction and
  `FUN_000785f0` transcription match a live exchange, (3) the cluster→PCM
  runtime signal is identified; then optionally designate a key.
- **Named semantic boundary:** the cluster's PATS/SecurityAccess diagnostic
  surface reachable over UDS-on-ISO-TP at request `0x720` / response `0x728`.
- **Explicit inclusions:** `read_ipc.py` readback; a live gated `0x27`
  seed/key/subfunction capture; a passive CAN capture of the cluster→PCM frame;
  an armed designation via `trackey_designate.py`.
- **Explicit exclusions:** PCM-side flashing/validation (other project); any
  write to the cluster other than the Phase 4 designation; committing per-car
  secret/VIN values; MS-CAN bring-up beyond confirming which bus answers.
- **Intent class:** bounded outcome.

## Non-goals
- Validating the PCM `0x27` seed/key live — separate concern, separate module.
- Deriving the NVM secret without reading it — the algorithm is seed-independent;
  the secret is a per-car input, obtained by reading, not by computation.
- Persisting any per-car secret, outcode/incode pair, or VIN in the repo — these
  are private data; only the *fact* of validation and non-identifying structure
  (e.g. which slot-type value marks a track key) are recorded.

## Phase map
**Phase p1 — NVM readback validated**
- Enters when: hardware reaches the cluster bus (adapter initialises, a probe
  `0x23` read returns data); a track-key-bearing cluster is available for the
  slot-type confirmation.
- Done signal: p1 shard Done criteria — `read_ipc.py` returns the PATS block, the
  implied gated key prints, and the track-key slot-type value is observed.
- If it fails: stop and report (wrong bus, gating not reachable, or whitelist
  rejects the read); do not proceed to p2.
- Shard: `plans/oncar-trackey-validation-p1.md`

**Phase p2 — Gated `0x27` crypto validated**
- Enters when: p1 recovered the 3-byte secret for this cluster.
- Done signal: p2 shard Done criteria — a live gated requestSeed/sendKey succeeds
  with the key computed from the secret, and the exact subfunction is recorded.
- If it fails: stop; the transcription or the chosen subfunction is wrong — repair
  `cluster_seedkey.py`/constants under the decision policy, do not proceed to p4.
- Shard: `plans/oncar-trackey-validation-p2.md`

**Phase p3 — Cluster→PCM runtime signal identified**
- Enters when: independent of p1/p2 (passive capture); best run on a car whose
  PCM has TracKey support and a designated key so the signal is present.
- Done signal: p3 shard Done criteria — the arbitration ID and frame the cluster
  sends once a track key is recognised are captured and documented.
- If it fails: record the limitation (signal not observed / ambiguous); p4 does
  not depend on it.
- Shard: `plans/oncar-trackey-validation-p3.md`

**Phase p4 — Key designation (armed, optional)**
- Enters when: p1 and p2 have passed for this cluster, the operator has every
  key on hand, and the physical key to designate is at the antenna.
- Done signal: p4 shard Done criteria — after the armed `0x716b`→present-key→
  `0x716c` sequence, the target key operates as the track key.
- If it fails: stop; a PATS programming error can affect starting — restore from
  the key set on hand and report.
- Shard: `plans/oncar-trackey-validation-p4.md`

## Files touched
- `project.md` — P1, P2, P3 — resolve open items 1–3 with on-car evidence
- `AGENTS.md` — P1, P2, P3 — move confirmed items out of "Open questions"
- `tools/designate/cluster_seedkey.py` — P2 — add a live-validated known-answer
  test vector; drop the "NOT YET VALIDATED" caveat once confirmed
- `tools/designate/trackey_designate.py` — P2 (if the live subfunction differs
  from the `0x3B/0x3C` placeholder), P4 (no change expected; arming only)
- `tools/designate/read_ipc.py` — P1 (only if `TRACKKEY_TYPE_CANDIDATE` proves
  wrong)

## Background findings
All static findings are in `project.md` §8 and `AGENTS.md`. Load-bearing facts the
shards consume, with provenance:
- Diagnostic addressing request `0x720` / response `0x728` (firmware, §8). The bus
  must be confirmed on the car: OBDLink EX is HS-CAN (pins 6/14); if the cluster
  answers only on MS-CAN, a stock EX cable will not see it (`obdlink.py` caveat).
- Gated `0x27` level = Ford incode/outcode; key = `FUN_000785f0`(3-byte NVM secret
  `0x4000103c[0]`,`[1]`, byte@`0x40001024`), seed-independent; cluster checks
  tester key[0]==out[1], key[1]==out[2] (`cluster_seedkey.py`, §8).
- `0x23` ReadMemoryByAddress is supported; whitelist (`FUN_00027710`) covers
  `0x40001008–0x400010e7`; `0x3D` write is unsupported — so the readback is
  inherently non-destructive (§8, `read_ipc.py`).
- `0x716b`/`0x716c` are a key-programming state machine gated only by the
  gated-level unlock (NRC `0x33` if not unlocked); not a second crypto (§8).
- Track-key slot-type candidate `0x55` is unproven statically (`0x40001048` is
  NVM-pointer-written); must be read from a cluster that has a track key (§8).

## Done criteria
- Open items 1 and 2 in `project.md`/`AGENTS.md` are marked confirmed with on-car
  evidence (P1, P2); open item 3 is either resolved or recorded as not observable
  with the reason (P3).
- `cluster_seedkey.py` carries a known-answer vector from a real exchange and no
  longer claims it is unvalidated (P2).
- If P4 is run: the designated key operates as the track key, verified by the
  vehicle's TracKey behaviour; if P4 is declined, the plan still completes on
  P1–P3.

## Parking lot
- MS-CAN adapter/pin-adapter procurement, should the cluster answer only on
  MS-CAN — evidence: `obdlink.py` bus caveat. Disposition: out of scope; revisit
  only if P1 shows no HS-CAN response.
