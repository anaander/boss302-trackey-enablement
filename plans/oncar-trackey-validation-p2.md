# oncar-trackey-validation-p2 — Gated 0x27 crypto validated

Phase p2 delivers a live gated-level SecurityAccess exchange that confirms the
exact `0x27` subfunction and the `FUN_000785f0` transcription, using the secret
recovered in p1.

## Current state
Current: not started
Next: identify the gated subfunction, then exchange seed/key on the car
Blockers: hardware access (as p1); requires p1's recovered 3-byte secret for this
same cluster.
Validation: none yet.

## Locked decisions
- The gated-level key is computed from the NVM secret, not the session seed; the
  cluster checks tester key[0]==out[1], key[1]==out[2] where out =
  `permute_785f0(secret)`. Provenance: `cluster_seedkey.py`, project.md §8.
  (binding — the contract under test)
- No cluster write in this phase. A successful gated unlock changes unlock state
  only; programming routines (`0x716b`/`0x716c`) are Phase 4. (binding — safety)
- Secret/seed/key values from the exchange are private per-car data: not
  committed. Only a derived known-answer vector that does not expose the secret,
  or the confirmation itself, is recorded. Provenance: privacy rules. (binding)

## Entry conditions
- p1 complete: the 3-byte secret (`0x4000103c[0]`,`[1]`, byte@`0x40001024`) is
  known for this cluster.
- The gated level is provisioned (p1 showed a non-zero gate pair `0x40001040`);
  if not provisioned, this phase cannot run on this cluster — stop with that
  result.
- The exact requestSeed/sendKey subfunction pair is selected via the firmware
  match table `0x96cb8`; `trackey_designate.py` currently uses placeholder
  `0x3B/0x3C`. Confirm the real pair on the car: the requestSeed that answers
  `67 <sf> <3-byte outcode>` and sets the `0x55` state is the track-key level.
  Provenance: §8, `trackey_designate.py` GATED_REQUEST/SEND comment.

## Work
- Scope trace: DIRECT — validates open item 2 (the crypto + subfunction).
- Determine the gated subfunction (probe requestSeed subfunctions flagged in the
  `0x96cb8` mapping; the one returning a 3-byte outcode and arming the `0x55`
  state is it). Record it.
- Using p1's secret, compute `gated_level_key(secret)` and perform
  requestSeed→sendKey at that subfunction; a positive `0x67` sendKey response (no
  NRC `0x35` invalidKey) confirms the transcription.
- `tools/designate/trackey_designate.py` — binding if the real subfunction differs
  from `0x3B/0x3C`: set `GATED_REQUEST`/`GATED_SEND` to the confirmed values and
  update the comment from "starting point / confirm on car" to the provenance.
- `tools/designate/cluster_seedkey.py` — drop the "NOT YET VALIDATED" caveat in
  the module docstring and record the non-secret validation fact (date +
  confirmed subfunction). Do NOT add any secret-derived vector: the outcode/key
  are functions of the per-car secret and must not be committed. The existing
  offline `permute_785f0` spot vectors (published non-secret inputs) stay as the
  self-test.
- `project.md` — mark open item 2 confirmed with the (non-secret) evidence:
  subfunction value and "validated against a live pair".
- `AGENTS.md` — move open item 2 out of "Open questions" in the status snapshot.

## Decisions & findings
- If sendKey returns NRC `0x35`, the transcription or the secret is wrong: do not
  loop attempts (the cluster may count attempts — NRC `0x36`/`0x37`). Re-derive
  from the disassembly; this is a repair under the decision policy, not a retry.

## Failure modes to anticipate
- Attempt-limiting: repeated wrong keys can lock the level for a delay (NRC `0x37`)
  or exceed attempts (NRC `0x36`). Compute once, send once; if wrong, stop.
- Subfunction ambiguity: more than one gated level exists; pick the one that both
  returns a 3-byte outcode and arms `0x55`, not merely any non-generic level.

## Test scope
- Seams: the gated-level key contract (`gated_level_key` → the two bytes the
  cluster compares).
- Covered: `tools/designate/cluster_seedkey.py` self-test — existing
  `permute_785f0` spot vectors (published non-secret inputs), unchanged; they
  remain the offline proof and keep passing after the docstring edit.
- New: none — the live exchange is the external validation; it is recorded as
  prose (date + subfunction), not as a committed secret-derived vector.
- Runner: `python3 -I tools/designate/cluster_seedkey.py`.

## Done criteria
- A live gated requestSeed→sendKey at the confirmed subfunction returns a positive
  response with the key computed from p1's secret (observed).
- The confirmed subfunction is recorded; `trackey_designate.py` constants match it.
- `cluster_seedkey.py` self-test (with the added vector) passes; no per-car secret
  is committed; privacy scan clean.
