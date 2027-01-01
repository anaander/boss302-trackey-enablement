# oncar-trackey-validation-p4 — Key designation (armed, optional)

Phase p4 performs an actual track-key designation on the owner's cluster, using
the validated unlock from p1/p2, behind an explicit arming gate. This is the
irreversible step and is optional: the plan completes on p1–p3 if p4 is declined.

## Current state
Current: not started
Next: only after p1 and p2 pass for this cluster and every key is on hand
Blockers: hardware access (as p1/p2); p1+p2 passed for THIS cluster; the operator
has every existing key present (programming can relearn the key set) and the key
to designate is at the transponder antenna.
Validation: none yet.

## Locked decisions
- Writes are hard-gated in `trackey_designate.py`: the `0x716b`/`0x716c`
  startRoutine calls run only with `--crypto-validated` AND a confirmed gated
  unlock (`gated_access is True`); `--crypto-validated` requires `--secret`.
  Provenance: `trackey_designate.py`, project.md §7. (binding — safety)
- Never arm on an unvalidated transcription: p2 must have confirmed the gated key
  against a live pair first. Provenance: §7, AGENTS.md working agreements.
  (binding — safety)
- The physical key must be present; no command substitutes for it (the key is
  learned at the antenna). Provenance: §8. (binding — behaviour under test)

## Entry conditions
- p1 complete (secret known) and p2 complete (gated `0x27` validated live, the
  `GATED_REQUEST`/`GATED_SEND` constants confirmed).
- The operator confirms: every existing key is on hand; the key to designate is at
  the antenna; a restore path exists (the key set can be relearned).
- Running with `--secret <p1 secret>` and `--crypto-validated`.

## Work
- Scope trace: DIRECT — the requested designation outcome.
- `tools/designate/trackey_designate.py` — no code change expected; run armed:
  `python3 trackey_designate.py --port <port> --secret <secret> --crypto-validated`.
  The flow: session `0x10` extended → generic unlock → gated unlock (secret) →
  `0x716b` enter programming → present/cycle the key at the antenna → `0x716c`
  commit.
- If p2 left a subfunction/constant change, it is already in the file; p4 only
  exercises it.

## Decisions & findings
- `0x716b` returns NRC `0x13` if 8 keys are already present (`FUN_0007a318`
  counts slots): the key set is full; the operator must remove a key first. NRC
  `0x33` means the gated unlock did not take — return to p2, do not force.

## Failure modes to anticipate
- Programming error leaving the car hard to start: mitigated by having every key
  on hand to relearn, and by p1/p2 validation preceding any write. If the commit
  (`0x716c`) fails, stop and re-present the known key set; report rather than
  retry blindly.
- Wrong key at the antenna: the wrong key is designated. Operator confirms the
  intended key is the one present before `0x716c`.

## Test scope
- Seams: none — this phase exercises the existing, already-tested command against
  hardware; it adds no testable logic. The arming gate and sequence already have
  offline coverage (the synthetic designate/readback tests).
- New: none.
- Runner: none (hardware procedure). Evidence is the vehicle's TracKey behaviour.

## Done criteria
- After the armed sequence, the designated key operates as the track key, verified
  by the vehicle's documented TracKey behaviour (the intended engine/feature
  response with that key).
- No per-car secret committed; if p4 is declined, this is recorded and the plan
  still completes on p1–p3.
