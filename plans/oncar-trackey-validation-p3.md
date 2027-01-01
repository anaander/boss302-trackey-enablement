# oncar-trackey-validation-p3 — Cluster→PCM runtime signal identified

Phase p3 delivers the arbitration ID and frame content the cluster broadcasts
once a track key is recognised — open item 3, the one remaining static unknown —
via passive CAN capture.

## Current state
Current: not started
Next: passively capture the cluster bus across a key-on with a track key present
Blockers: hardware access — a CAN capture device (the OBDLink EX in monitor/sniff
mode, or a dedicated logger) on the cluster bus; ideally a car whose PCM has
TracKey support and a designated track key, so the recognised-key signal is
actually emitted.
Validation: none yet.

## Locked decisions
- Passive only: this phase transmits nothing to the cluster or PCM; it observes.
  Provenance: safety — the signal is a broadcast, not a command to issue.
  (binding — safety)
- No VIN or per-car identifier extracted from the capture is committed; only the
  arbitration ID and the (non-identifying) frame structure/semantics are
  recorded. Provenance: privacy rules. (binding — privacy)

## Entry conditions
- A capture tool that can monitor all traffic on the bus the cluster uses
  (confirmed in p1). In ELM/STN terms, a monitor mode (e.g. `ATMA`) or a separate
  logger; timestamps on.
- Best evidence needs a vehicle state where a track key is recognised: PCM with
  TracKey support installed and a designated key, key-on. Without that state the
  signal may be absent — record that limitation rather than inferring the frame.

## Work
- Scope trace: DIRECT — resolves open item 3.
- Capture a full key-off→key-on→running window on the cluster bus with a track key
  present, and a matching window with a normal key, to diff for the
  track-key-dependent frame.
- Identify the arbitration ID and the byte(s) that differ with a recognised track
  key; cross-reference the cluster firmware TX path if needed (static, in the
  existing disassembly) to name the field.
- `project.md` — document open item 3: the arbitration ID and the frame/field,
  or, if not observable, the limitation and what state would be needed to observe
  it.
- `AGENTS.md` — reflect item 3's resolution (or recorded limitation) in the status
  snapshot.

## Decisions & findings
- The PCM decision logic (how the PCM consumes the signal) remains a PCM-side
  concern (other project); this phase scopes only the cluster's emission.

## Failure modes to anticipate
- Signal absent because the car lacks TracKey support or a designated key: the
  diff shows nothing track-key-specific. This is a recorded limitation, not a
  failure of the method.
- Bus volume makes the diff noisy: use the two-capture diff (track vs normal key)
  and firmware TX cross-reference to isolate the frame.

## Test scope
- Seams: none — documentation of an observed bus frame; no repo logic changes.
- New: none.
- Runner: none (no testable logic). The evidence is the capture and the diff.

## Done criteria
- The cluster→PCM track-key arbitration ID and frame/field are documented in
  `project.md`/`AGENTS.md` (open item 3 resolved), OR the item is recorded as not
  observable with the precise vehicle state that would be required.
- No VIN/per-car identifier committed; privacy scan clean.
