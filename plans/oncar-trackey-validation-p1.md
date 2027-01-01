# oncar-trackey-validation-p1 — NVM readback validated

Phase p1 delivers on-car proof that the cluster's PATS state is readable over
`0x23` and that the recovered secret yields a gated key, plus the observed
track-key slot-type value.

## Current state
Current: not started
Next: confirm which bus answers `0x720`, then run `read_ipc.py`
Blockers: hardware access — OBDLink EX adapter connected to the owner's cluster
on a powered bus; a cluster that already has a designated track key for the
slot-type observation (may be the same car if it has a track key, or another).
Validation: none yet.

## Locked decisions
- The tool is read-only: only DiagnosticSessionControl, SecurityAccess (generic),
  and `0x23` reads are issued; `0x3D` is unsupported so no write primitive exists.
  Provenance: `read_ipc.py`, project.md §8. (binding — safety)
- Per-car secret bytes, outcode/incode values, and VIN are NEVER committed or sent
  to any external service. Only the validation outcome and the non-identifying
  slot-type value are recorded. Provenance: project privacy rules (AGENTS.md).
  (binding — privacy)

## Entry conditions
- Adapter initialises against the cluster: `read_ipc.py --port <p>` prints
  `[init] adapter up` and `establish_read_access` reaches an allowed step. If no
  response at `0x720` on HS-CAN, confirm the bus before continuing (the cluster
  may be on MS-CAN — `obdlink.py` caveat); a no-response result is a stop, not a
  phase failure.
- Read gating reachable with extended session + generic `0x27` unlock (the generic
  level reuses the PCM LFSR, `tools/pcm_seedkey.py`). Provenance: §8.
- For the slot-type observation: a cluster with a learned track key; otherwise
  that one sub-result is deferred with its reason, and the secret/key readback
  still completes.

## Work
- Scope trace: DIRECT — the requested readback validation (open items 1, 2-slot).
- Run `tools/designate/read_ipc.py --port <port>` against the cluster; capture the
  full console output to a local, git-ignored scratch file (contains per-car
  data).
- `tools/designate/read_ipc.py` — illustrative: only edit if the observed
  track-key slot type is not `0x55`; update `TRACKKEY_TYPE_CANDIDATE` to the
  observed value. No change if `0x55` is confirmed.
- `project.md` — record that the secret is readable and the implied gated key
  prints (without the secret value), and the confirmed track-key slot-type value;
  move open items 1 (and the slot-type half of 2) toward confirmed.
- `AGENTS.md` — mirror the same outcome in the status snapshot.

## Decisions & findings
- The read recovers the secret, so knowing the secret is not a precondition to
  reading it — the read gating is the general level, not the track-key level (§8).

## Failure modes to anticipate
- Wrong bus (HS vs MS-CAN): no response at `0x720`. Stop and report; this is an
  environment result, not a transcription error.
- Whitelist rejection (NRC `0x31`) on an address inside the PATS block would
  contradict the static whitelist; treat as a finding to investigate, not a retry.
- Secret reads as all-zero → this cluster has not provisioned the gated level;
  record as such (the tool already distinguishes this case).

## Test scope
- Seams: none — this phase runs existing tools and records observations; it
  changes no testable logic. The `read_ipc.py` slicing/`read_block` guard and the
  `in_whitelist` validator already have offline self-tests.
- Covered: `tools/designate/cluster_seedkey.py` self-test — the
  `permute_785f0`/`gated_level_key` vectors the printed key relies on, unchanged.
- New: none.
- Runner: `python3 -I tools/designate/cluster_seedkey.py` (offline, already green).
- None beyond this: no production logic changes unless the slot-type edit is
  needed, which is a constant value, not new behaviour.

## Done criteria
- `read_ipc.py` returns the PATS block and prints a non-zero secret and an implied
  gated key (observed in the captured output).
- The track-key slot-type value is observed on a track-key-bearing cluster (or the
  sub-result is explicitly deferred with its reason).
- `project.md`/`AGENTS.md` updated with the outcome (no per-car values committed);
  privacy scan clean before any commit.
