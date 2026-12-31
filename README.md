# Boss 302 TracKey enablement

Notes on the **second half of TracKey**: designating one ignition key as the
"track key" (the step Ford runs from IDS with a VCM/VCM II), and whether it can
be logged from the CAN bus or emulated.

Separate from the calibration/VBF work in *Boss302 Trackey*. No binaries are
kept here; PCM addresses refer to the firmware images in that project.

See [project.md](project.md) for findings and open items.

## Contents

| Path | What |
|---|---|
| `project.md` | Findings: the PCM's UDS stack, the `0x27` seed/key algorithm, the NVM channels, and where the designation may live |
| `tools/pcm_seedkey.py` | Reference implementation of the PCM diagnostic SecurityAccess seed → key |

## Seed/key tool

```
python3 tools/pcm_seedkey.py <seed-hex> [level]
```

e.g. `python3 tools/pcm_seedkey.py 123456 3` → `level 3  seed 123456  key 36163B`.

**Not yet validated against a live seed/key pair** — confirm with one logged
IDS SecurityAccess exchange before relying on it.

## Status

The PCM's UDS + SecurityAccess stack and a hash-bound 128-byte NVM record are
mapped. Whether the track-key designation is stored in the PCM or the
instrument cluster is **not yet proven** — a CAN capture of a real designation,
or the cluster firmware, would settle it.
