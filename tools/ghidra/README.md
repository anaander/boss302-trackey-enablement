# Cluster (IPC) firmware — PowerPC VLE disassembly

Tooling to reproduce the disassembly of the instrument-cluster application
(`14C026`) described in `project.md` §8. The cluster MCU is an NXP/Freescale
**MPC5xxx (Power Architecture e200 core)** running **PowerPC VLE**, big-endian.

The firmware binaries themselves are **not** in this repo (they are owner dumps,
git-ignored). Supply the flattened `14C026` application image yourself:

- Flatten the `14C026` VBF part to a raw image loaded at base `0x08000`.
- Reference image used in the notes: the CG group's `14C026-BG`, 1,015,808 bytes,
  SHA-256 `2cf2ba3bd076ed7abcda19511962472a05796d4db6fe6f29168e0f53dadff6c8`.

## Why the extra steps

Ghidra's `PowerPC:BE:64:VLE-32addr` language **defaults to non-VLE PowerPC** and
will mis-decode this image. The `vle` context register must be set to `1` over the
image before disassembly. `MakeFuncs.java` does that, then seeds disassembly from
the function entries (VLE `e_bl` call targets) so auto-analysis can propagate.

## Usage

Requires Ghidra 12.x (provides `analyzeHeadless`) and Python 3. Point
`GHIDRA_HEADLESS` at the headless launcher if it is not on `PATH`, and make sure a
JDK is available (`JAVA_HOME`).

```sh
# 1) + 2): generate entries, import as VLE, set vle=1, seed, auto-analyze
GHIDRA_HEADLESS=/path/to/support/analyzeHeadless \
  ./run_headless.sh /path/to/cg_app.bin 0x8000

# then run any analysis script against the saved project it prints, e.g.:
analyzeHeadless <proj> ipc -process cg_app.bin -noanalysis \
  -scriptPath "$PWD" -postScript Decompile.java 0x2618a 0x26508
```

## Files

- `gen_entries.py`  — extract VLE `e_bl` function-entry addresses from the flat
  image (`gen_entries.py <app.bin> <base_hex> [out.txt]`).
- `MakeFuncs.java`  — preScript: set `vle=1` over the image, disassemble + create
  functions at the entries (arg 0 = entries file; default `entries.txt`).
- `Decompile.java`  — postScript: decompile the function(s) containing the given
  address args, printing C.
- `FindJumps.java`  — postScript: list bounded computed-jump (`se_bctr`) dispatchers
  with their bound and the preceding instructions.
- `DumpDispatch.java` — postScript: recover each dispatcher's jump-table base and
  dump handler pointers (used to trace the UDS service table to its `0x27` entry).
- `FindNegResp.java` — postScript: locate the UDS dispatcher / negative-response
  builder by the set of immediates each function loads (the `0x7F` neg-response SID
  with the generic NRCs `0x11/0x12/0x13`). This is what reliably found the real
  dispatcher, `FUN_000143ae` — see `project.md` §8.
- `DecompileAt.java` — postScript: like `Decompile.java`, but first disassembles +
  creates a function at each address if one is not already defined (handy for
  following thunks and pointer-table targets). The saved project carries the
  `vle=1` context, so new disassembly decodes as VLE.
- `vle_check.py`    — standalone (no Ghidra): reproduce the VLE evidence — `e_bl`
  call-target clustering and the `e_stwu r1` (`0x1821`) prologue fraction.
- `run_headless.sh` — convenience wrapper for the import + seed + analyze step.
