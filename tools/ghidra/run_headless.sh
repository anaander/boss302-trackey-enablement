#!/usr/bin/env bash
# Reproduce the VLE disassembly of the cluster 14C026 application.
#
# Usage: run_headless.sh <app.bin> [base_hex]      (base defaults to 0x8000)
#
# Requires Ghidra 12.x and a JDK. Set GHIDRA_HEADLESS to the analyzeHeadless
# launcher if it is not on PATH, and JAVA_HOME if Ghidra cannot find a JDK.
set -euo pipefail

APP="${1:?usage: run_headless.sh <app.bin> [base_hex]}"
BASE="${2:-0x8000}"
HEADLESS="${GHIDRA_HEADLESS:-analyzeHeadless}"
HERE="$(cd "$(dirname "$0")" && pwd)"
PROJDIR="$(mktemp -d)/proj"
mkdir -p "$PROJDIR"

# 1) VLE function entries (e_bl call targets) to seed disassembly
python3 "$HERE/gen_entries.py" "$APP" "$BASE" "$HERE/entries.txt"

# 2) import as VLE, set vle=1, seed entries, auto-analyze
"$HEADLESS" "$PROJDIR" ipc \
  -import "$APP" \
  -processor "PowerPC:BE:64:VLE-32addr" \
  -loader BinaryLoader -loader-baseAddr "$BASE" \
  -scriptPath "$HERE" \
  -preScript MakeFuncs.java "$HERE/entries.txt"

echo
echo "Project saved at: $PROJDIR"
echo "Run further analysis against it, e.g.:"
echo "  $HEADLESS $PROJDIR ipc -process $(basename "$APP") -noanalysis \\"
echo "    -scriptPath $HERE -postScript Decompile.java 0x<addr>"
