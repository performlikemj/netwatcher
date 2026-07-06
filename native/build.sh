#!/usr/bin/env bash
# Build the Netwatcher on-device AI report helper.
# Runnable from the repo root or from native/.
set -euo pipefail

# Resolve paths relative to this script so it works from any cwd.
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC="$SCRIPT_DIR/nw-ai-report.swift"
OUT_DIR="$SCRIPT_DIR/bin"
OUT="$OUT_DIR/nw-ai-report"

if ! command -v swiftc >/dev/null 2>&1; then
    echo "ERROR: swiftc not found on PATH. Install the Xcode command line tools (xcode-select --install)." >&2
    exit 1
fi

if [ ! -f "$SRC" ]; then
    echo "ERROR: source not found: $SRC" >&2
    exit 1
fi

mkdir -p "$OUT_DIR"

echo "Compiling $SRC -> $OUT"
if ! swiftc -O -parse-as-library -o "$OUT" "$SRC"; then
    echo "ERROR: compilation failed. See swiftc output above." >&2
    exit 1
fi

echo "Build succeeded: $OUT"
