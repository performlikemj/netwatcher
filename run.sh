#!/bin/bash
# Netwatcher launcher - requires sudo for packet capture on macOS

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
VENV="$SCRIPT_DIR/.venv/bin"
INTERFACE="${NETWATCH_IF:-en0}"
PORT="${NETWATCH_PORT:-8080}"

# Check if running as root
if [ "$EUID" -ne 0 ]; then
    echo "Packet capture requires root. Re-running with sudo..."
    exec sudo NETWATCH_IF="$INTERFACE" "$VENV/uvicorn" netwatcher.api:app --port "$PORT" --reload
else
    exec NETWATCH_IF="$INTERFACE" "$VENV/uvicorn" netwatcher.api:app --port "$PORT" --reload
fi
