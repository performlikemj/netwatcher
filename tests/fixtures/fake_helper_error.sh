#!/bin/sh
# Fake helper simulating a generation error (exit code 3).
cat >/dev/null
echo "MODEL_ERROR: boom" >&2
exit 3
