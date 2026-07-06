#!/bin/sh
# Fake helper simulating an unavailable on-device model (exit code 2).
cat >/dev/null
echo "MODEL_UNAVAILABLE: test" >&2
exit 2
