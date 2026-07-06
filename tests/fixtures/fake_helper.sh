#!/bin/sh
# Fake nw-ai-report helper: reads the prompt on stdin (discarded) and echoes a
# canned Markdown report wrapped in code fences to exercise fence stripping.
cat >/dev/null
cat <<'EOF'
```markdown
# Network Security Report

Everything looks nominal on your home network.

## Needs review
- No high-severity alerts in the period.
```
EOF
exit 0
