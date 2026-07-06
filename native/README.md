# nw-ai-report

On-device Apple Foundation Models CLI helper. Reads a prompt from stdin and
writes a GitHub-flavored Markdown network-security report to stdout using the
macOS system language model (macOS 26+, Apple Intelligence enabled).

## Build

```bash
native/build.sh   # compiles to native/bin/nw-ai-report
```

## Exit codes

- `0` success — Markdown report on stdout
- `2` model unavailable — `MODEL_UNAVAILABLE: <reason>` on stderr
- `3` generation error — `MODEL_ERROR: <error>` on stderr

## Example

```bash
echo "3 port-scan alerts from 192.168.1.50. Summarize." | native/bin/nw-ai-report
```
