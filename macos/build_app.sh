#!/bin/bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
APP_BUNDLE="$ROOT_DIR/macos/Netwatcher.app"
RESOURCES_DIR="$APP_BUNDLE/Contents/Resources"
APP_DIR="$RESOURCES_DIR/app"
VENV_DIR="$RESOURCES_DIR/venv"

if [ ! -d "$APP_BUNDLE" ]; then
  echo "App bundle not found at $APP_BUNDLE" >&2
  exit 1
fi

rm -rf "$APP_DIR"
mkdir -p "$APP_DIR"

cp -R "$ROOT_DIR/src" "$APP_DIR/"
cp "$ROOT_DIR/pyproject.toml" "$APP_DIR/"
cp "$ROOT_DIR/README.md" "$APP_DIR/"

python3 -m venv "$VENV_DIR"
"$VENV_DIR/bin/pip" install --upgrade pip
"$VENV_DIR/bin/pip" install "$APP_DIR"

echo "Build complete: $APP_BUNDLE"
