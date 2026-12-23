#!/bin/bash
# Downloads the Wintun driver DLL (amd64) into app/src-tauri/resources/wintun.dll.
# Veil's helper loads it from its own folder; build-windows.sh puts it into the installer and the zip.
set -euo pipefail

URL="https://www.wintun.net/builds/wintun-0.14.1.zip"
EXPECTED="07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51"
DIR="$(cd "$(dirname "$0")" && pwd)/src-tauri/resources"
mkdir -p "$DIR"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
if ! curl -fL --retry 3 -o "$work/wintun.zip" "$URL"; then
  echo "failed to download $URL" >&2
  exit 1
fi

if command -v shasum >/dev/null 2>&1; then
  actual="$(shasum -a 256 "$work/wintun.zip" | cut -d' ' -f1)"
else
  actual="$(sha256sum "$work/wintun.zip" | cut -d' ' -f1)"
fi
echo "sha256 of the archive: $actual"
# The DLL is loaded by the helper service, which runs as SYSTEM: only the known archive will do.
if [ "$actual" != "$EXPECTED" ]; then
  echo "error: sha256 differs from the expected $EXPECTED" >&2
  exit 1
fi

DLL="wintun/bin/amd64/wintun.dll"
# Git Bash does not always ship unzip; Python can read the archive as well.
if command -v unzip >/dev/null 2>&1; then
  unzip -q -o "$work/wintun.zip" "$DLL" -d "$work/x" || { echo "wintun.dll not found in the archive" >&2; exit 1; }
else
  PY="$(command -v python3 || command -v python)" || { echo "need unzip or python to unpack wintun" >&2; exit 1; }
  "$PY" -c 'import sys, zipfile; zipfile.ZipFile(sys.argv[1]).extract(sys.argv[2], sys.argv[3])' \
    "$work/wintun.zip" "$DLL" "$work/x" || { echo "wintun.dll not found in the archive" >&2; exit 1; }
fi
# A broken download must not replace a working file.
if [ "$(wc -c < "$work/x/wintun/bin/amd64/wintun.dll")" -lt 10000 ]; then
  echo "wintun.dll looks too small" >&2
  exit 1
fi
tmp="$(mktemp "$DIR/.wintun.dll.XXXXXX")"
cp "$work/x/wintun/bin/amd64/wintun.dll" "$tmp"
mv -f "$tmp" "$DIR/wintun.dll"
echo "ok: wintun.dll ($(wc -c < "$DIR/wintun.dll") bytes)"
