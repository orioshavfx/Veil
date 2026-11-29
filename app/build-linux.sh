#!/bin/bash
# Builds Linux packages into dist/ (.deb, .AppImage, SHA256SUMS-linux).
# Needs: Rust 1.90+, tauri-cli 2.12.4, libwebkit2gtk-4.1-dev, libappindicator3-dev,
# librsvg2-dev, patchelf, libssl-dev, libgtk-3-dev.
set -euo pipefail
cd "$(dirname "$0")/.."
TRIPLE=$(rustc -vV | awk '/^host:/{print $2}')
VERSION=$(python3 -c 'import json; print(json.load(open("app/src-tauri/tauri.conf.json"))["version"])')

cargo build --release -p veil-helper --locked
mkdir -p app/src-tauri/binaries
cp target/release/veil-helper "app/src-tauri/binaries/veil-helper-$TRIPLE"

# Ubuntu 24.04 compatibility for AppImage (linuxdeploy without FUSE / .relr.dyn strip).
export NO_STRIP=true
export APPIMAGE_EXTRACT_AND_RUN=1

has_runner_args=0
for a in "$@"; do [ "$a" = "--" ] && has_runner_args=1; done
if [ "$has_runner_args" = 1 ]; then
  (cd app/src-tauri && cargo tauri build --bundles deb,appimage "$@" --locked)
else
  (cd app/src-tauri && cargo tauri build --bundles deb,appimage "$@" -- --locked)
fi

rm -rf dist/linux && mkdir -p dist/linux
shopt -s nullglob
debs=(target/release/bundle/deb/*.deb)
appimages=(target/release/bundle/appimage/*.AppImage)
if [ "${#debs[@]}" -eq 0 ] && [ "${#appimages[@]}" -eq 0 ]; then
  echo "ERROR: no Linux bundle produced in target/release/bundle/" >&2
  exit 1
fi
for f in "${debs[@]}" "${appimages[@]}"; do
  cp "$f" dist/linux/
done

(
  cd dist/linux
  sha256sum ./*.deb ./*.AppImage 2>/dev/null > SHA256SUMS-linux || true
  cat SHA256SUMS-linux
)

echo "Veil $VERSION (Linux):"
for f in dist/linux/*; do
  [ -e "$f" ] && echo "  $f ($(du -sh "$f" | cut -f1))"
done
