#!/bin/bash
# Builds the Windows x64 packages into dist/windows-release/:
#   Veil-windows-x64-setup.exe   the installer (Program Files; what in-app updates install)
#   Veil-windows-x64.zip         the portable copy (Proxy mode; TUN needs the installer)
#   SHA256SUMS-windows
# The release workflow runs it on Windows. On a Mac or Linux it cross-builds with cargo-xwin (needs: rustup
# target x86_64-pc-windows-msvc, cargo-xwin, llvm, nasm, nsis). TARGET=x86_64-pc-windows-gnu builds with MinGW.
# Needs tauri-cli 2.12.4 (cargo install tauri-cli --version =2.12.4 --locked).
set -euo pipefail
cd "$(dirname "$0")/.."
# The watcher exports CARGO_TARGET_DIR; this script reads ./target, so a stale exe was shipped before.
unset CARGO_TARGET_DIR
T=${TARGET:-x86_64-pc-windows-msvc}
OUT=target/$T/release

RUNNER=()
BUILD=(cargo build)
case "$(uname -s)-$T" in
  MINGW*|MSYS*|CYGWIN*|*-gnu) ;;
  *) RUNNER=(--runner cargo-xwin); BUILD=(cargo xwin build) ;;
esac

# wintun.dll (the TUN driver) goes into both packages; a package without it would have no TUN mode.
WINTUN=app/src-tauri/resources/wintun.dll
[ -f "$WINTUN" ] || bash app/fetch-wintun.sh

"${BUILD[@]}" --locked --release --target "$T" -p veil-helper -p veil-cli
mkdir -p app/src-tauri/binaries
cp "$OUT/veil-helper.exe" "app/src-tauri/binaries/veil-helper-$T.exe"

rm -rf dist/windows-release dist/Veil-windows "$OUT/bundle/nsis"
mkdir -p dist/windows-release

# The portable program first: the installer build marks its own copy as installed by it (for the updater).
"${BUILD[@]}" --locked --release --target "$T" --features tauri/custom-protocol -p veil-app
mkdir -p dist/Veil-windows
cp "$OUT/veil-app.exe" dist/Veil-windows/Veil.exe
(cd app/src-tauri && cargo tauri build ${RUNNER[@]+"${RUNNER[@]}"} --target "$T" --bundles nsis \
  --config tauri.installer.conf.json -- --locked)
setups=("$OUT"/bundle/nsis/*-setup.exe)
[ "${#setups[@]}" -eq 1 ] && [ -f "${setups[0]}" ] || { echo "ERROR: expected one installer in $OUT/bundle/nsis" >&2; exit 1; }
cp "${setups[0]}" dist/windows-release/Veil-windows-x64-setup.exe

# Guard: never ship a stale exe. These strings exist only in a build with the Windows TUN code.
for marker in "--connect-tun" "wintun.dll"; do
  if ! grep -a -q -- "$marker" dist/Veil-windows/Veil.exe; then
    echo "ERROR: Veil.exe has no '$marker': it is a stale build. Aborting." >&2
    exit 1
  fi
done
cp "$OUT/veil.exe" dist/Veil-windows/veil-cli.exe  # not veil.exe: Windows and macOS file names ignore case
# The app looks for veil-helper.exe next to Veil.exe (core.rs helper_binary).
cp "$OUT/veil-helper.exe" "$WINTUN" dist/Veil-windows/
cp app/windows-kit/README.txt app/windows-kit/*.ps1 dist/Veil-windows/
(
  cd dist
  if command -v pwsh >/dev/null 2>&1; then
    pwsh -NoProfile -Command "Compress-Archive -Path Veil-windows -DestinationPath windows-release/Veil-windows-x64.zip -Force"
  elif command -v ditto >/dev/null 2>&1; then
    ditto -c -k --norsrc --noextattr --keepParent Veil-windows windows-release/Veil-windows-x64.zip
  else
    zip -q -r windows-release/Veil-windows-x64.zip Veil-windows
  fi
  rm -rf Veil-windows
  cd windows-release
  if command -v sha256sum >/dev/null 2>&1; then SUM=(sha256sum); else SUM=(shasum -a 256); fi
  "${SUM[@]}" Veil-windows-x64-setup.exe Veil-windows-x64.zip > SHA256SUMS-windows
  cat SHA256SUMS-windows
)
