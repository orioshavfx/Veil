#!/bin/sh
# One-line installer for Veil on Linux (x86_64):
#   curl -fsSL https://raw.githubusercontent.com/orioshavfx/Veil/main/install.sh | sh
#
# Installs the .deb package via apt on Debian/Ubuntu-based systems, or the .AppImage
# (with a launcher in ~/.local/bin/veil and a desktop menu entry) elsewhere.
# Optional environment variables:
#   VEIL_METHOD=deb|appimage   Force a specific package format
#   VEIL_VERSION=v2.1.0-beta.1 Install a specific release tag instead of latest (also a pre-release)
set -eu

REPO="orioshavfx/Veil"

say() { printf '%s\n' "$*"; }
err() { printf 'Error: %s\n' "$*" >&2; exit 1; }

need_cmd() {
    command -v "$1" >/dev/null 2>&1
}

fetch() {
    url="$1"
    out="${2:-}"
    if need_cmd curl; then
        if [ -n "$out" ]; then
            curl -fL --progress-bar -o "$out" "$url"
        else
            curl -fsSL -H "Accept: application/vnd.github+json" "$url"
        fi
    elif need_cmd wget; then
        if [ -n "$out" ]; then
            wget -q --show-progress -O "$out" "$url"
        else
            wget -qO- --header="Accept: application/vnd.github+json" "$url"
        fi
    else
        err "curl or wget is required"
    fi
}

[ "$(uname -s)" = "Linux" ] || err "this installer is for Linux (macOS: brew install --cask orioshavfx/veil/veil)"

ARCH="$(uname -m)"
case "$ARCH" in
    x86_64|amd64) ;;
    *) err "unsupported architecture: $ARCH (prebuilt Linux packages are x86_64 only)" ;;
esac

if [ -n "${VEIL_VERSION:-}" ]; then
    API_URL="https://api.github.com/repos/$REPO/releases/tags/$VEIL_VERSION"
else
    API_URL="https://api.github.com/repos/$REPO/releases/latest"
fi

say "Checking latest Veil release..."
RELEASE_JSON="$(fetch "$API_URL")" || err "could not fetch release metadata from $API_URL"

# Normalize JSON to one key-value pair per line so parsing works on both compact and pretty JSON.
TAG="$(printf '%s' "$RELEASE_JSON" | tr ',' '\n' | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"
URLS="$(printf '%s' "$RELEASE_JSON" | tr ',' '\n' | sed -n 's/.*"browser_download_url"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p')"

[ -n "$TAG" ] || err "could not parse release tag from GitHub API response"

DEB_URL="$(printf '%s\n' "$URLS" | grep '\.deb$' | head -n 1 || true)"
APPIMAGE_URL="$(printf '%s\n' "$URLS" | grep '\.AppImage$' | head -n 1 || true)"
SUMS_URL="$(printf '%s\n' "$URLS" | grep '/SHA256SUMS-linux$' | head -n 1 || true)"

METHOD="${VEIL_METHOD:-}"
if [ -z "$METHOD" ]; then
    if need_cmd apt-get && need_cmd dpkg && [ -n "$DEB_URL" ]; then
        METHOD="deb"
    elif [ -n "$APPIMAGE_URL" ]; then
        METHOD="appimage"
    elif [ -n "$DEB_URL" ]; then
        METHOD="deb"
    else
        err "release $TAG has no Linux packages. See https://github.com/$REPO/releases, and set VEIL_VERSION to a release that has them (a pre-release, say)"
    fi
fi

case "$METHOD" in
    deb)
        [ -n "$DEB_URL" ] || err "no .deb package found in release $TAG"
        ASSET_URL="$DEB_URL"
        ;;
    appimage)
        [ -n "$APPIMAGE_URL" ] || err "no .AppImage package found in release $TAG"
        ASSET_URL="$APPIMAGE_URL"
        ;;
    *)
        err "unknown VEIL_METHOD='$METHOD' (expected 'deb' or 'appimage')"
        ;;
esac

ASSET_NAME="$(basename "$ASSET_URL")"
TMPDIR="$(mktemp -d)"
trap 'rm -rf "$TMPDIR"' EXIT INT TERM

say "Downloading Veil $TAG ($ASSET_NAME)..."
fetch "$ASSET_URL" "$TMPDIR/$ASSET_NAME"

[ -n "$SUMS_URL" ] || err "release $TAG has no SHA256SUMS-linux, so the download cannot be checked"
need_cmd sha256sum || err "sha256sum is required to check the download"
{
    say "Verifying SHA-256 checksum..."
    fetch "$SUMS_URL" "$TMPDIR/SHA256SUMS-linux"
    EXPECTED="$(awk -v name="$ASSET_NAME" '
        {
            f = $2
            sub(/^\*\.\//, "", f)
            sub(/^\.\//, "", f)
            sub(/^\*/, "", f)
            if (f == name) { print $1; exit }
        }
    ' "$TMPDIR/SHA256SUMS-linux")"
    [ -n "$EXPECTED" ] || err "checksum for $ASSET_NAME not found in SHA256SUMS-linux"
    ACTUAL="$(sha256sum "$TMPDIR/$ASSET_NAME" | awk '{print $1}')"
    [ "$ACTUAL" = "$EXPECTED" ] || err "checksum mismatch for $ASSET_NAME (expected $EXPECTED, got $ACTUAL)"
}

if [ "$METHOD" = "deb" ]; then
    # To dpkg 2.1.0-beta.1 is newer than 2.1.0, so going from a pre-release to its release is a "downgrade".
    if [ "$(id -u)" -eq 0 ]; then
        apt-get update
        apt-get install -y --allow-downgrades "$TMPDIR/$ASSET_NAME"
    elif need_cmd sudo; then
        sudo apt-get update
        sudo apt-get install -y --allow-downgrades "$TMPDIR/$ASSET_NAME"
    else
        err "root privileges are required to install .deb (install sudo, run as root, or use VEIL_METHOD=appimage)"
    fi
    say ""
    say "Veil $TAG installed."
    say "Open Veil from your application menu or run: veil-app"
    exit 0
fi

# AppImage installation (user-local by default, system-wide if run as root).
if [ "$(id -u)" -eq 0 ]; then
    DATA_DIR="/usr/local/share/veil"
    BIN_DIR="/usr/local/bin"
    APP_DIR="/usr/local/share/applications"
else
    DATA_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/veil"
    BIN_DIR="$HOME/.local/bin"
    APP_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/applications"
fi

mkdir -p "$DATA_DIR" "$BIN_DIR" "$APP_DIR"
APPIMAGE_DEST="$DATA_DIR/Veil.AppImage"
LAUNCHER="$BIN_DIR/veil"

cp "$TMPDIR/$ASSET_NAME" "$APPIMAGE_DEST"
chmod 755 "$APPIMAGE_DEST"

cat <<EOF > "$LAUNCHER"
#!/bin/sh
APP="$APPIMAGE_DEST"
# "Launch Veil when I log in" starts this script, not the AppImage's temporary mount.
export VEIL_LAUNCHER="$LAUNCHER"
# Without FUSE the AppImage unpacks itself. Set as a variable, so that a restart after an update does too.
if [ ! -r /dev/fuse ] ||
   { command -v ldconfig >/dev/null 2>&1 && ! ldconfig -p 2>/dev/null | grep -q 'libfuse\.so\.2'; }; then
    export APPIMAGE_EXTRACT_AND_RUN=1
fi
exec "\$APP" "\$@"
EOF
chmod 755 "$LAUNCHER"

cat <<EOF > "$APP_DIR/dev.veil.app.desktop"
[Desktop Entry]
Type=Application
Name=Veil
Comment=VPN / proxy client
Exec="$LAUNCHER" %U
Icon=network-vpn
Terminal=false
Categories=Network;Utility;
StartupWMClass=veil-app
EOF

if need_cmd update-desktop-database; then
    update-desktop-database "$APP_DIR" >/dev/null 2>&1 || true
fi

say ""
say "Veil $TAG installed to $APPIMAGE_DEST"
say "Launcher: $LAUNCHER"
case ":${PATH:-}:" in
    *":$BIN_DIR:"*)
        say "Open Veil from your application menu or run: veil"
        ;;
    *)
        say "Open Veil from your application menu, or add $BIN_DIR to PATH and run: veil"
        ;;
esac
