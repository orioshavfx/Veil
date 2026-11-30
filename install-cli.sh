#!/bin/sh
# One-line installer for Veil headless CLI on Linux servers (x86_64, static musl, <25 MB RAM):
#   curl -fsSL https://raw.githubusercontent.com/orioshavfx/Veil/main/install-cli.sh | sh
set -eu

REPO="orioshavfx/Veil"
say() { printf '%s\n' "$*"; }
err() { printf 'Error: %s\n' "$*" >&2; exit 1; }
need_cmd() { command -v "$1" >/dev/null 2>&1; }

[ "$(uname -s)" = "Linux" ] || err "this installer is for Linux servers"
ARCH="$(uname -m)"
case "$ARCH" in
    x86_64|amd64) ;;
    *) err "unsupported architecture: $ARCH (prebuilt CLI is x86_64 only)" ;;
esac

if [ -n "${VEIL_VERSION:-}" ]; then
    API_URL="https://api.github.com/repos/$REPO/releases/tags/$VEIL_VERSION"
else
    API_URL="https://api.github.com/repos/$REPO/releases/latest"
fi

say "Checking latest Veil CLI release..."
RELEASE_JSON="$(curl -fsSL -H "Accept: application/vnd.github+json" "$API_URL")" || err "failed to fetch $API_URL"
TAG="$(printf '%s' "$RELEASE_JSON" | tr ',' '\n' | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"
URLS="$(printf '%s' "$RELEASE_JSON" | tr ',' '\n' | sed -n 's/.*"browser_download_url"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p')"

CLI_URL="$(printf '%s\n' "$URLS" | grep 'veil-cli-linux-x86_64\.tar\.gz$' | head -n 1 || true)"
SUMS_URL="$(printf '%s\n' "$URLS" | grep '/SHA256SUMS-cli$' | head -n 1 || true)"
[ -n "$CLI_URL" ] || err "veil-cli-linux-x86_64.tar.gz not found in release $TAG"

TMPDIR="$(mktemp -d)"
trap 'rm -rf "$TMPDIR"' EXIT INT TERM

say "Downloading Veil CLI $TAG..."
curl -fL --progress-bar -o "$TMPDIR/veil-cli.tar.gz" "$CLI_URL"

if [ -n "$SUMS_URL" ] && need_cmd sha256sum; then
    say "Verifying SHA-256 checksum..."
    curl -fsSL -o "$TMPDIR/SHA256SUMS-cli" "$SUMS_URL"
    EXPECTED="$(awk '/veil-cli-linux-x86_64\.tar\.gz/{print $1; exit}' "$TMPDIR/SHA256SUMS-cli")"
    ACTUAL="$(sha256sum "$TMPDIR/veil-cli.tar.gz" | awk '{print $1}')"
    [ "$ACTUAL" = "$EXPECTED" ] || err "checksum mismatch (expected $EXPECTED, got $ACTUAL)"
fi

tar -xzf "$TMPDIR/veil-cli.tar.gz" -C "$TMPDIR"

if [ "$(id -u)" -eq 0 ]; then
    DEST="/usr/local/bin/veil"
    install -m 755 "$TMPDIR/veil" "$DEST"
elif need_cmd sudo; then
    DEST="/usr/local/bin/veil"
    sudo install -m 755 "$TMPDIR/veil" "$DEST"
else
    mkdir -p "$HOME/.local/bin"
    DEST="$HOME/.local/bin/veil"
    install -m 755 "$TMPDIR/veil" "$DEST"
fi

say ""
say "Veil CLI $TAG installed to $DEST"
say "Quick start (SOCKS5 + HTTP proxy on 127.0.0.1:2080, low RAM):"
say "  veil import '<socks5://... or vless://... or subscription url>'"
say "  veil run --no-sysproxy --port 2080"
