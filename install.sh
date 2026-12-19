#!/bin/sh
set -eu

# HelmTrace installer.
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/hes4mak/HelmTrace/main/install.sh | sh
#   INSTALL_DIR="$HOME/.local/bin" sh install.sh
#   HELMTRACE_REF="$(git rev-parse HEAD)" sh install.sh

REPO="${HELMTRACE_REPO:-hes4mak/HelmTrace}"
REF="${HELMTRACE_REF:-main}"
INSTALL_DIR="${INSTALL_DIR:-/usr/bin}"

if ! command -v go >/dev/null 2>&1; then
    echo "HelmTrace installer: Go is required to build HelmTrace." >&2
    echo "Install Go from https://go.dev/dl/ and rerun this script." >&2
    exit 1
fi

for tool in curl tar; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "HelmTrace installer: $tool is required." >&2
        exit 1
    fi
done

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/source"

echo "Downloading HelmTrace ${REF}..."
curl -fsSL "https://github.com/${REPO}/archive/${REF}.tar.gz" -o "$work/helmtrace.tar.gz"
tar -xzf "$work/helmtrace.tar.gz" -C "$work/source"

# GitHub names the top-level directory after the repository and revision.
set -- "$work/source"/*
if [ "$#" -ne 1 ] || [ ! -f "$1/go.mod" ]; then
    echo "HelmTrace installer: expected one source directory containing go.mod." >&2
    exit 1
fi

echo "Building HelmTrace..."
(
    cd "$1"
    go build -trimpath -ldflags="-s -w" -o "$work/helmtrace" .
)

chmod +x "$work/helmtrace"
mkdir -p "$INSTALL_DIR"
if [ -w "$INSTALL_DIR" ]; then
    mv "$work/helmtrace" "$INSTALL_DIR/helmtrace"
elif command -v sudo >/dev/null 2>&1; then
    sudo mv "$work/helmtrace" "$INSTALL_DIR/helmtrace"
else
    echo "HelmTrace installer: $INSTALL_DIR is not writable and sudo is unavailable." >&2
    exit 1
fi

echo "HelmTrace installed to ${INSTALL_DIR}/helmtrace"
echo "Run: helmtrace version"
