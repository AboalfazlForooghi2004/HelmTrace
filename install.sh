#!/usr/bin/env bash
set -euo pipefail

# HelmTrace installer.
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/hes4mak/HelmTrace/v0.1.0/install.sh | sh
#   INSTALL_DIR=/usr/bin sh install.sh
#   HELMTRACE_REF=main sh install.sh

REPO="${HELMTRACE_REPO:-hes4mak/HelmTrace}"
REF="${HELMTRACE_REF:-v0.1.0}"
INSTALL_DIR="${INSTALL_DIR:-/usr/bin}"

if ! command -v go >/dev/null 2>&1; then
    echo "HelmTrace installer: Go is required to build HelmTrace." >&2
    echo "Install Go from https://go.dev/dl/ and rerun this script." >&2
    exit 1
fi

if ! command -v curl >/dev/null 2>&1; then
    echo "HelmTrace installer: curl is required." >&2
    exit 1
fi

if ! command -v tar >/dev/null 2>&1; then
    echo "HelmTrace installer: tar is required." >&2
    exit 1
fi

TMPDIR="$(mktemp -d)"
trap 'rm -rf "$TMPDIR"' EXIT

ARCHIVE_DIR="HelmTrace-${REF#refs/heads/}"
ARCHIVE_DIR="${ARCHIVE_DIR#refs/tags/}"

echo "Downloading HelmTrace ${REF}..."
curl -fsSL "https://github.com/${REPO}/archive/${REF}.tar.gz" -o "${TMPDIR}/helmtrace.tar.gz"
tar -xzf "${TMPDIR}/helmtrace.tar.gz" -C "${TMPDIR}"

SOURCE_DIR="${TMPDIR}/${ARCHIVE_DIR}"
if [ ! -d "${SOURCE_DIR}" ]; then
    # GitHub may normalize the extracted directory name.
    SOURCE_DIR="$(find "${TMPDIR}" -maxdepth 1 -type d -name 'HelmTrace-*' | head -n 1)"
fi
if [ ! -d "${SOURCE_DIR}" ]; then
    echo "HelmTrace installer: could not find extracted source directory." >&2
    exit 1
fi

echo "Building HelmTrace..."
(
    cd "${SOURCE_DIR}"
    go build -trimpath -ldflags="-s -w" -o "${TMPDIR}/helmtrace" .
)

mkdir -p "${INSTALL_DIR}"
if [ -w "${INSTALL_DIR}" ]; then
    mv "${TMPDIR}/helmtrace" "${INSTALL_DIR}/helmtrace"
else
    if command -v sudo >/dev/null 2>&1; then
        sudo mv "${TMPDIR}/helmtrace" "${INSTALL_DIR}/helmtrace"
    else
        echo "HelmTrace installer: ${INSTALL_DIR} is not writable and sudo is unavailable." >&2
        exit 1
    fi
fi
chmod +x "${INSTALL_DIR}/helmtrace"

echo "HelmTrace installed to ${INSTALL_DIR}/helmtrace"
echo "Run: helmtrace version"
