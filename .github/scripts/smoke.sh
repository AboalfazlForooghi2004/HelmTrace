#!/usr/bin/env bash
set -euo pipefail
bin=${1:?binary required}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export KUBECONFIG="$work/nonexistent-kubeconfig"
"$bin" version
"$bin" --help >/dev/null
"$bin" scan ./testdata/charts/valid --fail-on none --no-color > "$work/valid.txt"
if grep -q 'Result: INCOMPLETE' "$work/valid.txt"; then exit 1; fi
rc=0
"$bin" scan ./testdata/charts/gate2 --no-color > "$work/gate2.txt" || rc=$?
[[ "$rc" == 1 ]]
grep -q 'HT-SVC-002' "$work/gate2.txt"
grep -q 'Result: COMPLETED WITH FINDINGS' "$work/gate2.txt"
rc=0
"$bin" scan > "$work/usage.txt" 2>&1 || rc=$?
[[ "$rc" == 2 ]]

# Exercise the documented stdin installation without contacting GitHub.
mkdir "$work/bin"
git archive --prefix=HelmTrace-fixture/ --format=tar.gz HEAD > "$work/source.tar.gz"
cat > "$work/bin/curl" <<'CURL'
#!/bin/sh
set -eu
[ "$2" = "https://github.com/hes4mak/HelmTrace/archive/$expected_ref.tar.gz" ] || exit 22
[ "$3" = "-o" ]
cp "$archive" "$4"
CURL
chmod +x "$work/bin/curl"
(
    unset HELMTRACE_REF HELMTRACE_REPO
    export PATH="$work/bin:$PATH" INSTALL_DIR="$work/local bin"
    export archive="$work/source.tar.gz" expected_ref=main
    sh < install.sh
    "$INSTALL_DIR/helmtrace" version
    "$INSTALL_DIR/helmtrace" scan ./testdata/charts/valid -o json --fail-on none > "$work/report.json"
    node -e 'JSON.parse(require("fs").readFileSync(process.argv[1], "utf8"))' "$work/report.json"

    # An explicit revision must override main. A failed download must
    # leave the working installation intact.
    if HELMTRACE_REF=missing sh install.sh; then
        echo "Expected the missing revision to fail" >&2
        exit 1
    fi
    "$INSTALL_DIR/helmtrace" version
)
