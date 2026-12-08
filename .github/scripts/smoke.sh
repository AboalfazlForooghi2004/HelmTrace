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
