#!/usr/bin/env bash
set -euo pipefail
bin=${1:?binary required}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export KUBECONFIG="$work/kubeconfig"
kind create cluster --name helmtrace-ci --wait 120s
context=kind-helmtrace-ci
ns=helmtrace-ci
chart=./testdata/charts/valid
helm --kube-context "$context" install smoke "$chart" -n "$ns" --create-namespace --wait --timeout 180s
kubectl --context "$context" -n "$ns" rollout status deployment/smoke-app --timeout=120s
snapshot() {
  kubectl --context "$context" -n "$ns" get deployments,services -o json |
    jq -S '[.items[] | {kind, name:.metadata.name, spec}] | sort_by(.kind,.name)'
}
snapshot > "$work/before.json"
"$bin" analyze --release smoke -n "$ns" --context "$context" --fail-on none --no-color | tee "$work/analyze.txt"
compare_release() {
  "$bin" compare "$chart" --release smoke -n "$ns" --context "$context" --fail-on none -o json | tee "$1"
}
compare_release "$work/compare.json"
jq -e 'all(.findings[]; .ruleId != "HT-DRIFT-003")' "$work/compare.json" > /dev/null
snapshot > "$work/after.json"
diff -u "$work/before.json" "$work/after.json"
# Introduce deliberate drift using the test harness, not HelmTrace.
kubectl --context "$context" -n "$ns" scale deployment/smoke-app --replicas=2
kubectl --context "$context" -n "$ns" rollout status deployment/smoke-app --timeout=120s
compare_release "$work/drift.json"
jq -e --arg ns "$ns" '
  any(.findings[];
    .ruleId == "HT-DRIFT-003" and
    .resource.kind == "Deployment" and
    .resource.namespace == $ns and
    .resource.name == "smoke-app" and
    (.evidence | test("spec[.]replicas rendered=1 live=2(;|$)"))
  )' "$work/drift.json" > /dev/null
# Resource specs are unchanged by default analyze/compare; this is not a
# complete audit of Kubernetes API requests or native runtime collection.
