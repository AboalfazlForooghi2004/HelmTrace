# Gate 3 Report - HelmTrace

## Scope
Implemented Gate 3 (Live Cluster Analysis & Security Integration) on `feature/gate-2-helm-renderer`, preserving Gate 1/2 behavior and read-only constraints.

## Delivered
- **Kubernetes read-only collector** (`internal/collector/kubernetes`): kubeconfig/context client init; namespace-scoped collection of Pods, Services, EndpointSlices, Deployments, StatefulSets, DaemonSets, ReplicaSets, Jobs, CronJobs; per-resource check results; RBAC/timeout/API errors classified as skipped/failed with sanitized errors.
- **Live drift analysis** (`internal/analyzer/drift.go`): compares rendered vs live inventory by API/kind/namespace/name. HT-DRIFT-001 missing live (confirmed, k8s-api), HT-DRIFT-002 live-only (inferred, low), HT-DRIFT-003 selected-field diffs (Service selector/ports/type; workload pod template labels/container images) to reduce server-managed noise.
- **Live selector/EndpointSlice verification** (`internal/analyzer/live_selector.go`): HT-LIVE-SVC-001 no live pods, HT-LIVE-SVC-002 rendered vs live workload mismatch (inferred), HT-LIVE-SVC-003 missing EndpointSlices, HT-LIVE-SVC-004 EndpointSlice backends differ from selector-matched live Pods. Uses kubernetes-api evidence and conservative language.
- **Trivy adapter** (`internal/security/trivy`): CLI adapter with `--skip-db-update --skip-java-db-update`, JSON parse, vuln/misconfig normalization to HelmTrace findings, image-scan checks, unavailable/DB/error classification (no silent DB download). Wired to `scan --enable-trivy --trivy-binary`.
- **CLI integration**: `analyze` command supports chart path or no chart, `--release`, `--namespace`, `--context`, `--kubeconfig`, values/set; runs static analyzers on rendered inventory when available, resolves release manifest read-only, collects live state, runs drift/live selector analyzers, reports runtime as not verified. `scan` supports optional `--live/--context/--kubeconfig` and `--enable-trivy`. `doctor` reports Kubernetes reachability and Trivy availability.
- **Findings/reporting**: dedupe merges same rule/resource/title/verification evidence while preserving highest severity; terminal report renders verification/check statuses and incomplete-result footer.
- **Tests**: unit tests for drift, live selector, Trivy adapter, k8s collector with fake client/RBAC reactor, CLI fake-Trivy scan. Existing Gate 2 tests updated for Gate 3 warning text.

## Limitations / Not Verified
- No runtime collector/eBPF/ptrace; runtime checks reported skipped/not verified.
- Hooks/CRDs not rendered/analyzed in Gate 3; coverage checks remain skipped.
- Live analysis is read-only and namespace-scoped by provided namespace; no cluster mutation.
- Trivy requires local binary and existing DB/cache; adapter fails/skips explicitly when unavailable or DB missing and does not silently download.
- Analyze without accessible cluster reports incomplete/skipped k8s checks; not a clean scan.

## Validation
Executed in workspace:
- `GOPROXY=off GOSUMDB=off go test ./... -count=1` - PASS
- `GOPROXY=off GOSUMDB=off go vet ./...` - PASS
- `GOPROXY=off GOSUMDB=off go build ./...` - PASS
- `gofmt -l` on touched files after formatting - clean
- `go run . scan ./testdata/charts/gate2` - exit 4, expected incomplete static scan with Gate 3 checks
- `go run . scan ./testdata/charts/gate2 --enable-trivy --trivy-binary /tmp/fake-trivy` - exit 4, Trivy finding/check completed
- `git diff --check` - PASS

## Files (key)
- `internal/collector/kubernetes/{client.go,collector.go,collector_test.go,release.go}`
- `internal/analyzer/{analyzer.go,drift.go,drift_test.go,live_selector.go,live_selector_test.go,images.go}`
- `internal/security/trivy/{adapter.go,adapter_scan.go,adapter_test.go}`
- `internal/cli/{scan.go,analyze.go,doctor.go,root.go,root_test.go,analyze_test.go,scan_trivy_test.go}`
- `internal/findings/dedupe.go`, `internal/report/terminal.go`, `internal/helm/service.go`
