# HelmTrace

HelmTrace is an open-source Kubernetes assurance CLI (foundation stage).

## Gate 1 Status

This repository currently contains **Gate 1: Foundation only**.

Implemented:
- Go module and base project layout
- Minimal Cobra CLI skeleton (`version`, `doctor`, `scan`/`analyze`/`compare` scaffolds)
- Core finding model (`Finding`, `AnalysisResult`, check status, verification classes)
- Basic interfaces for scanners, analyzers, runtime collectors, and reporters
- Documented exit-code semantics
- Focused unit tests for foundational models and CLI behavior

Not implemented yet (future gates):
- Helm chart rendering and manifest normalization
- HelmTrace-native security/selector/port analyzers
- Trivy/Kubescape integrations
- Kubernetes API collection and release analysis
- Runtime collectors and runtime verification

## Build / Test

```bash
go test ./...
go build ./...
```

## Exit Codes

- `0`: analysis completed; no findings at/above threshold and no incomplete required checks
- `1`: analysis completed; findings meet or exceed threshold
- `2`: invalid arguments or configuration
- `3`: analysis could not complete due to operational error
- `4`: one or more required scanners/checks failed or were skipped/incomplete

## Verification Model

Findings must declare a verification method:
- `static` - derived from local/chart/rendered/scanner file evidence
- `kubernetes-api` - verified against live Kubernetes API objects
- `runtime` - verified by runtime collector/evidence

Missing cluster/runtime access is never treated as a clean result; checks must be marked skipped/not verified with reason.
