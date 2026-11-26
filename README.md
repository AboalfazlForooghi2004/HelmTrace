# HelmTrace

HelmTrace is an open-source Kubernetes assurance CLI.

## Gate 2 Status

This repository currently contains the **Gate 2 / P0 Essential** local scan workflow.

Implemented:
- Go module and project layout
- Cobra CLI (`version`, `doctor`, `scan`; `analyze`/`compare` planned scaffolds)
- Local Helm chart render via Helm SDK (`ClientOnly`, no install/upgrade)
- Manifest normalization and resource inventory
- Core finding model with verification method/status and evidence source
- Terminal reporter v1 (full and compact)
- Core native security rules (privileged, runAsNonRoot/root, privilege escalation, dangerous capabilities, hostNetwork/PID/IPC, hostPath)
- Rendered selector analysis (static only; no live Pod/EndpointSlice verification)
- Static port consistency analysis Stage A (declared ports only; runtime listening not verified)
- Scan orchestration with check status accounting and exit-code semantics
- Unit/integration/CLI tests for Gate 2 scope

Not implemented yet (later gates):
- Kubernetes API live collectors / `analyze --release`
- Runtime collectors/evidence
- Trivy/Kubescape adapters
- Compare workflow
- JSON/SARIF output

## Build / Test

```bash
go test ./...
go build ./...
```

## Scan Usage

```bash
go run . scan ./chart -n default
go run . scan ./chart -f values.yaml --set image.tag=latest
go run . scan ./chart --compact --no-color
```

## Exit Codes

- `0`: analysis completed; no findings at/above threshold and no incomplete required checks
- `1`: analysis completed; findings meet or exceed threshold
- `2`: invalid arguments or configuration
- `3`: analysis could not complete due to operational error
- `4`: one or more required scanners/checks failed or were skipped/incomplete

## Verification Model

Every finding includes:
- `verificationMethod`: `static | kubernetes-api | runtime`
- `verificationStatus`: `Confirmed | Inferred | Not Verified`
- `evidenceSource`: structured source reference

Gate 2 `scan` is **static/local render only**. It explicitly reports skipped/not-verified checks for:
- live Kubernetes API / EndpointSlice / live Pod verification
- runtime listening/evidence
- hooks/CRDs not rendered in Gate 2

Missing cluster/runtime access is never treated as a clean result.

## Limitations (Gate 2)

- No Helm install/upgrade/delete/patch/modify actions.
- Hooks and CRDs are not rendered/analyzed in Gate 2.
- No live cluster or runtime verification in `scan`.
- Selector/port analysis is based on rendered manifests only; no traffic/exploitation claims.
