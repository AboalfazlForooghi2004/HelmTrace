# HelmTrace

HelmTrace is a Kubernetes assurance CLI that analyzes Helm charts, installed releases, and live cluster state for security, configuration, and runtime exposure issues.

> **Status:** Active implementation on `feature/gate-2-helm-renderer`. Local static scan, read-only Kubernetes analyze/compare, optional Trivy image scanning, opt-in native Kubescape-compatible controls, RBAC/image/exposure/PVC-coverage rules, conservative finding correlation, and terminal reporting are implemented. Runtime collectors and JSON/SARIF export are not implemented.

## Operating Modes

### Local Mode (no cluster required)

Local mode renders a local Helm chart and runs static analyzers only. It does not require kubeconfig, Kubernetes context, or cluster connectivity.

```bash
helmtrace scan ./my-chart
helmtrace scan ./my-chart -f values-prod.yaml
helmtrace scan ./my-chart -f values.yaml -f values-prod.yaml --set replicaCount=3
helmtrace scan ./my-chart -n production --enable-trivy
helmtrace scan ./my-chart --enable-kubescape
```

Local-mode guarantees:
- No Kubernetes connection or kubeconfig required.
- No cluster access attempted unless live flags are explicitly provided.
- Live/runtime checks are reported as skipped/not verified, never claimed as verified.

### Kubernetes Mode (existing kubeconfig/context)

Kubernetes mode uses the user's existing Kubernetes credentials and read-only API access. HelmTrace does not create credentials, RBAC objects, tokens, or modify kubeconfig.

```bash
helmtrace analyze --release app-a -n production
helmtrace analyze --release app-a -n production --context production-cluster
helmtrace analyze --release app-a -n production --kubeconfig ~/.kube/config --context production-cluster
helmtrace analyze ./my-chart --release app-a -n production
helmtrace compare ./my-chart --release app-a -n production
```

Kubernetes-mode guarantees:
- Respects `KUBECONFIG`, current context by default, and explicit `--kubeconfig/--context`.
- Uses existing user identity/authorization; missing permissions are reported as check failures/skips.
- All cluster analysis is read-only (Kubernetes API read operations; no create/update/patch/delete).

## Implemented Commands

| Command | Purpose | Key Flags |
|---|---|---|
| `helmtrace scan [chart-path]` | Local render + static analysis; optional live checks, optional Trivy image scan, and opt-in native Kubescape-compatible controls | `-n/--namespace`, `-f/--values`, `--set`, `--live`, `--context`, `--kubeconfig`, `--enable-trivy`, `--trivy-binary`, `--enable-kubescape`, `--fail-on` |
| `helmtrace analyze [chart-path]` | Analyze rendered chart and/or installed release against live Kubernetes state (read-only) | `--release`, `-n/--namespace`, `--context`, `--kubeconfig`, `-f/--values`, `--set`, `--enable-kubescape`, `--fail-on` |
| `helmtrace compare [chart-path]` | Compare rendered chart, installed release manifest, and live state | `--release` (required), `-n/--namespace`, `--context`, `--kubeconfig`, `-f/--values`, `--set`, `--enable-kubescape`, `--fail-on` |
| `helmtrace doctor` | Environment/integration diagnostics (Go/Helm versions, kube context/server, optional Trivy availability and local DB/cache presence, native Kubescape control catalog) | `--context`, `--kubeconfig`, `--trivy-binary` |
| `helmtrace version` | Print version | - |

Global flags: `--no-color`, `--compact`.

The full report starts with a severity summary and finding counts by category, then renders findings as an aligned `SEVERITY | ID | CATEGORY | RESOURCE | TITLE` table. A detailed section after the table keeps description, resource/namespace, evidence, evidence source, verification method/status, confidence, scanner source, rule ID, recommendation, and related findings. Long values wrap rather than truncate; when a terminal is too narrow for the table, findings switch to a stacked layout. `--compact` emits one machine-readable line per finding and check instead.

The report header shows the effective configuration used for the analysis: chart version, values file paths, and the count of `--set` overrides. Override values themselves are never printed because they can contain secrets.

`--fail-on` accepts `critical`, `high`, `medium` (default), `low`, `info`, or `none`. Incomplete/failed required checks still exit `4` regardless of this setting.

## Verification Model

Every finding includes:
- **Verification method**: `static`, `kubernetes-api`, or `runtime`.
- **Verification status**: `Confirmed`, `Inferred`, or `Not Verified`.
- **Evidence source**: manifest/API/scanner/file reference and detail.

Checks are reported as `completed`, `skipped`, `failed`, or `not_applicable`. Required incomplete checks produce exit code 4.

Finding categories are separate from severity and are shared by native analyzers and scanner adapters: `VULNERABILITY`, `SECURITY`, `MISCONFIG`, `NETWORK`, `RBAC`, `RELIABILITY`, `STORAGE`, and `COMPLIANCE`. Severity is the risk level; category is the kind of issue. Original scanner rule IDs and sources are preserved (`HT-*`, `KS-C-*`, `TRIVY-*`, with `Source` set to `HelmTrace` or `Trivy`). INFO findings are informational and are not counted as security vulnerabilities.

## Exit Codes

| Code | Meaning |
|---|---|
| 0 | Analysis completed; no findings at/above threshold and no incomplete required checks |
| 1 | Findings at or above severity threshold |
| 2 | Invalid arguments or configuration |
| 3 | Operational error (render failed, unexpected internal error) |
| 4 | Required checks failed, skipped, or incomplete |

## Current Capabilities

- Local Helm render via Helm Go SDK (`ClientOnly`, `DryRun`, hooks/CRDs not rendered; warnings/checks emitted).
- Static analyzers:
  - Security: HT-SEC-001..012 (privileged, root, escalation, host namespaces, hostPath, dangerous capabilities, embedded credentials, missing limits, missing `runAsNonRoot`).
  - Service exposure: HT-SVC-001..006 (empty selector, no match, multi-workload, overlap, NodePort, LoadBalancer/externalIPs).
  - Ports: HT-PORT-001..003.
  - NetworkPolicy: HT-NETPOL-001..006.
  - RBAC: HT-RBAC-001..005 (wildcards, Secrets access, escalation/exec privileges, cluster-admin bindings, missing role references).
  - Images: HT-IMG-001..002 (`latest`, missing tag/digest).
  - PVC coverage: HT-PVC-001, an informational warning when rendered workload manifests define no PersistentVolumeClaim (also suppressed for StatefulSet `volumeClaimTemplates` and inline ephemeral volume templates).
- Findings receive stable IDs and conservative same-resource correlation (for example, privileged + escalation + dangerous capability).
- Read-only Kubernetes collection: Pods, Services, EndpointSlices, Deployments, StatefulSets, DaemonSets, ReplicaSets, Jobs, CronJobs, NetworkPolicies, ServiceAccounts, Roles, RoleBindings.
- Live selector/backend analysis: HT-LIVE-SVC-001..007 with conservative EndpointSlice/readiness/ownership handling.
- Drift analysis: HT-DRIFT-001..003, with collection-status and ownership-aware conservatism. Drift requires an installed release (`analyze --release`/`compare`); `scan --live` runs selector/backend live checks only because scan does not establish release ownership.
- Optional Trivy image scanning (`--enable-trivy`): uses an existing external `trivy` binary, `--skip-db-update --skip-java-db-update`; no silent DB download or binary installation. The adapter also implements the generic `security.Scanner` interface with an explicit image list (`ScanInput.Images`), returning per-image failures as an error so a partial scan is never reported as clean.
- Opt-in native Kubescape-compatible controls (`--enable-kubescape`): KS-C-0017, KS-C-0018, KS-C-0034, KS-C-0044, KS-C-0056, and KS-C-0062 evaluated directly by HelmTrace against rendered/release manifests, or live-only resources in `analyze` when no chart/release manifest is available. Findings preserve the Kubescape control ID, framework names, severity, resource, namespace, evidence, and remediation. No Kubescape binary, Go library, or framework download is used; findings are attributed to HelmTrace with `KS-` rule IDs and state that Kubescape was not executed.
- Terminal report with tool version, target/namespace/mode, effective configuration (chart version, values files, override count), severity summary, category counts, an aligned findings table, a full finding-details section, verification methods, stable finding IDs, related finding IDs, TTY-aware color, and terminal-width-aware layout (falls back to 100 columns when not attached to a terminal).

## Development

```bash
go build ./...
go vet ./...
go test ./...
```

Integration tests use local fixture charts under `testdata/charts`; they do not require a cluster, network, Trivy, or Helm binary. CI runs build, vet, formatting check, and tests.

## Known Limitations

- **Trivy**: optional image vulnerability/misconfiguration scanning only, through an existing external binary. Direct Trivy Go library integration is not implemented: Trivy exposes a large, fast-moving engine API with its own DB/image/cache lifecycle, and embedding it was not adopted without a verified dependency and compatibility plan. Rendered-manifest config scanning is covered by HelmTrace's native analyzers. Trivy DB/cache must be available per local policy; HelmTrace does not download DBs or install binaries.
- **Kubescape**: the integration is a native, curated implementation of six Kubescape control semantics, not the full Kubescape engine or framework library. It does not execute the Kubescape binary or import Kubescape packages, and it does not download frameworks. Live API coverage is limited to `analyze` without a chart/release manifest (to avoid duplicate findings); `scan --live` and manifest-based flows use rendered/release manifests.
- **PVC warning**: HT-PVC-001 only considers rendered manifests. A chart may create storage through Helm hooks, CRDs/operators, or resources not rendered locally, so absence from the inventory is reported as inferred/informational, not as a vulnerability.
- **Runtime collectors/eBPF**: not integrated. Runtime checks are reported as skipped/not verified.
- **NetworkPolicy**: static manifest analysis only. Does not prove CNI enforcement, actual traffic reachability, or runtime allow/deny behavior.
- **RBAC**: static manifest analysis only. Does not evaluate live authorization decisions or effective permissions after aggregation; ClusterRoles/ClusterRoleBindings are analyzed only when present in rendered/release manifests, and live collection is namespace-scoped.
- **Images**: reference/tag analysis only. Images are not pulled, and vulnerability/signature verification is only available through optional Trivy.
- **Service exposure**: static declarations only. HelmTrace does not verify firewalls, cloud load balancers, or actual external reachability.
- **Selector/EndpointSlice**: live analysis is conservative; unresolved targetRefs, unknown readiness, selectorless/manual endpoints, and missing labels may be reported as inconclusive/inferred.
- **Release ownership**: live drift/release filtering uses strong ownership metadata where available; resources without reliable ownership evidence are handled conservatively and are not claimed as confirmed release drift.
- **Output formats**: terminal only. JSON/SARIF not implemented. The findings table wraps long values without truncation; terminals narrower than the five-column table use a stacked layout instead.
- **Progress indicators**: none. Output is written once when analysis finishes, so piped output is never interleaved with progress updates.

## Safety

HelmTrace is read-only. It does not install/upgrade/uninstall charts, mutate Kubernetes resources, create RBAC/credentials, or execute remediation actions.
