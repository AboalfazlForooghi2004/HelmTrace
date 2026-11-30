# HelmTrace

HelmTrace is a Kubernetes assurance CLI that analyzes Helm charts, installed releases, and live cluster state for security, configuration, and runtime exposure issues.

> **Status:** Active implementation on `feature/gate-2-helm-renderer`. Local static scan, read-only Kubernetes analyze/compare, explicitly requested Trivy image scanning with guided installation and database preflight, always-on native Kubernetes security controls (a curated Kubescape-compatible subset), RBAC/image/exposure/PVC-coverage rules, live selector/NetworkPolicy correlation, runtime listening-socket correlation from exported evidence files, conservative finding correlation, and terminal reporting are implemented. HelmTrace does not bundle or install a runtime agent. JSON/SARIF export is not implemented.

## Operating Modes

### Local Mode (no cluster required)

Local mode renders a local Helm chart and runs static analyzers only. It does not require kubeconfig, Kubernetes context, or cluster connectivity.

```bash
helmtrace scan ./my-chart
helmtrace scan ./my-chart -f values-prod.yaml
helmtrace scan ./my-chart -f values.yaml -f values-prod.yaml --set replicaCount=3
helmtrace scan ./my-chart -n production --image-scan
```

Local-mode guarantees:
- No Kubernetes connection or kubeconfig required.
- No cluster access attempted unless live flags are explicitly provided.
- Helm hooks and CRDs are rendered locally and analyzed like any other manifest, but hooks are never executed and CRDs are never installed or applied.
- Live/runtime checks are reported as skipped/not verified, never claimed as verified.
- Native Kubernetes security controls always run against rendered manifests.
- Trivy is never invoked and nothing is installed or downloaded unless `--image-scan` is passed.

### Local Helm Rendering

HelmTrace renders charts in-process with the Helm Go SDK using `ClientOnly` and `DryRun` (the same no-cluster path as `helm template`), including local dependencies under `charts/`.

What is included in static analysis:
- **Normal templates**: all rendered manifests, as before.
- **Helm hooks**: hook templates are rendered by Helm even though they are excluded from the release manifest. HelmTrace adds each rendered hook resource (pre-install, post-install, pre-upgrade, test, and so on) to the same inventory used by every static analyzer. Helm hook annotations such as `helm.sh/hook`, `helm.sh/hook-weight`, and `helm.sh/hook-delete-policy` are preserved on the resource, and findings for hook resources include `hook=true` plus `hookEvents=<events>` in the evidence-source detail.
- **CRDs**: resources stored in the root chart's and subcharts' `crds/` directories are included, equivalent to `helm template --include-crds`. They are parsed and analyzed like any other manifest (for example, cluster-scoped namespace handling and RBAC/image/DNS-free static checks) without a cluster connection.
- **Subcharts**: hooks and CRDs from bundled dependencies under `charts/` are included with their source paths preserved.

Rendering guarantees:
- Hooks are **never executed**. The renderer uses `ClientOnly`, `DryRun`, and `DisableHooks`, and Helm returns rendered hook objects without running them.
- CRDs are **never installed or applied**. `ClientOnly` skips Helm's CRD installation path; CRDs are only rendered into the inventory.
- No Kubernetes client, kubeconfig, or API server is used for a local render.
- No external `helm` binary is required.

Deduplication:
- Combining normal manifests, hooks, and CRDs de-duplicates resources by `apiVersion/kind/namespace/name`. Normal manifests take precedence, then hooks, then CRDs. Each skipped duplicate produces an explicit warning instead of a second copy of the resource or duplicate findings.

Warnings:
- The previous generic warnings claiming hooks are not rendered and CRDs are not included have been removed.
- Warnings are still emitted when rendering genuinely fails, when a rendered document is malformed or skipped (for example a missing `metadata.name`), or when a duplicate resource is skipped.
- `hooks-coverage` and `crds-coverage` checks report how many hook and CRD resources were included, and state the never-executed and never-installed guarantees.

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

## Runtime Exposure Analysis (exported evidence)

Runtime exposure analysis covers five areas: workloads with no applicable NetworkPolicy, undeclared listening ports, declared ports with no observed listener, listeners that appear or disappear between samples (dynamic ports), and Service selector/label collisions. The first, second, third, and fifth areas are evaluated from rendered manifests and/or live Kubernetes data. Listener observations require runtime evidence.

HelmTrace does **not** bundle a runtime agent, deploy privileged DaemonSets, use `pods/exec`, or mutate the cluster. Listening sockets can only be observed by a source with node-level or kernel-level visibility. An existing source such as Tetragon, Falco, or an equivalent node collector must export its observations to a JSON or YAML file, which HelmTrace ingests read-only through `--runtime-evidence <file>`.

```bash
helmtrace scan ./my-chart --live --runtime-evidence ./sockets.json
helmtrace analyze --release app-a -n production --runtime-evidence ./sockets.yaml
helmtrace compare ./my-chart --release app-a -n production --runtime-evidence ./sockets.json
```

Evidence document shape (JSON or YAML; one or more samples):

```yaml
source: tetragon-export
collectionMethod: tetragon-json-export
samples:
  - id: sample-1
    observedAt: 2026-11-30T10:00:00Z
    observations:
      - namespace: default
        podName: web-1
        container: web
        protocol: TCP
        port: 8080
        localAddress: 0.0.0.0
        state: LISTEN
        process: nginx
```

Each observation identifies either a server listener (`kind: listener` or `state: LISTEN`) or a client socket. Only server listeners are candidates for exposure findings.

Runtime findings:
- `HT-PORT-004` (Medium, Confirmed): a listener was observed on a port no container in the Pod declares. One finding is emitted per unique Pod/container/protocol/port and aggregates every sample in which it was observed. This is socket evidence, not proof of external reachability.
- `HT-PORT-005` (Info/Low, Inferred/Confirmed): a declared TCP container port has no observed listener. Listener absence is claimed only for a Pod/container that actually produced runtime observations; UDP/SCTP, host-network Pods, and uncovered containers are skipped rather than reported. A Service-targeted port is reported at Low/Confirmed for the sampled window.
- `HT-PORT-006` (Info, Confirmed): a listener was present in some samples but not others, indicating listener churn. At least two samples are required.

Client-side and ephemeral source ports are deliberately excluded from listener findings. A changing client port is normal and never reported as a dynamic listener. The report states which observations matched live Pods, how many samples were loaded, and which checks were skipped.

Namespace labels for live NetworkPolicy `namespaceSelector` peers are collected read-only when permitted. With Namespace access, `HT-NETPOL-005` is Confirmed when a selector matches no live namespace; without it, the peer scope is reported as Not Verified with the missing permission. The `kubernetes-api-namespaces` collection check is optional so namespace-scoped RBAC users still get a completed analysis instead of a false incomplete state.

Runtime evidence has no effect on image scanning, and an unavailable or malformed evidence file is reported as skipped with the exact reason, never as a clean result. Findings are based on the evidence snapshot; HelmTrace does not verify CNI enforcement or actual network reachability.

## Implemented Commands

| Command | Purpose | Key Flags |
|---|---|---|
| `helmtrace scan [chart-path]` | Local render + static analysis; optional live checks and optional Trivy image scanning; native Kubernetes security controls always run | `-n/--namespace`, `-f/--values`, `--set`, `--live`, `--context`, `--kubeconfig`, `--image-scan`, `--trivy-binary`, `--runtime-evidence`, `--fail-on` |
| `helmtrace analyze [chart-path]` | Analyze rendered chart and/or installed release against live Kubernetes state (read-only); native Kubernetes security controls always run | `--release`, `-n/--namespace`, `--context`, `--kubeconfig`, `-f/--values`, `--set`, `--runtime-evidence`, `--fail-on` |
| `helmtrace compare [chart-path]` | Compare rendered chart, installed release manifest, and live state; native Kubernetes security controls always run | `--release` (required), `-n/--namespace`, `--context`, `--kubeconfig`, `-f/--values`, `--set`, `--runtime-evidence`, `--fail-on` |
| `helmtrace doctor` | Environment/integration diagnostics (Go/Helm versions, kube context/server, optional Trivy availability and local DB/cache presence, native Kubernetes security control catalog) | `--context`, `--kubeconfig`, `--trivy-binary` |
| `helmtrace version` | Print version | - |

Global flags: `--no-color`, `--compact`, `--verbose`.

The full report starts with a severity summary and finding counts by category, then renders findings as an aligned `SEVERITY | ID | CATEGORY | RESOURCE | TITLE` table. Resource values use the compact `Kind/name` form, with the namespace kept in the detailed section to reduce wrapping. A detailed section after the table keeps description, resource/namespace, evidence, evidence source, verification method/status, confidence, scanner source, rule ID, recommendation, and related findings. Long values wrap rather than truncate; when a terminal is too narrow for the table, findings switch to a stacked layout. By default, check status is a compact completed/skipped/failed summary with actionable skipped-check reasons; `--verbose` prints the full per-check detail. `--compact` emits one machine-readable line per finding and check instead.

The report header shows the effective configuration used for the analysis: chart version, values file paths, and the count of `--set` overrides. Override values themselves are never printed because they can contain secrets.

`--fail-on` accepts `critical`, `high`, `medium` (default), `low`, `info`, or `none`. Incomplete/failed required checks still exit `4` regardless of this setting.

## Image Scanning with Trivy

`--image-scan` is the single user-facing flag for container image scanning. Without it, HelmTrace does not invoke Trivy at all: no version probe, installation, database download, or update is attempted.

```bash
helmtrace scan ./my-chart --image-scan
helmtrace scan ./my-chart --image-scan --trivy-binary /opt/trivy/trivy
```

When enabled:
1. HelmTrace discovers container images from the rendered manifests. If there are none, the image scan is reported as `not_applicable` before any Trivy installation or database operation.
2. Trivy is resolved from `--trivy-binary` (when provided), `PATH`, or a previous HelmTrace-managed install under the user cache directory (`os.UserCacheDir()/helmtrace/bin`, for example `~/.cache/helmtrace/bin` on Linux).
3. If Trivy is missing and stdin is an interactive terminal, HelmTrace asks for confirmation before downloading the official release. The prompt covers both installation and initial database initialization. On confirmation it detects OS/architecture, selects the matching official GitHub release artifact, downloads it, verifies the published SHA-256 checksum, extracts the binary into the user-local directory, and verifies the installation. It does not use sudo or modify system packages.
4. The vulnerability database is inspected through Trivy's supported metadata (`trivy version --format json`, which reports `UpdatedAt`, `NextUpdate`, and `DownloadedAt`). A current database is used without prompting. A missing database prompts before download. An outdated database prompts before update. Downloads use `trivy image --download-db-only` and stay in Trivy's persistent cache (`TRIVY_CACHE_DIR` or `os.UserCacheDir()/trivy`).
5. If the user declines an outdated-database update, HelmTrace keeps using the existing database when Trivy accepts it, warns that outdated vulnerability data was used, and includes the database's last-updated timestamp in the report. If Trivy cannot use the cached database, the scan is incomplete.
6. The actual scan runs with `--scanners vuln,misconfig --skip-db-update --skip-java-db-update` so it cannot trigger an unexpected background update after preflight.

Installation, database, and scanning failures report their actual reason. A declined installation or missing database makes the explicitly requested image scan incomplete rather than clean.

### Non-interactive execution

Piped input, CI, and other non-interactive runs never wait for input and never install or download anything silently. HelmTrace uses an existing usable Trivy installation and cache when available. Missing Trivy or a missing database is reported as an incomplete image scan with an actionable reason. An outdated cached database is used only when Trivy accepts it, with a clear age warning.

## Native Kubernetes Security Controls

Native Kubernetes security controls always run as part of `scan`, `analyze`, and `compare`. They are not optional and there is no enable/disable flag. The engine is a curated, in-process implementation of six Kubescape-compatible control semantics (KS-C-0017, KS-C-0018, KS-C-0034, KS-C-0044, KS-C-0056, KS-C-0062); it is not the complete Kubescape engine or framework. It does not require an external Kubescape binary or download any Kubescape artifacts.

Controls evaluate rendered or release manifests in every applicable workflow. In `analyze` without a chart or release manifest, they evaluate live Kubernetes resources instead, so the same resources are not reported twice. If a control cannot evaluate a workload because required input is unavailable, the check reports the actual limitation or `not_applicable`, never `disabled`.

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

- Local Helm render via Helm Go SDK (`ClientOnly`, `DryRun`; Helm hooks rendered and statically analyzed but never executed, CRDs from `crds/` included like `helm template --include-crds` but never installed).
- Static analyzers:
  - Security: HT-SEC-001..012 (privileged, root, escalation, host namespaces, hostPath, dangerous capabilities, embedded credentials, missing limits, missing `runAsNonRoot`).
  - Service exposure: HT-SVC-001..006 (empty selector, no match, multi-workload, overlap, NodePort, LoadBalancer/externalIPs).
  - Ports: HT-PORT-001..003 static declaration/targetPort consistency; HT-PORT-004..006 runtime listener correlation (undeclared listener, missing listener, dynamic listener) from exported evidence.
  - NetworkPolicy: HT-NETPOL-001..006.
  - RBAC: HT-RBAC-001..005 (wildcards, Secrets access, escalation/exec privileges, cluster-admin bindings, missing role references).
  - Images: HT-IMG-001..002 (`latest`, missing tag/digest).
  - PVC coverage: HT-PVC-001, an informational warning when rendered workload manifests define no PersistentVolumeClaim (also suppressed for StatefulSet `volumeClaimTemplates` and inline ephemeral volume templates).
- Findings receive stable IDs and conservative same-resource correlation (for example, privileged + escalation + dangerous capability).
- Read-only Kubernetes collection: Namespaces (optional; enables NetworkPolicy `namespaceSelector` resolution), Pods, Services, EndpointSlices, Deployments, StatefulSets, DaemonSets, ReplicaSets, Jobs, CronJobs, NetworkPolicies, ServiceAccounts, Roles, RoleBindings.
- Live selector/backend analysis: HT-LIVE-SVC-001..007 with conservative EndpointSlice/readiness/ownership handling. Live NetworkPolicy analysis resolves `namespaceSelector` peers against collected Namespace labels where available; HT-NETPOL-005 is Not Verified without that data and Confirmed when a selector matches no live namespace.
- Runtime listener correlation: `--runtime-evidence <file>` loads operator-exported JSON/YAML socket observations through the read-only `runtime.Collector` / `FileCollector` interface and correlates them with live Pods. HT-PORT-004 aggregates repeated samples per listener; HT-PORT-005 never claims absence for uncovered containers, UDP/SCTP, or host-network Pods; HT-PORT-006 detects listener changes across samples. Client-side ephemeral ports are excluded, and no agent is installed or executed.
- Drift analysis: HT-DRIFT-001..003, with collection-status and ownership-aware conservatism. Drift requires an installed release (`analyze --release`/`compare`); `scan --live` runs selector/backend live checks only because scan does not establish release ownership.
- Explicitly requested Trivy image scanning (`--image-scan`): discovers container images from rendered manifests and scans them with `vuln,misconfig`. Trivy is resolved from an explicit `--trivy-binary`, `PATH`, or a previous HelmTrace-managed install. When Trivy is missing and the terminal is interactive, HelmTrace offers a checksum-verified download of the official GitHub release into a user-local directory and initializes the vulnerability database only after confirmation. Database preflight uses Trivy's own `version --format json` metadata; missing or outdated databases trigger confirmation prompts. Scans always run with `--skip-db-update --skip-java-db-update` and the resolved cache directory. A requested image scan that cannot execute is reported as incomplete, never clean. The adapter also implements the generic `security.Scanner` interface with an explicit image list (`ScanInput.Images`), returning per-image failures as an error.
- Native Kubernetes security controls (always on): KS-C-0017, KS-C-0018, KS-C-0034, KS-C-0044, KS-C-0056, and KS-C-0062 are evaluated directly by HelmTrace against rendered/release manifests in `scan`, `analyze`, and `compare`, or against live-only resources in `analyze` when no chart/release manifest is available. This is a curated native subset of Kubescape-compatible control semantics, not the full Kubescape engine or framework. Findings preserve the Kubescape control ID, framework names, severity, resource, namespace, evidence, and remediation. No Kubescape binary, Go library, or framework download is used; findings are attributed to HelmTrace with `KS-` rule IDs and state that Kubescape was not executed.
- Terminal report with tool version, target/namespace/mode, effective configuration (chart version, values files, override count), severity summary, category counts, an aligned findings table, a full finding-details section, verification methods, stable finding IDs, related finding IDs, TTY-aware color, and terminal-width-aware layout (falls back to 100 columns when not attached to a terminal).

## Development

```bash
go build ./...
go vet ./...
go test ./...
```

Integration tests use local fixture charts under `testdata/charts`; they do not require a cluster, network, Trivy, or Helm binary. CI runs build, vet, formatting check, and tests.

## Known Limitations

- **Trivy**: image scanning requires `--image-scan` and a usable Trivy installation. Direct Trivy Go library integration is not implemented: Trivy exposes a large, fast-moving engine API with its own DB/image/cache lifecycle, and embedding it was not adopted without a verified dependency and compatibility plan. Rendered-manifest config scanning is covered by HelmTrace's native analyzers. HelmTrace can install Trivy only interactively, into a user-local cache directory; it never uses sudo, system packages, or silent downloads. A cached outdated database can still be used after the user declines an update when Trivy accepts it, but the report warns and includes its last-updated timestamp. If Trivy rejects the cached database (for example due to schema incompatibility), the per-image scans fail and the result is incomplete.
- **Native Kubernetes controls**: the integration is a native, curated implementation of six Kubescape control semantics, not the full Kubescape engine or framework library. It does not execute the Kubescape binary or import Kubescape packages, and it does not download frameworks. Live API coverage is limited to `analyze` without a chart/release manifest (to avoid duplicate findings); `scan --live` and manifest-based flows use rendered/release manifests.
- **Images**: reference/tag analysis and optional Trivy scanning only. Images are never pulled by HelmTrace itself, and image signatures are not verified.
- **PVC warning**: HT-PVC-001 considers all rendered manifests, including Helm hooks and CRDs. Storage provisioned by operators, admission controllers, or resources outside the chart may still not be visible, so absence from the inventory is reported as inferred/informational, not as a vulnerability.
- **Hooks and CRDs**: hook resources are statically analyzed but their lifecycle is not simulated: HelmTrace does not execute hooks or model resources they create at runtime (for example, a pre-install Job that generates a ConfigMap). CRDs in `crds/` are not templated by Helm, so chart values cannot affect their content; CRDs defined in templates instead are rendered normally and also analyzed. Helm's local `lookup` function returns empty and default capabilities are used, so templates that depend on live cluster state may render differently than during an install.
- **Runtime collectors/eBPF**: HelmTrace does not bundle or install a runtime agent and does not use eBPF, `pods/exec`, or privileged DaemonSets. Listening-socket checks require an existing node-level source (Tetragon, Falco, or equivalent) to export JSON/YAML evidence and require live Pod data for correlation. Without evidence, runtime checks are reported as skipped/not verified. Evidence reflects the sampling window only; external reachability and CNI enforcement are not verified.
- **NetworkPolicy**: static and live manifest/API analysis only. Live `namespaceSelector` peers are resolved against Namespace labels when Namespace access is granted; otherwise peer scope is Not Verified. HelmTrace does not prove CNI enforcement, actual traffic reachability, or runtime allow/deny behavior.
- **RBAC**: static manifest analysis only. Does not evaluate live authorization decisions or effective permissions after aggregation; ClusterRoles/ClusterRoleBindings are analyzed only when present in rendered/release manifests, and live collection is namespace-scoped.
- **Service exposure**: static declarations only. HelmTrace does not verify firewalls, cloud load balancers, or actual external reachability.
- **Selector/EndpointSlice**: live analysis is conservative; unresolved targetRefs, unknown readiness, selectorless/manual endpoints, and missing labels may be reported as inconclusive/inferred.
- **Release ownership**: live drift/release filtering uses strong ownership metadata where available; resources without reliable ownership evidence are handled conservatively and are not claimed as confirmed release drift.
- **Output formats**: terminal only. JSON/SARIF not implemented. The findings table wraps long values without truncation; terminals narrower than the five-column table use a stacked layout instead.
- **Progress indicators**: none. Output is written once when analysis finishes, so piped output is never interleaved with progress updates.

## Safety

HelmTrace is read-only. It does not install/upgrade/uninstall charts, mutate Kubernetes resources, create RBAC/credentials, or execute remediation actions.
