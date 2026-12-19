<div align="center">

<img src="docs/assets/helmtrace-banner.svg" alt="HelmTrace — Kubernetes assurance from chart to runtime" width="100%">

**Know what your Helm chart declares. See what Kubernetes runs. Understand what the evidence proves.**

[![CI](https://github.com/hes4mak/HelmTrace/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/hes4mak/HelmTrace/actions/workflows/ci.yml)
[![Go](https://img.shields.io/badge/Go-1.26.12-00ADD8?logo=go&logoColor=white)](go.mod)
[![License](https://img.shields.io/github/license/hes4mak/HelmTrace)](LICENSE)
[![Stars](https://img.shields.io/github/stars/hes4mak/HelmTrace?style=flat&logo=github)](https://github.com/hes4mak/HelmTrace/stargazers)

[Installation](#installation) · [Quickstart](#quickstart) · [Capabilities](#capabilities) · [How it works](#how-it-works) · [Documentation](#documentation) · [Contributing](#contributing)

</div>

---

## From chart to cluster, with evidence

A Helm chart describes intended configuration. An installed release records what Helm deployed. The Kubernetes API exposes live resources. Runtime socket observations reveal another part of the picture.

Those sources do not always agree.

**HelmTrace** is an open-source Kubernetes assurance CLI that brings these perspectives together to identify security, configuration, networking, exposure and drift issues. It starts locally, works with your existing Kubernetes credentials when requested, and separates confirmed observations from inferred or unverified findings.

| Before deployment | After deployment | At runtime |
| :--- | :--- | :--- |
| Render charts locally, including hooks and CRDs. | Inspect release and live resource state without changing the cluster. | Correlate observed listeners with workload and Service declarations. |
| `helmtrace scan` | `helmtrace analyze` / `compare` | `--runtime-evidence` / `--runtime-native` |

> [!NOTE]
> HelmTrace is in active development (CLI version **v0.1.0**). It is designed to complement—not replace—network enforcement, admission policies, vulnerability scanners or runtime security agents.

## Installation

Install HelmTrace with:

```bash
curl -fsSL https://raw.githubusercontent.com/hes4mak/HelmTrace/main/install.sh | sh
```

See [docs/installation/download-guide.md](docs/installation/download-guide.md) for custom install locations and building from source.

> [!TIP]
> The [installer](install.sh) builds HelmTrace with [Go 1.26.12 or later](https://go.dev/dl/) and requires `curl` and `tar`. It builds from `main` by default. [Pin a revision](docs/installation/download-guide.md#choose-a-source-revision) for reproducible installs.

## Quickstart

### Run your first scan

Check your installation and use Git to download the sample chart. The scan runs locally without a cluster, kubeconfig or Helm executable.

```bash
helmtrace version
git clone --depth 1 https://github.com/hes4mak/HelmTrace.git
helmtrace scan ./HelmTrace/testdata/charts/gate2 --fail-on none
```

The fixture deliberately contains configuration issues, including **HT-SVC-002** (a Service selector with no matching workload). HelmTrace reports findings, evidence and recommended actions. With the default severity threshold, this fixture exits with code 1.

Use the following commands for your own charts and releases.

```bash
# Scan a local chart with production values
helmtrace scan ./my-chart -f values-prod.yaml

# Analyze an installed release using your current kubeconfig
helmtrace analyze --release my-app -n production

# Compare intended configuration, installed release and live resources
helmtrace compare ./my-chart --release my-app -n production
```

No cluster access is attempted by a normal local scan. Live checks are explicit.

### See it in action

![HelmTrace detects replica drift in a live Kubernetes smoke test](docs/assets/helmtrace-demo.svg)

*Selected lines from the [9 December 2026 live CI log](https://github.com/AboalfazlForooghi2004/HelmTrace/actions/runs/48248807687/job/148113816331). The test harness deliberately scaled the Deployment from one replica to two; HelmTrace detected the difference. This is a formatted excerpt, not a terminal screenshot.*

## Capabilities

| Area | What HelmTrace checks |
| :--- | :--- |
| **Helm rendering** | Local templates, bundled subcharts, hooks and CRDs without executing hooks or installing resources. |
| **Security posture** | Privileged workloads, root execution, dangerous capabilities, host namespaces and other configuration risks; a curated subset of six native Kubescape-compatible controls. |
| **Services and networking** | Selector mismatches, Service exposure, port declarations, live EndpointSlice correlation and NetworkPolicy selectors. |
| **RBAC** | Wildcard permissions, Secrets access, escalation-related permissions and risky role bindings in the available manifests. |
| **Configuration drift** | Chart-to-release and release-to-live differences, including HPA-aware replica comparisons where evidence is available. |
| **Runtime exposure** | Undeclared listeners, declared TCP ports without observed listeners and changes across valid samples. |
| **Images and storage** | Image reference hygiene, PVC coverage and opt-in vulnerability/misconfiguration scanning with Trivy. |
| **Reporting** | Stable finding IDs, severity, evidence, verification status, remediation guidance and CI-friendly exit codes. |

<details>
<summary><strong>Explore live checks and runtime evidence</strong></summary>

### Read-only live analysis

```bash
helmtrace scan ./my-chart --live --context staging
helmtrace analyze --release my-app -n production --context staging
```

Default live analysis uses Kubernetes API read operations under your existing identity. Missing permissions and incomplete checks are reported explicitly.

### Runtime listener correlation

Bring an exported JSON/YAML socket evidence file from an existing collector:

```bash
helmtrace scan ./my-chart --runtime-evidence ./sockets.json
```

Or explicitly opt in to native collection from existing Pods:

```bash
helmtrace analyze --release my-app -n production \
  --runtime-native --runtime-samples 2 --runtime-interval 5s
```

Native collection requires `pods/exec` permission. It runs read-only commands in existing Pods, creates no helper workloads and installs no agent. A listening socket is not proof of network reachability.

</details>

<details>
<summary><strong>Enable container image scanning</strong></summary>

```bash
helmtrace scan ./my-chart --image-scan
```

Use a preinstalled Trivy binary with `--trivy-binary /path/to/trivy` if needed. In an interactive terminal, HelmTrace can offer a user-local, checksum-verified Trivy installation and database preparation. Non-interactive scans never silently install a tool or download its database.

</details>

## How it works

![HelmTrace architecture: input sources, analysis and evidence-based reports](docs/assets/helmtrace-architecture.svg)

The selected command determines which inputs are used. Static scans use local manifests only unless live checks or additional evidence are explicitly requested.

### Evidence, not assumptions

| Verification status | Meaning |
| :--- | :--- |
| **Confirmed** | The finding is supported by the available evidence. |
| **Inferred** | The finding is a reasoned conclusion, subject to the stated limitations. |
| **Not Verified** | The required observation is unavailable or cannot establish the claim. |

Checks separately report completed, skipped, failed or not-applicable status. An incomplete required check never becomes a clean result.

> [!IMPORTANT]
> HelmTrace does not prove CNI enforcement, actual external reachability or effective live RBAC authorization. Runtime conclusions are limited to the collected evidence and sampling window.

## CLI reference

| Command | Purpose |
| :--- | :--- |
| `helmtrace scan [chart-path]` | Render and analyze local manifests; optionally use live data or runtime evidence. |
| `helmtrace analyze [chart-path]` | Analyze a chart and/or an installed release against Kubernetes state. |
| `helmtrace compare [chart-path]` | Compare chart, release and live configuration; requires `--release`. |
| `helmtrace doctor` | Diagnose the environment and available integrations. |
| `helmtrace completion install` | Configure shell completions (bash, fish, PowerShell, zsh). |
| `helmtrace version` | Print the CLI version. |

Run `helmtrace <command> --help` for available options.

### Use in CI

```bash
helmtrace scan ./charts/my-app -f values-prod.yaml --fail-on high --no-color
```

The default threshold is `medium`. Set `--fail-on` to `critical`, `high`, `medium`, `low`, `info` or `none`.

| Exit code | Meaning |
| :---: | :--- |
| `0` | Analysis completed; no findings at or above the selected threshold. |
| `1` | Findings meet or exceed the threshold. |
| `2` | Invalid arguments or configuration. |
| `3` | Operational error. |
| `4` | Required checks failed or are incomplete. |

`--fail-on none` does not suppress incomplete required checks. Use `--verbose` for check details, `--compact` for compact text and `--no-color` for plain output.

For CI and other tools, `--output json` writes one JSON document to stdout. Warnings and prompts stay on stderr, and exit codes are unchanged:

```bash
helmtrace scan ./charts/my-app -o json > helmtrace.json
jq '.summary' helmtrace.json
```

SARIF export is not implemented yet.

## Documentation

| Guide | What you will find |
| :--- | :--- |
| [Installation](docs/installation.md) | Build, install, upgrade and shell completion. |
| [Technical reference](docs/reference.md) | Operating modes, runtime evidence schema, rule families, reporting and detailed limitations. |
| [CI pipeline](PIPELINE-SETUP.md) | Quality, stability, security and live Kubernetes checks. |
| [Contributing](CONTRIBUTING.md) | Development workflow and contribution principles. |

## Safety by design

- Local rendering never executes hooks, installs CRDs or applies manifests.
- Live analysis is read-only by default and uses existing credentials.
- Native runtime collection and Trivy image scans require explicit opt-in.
- No automatic remediation, runtime agent or privileged DaemonSet is installed.
- Missing evidence and incomplete verification remain visible.

## Contributing

HelmTrace welcomes real-world chart examples, bug reports, analyzer improvements, networking expertise and test cases. For a substantial change, open an issue first.

```bash
go mod verify
go vet ./...
go test -race ./...
```

The project CI also exercises formatting, CLI smoke tests, dependency security scanning, repeated regression tests and an ephemeral Kubernetes cluster.

[Open an issue](https://github.com/hes4mak/HelmTrace/issues/new) · [View open pull requests](https://github.com/hes4mak/HelmTrace/pulls) · [Read the contribution guide](CONTRIBUTING.md)

## License

HelmTrace is available under the [Apache License 2.0](LICENSE).

<div align="center">

**Build confidence before deployment. Keep checking after deployment.**

If HelmTrace helps you understand your Kubernetes workloads, consider giving the project a star.

[Star HelmTrace on GitHub](https://github.com/hes4mak/HelmTrace)

</div>
