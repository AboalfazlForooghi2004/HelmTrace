# Contributing to HelmTrace

Thanks for taking an interest in HelmTrace.

HelmTrace is still in active development. There is plenty of room for improvement, especially around Kubernetes networking, drift detection, security analysis, and runtime verification.

You don't need to be a Kubernetes expert to contribute. Bug reports, documentation improvements, test cases, and feedback from real environments are just as useful as new features.

## Getting started

You'll need Go 1.26.12 or later and Git. Fork [the upstream repository](https://github.com/hes4mak/HelmTrace) if you plan to submit a pull request, and clone your fork. To try the project locally, you can clone the upstream repository directly:

```bash
git clone https://github.com/hes4mak/HelmTrace.git
cd HelmTrace
go build -o helmtrace .
```

You can try HelmTrace against one of the existing test charts:

```bash
./helmtrace scan ./testdata/charts/gate2
```

The fixture intentionally contains findings, so the scan may return a non-zero exit code. A running Kubernetes cluster is not required for local development or static analysis tests.

## Before starting work

For small fixes, feel free to open a pull request directly.

If you're planning to introduce a new analyzer, change the CLI behavior, or make a significant architectural change, open an issue first. It's easier to discuss the approach before writing a large amount of code.

## A few things to keep in mind

There are some principles we want to preserve as HelmTrace grows:

- Local scans should work without access to a Kubernetes cluster.
- Cluster analysis should be read-only by default and should never create, modify, or delete Kubernetes resources.
- Native runtime collection must remain opt-in (`--runtime-native`). It uses `pods/exec` with read-only commands in existing Pods; imported evidence (`--runtime-evidence`) should remain usable offline.
- Findings should be backed by evidence, not assumptions. A listening socket or a NetworkPolicy rule does not prove actual network reachability.
- An incomplete check should never be reported as a successful one.
- External tools should not be installed or invoked without the user's explicit request.

If something cannot be verified, report that limitation clearly. An honest incomplete result is more useful than a misleading clean report.

## Testing

Before submitting a pull request, run:

```bash
go fmt ./...
go vet ./...
go build ./...
go test ./...
```

If you're adding or changing an analysis rule, include tests for both valid and invalid configurations. For runtime rules, include cases with missing or partial evidence and make sure they do not produce misleading findings.

Where possible, use the fixture charts under `testdata/charts/` to reproduce the behavior. Tests should not depend on an external Kubernetes cluster unless they are specifically intended for live integration testing.

## Pull requests

Keep pull requests focused on a single change or a closely related set of changes.

In your pull request, explain:

- What changed and why.
- How you tested the change.
- Any limitations or known edge cases.

Update the README if your changes affect commands, flags, or expected behavior.

Please avoid including kubeconfig files, credentials, tokens, or sensitive cluster information in issues, tests, and pull requests.

## Areas where contributions are welcome

- Kubernetes network and service analysis
- NetworkPolicy semantics
- Helm release and configuration drift detection
- Runtime evidence import, native collection, and listening-socket analysis
- Security rules and false-positive reduction
- JSON and SARIF reporting
- Documentation and real-world test cases

If you've used HelmTrace against a real chart or Kubernetes environment and found something unexpected, we'd like to hear about it.

## License

HelmTrace is licensed under the Apache License, Version 2.0.

Contributions are subject to the Apache License, Version 2.0.

Thanks for helping improve HelmTrace.
