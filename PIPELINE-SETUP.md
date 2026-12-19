# CI and contribution checks

The workflows help keep HelmTrace v0.1.0 stable and make it easier to handle contributions.

- CI builds the project, checks formatting and dependencies, runs Go tests with the race detector, repeats regression tests, checks for new or changed Go vulnerability findings against a recorded baseline, and tests HelmTrace on a temporary Kind cluster.
- Triage adds labels based on the title and changed files. The workflow manages only its own type and area labels.
- Review notification asks the repository owner to review a current, non-draft PR after all CI jobs pass. It never merges a PR. Owner-authored PRs need another reviewer.

All tests run on GitHub-hosted runners, not a local or production cluster. The workflows that write labels or comments never run contributor code or download PR artifacts.

## Maintainer setup

For PRs, `PR metadata changed` runs without token permissions or a checkout. Once it succeeds, `Contribution triage` uses the default branch workflow to resolve a single open PR from the GitHub API by repository, branch and commit. It skips stale or ambiguous runs. Issue events and manual PR triage still run directly. No exception for `pull_request_target` is needed.

After merging, run CI on main and test the labeling and review workflows with a sample issue and fork PR. GitHub may require approval for first-time contributors. The label and review workflows use the base/default branch for security, so they cannot run from the PR that first adds them. To label an existing PR, use Actions > Contribution triage > Run workflow and enter its PR number.

In repository Settings, protect main with the ci-gate status check, pull request approval, stale approval dismissal and up-to-date branches. Block force pushes and restrict bypass. An independent authorized reviewer is needed for owner-authored PRs.

Keep the default token read-only and allow only the permissions declared by the workflows. Do not enable automatic merging based only on CI.

The live test checks Deployment and Service specs before and after analyze and compare, and detects deliberate replica drift. It does not cover every API mutation, native runtime collection, RBAC denial or CNI policy enforcement. The vulnerability check is not a full security audit.

## Security baseline

The [initial scan](https://github.com/hes4mak/HelmTrace/actions/runs/48077214884/job/147515275501) recorded 58 advisory and version pairs. The [scan of main at 2f72786](https://github.com/hes4mak/HelmTrace/actions/runs/49848771318/job/153601952184) reported none of them, so the baseline was cleared. A returning finding now fails CI.

Keep `.github/security-baseline.tsv` in the repository even when it contains only comments. Each reviewed exception uses a Go advisory ID, a tab and the affected module with its exact version. Standard library entries use `stdlib@goX.Y.Z`. Review exceptions separately and remove them when they no longer apply.

The gate requires a recognized govulncheck summary even on exit code 0. Empty or unrecognized reports fail CI. A zero count for called vulnerabilities can still include warnings about dependencies. Run `node .github/scripts/security-gate.cjs --self-test` to check the parser.
