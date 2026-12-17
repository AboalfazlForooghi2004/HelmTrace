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

The first CI run on PR #4 (December 8, 2026) reported 58 symbol-level Go vulnerability findings. Quality, stability and live-smoke passed. The baseline records the GO advisory ID and affected module version (standard library entries use stdlib rather than the displayed package) reported in that run:
https://github.com/hes4mak/HelmTrace/actions/runs/48077214884/job/147515275501

The initial baseline is proposed for maintainer review, not a declaration that these findings are safe or false positives. Known findings remain visible as warnings and in the security job summary. New advisory/module-version pairs, scanner failures and malformed output fail CI. Findings that disappear are listed; remove entries after a fix is verified. Newly published advisories can fail CI even without a code change. The comparison does not distinguish new call paths for an already recorded pair. Run 48080182879 reported the same 58 IDs and module versions; GO-2026-6608 was displayed under a different standard library package. Normalizing the standard library module avoids that false difference. The base branch has not yet been scanned independently.

Review any changes to the baseline and CI scripts before merging; do not add findings simply to make CI green. Track dependency updates separately, and remove baseline entries as fixes land. No dependency, version, tag or release is changed here. The revised workflow needs a new GitHub Actions run; the first CI run did not test the trusted label or review workflows.
