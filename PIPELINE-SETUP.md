# CI and contribution checks

The workflows help keep HelmTrace v0.1.0 stable and make it easier to handle contributions.

- CI builds the project, checks formatting and dependencies, runs Go tests with the race detector, repeats regression tests, checks for Go vulnerabilities, and tests HelmTrace on a temporary Kind cluster.
- Triage adds labels based on the title and changed files. The type and area labels listed in the workflow are managed by automation; other labels are kept.
- Review notification asks the repository owner to review a current, non-draft PR after all CI jobs pass. It never merges a PR. Owner-authored PRs need another reviewer.

All tests run on GitHub-hosted runners, not a local or production cluster. The workflows that write labels or comments never run contributor code or download PR artifacts.

## Maintainer setup

After merging, run CI on main and test the labeling and review workflows with a sample issue and fork PR. GitHub may require approval for first-time contributors.

In repository Settings, protect main with the ci-gate status check, pull request approval, stale approval dismissal and up-to-date branches. Block force pushes and restrict bypass. An independent authorized reviewer is needed for owner-authored PRs.

Keep the default token read-only and allow only the permissions declared by the workflows. Do not enable automatic merging based only on CI.

The live test checks Deployment and Service specs before and after analyze and compare, and detects deliberate replica drift. It does not cover every API mutation, native runtime collection, RBAC denial or CNI policy enforcement. The vulnerability check is not a full security audit.

The workflows are proposed and have not yet been run on GitHub. No version, tag or release is changed here.
