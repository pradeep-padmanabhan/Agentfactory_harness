# Phase 6 final secret scan (2026-12-03)

Two different kinds of scan; they are not interchangeable.

## A. Formal pattern scanning (Gitleaks 8.30.1 `dir`, redacted; TruffleHog 3.100.1 `filesystem`)

Scope: this run's new evidence directory `docs/architecture/evidence/d16f/b1b4/` (the only content
added since the phase 1 full-tree and Git-history scans; the code tree digest is unchanged,
`30f9b3ff…`, and `git status` shows only this directory). Raw reports kept outside the repository.

| Scanner | Findings | Classification |
|---|---|---|
| Gitleaks `generic-api-key` | 12 | `GPG_KEY` environment variable in the Trivy (6) and grype (6) image reports: the public CPython release-signing key fingerprint from the `python:3.12-slim` base. Same class as phase 1. Not a secret |
| Gitleaks `generic-api-key` | 1 | `phase4/osv.json`: the word `token=` inside the published `filelock` advisory text (a lock-holder token in a proof-of-concept transcript). Not a secret |
| TruffleHog `SentryToken` (unverified) | 1 | `checkov_requirements.lock` line 57: SHA-256 wheel hash on the `policy-sentry` line. False positive |

Result: 14 pattern matches, all triaged as non-secrets; none waived in any tool configuration.

## B. Exact-value scan (`deploy/local/secret_exposure_scan.py --derived-tenants E:\pgt`)

Looks for the exact local database secret values and the 1,246 locally derived tenant passwords.
Working tree 3,505 files, all 4,696 Git objects, `E:\pgt` 2,379 files: **0 matches, CLEAN**
(`exact_value_scan.txt`; names and counts only).

Not covered by either scan: the disposable test PKI private keys in `E:\pgt` reported in phase 1
(pattern-detected there; outside the repository; deleted when the temp area is cleaned).
