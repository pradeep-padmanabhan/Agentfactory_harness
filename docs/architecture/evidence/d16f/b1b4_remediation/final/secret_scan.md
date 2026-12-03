# Final secret scans — B1–B4 remediation (AR-20261203-RELEASE-SECURITY-02), 2026-12-03

There are two kinds of scan below. They do different jobs and one cannot stand in for the other.
Raw reports are kept outside the repository in `E:\panasa-b1b4\raw\final2\`. They are redacted and
record names and counts only.

## A. Formal pattern scanning (Gitleaks 8.30.1; TruffleHog 3.100.1, binaries as in `b1b4/tools.md`)

| Scan | Scope | Result |
|---|---|---|
| Gitleaks `dir --redact` | Copies of all 79 files changed or added since `6b00212`: code, tests, pyproject, lock, documents, and this evidence tree | **0 findings** |
| TruffleHog `filesystem --no-verification --no-update` | Same 79 files | **0 findings** (verified 0, unverified 0) |
| Gitleaks `git --redact` | Full Git history up to `6b00212` | 98 findings. 85 are identical to the phase 1 triage (`b1b4/phase1/gitleaks_git_triage.json`). The other 13 are exactly the 13 phase 6 items triaged in `b1b4/phase6/final_secret_scan.md`: the CPython release-signing GPG fingerprint in the Trivy and grype reports (12), and the word `token=` in the `filelock` advisory text (1). **No new findings** |
| TruffleHog `git --no-verification --no-update` | Full Git history | 1 unverified `SentryToken` in `b1b4/checkov_requirements.lock:57`, commit `6b00212`. This is the SHA-256 wheel hash on the `policy-sentry` line, the same false positive as in phase 6. **No new findings** |

None of these findings is suppressed or allowlisted in any tool configuration.

### Deviation: TruffleHog contacted the network (disclosed)

1. **Self-updater during this run.** My first TruffleHog run here left out `--no-update`, so the
   updater ran. It contacted the TruffleHog update service and tried to replace its own binary. The
   replacement failed because the binary was locked. Afterwards:
   - the binary still has SHA-256 `86a0554d…7308b`, which is the `trufflehog.exe` member of the
     verified release archive `c09bf466…16ea`;
   - the temporary copy left by the updater (`overseer-*.exe`, the same hash) was deleted.

   All reported runs used `--no-update --no-verification`, and their logs show no updater activity
   and `VerificationTimeSpentMS: 0`.
2. **Earlier runs had verification on.** The phase 6 TruffleHog run, recorded in `6b00212`, ran
   with verification enabled. Its log shows `VerificationTimeSpentMS: 1253` for its single
   candidate. That candidate was the public `policy-sentry` wheel hash, not a secret, and TruffleHog
   would have checked it against Sentry's API. The updater probably also ran in phase 1 and phase 6.
   No credential, key or customer data was sent.

   From now on, every TruffleHog invocation must use `--no-update --no-verification`. Retroactive
   acknowledgement is requested in `docs/security/RELEASE_READINESS_APPROVAL_REQUEST.md` §S.

## B. Exact-value scan (`deploy/local/secret_exposure_scan.py --derived-tenants`)

Result: **0 matches, CLEAN** (`exact_value_scan.txt`). Scanned:
- the working tree: 3,587 files;
- all Git objects: 4,776;
- `E:\pgt`: 607 files;
- `E:\panasa-b1b4`: 7,606 files;
- 5 local database secrets and 1,266 derived tenant passwords.

## C. Key material

The rehearsal signing keys were destroyed earlier, and no private key is in the evidence. The
pattern scans above found no private-key header in the changed files.

## D. Final rerun before commit

Gitleaks `dir --redact` and TruffleHog `filesystem --no-verification --no-update` were run again
over copies of **all 128 files** changed or added at commit time. This includes the final emulator
outputs, `SUMMARY.md` and the updated documents. Results: **0 findings** (TruffleHog verified 0,
unverified 0, verification time 0 ms, no updater activity), and no private-key header.
