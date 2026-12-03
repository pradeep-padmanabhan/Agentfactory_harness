# Phase 1 — formal local scans (2026-12-03, ref 1b87334)

All tools offline, hashes re-checked (`tool_recheck.txt`, `../tools.md`). Counts only; no secret
values or hashes are reproduced anywhere in this evidence.

## Formal secret scanning (Gitleaks 8.30.1, TruffleHog 3.100.1)

These are **formal pattern scanners**, distinct from the exact-value scan in phase 6.

| Scan | Findings | Classification |
|---|---|---|
| Gitleaks, Git history | 85 | all triaged non-secret or test-ephemeral (`gitleaks_git_triage.json`): CPython GPG fingerprint 52, model ids 16, code identifiers 7, KMS key-spec constants 4, deleted test-role passwords from a disposable DB in a committed failure log 3, Terraform refusal-test dummy 1, test Ed25519 key in pytest ids 1, legacy test id 1 |
| Gitleaks, working tree | 80 | same classes (`gitleaks_tree_triage.json`) |
| TruffleHog, Git history | 0 | — |
| TruffleHog, working tree | 1 unverified | false positive: public OpenSSL commit SHA in a CVE URL inside a committed Trivy report |
| Pytest temporary area `E:\pgt` (outside the repository) | Gitleaks 127, TruffleHog 36 unverified | all `private-key`: disposable test PKI keys written by decision-authority tests under `tmp_path`; not in the repository; reported because they persist on disk until the temp area is cleaned (`pytest_temp_area_scan_counts.json`). Tenant password files there are bare values that pattern scanners cannot see; covered by the exact-value scan in phase 6 |

## SAST (hash-locked bandit 1.9.4, semgrep 1.136.0 with the saved 2026-11-27 packs)

- bandit: HIGH 0, MEDIUM 66, LOW 24 (`bandit.json`).
- semgrep: 6 results, all WARNING (1 `httpsconnection-detected`, 1 `insecure-file-permissions`,
  4 `sql-injection-db-cursor-execute`), 2 parse errors (`semgrep.json`). No new triage or waiver made
  in this run.

## Local images present (`local_panasa_images.txt`)

Includes the F7 evaluation image `panasa/agent-runtime:f7-eval-profile` (`ca03aae8…`); it is only
used as a negative test subject (phases 3 and 5) and is never promoted, signed or attested.
