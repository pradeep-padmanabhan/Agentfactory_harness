# B6: final local closure

The B6 conditional architecture acceptance (2026-11-30) accepted the correction (`b4c63ea`,
documented in `4950cba`) for local development, and left closure open until the complete
repository gate passed. It authorised one restricted external download: the ClamAV signature
refresh.

**Result: the complete repository gate passed from the beginning against the final code tree.
B6 is closed for local development.** This is local evidence only. It is not AWS acceptance,
not distributed-recovery acceptance (§5), and not production readiness. The container gate stays
FAILED (B1).

## 1. Restricted ClamAV signature refresh (2026-11-30 13:40–13:42 UTC)

| Item | Value |
|---|---|
| Mechanism | ClamAV's own `freshclam`, run in a one-shot container from the **same pinned image** as the scanner (`clamav/clamav:1.5.4@sha256:7054e3f3…214e`). Config: `clamav_refresh/freshclam.conf` (`ScriptedUpdates no`, so whole signed CVDs, not unsigned diffs). |
| Source | `https://database.clamav.net` (official distribution), over TLS 1.3 with the certificate verified (`CN=database.clamav.net`, issuer Google Trust Services WE1). Log, with CDN cookies and client UUID redacted: `clamav_refresh/02_freshclam_download.log`. |
| Downloaded | `daily.cvd` v28197 (23,445,922 bytes) and `daily-28197.cvd.sign`. `main` v63 and `bytecode` v339 were already current; not downloaded. |
| Build time | `daily` 2026-11-30 06:27 UTC (about 7 h old at install; ceiling 14 days) |
| Authenticity | `freshclam` loaded and tested all 355,837 signatures before accepting the file. Then, independently and with `--network none`: `sigtool --info` reported "Verification OK" for all three CVDs, and `sigtool --verify` reported "Successfully verified … signed by 'ClamAV_datafiles_release'" for each detached signature. `clamav_refresh/03_sigtool_verify_offline.txt` |
| SHA-256 | `daily.cvd` `10cace36…71a8`; `daily-28197.cvd.sign` `0c1fdda4…e3b3`; `main.cvd` `0b2182d2…2365`; `bytecode.cvd` `6d4aa01f…7ffb` (full values in the evidence) |
| Install | Copied into `panasa-local-clamav-1`, hash re-checked and `sigtool --verify` repeated inside the container, then `clamdscan --reload`. clamd reported "Database correctly reloaded (3628221 signatures)" and now reports `ClamAV 1.5.4/28197`. The old `daily-28184.cvd.sign` was moved aside, not deleted. `clamav_refresh/04_install_and_reload.txt` |
| Unchanged | Engine 1.5.4, image digest, the scanner's internal-only network (`panasa-local_scan`, internal=true; the download ran in a separate container), the 14-day ceiling (`LOCAL_AGE_HOURS = "336"`), fail-closed behaviour, every dependency and every Terraform provider |
| Before | `clamav_refresh/01_before.txt` (daily v28184, 15 Nov) |
| Credentials | none involved; none in the evidence |

The refresh lives in the container's writable layer. Recreating the container brings back the
bundled set, which is stale.

## 2. ClamAV tests first (13:42–13:43 UTC)

`clamav_tests_after_refresh.txt`:
- **The two tests that failed before both pass:**
  - `test_a_clean_document_is_scanned_by_clamd_then_indexed`: the clean document is scanned
    and indexed;
  - `test_malware_is_refused_never_indexed_and_never_stored`: malware is refused, never
    indexed, never stored.
- **The whole file passes, 11 of 11.**
- **Stale-signature refusal is still enforced.** `test_stale_signatures_refuse_every_upload`
  passes with a 1 h ceiling against the fresh, roughly 7 h old set. The refusal code is
  `malware_signatures_stale` and nothing is stored.
- Scanner outage, misconfiguration, archive, oversize and no-egress tests: all pass.

## 3. Complete repository gate (2026-11-30 13:44–15:26 UTC)

A single full run, from the first package, with no `--from` and no partial results substituted.
Exit 0, no host stall recorded, cluster lock held throughout. Evidence: `gate/gate_run.txt`,
`gate/tracing_on_classification.json`.

| Stage | Result |
|---|---|
| runtime-core | 1615 passed |
| rag-engine | 65 passed |
| agent-harness | 735 passed, 3 skipped |
| model-gateway | 109 passed |
| providers-local | 108 passed |
| providers-aws | 735 passed, 42 skipped |
| langgraph-adapter | 42 passed |
| **runtime** (B6 code, the 14 B6 regression tests, the recovery file) | **399 passed, 1 skipped** |
| decision-authority | 312 passed |
| **control-plane** (incl. the ClamAV tests) | **362 passed, 1 skipped** |
| providers-postgres | 711 passed |
| Harness on LangGraph | 737 passed, 1 skipped (643 graph invocations, 0 outbound attempts) |
| Tracing-on classification | 372 failed, all 372 explained by the expected refusal, 0 unexplained |
| **Overall** | **ALL GATES PASSED (including tracing-on)** |

Every package also passed ruff, ruff format and mypy before its tests ran; that is how the
runner works.

## 4. Integrity of the final tree

| Check | Result |
|---|---|
| Code-tree digest before and after the gate (`../f72/tree_digest.py`, excludes `docs/`) | `849c4392d17bd2df827445aa1da7051e2fbb1ab7badd2e668c1c90d3d7314f43`, 1407 files, identical for `head` and `work`, and identical to the digest recorded for the B6 commit. `tree_digest_before_gate.txt`, `tree_digest_after_gate.txt` |
| B6 regression evidence still valid | Yes. The code tree is byte-identical to the one the B6 evidence was produced on (same digest). The 14 B6 tests and the 27-test recovery file ran again inside this gate's `runtime` stage and passed. |
| Persistent databases | Identical before and after: `panasa` `e3b0c442…` (empty); `panasa_devact_0019` `5cead44c…` (23 migrations, 55 tables, 89 rows). `db_fingerprint_before.txt`, `db_fingerprint_after.txt` |
| Changes in the closure commit | documentation and evidence only (no code, test, configuration, lock or dependency change) |

## 5. Outstanding, not covered by this closure

- **Distributed recovery and clock skew.** Every B6 validation used one host, one PostgreSQL and
  at most two runtime processes sharing one clock. Several hosts with measured skew, task kills
  and database failover remain an **AWS acceptance requirement**. They are recorded in the
  readiness plan §5. Distributed production readiness is not claimed.
- **B7** (plan submitted: `../../../D16F_B7_REMEDIATION_PLAN.md`), B1–B5, H-6 and the other
  separately tracked gates.
- **Production signature maintenance:** design only (`../../../D16F_CLAMAV_SIGNATURE_MAINTENANCE_DESIGN.md`).
