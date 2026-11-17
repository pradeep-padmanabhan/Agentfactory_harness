# G2 remediation results (2026-11-17)

Approval: "D16E — Container Remediation and Final Local Verification" (items 1-5), local only.
The original G2 evidence is preserved untouched in `../baseline_80dc887_dirty/` (with
`SHA256SUMS.txt`). `deploy/local/run_gate.py` was **not** run (the coordinator re-runs it).

## Images (local tags; label revision `80dc8878…-dirty`: other agents' uncommitted work is in the tree)

| Image | Image ID (gate scope digest) | Content size | Disk |
|---|---|---|---|
| `panasa/agent-runtime:d16e-local` | `sha256:4572a2f5b051414606282c6b3fad912b5c1cd93c16339eaf6bee8b7c459adce3` | 74,492,809 B | 326 MB |
| `panasa/factory-control-plane:d16e-local` | `sha256:80bcaad2a63eb2992dfce3b517f468739f1601f4c7d561672dbc4e0257fe0c1b` | 58,980,854 B | 247 MB |
| `panasa/decision-authority:d16e-local` | `sha256:00b8e37a771f8e163b9901134bc44d9500522ee5f7c493625a91d871c4f34073` | 58,720,123 B | 246 MB |

Base `python:3.12-slim@sha256:5e2bdb1b…` (Python 3.12.16, OpenSSL 3.5.7); `pip`/`ensurepip`
absent (`image_inspection.txt`); non-root 10001, same entry points and HEALTHCHECKs as before.

## Checks

| Check | Result | Evidence |
|---|---|---|
| Build (all three) | OK | `build_all.full.log` |
| Hatchling closure used by the builds | 1.33.0 + exact closure in all three | `hatchling_build_selection.txt` |
| `uv lock --check --offline` | passes (68 / 34 / 33) | `uv_lock_check.txt` |
| Smoke (no network, read-only, cap-drop ALL, no-new-privileges) | runtime local + LangGraph healthy, `/health` `/ready`; Factory healthy (401 unauthenticated); DA healthy, mTLS enforced; SIGTERM exit 0 in ≤1.2 s; typed refusals unchanged | `smoke_runtime.txt`, `smoke_control_plane.txt`, `smoke_decision_authority.txt` |
| F-E4 listener in the images | 0.0.0.0 refused without scope / in local mode / any other address; accepted with scope + target `aws` (start-up then stops at composition: no AWS composition exists); Factory refuses 0.0.0.0 with LOCAL_MOCK auth | `smoke_f_e4_listener.txt` |
| SBOM | syft v1.54.1 | `sbom_<image>.spdx.json` |
| Scan | grype v0.120.1, DB 2026-11-16 (`grype_db_status.txt`) | `grype_<image>.json`, `summary.txt` |
| Vulnerability gate | **FAIL** (expected) for all three, with and without the PROPOSED register | `gate_runs.txt`, `gate_<image>_*.json` |

## Scan counts (identical finding sets in all three images)

| | Critical | High | Medium | Low | Negligible | Unknown |
|---|---|---|---|---|---|---|
| Baseline (each image) | 15 | 148 | 126 | 32 | 59 | 16 |
| **Remediated (each image)** | **0** | **61** | **71** | **17** | **50** | **16** |

High: 19 distinct CVEs; 2 fixable upstream (zlib1g — never exceptable, needs a re-pin);
59 matches / 17 CVEs Debian won't-fix (36 of the 177 proposed per-image entries are in loaded
libraries). Package detail with loaded/present tags: `summary.txt`.

## Gate

`python -m panasa_providers_aws.vuln_gate` (tests: `packages/providers-aws/tests/test_vuln_gate.py`,
52 passed). Without a register: 59 × `high_no_fix_without_valid_exception` + 2 ×
`high_fix_available_never_exceptable`. With `../PROPOSED_VULNERABILITY_EXCEPTIONS.json` and the
pinned trust file (no keys): `register_not_approved`. **Deployment security gate: BLOCKED.**
