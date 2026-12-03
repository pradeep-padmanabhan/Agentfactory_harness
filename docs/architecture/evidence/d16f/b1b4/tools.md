# B1–B4 run tools and databases (2026-12-03)

Request: `docs/security/RELEASE_READINESS_APPROVAL_REQUEST.md` §R. Network operations:
`network_log.md`. All scanners ran offline (`--network none` for container scanners).

## Cached tools (§R.1, re-checked offline; `phase1/tool_recheck.txt`)

| Tool | Version | Integrity |
|---|---|---|
| cosign | v3.1.6 | SHA-256 `0a5abb35f16b18266d6f3991cb69f8933c4449c1eafb475ae57bde554b273ddf` (matches 2026-11-27) |
| gitleaks | 8.30.1 | exe SHA-256 `17157e2ee8b76fc8b1d8bee607a250e34b8a8023c8bc81822d4b5ee4d78fcb7c` (archive not retained; recorded now) |
| trufflehog | 3.100.1 | archive SHA-256 `c09bf4660d3d38adb270932bb5cd58ee572867b315cf70dccfe3d217654016ea` (matches); exe matches archive member |
| grype | 0.120.1 | `anchore/grype@sha256:2b09e7458fbaf87354998f0c8e3c66a9583ef46bf6a5f5c8b5f4f73d02a756d1` |
| syft | 1.54.1 | `anchore/syft@sha256:3eb5379ba7b409c3f4069b686110527af0c47df993fa5c10d13e7cf34f49b1aa` |
| Trivy | 0.76.2 | `ghcr.io/aquasecurity/trivy@sha256:8f6bb947dbc528902e11f2f5be52f7b519f6a39d5d148f41166f2040499768fb` |
| uv (build image) | 0.12.3 | `ghcr.io/astral-sh/uv@sha256:2d890623d310b57771ce840f0da5eed5fc6d657da05ffaa45d82797b53fa3abc` |
| uv (host, lock check and hash test) | 0.12.3 (507230998 2026-08-07) | operator workstation install |
| bandit, semgrep | 1.9.4, 1.136.0 | `../release_readiness/sast_tools_requirements.lock` (hash-locked) |
| semgrep rule packs | p/python, p/security-audit | saved packs from 2026-11-27, not refreshed (for comparability) |

## Downloaded in this run (§R.2)

| ID | Artefact | Identity | Verification |
|---|---|---|---|
| R-N3a | grype DB schema v6.1.10 | `vulnerability-db_v6.1.10_2026-12-02T00:25:02Z_1796192834.tar.zst`, built 2026-12-02T06:27:14Z, SHA-256 `a9fa80d5…` | listing checksum matched; `grype db status` valid |
| R-N3b | Trivy DB v2 / Java DB v1 | updated 2026-12-03 01:13:53 UTC / 2026-12-03 01:02:28 UTC | fetched and verified by Trivy 0.76.2, explicit repositories, version check off |
| R-N3c | Trivy checks bundle | `sha256:a169bfc442584461a9d44f8729da028ae4d2b0ef77c5565ffe8ff99cbc2f347d` | OCI digest recorded; used with `--skip-check-update` |
| R-N4a | checkov 3.2.469 + closure | `checkov_requirements.lock` (94 lines, all `--hash`) | offline install with `--require-hashes`, exit 0; run with no API key, `--skip-download` |
| R-N4b | osv-scanner 2.7.1 (`2.7.1_GHAction`) | `ghcr.io/google/osv-scanner-action@sha256:3fa25659351c9a5527b30d73b6f3c2ee0bcac106d6220948211d87379d08f243` (amd64 `46564b2f…`); same tag `v2.7.1` as the pinned action `32d3cd48…` | **no publisher cosign signature published** ("no signatures found"): integrity rests on the digest only |
| R-N4c | OSV offline DB, PyPI | `all.zip`, 38,432,407 bytes, SHA-256 `a83bd9d4623e574aab712723095749180eb89347bd24ec8237963f52c594061e`, Last-Modified 2026-12-03 03:03:39 GMT | MD5 matches `x-goog-hash`; scans `--offline` |
| R-N1 | `python:3.12-slim` | index now `5b5fe805d367…`; **linux/amd64 manifest unchanged** `4a68d3169325…` (already pinned via `191083cd…`) | in-image `libzstd1` = `1.5.7+dfsg-1` (fix `+deb13u1` **not** published for this base): **stopped per D-1**, no Dockerfile change |
| R-N1b | release build wheels | hashes in the 11 product `uv.lock` files | `uv sync --frozen`; negative test refused a tampered hash (`phase3/hash_negative.txt`) |
| R-D3 | evaluation lock bump | — | **STOPPED**: resolution needs `download.pytorch.org` (not a §R destination); no change |
| R-N1h, R-B4a | — | — | not performed (D-1 = slim only, D-5 = no) |
