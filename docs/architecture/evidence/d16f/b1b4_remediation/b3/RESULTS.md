# B3 — Evaluation-lock dependency remediation (AR-20261203-RELEASE-SECURITY-02)

Scope: `packages/rag-engine/evaluation/semantic/` only. This is the F7 evaluation environment. It is
never promoted, signed or attested, and it is not part of any production image.

## Change

| Package | Before | After | Advisories closed | Reason for version |
|---|---|---|---|---|
| filelock (transitive) | 4.0.12 | 4.2.1 | 13 (1 HIGH GHSA-v4x8-3wr5-3wq8, the rest MEDIUM/LOW) | minimum version that fixes all 13 (released 2026-10-17) |
| setuptools (transitive) | 84.0.0 | 84.1.0 | 1 (LOW GHSA-xmj3-9gf7-h52w) | minimum fixed version (released 2026-10-19) |

- Method: `uv lock --upgrade-package filelock==4.2.1 --upgrade-package setuptools==84.1.0`, using the
  pinned uv 0.12.3 binary inside the pinned python base image. The project's `exclude-newer` cut-off
  (2026-10-09) stays. Only per-package `exclude-newer-package` entries for the two packages were added,
  with a comment in `pyproject.toml`.
- Lock diff: 8 lines added, 6 removed. Nothing else changed: torch and every other package is
  identical. The before-lock SHA-256 was `3051eb94…88cf`; the after-lock SHA-256 is `636c3559…b564`.
- New artifacts, as recorded in `uv.lock` (verified by uv's hash checking during `uv sync --frozen`):
  - `filelock-4.2.1-py3-none-any.whl` sha256 `7be2662e9e826b9bba28afc0f843a123280d799a2ea44bb5d35ccec67905ae44`
  - `filelock-4.2.1.tar.gz` sha256 `c4c937ccac2a813cee448e662a56366cfb374c0f8702e75f295c412cc1c5d5a3`
  - `setuptools-84.1.0-py3-none-any.whl` sha256 `5231689c6ac8156cd155cfb98c3fd6fb252c3e7e9bd3d78b64d3c55f132624c9`
  - `setuptools-84.1.0.tar.gz` sha256 `23657205b63d4d31395ab917815247f694aafad28cd21316bf5fd45a51048ea0`
- Product locks: unchanged. `git diff --stat -- '*uv.lock'` lists only the evaluation lock. Of the
  12 locks, PyTorch appears only in the evaluation lock, exactly as before. No production image
  contains PyTorch.

## Network

See `network_log.md`. **Deviation:** uv fetched four `.metadata` files from `download-r2.pytorch.org`.
The `download.pytorch.org/whl/cpu` index links to that host, and it was not in the approval. Nothing
else was fetched from PyTorch hosts after this was noticed. **Retroactive approval is requested for
this hostname.** Without that approval, any future evaluation-lock change must use an index mirror
that does not redirect. No credentials or repository content were sent.

## Compatibility (evaluation re-run)

- Command: `run_eval.py --phase quality --suite v1 --embeddings granite-embedding-311m-multilingual-r2
  --rerankers bge-reranker-v2-m3` with the remediated venv. It exited 0.
- Result (`evaluation_quality_b3check.json`): every `summary` metric and every pass/fail verdict is
  **identical** to both recorded v1 runs (`d16d/evaluation_quality.json` and
  `evaluation_quality_v1diag.json`):

| Slice | Recorded | B3 re-run |
|---|---|---|
| en | passed | passed |
| de | passed | passed |
| xlingual | failed | failed |

  The xlingual failure is pre-existing and recorded.
- Only latency differs, as expected on a shared CPU host.

## Dependency scans (offline; same pinned scanner images and the same databases as the pre-remediation scan)

| Scanner | Before (`raw/p4`) | After (`osv_after.json`, `trivy_fs_after.json`) |
|---|---|---|
| osv-scanner `ghcr.io/google/osv-scanner-action@sha256:3fa25659…`, PyPI DB `all.zip` sha256 `a83bd9d4…061e`, all 12 locks | 14 advisories (filelock 13, setuptools 1), all in the evaluation lock | **0** |
| Trivy fs `ghcr.io/aquasecurity/trivy@sha256:8f6bb947…`, offline DB cache, all 12 locks | 14 (evaluation lock only; 1 HIGH) | **0** |

Unresolved B3 findings: **none**. The osv-scanner image itself still has an open provenance question;
see the osv assessment.
