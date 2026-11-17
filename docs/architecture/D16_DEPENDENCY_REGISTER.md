# D16 dependency register

**Last updated:** 2026-10-19 (Gate D16-B; D16-C step 1 and C1).

Every major library, model, database or service is reviewed here before it is used, against the 10 criteria of the dependency policy:
- maturity;
- vulnerabilities;
- license;
- private-VPC support;
- offline operation;
- resources;
- operations and recovery;
- pinning and upgrades;
- contract compatibility;
- maintainability.

**Status values:**
- **IN USE**: reviewed and used.
- **APPROVED, NOT INSTALLED**: reviewed, not yet used.
- **PENDING REVIEW**: not reviewed; must not be installed.
- **REJECTED**.

## 1. In use (Gate D16-B)

### 1.1 PostgreSQL + pgvector container image

| Criterion | Review |
|---|---|
| Identity | `pgvector/pgvector:0.8.7-pg17-trixie@sha256:7a7e9f22015b67edb4bef5c59daeebcd7e74bfa570df6ce60ae01237c8648a84`, linux/amd64, image created 2026-10-01 |
| Versions (verified inside the running database) | PostgreSQL **17.11** (Debian 17.11-1.pgdg13+2); pgvector **0.8.7**; pg_stat_statements 1.11; Debian **13.7**; OpenSSL 3.5.7; libxml2 2.9.14 (`2.12.7+dfsg+really2.9.14-2.1+deb13u3`) |
| Maturity / maintenance | PostgreSQL 17 is a supported major (community support to 2029-11). pgvector is actively maintained (0.8.x series). The image is the pgvector project's official build on the official `postgres` image |
| License | PostgreSQL License (PostgreSQL, pgvector) and Debian packages (various OSS licenses). Redistribution inside a customer VPC: permitted |
| Vulnerabilities | Grype v0.120.1 (database built 2026-10-19). **No finding in PostgreSQL or pgvector.** Base OS: 1 Critical, 86 High, 86 Medium, 33 Low, 104 Negligible. The single Critical is CVE-2026-6653 (libxml2 use-after-free in `xmlParseInternalSubset`, denial of service, Debian "won't fix"); it is reachable only by an authenticated database user able to parse XML in SQL. See `evidence/d16b/image_scan_summary.json` |
| Comparison | The Debian 12 variant of the same release (`…0.8.7-pg17-bookworm@sha256:ac0853…`) had 26 Critical and 121 High findings, including Perl criticals with fixes available but not applied. **Rejected** |
| Private VPC / offline | Yes: no outbound connections; images are mirrored to the customer registry by digest |
| Resources | Default sizing for local use. HNSW memory sizing comes at D16-C/D |
| Operations | `pg_isready` health check; persistent named volume; data checksums on; SCRAM-SHA-256; logical backup/restore and restart tested (D16B §5) |
| Pinning / upgrades | Pinned by digest. Upgrades are a new review, a new digest and the full gate. Managed services use their own patched builds with the same major version and extension version |
| **Decision needed** | Local integration only. Before any VPC use, choose one: (a) a managed PostgreSQL service (the provider patches the OS); (b) a Panasa-rebuilt image with current Debian security updates and a scan gate; (c) formal acceptance of CVE-2026-6653 with the mitigations above |

### 1.2 `asyncpg` 0.31.0

| Criterion | Review |
|---|---|
| Identity | `asyncpg==0.31.0`, wheel `cp312-cp312-win_amd64`, SHA-256 `72d6bdcbc93d608a1158f17932de2321f68b1a967a13e014998db87a72ed3186` (pinned in `uv.lock`) |
| License | Apache-2.0 |
| Vulnerabilities | OSV query 2026-10-19: none |
| Native code | Compiled Cython extension. Installed from the pinned wheel only (hash-verified by uv). Fetched online once because the local cache held only a Python 3.11 build |
| Maturity | Widely used, maintained by MagicStack. Supports PostgreSQL 17, SCRAM, TLS and binary protocol |
| Private VPC / offline | Yes. Mirrored to the customer's package index or baked into images |
| Contract compatibility | Used only inside `panasa-providers-postgres`; no Core or Harness contract change |
| Not used | The `pgvector` Python package. Vectors are sent as `'[…]'::extensions.vector` text, so no extra dependency is needed |

### 1.3 Review tooling (not shipped)

| Item | Use |
|---|---|
| `anchore/grype:v0.120.1-nonroot@sha256:2b09e7458fbaf87354998f0c8e3c66a9583ef46bf6a5f5c8b5f4f73d02a756d1` (Apache-2.0) | Image vulnerability scans. Not part of any product image. `docker scout` was not used (it requires a Docker login) |
| `anchore/syft:v1.54.1@sha256:3eb5379ba7b409c3f4069b686110527af0c47df993fa5c10d13e7cf34f49b1aa` (Apache-2.0) | SBOM generation for the C2 review (D16C2 §1). Not part of any product image |
| `python:3.12-slim@sha256:2c941e860699f878900b0edc2403613c234d4b32eda3cc9fa7036991a2a63c4a` | (1) Test client inside the isolated C2 review network. (2) Local environment only: runs the stdlib clamd gateway (`deploy/local/clamav/gateway.py`, read-only, non-root, no capabilities), the only path from 127.0.0.1:3310 to clamd. Never a product image |

### 1.3a Product image base (D16-E G2, re-pinned 2026-11-17)

| Criterion | Review |
|---|---|
| Identity | `python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b` (`3.12.16-slim-trixie`, Debian 13; linux/amd64 manifest `sha256:05a994d2…`), base of the runtime, control-plane and Decision Authority images (builder and final stage). **Old:** `sha256:2c941e860699f878900b0edc2403613c234d4b32eda3cc9fa7036991a2a63c4a` (3.12.14, created 2026-08-13) |
| Reason | Old base: 15 Critical / 148 High (all in the base layer: Debian packages, CPython 3.12.14, base `pip`). New base + `pip`/`ensurepip` removed from the final stage: 0 Critical / 61 High |
| Provenance / signature | Docker Official Image; source `docker-library/python@3d7e9559…:3.12/slim-trixie`; BuildKit attestation manifests present; signature not verified (no cosign in this review) |
| Licence | PSF-2.0 (CPython); Debian packages (various OSS; GPL source-offer duty on redistribution) |
| Scan | grype v0.120.1 (DB 2026-11-16): 0 C / 61 H / 71 M / 17 L / 50 N / 16 U per image; 2 H fixable (zlib1g, not yet in the image), 59 H won't-fix. Vulnerability gate: **FAIL** (expected; exceptions only PROPOSED, unsigned). `evidence/d16e/g2_containers/remediated_2026-11-17/`, D16C2_DEPENDENCY_REVIEW.md §11 |
| Build backend | `hatchling==1.33.0` + closure pinned by `[tool.uv] build-constraint-dependencies` in the three service pyprojects (`evidence/d16e/g2_containers/G2_HATCHLING_LOCK.md`) |
| Scope | Product images only. The local compose clamd gateway keeps the old digest (§1.3), unchanged |

## 1.4 D16-C step 1 and C1: no new third-party dependency

Tenant-bound roles, the runtime stores, the G-O1 ledger and the runtime composition use only:
- PostgreSQL built-ins: `sha256`, `convert_to`, row-level security, `SECURITY DEFINER` functions;
- `asyncpg` 0.31.0.

`panasa-providers-postgres` now also depends on the internal `panasa-model-gateway` 0.4.0. The Debian base-image findings remain under decision 2: **local only**, and the critical libxml2 finding is **not** accepted for production.

C1d (Factory on PostgreSQL) adds no third-party dependency: the Factory uses `asyncpg` through `panasa-providers-postgres`, and the Model Gateway is now an optional extra (`gateway`) so the Factory does not depend on the Harness.

## 1.5 PostgreSQL cluster role grants (D16-C decision 1 review)

`panasa_provisioner` now also holds the built-in roles `pg_signal_backend` (ends tenant sessions on rotation and deprovisioning) and `pg_read_all_stats` (the tenant resource watchdog reads session state). No new software. Applied by `deploy/local/postgres/initdb/10_roles.sh`; existing local clusters: `deploy/local/postgres/upgrade/2026-10-21_provisioner_session_control.sql`. VPCs: the same grants by IaC.

## 1.6 Security updates (2026-10-23)

| Package | From | To | Where | Advisory | Review |
|---|---|---|---|---|---|
| certifi | 2026.7.22 | 2026.10.19 | `runtime`, `providers-aws`, `langgraph-adapter` (reviewed constraint sets of `runtime` and `langgraph-adapter` updated) | GHSA-6q48-6c7w-9gw2 / PYSEC-2026-4320, CRITICAL | Wheel diff: only `cacert.pem` (one root removed: emSign ECC Root CA - G3; none added) and the version string; `core.py` identical. Exception to the two-week age rule (released 2026-10-19), justified by the advisory |
| werkzeug | 3.1.8 | 3.1.9 | `providers-aws` (test-only, through moto) | CVE-2026-102598 / GHSA-g6x2-hccm-hh4m, MODERATE | Released 2026-09-27 |

After the update: 0 OSV findings in all 10 product lockfiles (`evidence/d16d/osv_product/`). `legacy-reference/agent-factory-api/uv.lock`: 75 advisories, not changed (protected).

## 2. Approved direction, not installed

| Dependency | Gate | Status |
|---|---|---|
| `clamav/clamav:1.5.4@sha256:7054e3f34308c384ea43cd786ea17abf899bd44af40af9f1b099853d7a5c214e` (GPL-2.0, separate network service; re-pinned 2026-11-16 from `sha256:6d87c712…`: same 1.5.4 engine, signatures built 2026-11-15; earlier re-pin 2026-11-02 from `sha256:e19130cd…`; D16C2_DEPENDENCY_REVIEW.md §9–§10) | D16-C C2 | **INTEGRATED IN THE LOCAL ENVIRONMENT ONLY (decision 4, 2026-10-21); NOT production-approved** (D16C2_DEPENDENCY_REVIEW.md §8). `deploy/local/compose.yaml`: internal network, no egress, 2 GiB / 2 CPU / 256 pids, StreamMaxLength 3M; Factory `PANASA_KB_SCANNER=clamd` (loopback only). 0 critical, 0 high. Open before production-equivalent use: private signature mirror (F-C2-1), GPL source offer and signature-licence review for redistribution (§3), network control for the unauthenticated clamd port (F-C2-3). F-C2-2 (ZIP members truncated to `MaxFileSize` without an alert) is mitigated by refusing archives before scanning. Adapter: `panasa_rag_engine.clamd` (stdlib, `production_ready=False`) |
| `chrislusf/seaweedfs:4.48@sha256:4e61d15fd35994cb1e43e1e553dff106794841fd9a99ade2fc8c8bfce4d7872d` (Apache-2.0) | D16-C C2 | **REJECTED for now (decision 5, 2026-10-21): unresolved CRITICAL GO-2026-6612.** Re-review only for an upstream release with the fix: binary/build-version verification, SBOM and scan, licence review (Go modules), S3 compatibility, tenant isolation, offline and recovery tests. No source rebuild without separate approval. AWS VPC: S3 + KMS preferred |
| Private object storage for original documents (D16-3) | D16-C C2 | DECIDED: private S3 + KMS on AWS; approved private S3-compatible storage elsewhere. The DocumentStore contract is unchanged; no S3 adapter is built until a store is approved |
| Embedding and reranker models plus inference workers (D16-4 revised: separately deployable workers preferred) | D16-D | **EVALUATED IN ISOLATION (2026-10-23/24), NOT PROMOTED**: `D16D_EVALUATION_RESULTS.md` (revisions, SHA-256, licences, scans; evaluation environment `rag-engine/evaluation/semantic/uv.lock`). Granite-311M-r2 recommended as the embedding candidate; no reranker recommended. Proposal `D16D_MODEL_SELECTION_PROPOSAL.md` (2026-10-22): shortlist Qwen3-Embedding-0.6B, granite-embedding-311m-multilingual-r2 (Apache-2.0); bge-reranker-v2-m3, Qwen3-Reranker-0.6B (Apache-2.0). Excluded: jina-embeddings-v3 (CC-BY-NC), models needing `trust_remote_code`; embeddinggemma needs legal review. **Nothing downloaded** |
| `cvdupdate` (Apache-2.0), ClamAV signature fetcher | D16-C C2 mirror | DESIGN ONLY (`D16C2_SIGNATURE_MIRROR_DESIGN.md`, 2026-10-22). Not installed. Signature redistribution terms unknown: written Talos position required before any Panasa-distributed option |
| `onnxruntime`, `tokenizers`, `numpy` | D16-D | PENDING REVIEW |
| RAGAS (optional offline evaluation adapter) | D16-D | PENDING REVIEW |

## 3. Rejected

| Item | Reason |
|---|---|
| Alembic + SQLAlchemy + Mako + greenlet | D16-7: plain SQL migrations; no ORM is used |
| `pgvector/pgvector:0.8.7-pg17-bookworm` | More critical base-OS findings than the trixie variant (§1.1) |
| `docker scout` | Requires a Docker Hub login |
