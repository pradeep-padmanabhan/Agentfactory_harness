# G2 — Production-compatible container images (D16-E W8 preparation)

> **Update 2026-11-17 (approved remediation):** the base is now
> `python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b`
> (3.12.16) with `pip`/`ensurepip` removed; hatchling is pinned (B-1 closed, see
> `G2_HATCHLING_LOCK.md`); F-E4 opt-in listener implemented (`G2_F_E4_LOOPBACK.md`); the CI scan
> step is the fail-closed `panasa_providers_aws.vuln_gate`. New image IDs, scans (0 C / 61 H)
> and the expected gate FAIL: `remediated_2026-11-17/REMEDIATION_RESULTS.md`. Sections below
> describe the original G2 build (baseline preserved in `baseline_80dc887_dirty/`).

**Date:** 2026-11-17 · **Scope:** local build, smoke and scan only. No registry push, no
signing, no AWS, no source, migration, UI or compose change.
**Images (local tags only):** `panasa/agent-runtime:d16e-local`,
`panasa/factory-control-plane:d16e-local`, `panasa/decision-authority:d16e-local`.

## 1. Deployment units

| Unit | Image | Why it is its own unit |
|---|---|---|
| Generic Agent Runtime | `runtime/Dockerfile` | ONE modular image: Harness + every capability module (root CLAUDE.md: no container per capability). One task per pinned (agent, version), as the local supervisor runs one process per pin |
| Factory control plane | `control-plane/Dockerfile` | F8/R09: builder and generated runtime are separate services and IAM roles. The Factory never imports the Harness (its lock has no Harness, model gateway or LangGraph) |
| Decision Authority | `decision-authority/Dockerfile` | Separate trust boundary (D16-C D-B): its own decider DB login, mutual TLS only, and a lock with no Harness/model/RAG/tool/HTTP-client code (R5 `FORBIDDEN_MODULES` — verified empty in the image). Must never share an image or task with the runtime or Factory |

The DA image also carries, selected by `CMD`, the **identity-proxy sidecar**
(`panasa_decision_authority.identity_proxy`, same ECS task, SP-1, the DA's only ingress) and
the one-shot **relay** and **version_preflight** tools. They are the same package and trust
boundary, so they share the image but run as separate containers/tasks.

**Not given an image:**
- clamd gateway (`deploy/local/clamav/gateway.py`): its own docstring says local-only; in a
  VPC the ingestion workload reaches clamd over a private subnet (D16C2 F-C2-3). ClamAV in AWS
  (W10) uses the reviewed upstream `clamav/clamav` image plus a signature mirror (F-C2-1).
- AWS Emulator: local test infrastructure, excluded.
- No other independently deployed Panasa service exists in the current architecture.

## 2. Common build design

- **Build context:** repository root (path dependencies on `packages/*`):
  `docker build -f <service>/Dockerfile .`, or `deploy/containers/build.sh [tag]`.
- **`.dockerignore`:** allowlist. Only `runtime/`, `control-plane/`, `decision-authority/`,
  `packages/`, `deploy/containers/` enter the context; then `.venv`, `__pycache__`, tests,
  caches, `*.pem`/`*.key`/`*.crt`/`.env*`, `secrets`, `data`, sqlite/db/log/jsonl files are
  re-excluded. `docs`, `legacy-reference`, `frontend`, `e2e`, `.git`, `deploy/local` (incl.
  `secrets/` and `devact_0019/`) and `deploy/aws` can never be in the context.
- **Base:** `python:3.12-slim@sha256:2c941e860699f878900b0edc2403613c234d4b32eda3cc9fa7036991a2a63c4a`
  (Python 3.12.14, Debian 13 trixie, image created 2026-08-13) — the digest already pinned
  and reviewed in `deploy/local/compose.yaml`. Same digest for builder and final stage.
- **uv:** `ghcr.io/astral-sh/uv:0.12.3@sha256:2d890623d310b57771ce840f0da5eed5fc6d657da05ffaa45d82797b53fa3abc`
  (linux/amd64; 0.12.3 is the version every `uv.lock` requires, `>=0.12.3`). Builder only;
  uv is not in the final image.
- **Builder:** `uv sync --frozen --no-dev --no-editable` from the service's own `uv.lock`
  (fails on lock drift; every PyPI artifact hash-verified by uv). Path packages are built as
  regular wheels, so the final venv has no link back to source. Bytecode is precompiled
  (`UV_COMPILE_BYTECODE=1`, checked-hash pycs because `SOURCE_DATE_EPOCH` is set).
  `uv_cache.json` (build-machine metadata) is removed with its RECORD line. Each builder
  asserts the expected top-level imports; the DA builder also asserts `agent_harness` and
  `panasa_model_gateway` are NOT importable.
- **Final stage:** base + `/opt/venv` + `/opt/panasa/healthcheck.py` only. No `/src`, no
  tests, no uv, no curl, no compiler. 25 PostgreSQL migration files present inside
  `panasa_providers_postgres` (needed by its migration runner).
- **User:** `panasa`, UID/GID **10001:10001**, no home (`/nonexistent`), shell `nologin`;
  `USER 10001:10001`. `HOME=/tmp`, `TMPDIR=/tmp`, `WORKDIR /opt/panasa`.
- **Env:** `PYTHONDONTWRITEBYTECODE=1`, `PYTHONUNBUFFERED=1`, `PYTHONSAFEPATH=1` (cwd never
  on `sys.path`), `PATH=/opt/venv/bin:...`.
- **Read-only root:** verified with `--read-only` + a tmpfs at `/tmp`. Writable paths needed
  at run time: `/tmp` only for the Factory and DA; the runtime's `PANASA_LOCAL_DATA_DIR`
  (local mode) must be a writable volume or tmpfs.
- **OCI labels:** title, description, source, `revision` (`VCS_REF` build-arg; `build.sh`
  appends `-dirty` when built paths differ from HEAD), `version` (from pyproject),
  `created` (`BUILD_DATE` derived from `SOURCE_DATE_EPOCH`), base name and digest.
- **Exec form, signals:** exec-form `ENTRYPOINT`, `STOPSIGNAL SIGTERM`; python is PID 1 and
  uvicorn installs its own SIGTERM handler (stop accepting, drain, lifespan shutdown).
- **Network during build:** yes — the base/uv images were already local; PyPI was reached
  for the locked wheels (hash-verified) and for the hatchling build backend (see §6 B-1).

## 3. Per service

### 3.1 Agent Runtime — `panasa/agent-runtime:d16e-local`

| Item | Value |
|---|---|
| Image ID | `sha256:5c682ff1fd7b777f5675aa2fce11c0f6de73bfb2330a1af2303a73e97963f347` |
| Size | 74.4 MB content (`docker image inspect .Size` 74,413,460 B); 325 MB on disk |
| Packages | 55 Python distributions (lock + `--all-extras`: `postgres`, `langgraph`); SBOM 151 packages (87 deb, 56 pypi) |
| Entrypoint | `["python","-m","panasa_runtime_api"]` (no CMD) |
| Port | `PANASA_RUNTIME_PORT` (no default — refuses without it); binds `PANASA_RUNTIME_HOST`, default `127.0.0.1`, **loopback only** (non-loopback refused, exit 3) |
| HEALTHCHECK (baked) | `HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --retries=3 CMD ["python", "-I", "/opt/panasa/healthcheck.py", "runtime"]` → `GET http://127.0.0.1:$PANASA_RUNTIME_PORT/health` must return 200 (`/ready` also exists) |
| Required env (local mode, current code) | `PANASA_RUNTIME_PORT`, `RUNTIME_ENVIRONMENT` (`development`/`test`), `PANASA_DEPLOYMENT_TARGET=local`, `PANASA_LOCAL_DATA_DIR`, `PANASA_MODEL_CATALOG_FILE`, plus the pin (`TENANT_ID`, `AGENT_ID`, `AGENT_DEFINITION_VERSION`, `AGENT_DEFINITION_HASH`, or a runner pin file in the data dir). Optional: `PANASA_ENGINE` (`local`/`langgraph`), `PANASA_MODEL_MODE`, `PANASA_RECOVERY_INTERVAL_SECONDS`, KB/postgres settings |
| Recommended ECS | 1 vCPU / 2048 MiB per agent task (LangGraph + model gateway; idle RSS measured 57 MiB local engine, 81 MiB LangGraph, before any run). Re-size after the W9 Bedrock smoke |
| Shutdown | SIGTERM → exit 0 in 2.1–2.4 s (local and LangGraph engines). No `timeout_graceful_shutdown` is configured in source (uvicorn waits for in-flight requests); set ECS `stopTimeout` 30–60 s |

### 3.2 Factory control plane — `panasa/factory-control-plane:d16e-local`

| Item | Value |
|---|---|
| Image ID | `sha256:1405dd563b307ec44f019c49d956fc03fa5c9804c70253dc34bfd1267fa282dc` |
| Size | 58.9 MB content (58,901,196 B); 246 MB on disk |
| Packages | 21 Python distributions; SBOM 117 packages (87 deb, 22 pypi) |
| Entrypoint / CMD | `["python","-m","panasa_factory_api"]` / `["serve"]` (`create-user` available as CMD) |
| Port | `PANASA_FACTORY_PORT`, default 8000; host **hard-coded `127.0.0.1`** in `__main__.py` |
| HEALTHCHECK (baked) | `HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --retries=3 CMD ["python", "-I", "/opt/panasa/healthcheck.py", "control-plane"]` → `GET http://127.0.0.1:$PANASA_FACTORY_PORT/api/v1/platform/health`; healthy on 200 or 401. That route requires a bearer token and the probe sends none, so this is **liveness only** (process and auth layer answer); 5xx/refused/timeout fail |
| Required env (current code) | `RUNTIME_ENVIRONMENT` (`development`/`test`), `PANASA_DEPLOYMENT_TARGET=local`, `PANASA_FACTORY_DATA_DIR`, `PANASA_MODEL_CATALOG_FILE`, `PANASA_TENANT_CREDENTIALS_DIR`, `PANASA_DB_HOST`, `PANASA_DB_NAME` (+ `PANASA_DB_PORT/SSLMODE/SSLROOTCERT`). Optional: `PANASA_ENGINE`, `PANASA_RUNTIME_PYTHON`, `PANASA_FACTORY_CORS_ORIGINS` (localhost only), the four `PANASA_DECISION_AUTHORITY_*` client settings |
| Recommended ECS | 0.5 vCPU / 1024 MiB (idle RSS 56 MiB); `initProcessEnabled: true` if it ever spawns child processes (the local supervisor does) |
| Shutdown | SIGTERM → exit 0 in 0.7–0.9 s |

### 3.3 Decision Authority — `panasa/decision-authority:d16e-local`

| Item | Value |
|---|---|
| Image ID | `sha256:5907f67d3118c4dc4f59df5e7331d4fe2f21cb7fc7f2f263d8f95720a70f89ba` |
| Size | 58.6 MB content (58,640,323 B); 245 MB on disk |
| Packages | 20 Python distributions; SBOM 116 packages (87 deb, 21 pypi); R5 forbidden modules importable: none |
| Entrypoint / CMD | `["python","-m"]` / `["panasa_decision_authority"]`; sidecar: CMD `["panasa_decision_authority.identity_proxy"]`; one-shot: `panasa_decision_authority.relay`, `panasa_decision_authority.version_preflight` |
| Ports | DA: `PANASA_DA_PORT`, `PANASA_DA_HOST` default `127.0.0.1`, **loopback only**, HTTPS with mandatory client certificate. Proxy: `PANASA_IDP_PORT`, `PANASA_IDP_HOST` default `0.0.0.0` (the task's only ingress) |
| HEALTHCHECK (baked) | `HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --retries=3 CMD ["python", "-I", "/opt/panasa/healthcheck.py", "decision-authority"]` → TCP connect to `127.0.0.1:$PANASA_DA_PORT` (or `$PANASA_IDP_PORT` for the sidecar). `/v1/health` needs a client certificate from the task-local CA, which the DA container does not hold. One-shot commands set neither port: disable/override the health check for them in the task definition |
| Required env | `PANASA_DA_TENANT`, `PANASA_DA_PORT`, `PANASA_DA_TRUST_FILE`, `PANASA_DA_TLS_CERT`, `PANASA_DA_TLS_KEY`, `PANASA_DA_CLIENT_CA`, `PANASA_DA_ACTIVATION_TRUST`, `PANASA_DA_ENVIRONMENT`, `PANASA_DB_HOST/NAME/USER/PASSWORD_FILE` (+ `PORT`, `SSLMODE` default `verify-full`, `SSLROOTCERT`). Optional: `PANASA_DA_REVOCATION_MAX_AGE_SECONDS`, `PANASA_DA_HEARTBEAT_SECONDS`, `PANASA_DA_PRUNE_EVERY_BEATS`. All files are mounted at run time (secrets/volumes), never baked |
| Recommended ECS | Task 0.5 vCPU / 1024 MiB: DA container 0.25 vCPU / 512 MiB (idle RSS 53 MiB) + identity-proxy container 0.25 vCPU / 256 MiB, both from this image, `essential: true` |
| Shutdown | SIGTERM → exit 0 in 0.8 s; the heartbeat task is cancelled and pools closed in `finally` |

## 4. Smoke results (`smoke_*.txt`, script `deploy/containers/smoke.sh`)

All runs: `--network none` (no database, no egress; never `panasa_devact_0019`),
`--read-only`, tmpfs `/tmp`, `--cap-drop ALL`, `--security-opt no-new-privileges`, UID 10001.

| Image | Positive run | Negative runs (typed refusals) |
|---|---|---|
| runtime | development + mock model + local providers, both `PANASA_ENGINE=local` and `langgraph`: healthy; `/health` 200, `/ready` reports engine and definition hash; SIGTERM exit 0 | no env → `refused: runtime_port_required` (3); `PANASA_RUNTIME_HOST=0.0.0.0` → `refused: runtime_host_not_loopback` (3); `RUNTIME_ENVIRONMENT=production` → `ProviderConfigurationError: forbidden_in_production:local_providers, ...` (exit **1**, with traceback — see §6 S-3) |
| control plane | development/local, `PANASA_DB_HOST=db.invalid`: healthy; unauthenticated health → 401; SIGTERM exit 0 | no env and production/aws → `refused: local_auth_refused_outside_local_development` (3); missing settings → `refused: invalid_or_missing:...` (3) |
| Decision Authority | synthetic throwaway PKI/trust (generated by `smoke_material.py` inside the image into a temp dir, removed after): healthy; mTLS `/v1/health` → 503 `decision_store_unavailable` (no DB, as expected); no client cert → handshake refused; SIGTERM exit 0 | DA, identity proxy and relay without env → `refused: missing ...` (3); R5 forbidden modules: none importable |

## 5. Scans, SBOM, reproducibility

- **SBOM:** `anchore/syft:v1.54.1@sha256:3eb5379b...` → `sbom_<image>.spdx.json`.
- **Vulnerabilities:** `anchore/grype:v0.120.1-nonroot@sha256:2b09e745...`, offline
  (`--network none`, auto-update off), DB schema v6.1.10 built 2026-11-16 06:30 UTC
  (`grype_db_status.txt`; refreshed online on 2026-11-17 into the existing `grype-db` volume,
  which is root-owned, hence `--user 0`). Results `grype_<image>.json`, summary
  `grype_severity_summary.txt` (every HIGH/CRITICAL listed, nothing suppressed).

| Image | Critical | High | Medium | Low | Negligible | Unknown |
|---|---|---|---|---|---|---|
| agent-runtime | 15 | 148 | 126 | 32 | 59 | 16 |
| factory-control-plane | 15 | 148 | 126 | 32 | 59 | 16 |
| decision-authority | 15 | 148 | 126 | 32 | 59 | 16 |

**All findings are in the base image layer, identical across the three images.** Zero
findings in any locked application dependency (the venv). Breakdown: Debian packages
(13 C / 146 H; e.g. perl-base, libc6, openssl/libssl3t64), the CPython 3.12.14 binary
(2 C / 2 H, fixed in 3.12.15/3.12.16), and the base's own `pip 25.0.1` (6 Medium/Low).
All 15 criticals and 89 of 148 highs have a fixed version available. **W8's gate
("fail on HIGH/CRITICAL") does not pass with this base** — see §6 B-2.

- **Reproducibility:** `SOURCE_DATE_EPOCH` = commit time (1794834959, 2026-11-16T13:15:59Z).
  Two `--no-cache` OCI exports with `rewrite-timestamp=true` (`OCI_DIR=... build.sh`) were
  **byte-identical** for the control plane (`sha256:326b4cb9...`) and Decision Authority
  (`sha256:8cf0a0bf...`). The runtime differed in exactly one file,
  `langchain_core/prompts/__pycache__/string.cpython-312.pyc` (CPython marshal output is
  not always deterministic; `PYTHONHASHSEED=0` reduced it from two files to one).
  Locally tagged image IDs are not reproducible (Docker's image store refuses
  `rewrite-timestamp`: "conflicts with unpack").

## 6. Findings, gaps and blockers

- **B-1 build backend not locked.** `uv.lock` does not lock PEP 517 build requirements;
  `hatchling` (`>=1.25`) is resolved from PyPI at build time (1.33.0 on 2026-11-16).
  `uv sync` 0.12.3 has no `--build-constraints`, and neither `UV_BUILD_CONSTRAINT` nor a
  `uv.toml` `build-constraint-dependencies` was honoured (both tested). Fix (owner
  decision, touches pyproject/lock): `[tool.uv] build-constraint-dependencies` in each
  service pyproject, or pre-built hashed wheels of the path packages.
- **B-2 base image vulnerabilities (blocks W8 gate).** Re-pin to a newer reviewed
  `python:3.12-slim` digest (≥ 3.12.16, current trixie point release) through the D16
  dependency review, rescan; and remove the unused base `pip` from the final stage.
- **S-1 loopback-only binding (source, not changed).** All three services bind loopback
  only by design (runtime refuses non-loopback; Factory hard-codes `127.0.0.1`; DA
  preflight refuses non-loopback). In ECS awsvpc that means only containers in the same
  task can reach them. The DA already has its in-task ingress (identity proxy). The runtime
  and Factory need either an approved in-task ingress sidecar or an approved source change
  allowing a non-loopback bind in non-local modes before an ALB/peer can reach them.
- **S-2 local-only services (source, not changed).** The Factory refuses to start outside
  `RUNTIME_ENVIRONMENT=development|test` + `PANASA_DEPLOYMENT_TARGET=local` (LOCAL_MOCK
  auth; G3/W7 IdP work in progress by another agent), and deploys runtimes as local
  subprocesses (`PANASA_RUNTIME_PYTHON`), which do not exist in its image; an ECS-based
  runtime deployer is needed. The runtime refuses `RUNTIME_ENVIRONMENT=production` with
  local providers (no AWS composition yet).
- **S-3 exit code.** `ProviderConfigurationError` escapes `__main__` as a traceback with
  exit 1 instead of the documented "status 3, reason codes only" (it is not a
  `HarnessStartupError`). Reason codes only, no secrets, but inconsistent with the contract.
- **N-1 stale declared pins.** `runtime/pyproject.toml` extras declare
  `panasa-langgraph-adapter==0.3.0` and `panasa-providers-local[postgres]==0.11.2`; the lock
  and image contain 0.3.7 and 0.12.0 (uv accepts it for path sources; `uv lock --check`
  passes). Documentation drift only.
- **N-2 dirty tree.** These images were built from a working tree in which other agents
  have uncommitted control-plane auth and providers-aws changes; their label `revision` is
  `80dc8878dc4a94dc88a482e4093ddb3df216e63f-dirty`. Do not promote them; CI must build from
  a clean commit.
- **N-3 shipped SQL.** `panasa_providers_postgres` ships `emergency_unapproved/` and
  `rollback/` SQL alongside migrations (package content, unchanged).
- **Environment note.** Docker Desktop stopped during the session (2026-11-17, not caused by
  these builds); it was restarted to finish the scans, and the `panasa-local-*` containers
  came back through their own restart policy. No configuration was changed.

## 7. CI pipeline steps (R31, not performed here)

1. Clean checkout; `OCI_DIR=out deploy/containers/build.sh` (or `docker buildx build
   --output type=oci,rewrite-timestamp=true`) with `SOURCE_DATE_EPOCH` = commit time.
2. Scan the OCI archive (Trivy/grype); **fail on HIGH/CRITICAL** (currently fails, B-2).
3. Generate the SBOM (syft, SPDX JSON) and attach it as an attestation.
4. Push by digest to ECR (immutable tags); sign the **digest** with Cosign/KMS and attest the
   SBOM; record the digest.
5. Customer mirror (F11 / PC-1): verify the Panasa signature and SBOM of the digest, re-sign
   with the customer KMS key, deploy only `repository@sha256:<digest>`; IAM/SCP restrict
   `ecr:PutImage` and `ecs:RegisterTaskDefinition`/`UpdateService` to the pipeline role; a
   scheduled verifier checks running digests.
6. Task definitions: `readonlyRootFilesystem: true`, a `/tmp` volume (and the runtime data
   volume), `user: "10001:10001"`, `linuxParameters.capabilities.drop: ["ALL"]`,
   `stopTimeout` 30–60 s, cpu/memory as in §3; health check as baked (overridden only for
   the DA one-shot commands).

## 8. Files

- `runtime/Dockerfile` (replaced the 5-line starter), `control-plane/Dockerfile`,
  `decision-authority/Dockerfile`, `.dockerignore` (root)
- `deploy/containers/healthcheck.py` (copied into each image), `build.sh`, `smoke.sh`,
  `smoke_material.py` (synthetic smoke PKI, never shipped in an image)
- Evidence (this directory): `build_all.full.log`, `build_all.summary.txt`,
  `image_inspection.txt`, `smoke_runtime.txt`, `smoke_control_plane.txt`,
  `smoke_decision_authority.txt`, `sbom_<image>.spdx.json`, `grype_<image>.json`,
  `grype_db_status.txt`, `grype_severity_summary.txt`, this document.
