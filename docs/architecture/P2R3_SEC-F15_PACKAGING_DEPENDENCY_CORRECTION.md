# P2-R3 — SEC-F15 Packaging Dependency Correction Proposal

| Item | Value |
|---|---|
| Approval | AR-20261208-AI-SECURITY-P2-REVIEW-01 §9 (analysis and design only) |
| Finding | SEC-F15 — the test-only kit `panasa_runtime_core.testing` ships in production images (CANDIDATE, LOW, CONDITIONAL) |
| Prior analysis | `security-testing/evidence/p2/SEC-F15_PACKAGING_ASSESSMENT.md` |
| Status | **DESIGN — awaiting approval. No packaging, lock or Dockerfile change made.** |

## 1. Facts

| Fact | Source |
|---|---|
| The runtime-core wheel includes the whole package, `testing/` included. The image's `.dockerignore` excludes `**/tests`, but not `src/.../testing`. | `packages/runtime-core/pyproject.toml:23-24`; `.dockerignore:22` |
| `testing/` holds HMAC test verifiers and signers, the reference engine, in-memory fakes for every provider, an anchored clock, virtual time and contract kits | `runtime-core/testing/*` |
| **The runtime loads it on every start.** The chain runs `__main__` → `composition` → `providers_local.runner:36` → `engine.py:15` → `testing.reference_engine`, whatever `PANASA_ENGINE` is set to. | `runtime/src/panasa_runtime_api/__main__.py:23`; `composition.py:31-48` |
| `orchestra_testing.py:20` imports `testing.clocks`. It is shipped in the wheel, but the runtime does not import it. | providers-local |
| **The runtime has no non-local composition.** `compose_runtime` always goes through `LocalRunner` / `LocalOrchestrator`; PostgreSQL and AWS are store backends **inside** providers-local. | `composition.py:85,479-621`; `providers_local/stores.py:61-202` |
| Production is refused in several places: `forbidden_in_production:local_providers` (`settings.py:84`); no production-grade engine factory exists (`LangGraphEngineFactory.production_grade=False`); the Harness refuses non-production-grade factories in PRODUCTION | `langgraph-adapter/engine.py:466`; `execution.py:558-559` |
| The control-plane and decision-authority images also install runtime-core, and therefore ship `testing/` | `control-plane/pyproject.toml:17`; `decision-authority/pyproject.toml:15` |
| Negative image checks exist for other modules (control plane: `agent_harness` absent; decision authority: `model_gateway` and `agent_harness` absent). None exists for `testing`. | `control-plane/Dockerfile:48`; `decision-authority/Dockerfile:54-55`; `deploy/containers/smoke.sh:138-141` |
| The boundary test covers runtime-core and harness source only. providers-local and runtime have no `testing` boundary test. | `runtime-core/tests/security/test_testing_package_boundary.py:32`; `agent-harness/tests/security/test_import_boundary.py:61-74` |

## 2. Assessment

- **It is not exploitable today.** No production configuration can start, because the local providers and every engine factory refuse PRODUCTION. SEC-F15 therefore stays **LOW / CONDITIONAL**. It becomes blocking when a production composition exists and still imports the test kit.
- **The real defect is structural.** The runtime's **only** composition path is the development `providers-local` package. SEC-F15 is a symptom of that; it is not just a wheel-layout issue. Excluding `testing/` from the wheel would break every runtime start.
- **Dependency on the AWS work.** The production composition is the SEC-F21 work (the AWS composition currently consists of placeholders). The package boundary must be designed **with** that composition, not ahead of it.

## 3. Proposed correction (sequenced)

| Step | Change | Removes |
|---|---|---|
| P1 | **Lazy engine import.** In `providers_local/engine.py`, import `ReferenceEngine` inside `local_engine_factory` when `PANASA_ENGINE=local`, never at module top level. Move `orchestra_testing.py` out of the shipped wheel (to providers-local's test tree, or a `panasa-providers-local-testing` distribution). | Unconditional loading of `testing` on every start |
| P2 | **Production composition seam.** Add a runtime composition module that does not import `panasa_providers_local` for production targets, as part of the SEC-F21 AWS composition. Move the genuinely shared pieces the runtime uses from providers-local into production packages: `decode_call`, store-backend selection (`store_backend`, `tenant_pools`), the HTTP delegation transport and operator-assertion verification. Candidates are runtime-core contracts, providers-postgres, or a small `panasa-runtime-composition` package. | Production dependency on the development provider package |
| P3 | **Split the test kit distribution.** Ship `panasa_runtime_core.testing` as `panasa-agent-runtime-core-testing` (a dev and test dependency only). The runtime-core production wheel excludes `testing/`. This is safe only after P1 and P2. | Test kit in production wheels (runtime, control plane, decision authority) |
| P4 | **Image-content gate.** Release smoke and Dockerfile `RUN` assertions check that `find_spec("panasa_runtime_core.testing") is None` and `find_spec("panasa_providers_local") is None` in the **production** profile of the runtime image, and `testing` is absent in the control-plane and decision-authority images. This follows the existing negative checks. | Regression |
| P5 | **Boundary tests across distributions.** A test in runtime and providers-local asserts that no production module imports `panasa_runtime_core.testing`, scanning every shipped `panasa_*` production package. | Regression |
| P6 | **Independent production allowlist.** The production composition asserts an explicit allowlist of production provider classes, in addition to the self-declared `production_ready` (S-004). It is coordinated with SEC-F02 A2. | Self-declared readiness |

### Preserved

- Local development and grey-box testing: providers-local, the reference engine and fakes remain available through dev and test dependencies and the `local` image profile.
- The independent suite keeps its own optional `greybox` group; no product artifact depends on it.

### Coordination with B1–B4

B1–B4 cover base-image CVEs, IaC/dependency scanning, evaluation-lock CVEs and registry image signing; none of them touches Python package boundaries. Sequencing:

- **P3** (wheel split) changes product locks. Apply it **with** the next B1/B2 lock and dependency rescan, so that dependency scanning and SBOMs are regenerated once.
- **P4** belongs in the same release-smoke script that B4's image signing will consume.

## 4. Independent verification (security suite; after approval)

1. **Pre-fix baseline.** The release image contains `panasa_runtime_core.testing`, and runtime start imports it (recorded, FAIL preserved).
2. **After P1.** Runtime start with a non-local engine does not import `testing` (a `sys.modules` probe in a black-box image test).
3. **After P3/P4.** The production-profile image has no `testing` and no `panasa_providers_local`. The local profile still runs the grey-box suite.
4. **S-018** production refusals remain (`forbidden_in_production:local_providers`, orchestrator test activation).
5. Exact image digests recorded.

## 5. Owners, effort and approvals

| Step | Owner | Estimate | Approval |
|---|---|---|---|
| P1 | providers-local | 0.5–1 day | — (no lock change) |
| P2 | Runtime + providers-aws/postgres (with SEC-F21) | in the AWS composition work (est. 5–8 days for the seam) | ARCH |
| P3 | runtime-core + release engineering | 1–2 days | Packaging and lock approval |
| P4 | Release engineering | 0.5 day | Dockerfile change approval |
| P5 | runtime, providers-local | 0.5 day | — |
| P6 | Agent Harness + runtime | 1 day | ARCH (with SEC-F02 A2) |
