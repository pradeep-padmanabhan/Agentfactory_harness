# D16F F2 — Shared Harness runtime per tenant: implementation report

> Status: **implemented and verified LOCALLY (2026-11-18), awaiting architecture review.**
> Decision basis: D16F-C1, AR-1118-16. Implementation record: AR-1118-17. Review items:
> D16F-F2-R1..R5 (`DECISIONS_AND_CONFLICTS.md`).
> Panasa AWS deployment and customer VPC deployment remain **not approved**. Nothing was
> applied to AWS, no real AWS credential was used, no migration was applied (0024, 0025 and
> 0026 stay gated) and no CI/CD workflow was activated.

## 1. What changed

| Before (per agent) | After (`per-tenant`, Panasa non-production) |
|---|---|
| One runtime process (locally) or ECS service (AWS, `modules/agent_runtime`) per agent version, pinned by `AGENT_ID`/`AGENT_DEFINITION_VERSION` | One shared runtime per **tenant** (`PANASA_RUNTIME_MODE=tenant-host`), created at tenant onboarding; agent versions are published into it |
| Deploying an agent started a process / would create a service | Deploying an agent writes its deployment inputs and publishes the version to the tenant runtime; it never starts a process or creates compute. Deploying into an unprovisioned tenant fails `tenant_runtime_not_provisioned` |
| Agent API at the process root | The same API under `/agents/<agent_id>/v<version>/…`; Factory proxies unchanged (handles carry the route prefix) |
| Delegation endpoint = specialist process origin | Delegation endpoint = the tenant runtime origin; `POST /delegations` is routed by the assertion's exact audience pin (agent, version, definition hash) |

The per-agent topology is **kept**: `PANASA_FACTORY_RUNTIME_TOPOLOGY=per-agent` is still the
local default (D16F-F2-R2), and `modules/agent_runtime` / `agent-runtime-example` are marked
superseded for Panasa non-production only. The customer-hosted topology is not changed.

## 2. Components

| Component | Files |
|---|---|
| Tenant runtime host | `runtime/src/panasa_runtime_api/tenant_host.py`, `__main__.py` (mode switch; unknown modes refused) |
| Factory supervision | `control-plane/src/panasa_factory_api/tenant_supervisor.py`; `supervisor.py` (handle route prefix, hooks only; per-agent behaviour unchanged); `deployer.py` (delegation endpoints are origins; tenants provisioned before agents are restored); `settings.py` (`PANASA_FACTORY_RUNTIME_TOPOLOGY`); `app.py` (topology selection) |
| Infrastructure | `deploy/aws/modules/tenant_runtime` (+ mocked tests), `deploy/aws/environments/nonprod/tenant-runtime`, platform: per-tenant runtime logins, per-tenant control credential containers, tenant-scoped parameters, Factory topology and control credentials |
| Evidence tools | `deploy/local/persistent_db_fingerprint.py` (read-only), `deploy/local/code_tree_digest.py` |

## 3. Deployment lifecycle (shared topology)

1. **Tenant onboarding** (separate step): the tenant runtime is provisioned with the
   tenant's own runtime database credential and its own control credential. Locally:
   `TenantHostSupervisor.provision_tenant` (also at Factory start-up, `prepare_tenants`).
   AWS: `environments/nonprod/tenant-runtime`, applied once per tenant.
2. The Factory creates or updates the agent definition; validation and versioning are
   unchanged (validated for the exact definition hash).
3. Deploy is claimed atomically (unchanged). The deployer re-checks the hash and pins,
   writes the version's immutable artifact, catalog, credentials and trust files into
   `<runtimes>/<tenant>/<agent>/v<version>/`, approves exact pins in the registry
   (unchanged), then publishes `PUT /control/agents/<agent>/versions/<v>` with only the
   definition hash and the approved orchestrator pins.
4. The tenant runtime composes the version through `compose_runtime`; the **Harness**
   verifies the artifact, hash and activation (signed activation in production, pin-only
   in development; D16F-F2-R1). The host re-checks tenant, agent, version and hash.
5. The deployer checks the version's `/ready` (pin, hash, engine) and marks it ACTIVE. The
   previous live version keeps serving under its own route until then (R22); superseded
   versions stay active while referenced (unchanged retention logic) and are deactivated
   individually by reclaim.
6. A failed activation is refused with reason codes; the previous activation of the same
   version and every other agent keep serving unchanged.

## 4. Tenant security boundaries

| Requirement | How it holds |
|---|---|
| Distinct runtime identity per tenant | One process (ECS service, task role) per tenant; separate control credential per tenant; tests prove different processes/credentials |
| Tenant-scoped configuration, secrets, data | `TENANT_ID` and the database credential come from the deployment environment only; per-agent keys there are refused; each tenant has its own runtime login (RLS unchanged) and its own control secret; the module reads only `/panasa/<env>/tenants/<tenant>/*` |
| Server-side tenant verification | No request carries a tenant (unknown fields refused); definitions load only for the host tenant; each composition is re-checked against the requested pin; another tenant's artifact is never activated (tested) |
| Default-deny tools | Unchanged: each agent's own approved tool policy and Harness guards |
| Isolated sessions and execution | Each agent version has its own composition (stores, checkpoints, HITL, audit binding, credential); one agent's credential is refused by another agent (tested) |
| Tenant-aware audit and observability | Unchanged per-agent audit sinks on the tenant credential; Factory audit unchanged |
| Controlled concurrency | Per tenant: active agents (default 32), in-flight requests (64); per agent: in-flight (16); over-limit requests get 429 `runtime_busy`, no queue |
| No cross-tenant activation/rollback | Control credential is per tenant; activation requests cannot name a tenant; the Factory reaches each tenant only through that tenant's own database credential (unchanged) |
| No tenant spoofing via headers/parameters | Tenant never read from a request; control and agent credentials separated; root delegations routed only among the host's own agents and re-verified by the receiver |
| H-6 | The orchestrator test switch is deployment environment only and is passed only to orchestrator compositions (tested); production refusal and the Factory's H-6 refusal unchanged |

## 5. Verification

Focused tests (all passing before the gate):

| Suite | Result | Covers |
|---|---|---|
| `runtime/tests/test_tenant_host.py` | 24 passed | start-up refusals, many agents per tenant, two tenants, cross-tenant artifact refusal, credential separation, path safety, versions/rollback/unchanged, failure isolation, H-6 env scoping, limits, concurrency, delegation routing, shutdown, contract names |
| `runtime/tests/test_listen_host.py` | 27 passed (+2) | unknown mode and tenant-host start-up refused (exit 3) |
| `control-plane/tests/test_tenant_supervisor.py` | 7 passed | topology setting, contract names, handles, deploy never provisions, unrelated process never adopted, atomic definition rewrite, per-tenant control credential |
| `control-plane/tests/test_e2e_processes.py` | 30 passed | the full Factory lifecycle (single agent with HITL, failed deployment keeps previous version, orchestrator acceptance and exact pins, four-authority high-risk delegation, retention and reclaim, pinned specialists never restarted, Factory restart and runtime crash recovery, H-6 refusal) on **both** topologies and both engines; plus shared-runtime end to end: many agents in one process, separate tenant processes, cross-tenant 404s, tenant deactivation, unprovisioned tenant refused |
| `deploy/aws/modules/tenant_runtime` `terraform test` | 7 passed | one service per tenant, no agent pin, tenant-scoped credentials, tenant override refused, limits bounded, H-6 window, digest only |
| `providers-aws/tests/test_iac_nonprod.py` | 31 passed (+3) | no per-agent compute in Panasa non-production except the superseded example, tenant module creates no shared infrastructure, per-tenant login and operator-written control credential |

Full verification on the final code tree: see §7.

## 6. Remaining AWS deployment blockers

- **D16F-F2-R3:** AWS publication transport (private authenticated channel from the Factory
  task to tenant runtime tasks) and delivery of per-agent files across tasks. Locally both
  use loopback and a shared filesystem.
- F3 (Factory AWS start-up), F5 (Bedrock/PostgreSQL runtime composition, runtime image `aws`
  extra and launcher entrypoint), F6 (container CVEs), F7, F8.
- Real-AWS validation of `/dev/shm` tmpfs on Fargate (F1), IAM, KMS, S3 Object Lock and
  network isolation. Emulator results do not validate these.
- K-1, K-2, C-1, PV-K1, H-6, O1, DB-A and container vulnerability approvals remain separately
  gated.

## 7. Final verification (same code tree)

Code tree digest (all non-`docs/` files, CRLF normalised; `deploy/local/code_tree_digest.py`):
`191a2dcaf7800ec98988d8cc67b77ccf7cfc5ae584266f14d31eaa4ae99d565b`, 1,320 files, base HEAD
`ea88c5c`. The digest was identical before the gate, after the gate and after the emulator
suite: both ran on the same code tree. Evidence: `evidence/d16f/tree_and_db_f2.txt`.

| Check | Result | Evidence |
|---|---|---|
| Full project gate (ruff, format, mypy, pytest per package, Harness on LangGraph) | **ALL GATES PASSED (including tracing-on)**. runtime-core 1608; rag-engine 65; agent-harness 638 (3 skipped); model-gateway 109; providers-local 107; providers-aws 498 (31 skipped); langgraph-adapter 42; runtime 213; decision-authority 312; control-plane 345 (1 skipped); providers-postgres 645; harness-on-langgraph 641 (585 graph invocations, 0 outbound attempts); tracing-on: 332 failures all explained by refusals, 0 unexplained | `evidence/d16f/gate_f2/` |
| AWS Emulator suite | 517 passed, 12 skipped, 0 failed | `evidence/d16f/emulator_f2/`, `emulator_f2_console.txt` |
| Dependency locks (`uv lock --check --offline`, 11 projects) | all consistent | `evidence/d16f/lock_check_f2.txt` |
| Terraform `validate`, 10 nonprod stacks | all valid (incl. new `tenant-runtime`) | `evidence/d16f/terraform_f2.txt` |
| Terraform `test` (mocked, no apply) | agent_runtime 3, audit_bucket 2, ecs_service 12, network 4, tenant_runtime 7: all passed | `evidence/d16f/terraform_f2.txt` |
| Secret scan of the changed files (pattern scan) | clean. gitleaks/trufflehog/bandit are not installed and semgrep needs network, so they were not run | — |

Persistent databases (`deploy/local/persistent_db_fingerprint.py`, read-only), identical
before and after: `panasa` empty (`e3b0c442…`); `panasa_devact_0019` 23 migrations (last 23),
55 tables, 89 rows, fingerprint `5cead44c…2052`. No migration was applied; 0024, 0025 and
0026 remain gated. The gate's throwaway database left by the interrupted attempt was dropped
by the gate's own start-up cleanup.

### Failed attempts (preserved, not bypassed)

1. **Gate attempt 1, interrupted** (`evidence/d16f/gate_f2_attempt1_interrupted/`): Docker
   Desktop stopped during the runtime package and took the local PostgreSQL with it, so the
   runner exited 4. Every package completed before that point passed and no test failed.
   Root cause: environmental. Docker was restarted, the databases were confirmed unchanged
   and the gate was rerun unmodified.
2. **Emulator attempt 1, 1 failed** (`evidence/d16f/emulator_f2_attempt1_tmp_on_other_drive/`,
   `ROOT_CAUSE.md`): `test_secret_files.py::test_main_with_moto_never_prints_the_value` (an F1
   test) failed with `secret_root_not_creatable`. Root cause: the suite was started without
   `TMP`, so `tmp_path` was on `C:` while the working directory was on `E:`; the test's
   `posix()` helper writes a drive-less path ("the drive is the current one"). Rerun with the
   gate's `TMP=E:\pgt` on the same tree; no code or test was changed.

These results are local only. They do not validate real AWS IAM, KMS security boundaries,
S3 Object Lock compliance or customer VPC isolation.
