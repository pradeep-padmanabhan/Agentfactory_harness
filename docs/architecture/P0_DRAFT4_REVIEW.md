# Runtime Core v0.4.0 (draft.4) review and P4-D2 dependency review

> Status: **APPROVED 2026-10-09** (review accepted; R4-1..R4-5 open and mandatory before Agent Harness integration; P4-D8 decided differently from the recommendation in §4, see `DECISIONS_AND_CONFLICTS.md`).
> Date: 2026-10-09 · Branch `p0/draft4-contracts` @ `f990ff8` (commits `3fa53e5`..`f990ff8`).
> Method:
> - code reading;
> - an adversarial probe through public APIs (scratch script, not in the repository);
> - the 300-configuration legacy fuzz;
> - package metadata, an OSV query and a static read of downloaded wheels (not installed, not executed) for P4-D2.

## 1. Verdict

**ACCEPT WITH CONDITIONS for architecture progression** (not production approval).

- The ten required properties hold at contract level, with the exceptions in §3.
- Five findings need hardening. **None of them blocks Phase 4 (LangGraph adapter) development.**
- Four of them must be fixed before the Harness executes tools or starts in production: R4-1, R4-2, R4-3, R4-4.

## 2. Verification of the ten properties

| # | Property | Result | Evidence |
|---|---|---|---|
| 1 | Per-operation risk and policy | **Holds** | `OperationPolicy.effective_risk = max(declared, registry)`; `to_requirements` uses it; tests in `test_draft4_tool_registry_and_policy.py` (risk raise, multi-operation connector) |
| 2 | Unregistered tools cannot execute | **Holds for legacy projection**; gap for Factory definitions (R4-4) | An ALLOW operation without `registry_tool_id` is rejected unless a valid migration exception exists; `exposed_operations` exposes only ALLOW-listed operations. Factory-authored definitions are not checked against the registry by any Core API |
| 3 | `VerifiedDefinition` cannot be forged | **Holds for the token and constructor; bypassable through an importable helper** (R4-2) | Probe: `panasa_runtime_core.config.verified.issue_verified_definition(...)` returns a `VerifiedDefinition` for any definition. It is not exported from `config`, but it is a public, non-underscore module function |
| 4 | Production activation requires a trusted verifier | **Holds inside `verify_activation`**; not enforced at start-up (R4-3) | All refusal cases tested. Probe: `load_pinned_definition` (pin from environment) yields a `VerifiedDefinition` with `activation=None`, and nothing in Core refuses that in PRODUCTION |
| 5 | No unsigned activation path | **The pointer path is closed; the pin-only path still exists** (R4-3) | `load_active_definition(source, ActiveVersionPointer)` raises `TypeError` (tested). `load_pinned_definition` remains valid for development and test and must be refused in production by the start-up code |
| 6 | Compare-and-set prevents concurrent execution | **Holds** (reference providers) | CAS kit; engine kit `concurrent_resumes_single_winner` (5 parallel resumes, the step runs once); broken-engine proof. Real providers: DT-12 |
| 7 | Resume preserves tenant, agent, user, version, settings | **Holds** | Engine kit `resume_identity_bound` (6 cases) + broken-engine proof |
| 8 | Subject binding not exposed in checkpoints | **Raw subject id never stored; the keyed hash is stored and is linkable across runs** (R4-5) | Probe: two runs of the same subject carry the identical binding |
| 9 | Execution limits cannot be reset by pause/resume | **Holds** | Iteration persisted and counted across resume; settings pinned (raising `max_iterations` on resume is refused); `run()` with an existing `run_id` is refused (CAS create) |
| 10 | Default-deny and HITL unchanged | **Holds** | Unpolicied and DENY tools are not exposed; HIGH/DESTRUCTIVE ⇒ HITL + State REQUIRED; excepted operations are at least HIGH; 1082 tests |

## 3. Findings (recommended hardening; no source changed)

| ID | Severity | Finding | Recommendation | Contract impact | Blocks |
|---|---|---|---|---|---|
| **R4-1** | **HIGH** | **Legacy policy expansion.** A legacy policy on a multi-operation connector covers *all operations registered at projection time*. Probe: after registering `delete_project`, re-projection silently granted it; the only warning was an unrelated risk raise. Already-built definitions are pinned and unaffected; the risk is any re-projection (cut-over retries, new versions) | Projection option `legacy_operation_grants` (tool → operations), confirmed by the customer in the migration report. A legacy policy on a connector with more than one registered operation covers **only** the confirmed operations; with none confirmed it covers none (warning `legacy_policy_needs_operation_confirmation`). Single-`invoke` legacy tools are unchanged. The report lists every granted operation | `ProjectionOptions` field (draft.4.1) | Legacy cut-over |
| **R4-2** | MEDIUM | `issue_verified_definition` is a public module function | Rename to `_issue_verified_definition`; add an architecture test that only `config/sources.py` imports it (same pattern as DT-22) | None (private API) | Harness |
| **R4-3** | **HIGH (production)** | No Core-level guard requires a verified activation in PRODUCTION; `VerifiedDefinition.activation` is typed `object \| None` | Add a Core start-up guard `require_activation(verified, environment)`, which refuses `activation is None` in PRODUCTION and emits `agent.activation_refused`. The Harness start-up must call it (DT-22). Type `activation` as `VerifiedActivation \| None` | Additive (draft.4.1) | Harness start-up; production |
| **R4-4** | MEDIUM | Registry status, risk floor and scope allowlist are enforced only in legacy projection. A Factory-authored definition can carry any `registry_tool_id` | Add `validate_tool_registry(definition, resolver)` (Factory save and activation-build time): resolves each operation's registry entry and enforces status, `effective_risk ≥ registry`, and scopes. Fail closed | Additive (draft.4.1) | Factory definitions; Harness tool execution |
| **R4-5** | LOW (privacy) | The subject binding is constant per subject, so checkpoints of one user are linkable across runs | Bind per run: `SubjectBinder.bind(security_context, run_id)` = HMAC(key, run_id ‖ subject). Resume still compares the same run | `SubjectBinder` signature (draft.4.1) | LD-3 key design |

## 4. Review of the five implementation deviations

| # | Deviation | Compatibility | Security | Action |
|---|---|---|---|---|
| 1 | Verifier required in every environment, including TEST | Tests must supply a test verifier (they do) | Stricter | None |
| 2 | Resume of another tenant's/agent's run → `CHECKPOINT_ERROR`, not `AUTHORIZATION_ERROR` | Matches legacy: the legacy `/approvals/{id}/resume` returns HTTP 500 "Agent execution failed" for any resume failure (`services/agent-runtime/main.py:270-283`). `CHECKPOINT_ERROR` maps to 500 with the same text | Stricter: doesn't reveal existence | Record in DT-13 parity tests |
| 3 | Resume pinned to definition version and settings | **Behaviour change.** Legacy resumed a paused approval with whatever configuration was deployed at resume time; now paused runs can't resume under a newer version | Prevents tool or limit changes mid-run | **Decision P4-D8:** at activation of a new version, pending runs are either (a) drained by keeping the old version's runtime until their reviews resolve or time out, or (b) expired as `TIMED_OUT` with audit. Recommend (b) by default, with (a) available for long-running HITL agents |
| 4 | `ActiveVersionPointer` kept but cannot activate | Phase 3 pointer data stays readable; activation needs signed records | Closes the duck-typing bypass | None |
| 5 | Legacy policy covers all registered operations | See **R4-1**. Unregistered tool without policy → warning (already denied) | Expansion risk on re-projection | R4-1 |

## 5. P4-D2 — LangGraph dependency and security review

### 5.1 Exact versions and locked tree (authoritative metadata)

Resolved with `uv pip compile` (Python 3.12, `--generate-hashes`) in an isolated scratch folder; nothing installed into any project. The direct pins are `langgraph==1.2.14` and `langgraph-checkpoint==4.2.0`. **38 packages**, all hash-pinned:

| Package | Version | Pulled in by | Licence (PyPI metadata) | OSV |
|---|---|---|---|---|
| langgraph | 1.2.14 | direct | MIT | none |
| langgraph-checkpoint | 4.2.0 | direct, langgraph, langgraph-prebuilt | MIT | none |
| langgraph-prebuilt | 1.1.0 | langgraph | MIT | none |
| langgraph-sdk | 0.4.6 | langgraph | MIT | none |
| langchain-core | 1.6.9 | langgraph, checkpoint, prebuilt, sdk | MIT | none |
| langchain-protocol | 0.0.19 | langchain-core, langgraph-sdk | MIT | none |
| langsmith | 0.14.5 | langchain-core | MIT | none |
| pydantic / pydantic-core | 2.14.0 / 2.50.0 | langchain-core, langgraph, langsmith | MIT | none |
| httpx / httpcore / h11 | 0.28.1 / 1.0.9 / 0.16.0 | langchain-core, langgraph-sdk | BSD-3 / BSD-3 / MIT | none |
| httpx2 / httpcore2 | 2.13.1 / 2.13.1 | langsmith | BSD-3 | none |
| requests / requests-toolbelt / urllib3 | 2.34.2 / 1.0.0 / 2.8.0 | langsmith | Apache-2.0 / Apache-2.0 / MIT | none |
| websockets | 16.1.1 | langgraph-sdk, langsmith | BSD-3 | none |
| zstandard | 0.25.0 | langsmith | BSD-3 | none |
| truststore | 0.10.4 | httpx2, httpcore2 | MIT | none |
| orjson | 3.13.0 | langgraph-sdk, langsmith | **MPL-2.0 AND (Apache-2.0 OR MIT)** | none |
| ormsgpack | 1.12.2 | langgraph-checkpoint | Apache-2.0 OR MIT | none |
| certifi | 2026.7.22 | httpx, httpcore, requests | **MPL-2.0** | none |
| xxhash | 4.0.1 | langgraph, langsmith | BSD-2 | none |
| anyio, sniffio, idna, distro, charset-normalizer, jsonpatch, jsonpointer, packaging, pyyaml, tenacity, uuid-utils, annotated-types, typing-extensions, typing-inspection | — | various | MIT / BSD / Apache-2.0 / PSF-2.0 | none |

**Licences:** all permissive. **MPL-2.0** (certifi, part of orjson) is weak, file-level copyleft. It is commonly accepted for unmodified use but needs legal sign-off.

**Vulnerabilities:** OSV `querybatch` for all 38 exact versions returned **no known vulnerabilities** (2026-10-09). This is a database lookup (the same source pip-audit uses), **not** a scan of an installed environment. A scanner run against the built adapter environment and image (pip-audit or Trivy in CI) remains a required gate.

**Pydantic:** the adapter set resolves `pydantic==2.14.0`; runtime-core is locked at 2.13.5 (it allows `>=2.10,<3`). The integrated image uses one resolution; runtime-core's tests must pass on the resolved version.

### 5.2 Tracing, telemetry and outbound network (static read of the wheels)

| Behaviour | Finding | Required control |
|---|---|---|
| LangSmith tracing | `langsmith.utils.tracing_is_enabled`: off unless a tracing context, an active run tree, a programmatic global fallback, or env `LANGSMITH_TRACING`/`LANGCHAIN_TRACING_V2` (or `*_TRACING`) equals `"true"`. Default endpoint `https://api.smith.langchain.com` (also `apac.`, `aws.`, `beta.`, `dev.`); OTel exporter `…/otel` | Adapter executes inside `tracing_context(enabled=False)`; start-up refuses if any tracing variable is `true` (PRODUCTION) or warns (DEV); image env sets them `false`; default-deny egress |
| Module-level imports | `langchain_core.tracers.*` imports `langsmith`; `langgraph.runtime` and `langgraph.pregel.remote` import `langgraph_sdk`. Code is loaded even if unused | Architecture test: the adapter never imports or calls `langgraph.pregel.remote`, `RemoteGraph`, `langgraph_sdk` clients or langsmith clients |
| Remote graphs | `langgraph.pregel.remote` uses `langgraph_sdk` (HTTP or WebSocket to a hosted LangGraph platform; reads `LANGSMITH_API_KEY`) | Never used; the architecture test above |
| Checkpoint serializer | `JsonPlusSerializer` default is **permissive**. Its own docstring: "Without [`LANGGRAPH_STRICT_MSGPACK=true`], any Python callable stored in checkpoint data will be imported and executed on load." `pickle_fallback` defaults to `False`; `InMemorySaver` persistence uses `pickle.load` | **Do not use LangGraph checkpointers or their serializers at all.** Durability stays in Panasa contracts (`RunState` → canonical JSON → `CheckpointPayloadStore` → CAS `StateProvider`). Defence in depth: image env `LANGGRAPH_STRICT_MSGPACK=true`; tests assert `compile(checkpointer=None)` |
| Node cache | `langgraph._internal._cache` uses `pickle.dumps` | Never configure `CachePolicy` or a cache; architecture test |

### 5.3 Required tests (to be written in the adapter package)

1. **Tracing disabled:** with env `LANGSMITH_TRACING=true`, `LANGCHAIN_TRACING_V2=true` and `LANGSMITH_ENDPOINT=http://127.0.0.1:9`, a full engine-kit run produces no tracer callbacks (callback spy) and no connection attempts.
2. **No outbound connections:** a socket guard fixture (monkeypatched `socket.socket.connect`, `socket.create_connection` and `asyncio` loop `create_connection` raise and record) wraps the whole engine kit and the adapter unit tests; any attempt fails the test. No new dependency.
3. **No forbidden modules used:** AST check that the adapter imports none of `langgraph_sdk`, `langgraph.pregel.remote`, `langsmith` (except `run_helpers.tracing_context`), `langgraph.checkpoint.*` serializers or savers, or `pickle`.
4. **JSON-only state:** the compiled graph has `checkpointer is None`; a step returning non-JSON data fails validation; the stored payloads decode with `run_state_from_payload` only.
5. **Runtime Core independence:** runtime-core's import-boundary test (unchanged) plus a check that runtime-core's `uv tree --no-dev` is still pydantic-only after the adapter package exists.

### 5.4 P4-D2 status

**Not yet final.** The evidence above supports conditional approval of `langgraph==1.2.14` + `langgraph-checkpoint==4.2.0` with the controls in §5.2. Still open:
- (a) legal sign-off for MPL-2.0;
- (b) a vulnerability scan of the built adapter environment and image in CI;
- (c) the tests in §5.3 passing.

P4-D2 stays **OPEN** until (a)–(c) are done. Phase 4 step 4.0 produces (b) and (c).
