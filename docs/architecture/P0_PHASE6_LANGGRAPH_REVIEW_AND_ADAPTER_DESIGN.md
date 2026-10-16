# Phase 6 — LangGraph dependency review (refreshed) and adapter design

**Status (updated 2026-10-16, after "proceed"):**
- Review complete. L2 decided: **set B** (`langgraph==1.2.15`, `langgraph-checkpoint==4.3.0`).
- **A1–A4 implemented** (§7). The single-agent engine adapter passes the full engine kit and the complete Harness security suite on both engines.
- L1 is recorded as user-directed to proceed. **Legal confirmation of MPL-2.0 is still required before any distribution to customers.**
- L3 and A5 (orchestrator fan-out) are design only. Stopped for architecture review before orchestrator execution through LangGraph. H-6 stays until O1–O10 pass.

**Date:** 2026-10-16. It refreshes the 2026-10-09 review (`P0_DRAFT4_REVIEW.md` §5, `P0_PHASE4_0_EVIDENCE.md`).
**Evidence:** `evidence/phase6_langgraph/` (inputs, hash-pinned locks, pip-audit reports, licence metadata, probe results, probe script).
**Method:**
- Resolved with `uv pip compile --python-version 3.12 --generate-hashes`.
- Installed with `--require-hashes` into throwaway environments outside the repository.
- Nothing was added to any project or lock file; the repository was verified unchanged.

## 1. Resolved versions

Two candidate sets were resolved today. Both have **38 packages**, all hash-pinned (`pinned.lock`, `current.lock`).

| Package | Set A: previously evaluated pins | Set B: current releases (recommended) | Pulled in by | Licence |
|---|---|---|---|---|
| **langgraph** | 1.2.14 | **1.2.15** | direct | MIT |
| **langgraph-checkpoint** | 4.2.0 | **4.3.0** | direct, langgraph, prebuilt | MIT |
| langgraph-prebuilt | 1.1.1 | 1.1.1 | langgraph | MIT |
| langgraph-sdk | 0.4.7 | 0.4.7 | langgraph | MIT |
| langchain-core | 1.6.11 | 1.6.11 | langgraph, checkpoint, prebuilt | MIT |
| langchain-protocol | 0.0.19 | 0.0.19 | langchain-core, sdk | MIT |
| langsmith | 0.14.9 | 0.14.9 | langchain-core | MIT |
| pydantic / pydantic-core | 2.14.1 / 2.50.1 | 2.14.1 / 2.50.1 | langchain-core, langgraph, langsmith | MIT |
| httpx / httpcore / h11 | 0.28.1 / 1.0.9 / 0.16.0 | same | langchain-core, sdk | BSD-3 / BSD-3 / MIT |
| httpx2 / httpcore2 | 2.13.1 / 2.13.1 | same | langsmith | BSD-3 |
| requests / requests-toolbelt / urllib3 | 2.34.2 / 1.0.0 / 2.8.0 | same | langsmith | Apache-2.0 / Apache-2.0 / MIT |
| websockets | 16.1.1 | same | sdk, langsmith | BSD-3 |
| zstandard | 0.25.0 | same | langsmith | BSD-3 |
| truststore | 0.10.5 | same | httpx2, httpcore2 | MIT |
| xxhash | 4.0.1 | same | langgraph, langsmith | BSD-2 |
| ormsgpack | 1.12.2 | same | langgraph-checkpoint | Apache-2.0 OR MIT |
| **orjson** | 3.13.0 | same | **langgraph-sdk (hard), langsmith (hard on CPython)** | **MPL-2.0 AND (Apache-2.0 OR MIT)** |
| **certifi** | 2026.7.22 | same | **httpx, httpcore, requests (hard)** | **MPL-2.0** |
| anyio, sniffio, idna, distro, charset-normalizer, jsonpatch, jsonpointer, packaging, pyyaml, tenacity, uuid-utils, annotated-types, typing-extensions, typing-inspection | 4.15.1, 1.3.1, 3.20, 1.9.0, 3.5.2, 1.35, 3.2.1, 26.3, 6.0.3, 9.2.1, 0.17.1, 0.8.0, 4.16.0, 0.4.4 | same | various | MIT / BSD / Apache-2.0 / PSF-2.0 (`licences-*.json`) |

**Changed since 2026-10-09** (affecting both sets, since the transitive versions moved):
- langchain-core 1.6.9 → 1.6.11;
- langsmith 0.14.5 → 0.14.9;
- langgraph-prebuilt 1.1.0 → 1.1.1;
- langgraph-sdk 0.4.6 → 0.4.7;
- pydantic 2.14.0 → 2.14.1 and pydantic-core 2.50.0 → 2.50.1;
- truststore 0.10.4 → 0.10.5;
- jsonpatch 1.33 → 1.35;
- jsonpointer 3.2.0 → 3.2.1.

Set B additionally moves langgraph to 1.2.15 and langgraph-checkpoint to 4.3.0.

## 2. Vulnerabilities

| Set | pip-audit 2.10.1, PyPI service (hash validity enforced) | pip-audit 2.10.1, OSV service |
|---|---|---|
| A | 38 audited, **0 known vulnerabilities** | 38 audited, **0** |
| B | 38 audited, **0 known vulnerabilities** | 38 audited, **0** |

pip-audit ran from its own tool environment against the hash-pinned locks. This is an advisory-database check (it includes GitHub advisories via OSV) at today's date. An image scan (e.g. Trivy) of the eventual runtime image stays a release-pipeline gate. Upstream changelogs for 1.2.15 and 4.3.0 were **not** reviewed line by line.

## 3. Licences, including the certifi and orjson concerns

All other licences are permissive: MIT, BSD-2/3, Apache-2.0, PSF-2.0, and orjson's bundled crates under MIT/Apache, Unlicense, BSL-1.0, Unicode-3.0 and LLVM-exception.

**certifi 2026.7.22 — MPL-2.0.**
- It is the Mozilla CA root bundle (a data file plus a small loader).
- It is a hard dependency of `httpx`, `httpcore` and `requests`, which `langchain-core`, `langgraph-sdk` and `langsmith` require.

**orjson 3.13.0 — `MPL-2.0 AND (Apache-2.0 OR MIT)`.**
- The wheel's own CycloneDX SBOM shows that all 20 bundled Rust crates are permissive.
- The MPL-2.0 portion is orjson's **own source**, compiled into its binary extension. Its README states the repository contains MPL-2.0, Apache-2.0 and MIT code.
- It is a hard dependency of `langgraph-sdk` (which `langgraph` requires) and of `langsmith` on CPython.

**Neither can be removed without removing LangGraph.**

**What MPL-2.0 means here:**
- It is file-level, weak copyleft. Using the files unmodified, and distributing them, requires keeping the licence notices and making the MPL-covered source available (for example a pointer to the upstream source).
- It does **not** extend to Panasa code that only imports or links the package.
- The obligations would apply when Panasa ships an image or wheel set to customers.

**This is a technical summary, not legal advice. The sign-off (L1) must come from Panasa's legal or licensing owner.**

## 4. Network, tracing and scheduling behaviour (measured)

| Probe | Set A | Set B |
|---|---|---|
| Default environment: outbound attempts | 0 | 0 |
| `LANGSMITH_TRACING`/`LANGCHAIN_TRACING_V2=true`, **no control** | **7 attempts** to the fake endpoint | **7 attempts** |
| Same environment inside `tracing_context(enabled=False)` | 0 | 0 |
| `compile(checkpointer=None)` gives `checkpointer is None` | yes | yes |
| `Send` fan-out of 8 with `max_concurrency=2`: peak concurrency | — | **2** |
| Node failure: propagates, called exactly once (no automatic retry) | — | yes |
| `recursion_limit` enforced | — | yes |

**Conclusions:**
- Environment variables alone still switch LangSmith egress on, so the P4-D9 tracing control remains mandatory.
- The scheduling primitives the adapter relies on (bounded `Send` fan-out, no implicit retries, recursion limit) behave as required.

**Core independence (P4-D10):**
- With set B's pydantic 2.14.1, runtime-core passes **1474 tests** and agent-harness **456**.
- The repository itself stays locked at pydantic 2.13.5.

**Windows note:**
- One `langsmith` module path is about 80 characters long.
- Under a deep directory with Windows long paths disabled, the 260-character limit made the import fail (seen in a scratch folder).
- The repository's adapter environment would be about 200 characters, so it is fine. The adapter README should say so.

## 5. Adapter design (proposed)

### 5.1 Responsibilities

| Concern | Owner |
|---|---|
| Authorization, delegated authority, tool execution and argument validation | Harness (unchanged) |
| Guardrails (input, context, output) | Harness |
| Quotas, budgets and run-tree reservations | Harness and the Core ledgers, **before** any work is scheduled |
| HITL decisions, claim-once and resume | Harness (HITL provider) |
| Checkpoints and resume | Panasa `StateProvider` and `CheckpointPayloadStore` (CAS, JSON only), written by the engine adapter through the Core engine contract |
| Lineage, signed assertions and delegation idempotency | Harness (delegation slice) |
| Audit | Harness |
| **Scheduling, routing between steps, sequential execution, bounded parallel fan-out** | **LangGraph** |

**Never used:** LangGraph checkpointers, `interrupt()`, `Command(resume=…)`, stores, caches, `RetryPolicy`, `RemoteGraph`, `langgraph_sdk` clients, LangSmith clients, LangGraph serializers.

### 5.2 Package and dependency boundary

- `packages/langgraph-adapter` (P4-D1) depends on `panasa-agent-runtime-core` and the approved LangGraph set **only**.
- Neither runtime-core nor agent-harness gains a LangGraph dependency; import-boundary tests already enforce this and stay.
- It exposes `LangGraphEngineFactory` with the `EngineFactory` shape the Harness already accepts.
- `production_grade = True` is set only after the gates in §6 pass.

### 5.3 Engine mapping (single agent: the existing `prepare → model → tools` graph)

1. **Compilation.** Each Panasa `GraphSpec` step becomes one LangGraph node, with conditional edges limited to the declared transitions. Compile with `checkpointer=None, store=None, cache=None`.
2. **Node wrapper.** Each node calls the Harness step and validates the `StepResult`. It then **saves the `RunState` through Panasa's compare-and-set state provider before returning**, so the next node is scheduled only after a durable checkpoint. LangGraph state carries only the current `RunState` JSON.
3. **Interrupts.** A `StepResult.interrupt` is checkpointed as `pending`, and the node routes to `END`. The engine returns `INTERRUPTED` from Panasa state. LangGraph keeps nothing.
4. **Resume.** The adapter loads the Panasa checkpoint and checks every engine-kit binding: hash, version, settings, lineage metadata, subject binding and single claim. It then starts a **new** `ainvoke` whose entry router jumps to `current_step`.
5. **Limits.** `ExecutionSettings.max_iterations` is checked by the wrapper, with `recursion_limit` set just above it as a backstop. Timeout uses `asyncio.timeout`. Errors map to Core safe error codes.
6. **Isolation.**
   - Every `ainvoke` runs inside `tracing_context(enabled=False)`.
   - Construction in PRODUCTION refuses if any LangSmith or LangChain tracing variable is `true`; outside production it warns.
   - The image sets `LANGGRAPH_STRICT_MSGPACK=true` as defence in depth.

### 5.4 Orchestrator scheduling (design only; not enabled)

- **Sequential, rules and LLM routing.** Each specialist call is one Harness `delegate` step. The issuer, assertion, ledger and lineage from the slice are unchanged. Routing chooses the next node only among declared, pinned specialists.
- **Bounded parallel delegation.**
  - The Harness `reserve` step plans slices and **atomically reserves them in the `TreeBudgetLedger`**, then checkpoints the reservation table (write-ahead) **before** any branch is scheduled.
  - A `dispatch` step then fans out with LangGraph `Send`, `max_concurrency = slice.max_parallel`. Each branch runs only the Harness `delegate` function for its reserved key.
  - A reducer collects `DelegationResult`s. A `reconcile` step charges usage and checkpoints.
  - A crash at any point resumes from the Panasa checkpoint with the same keys, so idempotency prevents duplicate execution.
- **Contract gap (decision L3).** Core's `StepResult` has a single `next`, with no way to express a fan-out to the engine. Two options:
  - (a) a draft.12 Core addition such as `StepResult.fan_out: tuple[BranchRequest, …]`, with a branch-result reducer and new engine-kit checks (bounded concurrency, all-or-nothing reservation honoured, no branch scheduled after a pause);
  - (b) the Harness `dispatch` step runs its own bounded `asyncio` gather, so LangGraph schedules steps but not branches.
  - **Recommended: (a)**, because it matches "LangGraph for bounded parallel delegation" and keeps the bound visible to the engine kit.

### 5.5 Tests

1. **Engine kit:** all Core engine-kit checks, including the new lineage check, against both `ReferenceEngine` and `LangGraphEngineFactory`.
2. **Harness security suite against both engines.** A test option or environment variable (e.g. `PANASA_TEST_ENGINE=reference|langgraph`) selects the factory used by the Harness test fixtures. CI runs `agent-harness/tests` twice, the second time from the adapter's environment. The Harness never imports the adapter.
3. **Adapter controls** (DT-29):
   - a socket guard around everything;
   - the three tracing scenarios;
   - an AST forbidden-import test;
   - `checkpointer is None`;
   - PRODUCTION refusal when tracing is enabled;
   - no `RetryPolicy`;
   - JSON-only state.
4. **Delegation:** the slice's suite with the specialist on the LangGraph engine. Lineage metadata is written by the adapter.
5. **Offline:** the local test engine stays the default for providers-local and for every offline test. LOCAL_MOCK gains an engine option.

### 5.6 Plan after approval (each step committed separately; stop before orchestrator execution)

1. **A1:** add `packages/langgraph-adapter` with the approved hash-pinned set.
2. **A2:** the single-agent engine adapter, passing the full engine kit and the Harness security suite on both engines.
3. **A3:** adapter controls and tests (§5.5-3); `production_grade` gated on them.
4. **A4:** LOCAL_MOCK end to end for a single agent with `PANASA_ENGINE=langgraph`, no AWS.
5. **A5:** orchestrator fan-out contract (L3), design only. **Stop for architecture review** before orchestrator execution through LangGraph. H-6 stays until O1–O10 pass.

## 6. Decisions requested

| ID | Decision | Recommendation |
|---|---|---|
| **L1** | Legal sign-off for MPL-2.0 in `certifi` (CA bundle) and `orjson` (own source), both unavoidable with LangGraph | Required before A1. Notice and source-availability obligations on distribution |
| **L2** | Pin set | **Set B:** `langgraph==1.2.15`, `langgraph-checkpoint==4.3.0`. Same 38-package shape, same audit result, same probe behaviour, newer patches. Set A remains acceptable |
| **L3** | Parallel fan-out mechanism for orchestrators | (a) Core draft.12 `fan_out` contract with engine-kit checks |
| **L4** | Adapter dependency boundary | Depends on runtime-core and LangGraph only; never on the Harness |
| **L5** | `production_grade` for the adapter | Only after §5.5 passes on both engines and an image scan is clean |

## 7. Implementation status (A1–A4)

| Step | Delivered |
|---|---|
| A1 | `packages/langgraph-adapter` 0.1.0. Runtime dependencies: runtime-core 0.5.1 and set B only. **All 38 reviewed transitive versions are fixed by `constraint-dependencies`**; the runtime export equals the reviewed set exactly. The universal lock also lists the Emscripten-only `httpx2-jsfetch==1.0` (BSD-3-Clause, no known vulnerabilities, never installed on Windows or Linux), now pinned too. Dev tools are pinned to the other packages' versions. The Harness and providers-local are dev-only dependencies (L4) |
| A2 | `LangGraphEngine` (`engine.py`): each step is a node with declared-transition routing. Compiled with `checkpointer=None, store=None, cache=None` and no retry policy. Every step is checkpointed through Panasa CAS stores before the next node; LangGraph state is only `{run: <RunState JSON>, next}`. Pauses use Panasa `pending`, never `interrupt()`. Resume reuses every engine-kit binding (identity, version, hash, lineage metadata, settings, subject, single claim). Iteration limit with a recursion backstop, timeout, cancellation and safe error codes |
| A3 | `isolation.py`: `tracing_context(enabled=False)` around every invocation; PRODUCTION refuses while a tracing variable is `true`. Adapter tests cover: the full engine kit; a hostile tracing environment (no egress, tracing disabled inside steps); production refusal; an AST forbidden-import scan (no `pickle`, checkpointers, stores, caches, `langgraph_sdk`, remote graphs, `interrupt`/`Command`/`RetryPolicy`/`CachePolicy`, LangSmith clients, Harness or Core test support), plus a negative test proving the scan catches each; graph has no persistence, cache or retry; LangGraph state is identity-free JSON; a failing step runs once; Core and Harness never import LangGraph |
| A4 | providers-local `PANASA_ENGINE=local\|langgraph` (`local_engine_factory`; the adapter is imported only when selected, never a providers-local dependency). LOCAL_MOCK on LangGraph: plain answer, tool round trip, HITL pause and resume across separate runner processes, second resume refused; no AWS environment, network or AWS SDK |

**Both-engine verification** (`evidence/phase6_langgraph/both_engine_runs.txt`):

| Run | Result |
|---|---|
| Harness security suite, reference engine | 456 passed |
| Harness security suite, LangGraph engine (`panasa_lg_guard`: outbound refused, invocations counted), 3 consecutive runs | 456 passed each time; 283 graph invocations; **0 outbound attempts** |
| Same, with tracing enabled in the environment | All 200 PRODUCTION-environment tests refused by the engine (170 surface the `ConfigurationError` directly; the rest see it one layer up, e.g. as `specialist_failed`); 256 non-production tests passed; **0 outbound attempts** |
| Adapter package | 33 passed |
| Core engine kit on LangGraph | all 17 checks |

**One Harness test hardened.**
- `test_concurrent_runs_cannot_overspend` assumed 50 event-loop yields were enough for five runs to reach their reservations. Under LangGraph's scheduler some runs had not, so the test's premise went unmet. It never failed by overspending: the holds were correctly capped.
- It now waits until the three refusals have actually happened before releasing the model, which is engine-independent and stricter.
- It passes 15 of 15 on LangGraph and 10 of 10 on the reference engine.

**Still open:** L1 legal confirmation before distribution; L3 fan-out contract; L5 `production_grade` (remains False; needs an image scan); orchestrator execution through LangGraph (stopped for review; H-6).
