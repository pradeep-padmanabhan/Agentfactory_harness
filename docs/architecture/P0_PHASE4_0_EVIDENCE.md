# Phase 4.0 — LangGraph dependency and security verification (evidence)

> Status: **APPROVED 2026-10-09 (Phase 4.0 review).** No adapter code written. P4-D2 remains **conditionally approved** until the MPL-2.0 legal review is complete.
> Date: 2026-10-09 · Runtime Core `0.4.0` / contract `1.0.0-draft.4` (`p0/draft4-contracts` @ `b19ca87`).
> Environment: an isolated evaluation virtual environment outside the repository (scratch folder). Python 3.12.13 (already installed locally; nothing downloaded). Runtime Core installed non-editable; repository files unchanged by the evaluation. Nothing added to Runtime Core or to any project dependency.
> Artifacts: `evidence/phase4_0/` (lock, pip-audit reports, licence metadata, network probe).

## 1. Locked dependency set

- Input: `evidence/phase4_0/requirements.in` (`langgraph==1.2.14`, `langgraph-checkpoint==4.2.0`).
- Lock: `evidence/phase4_0/requirements.lock`. Resolved by `uv pip compile --python-version 3.12 --generate-hashes`; **38 packages, every one hash-pinned**.
- Installation used `--require-hashes`. Installed versions confirmed: langgraph 1.2.14, langgraph-checkpoint 4.2.0, pydantic 2.14.0.
- Provenance and licences are in `P0_DRAFT4_REVIEW.md` §5.1 (from PyPI metadata at the exact versions, `licences-pypi-metadata.json`).
- **All licences are permissive. MPL-2.0 (certifi; part of orjson) needs legal review.**

## 2. Vulnerability scan of the built environment

| Tool | Source | Scope | Result |
|---|---|---|---|
| pip-audit 2.10.1 (separate tool environment) | PyPI advisory service | 45 installed distributions (38 locked + runtime-core + test tools) | **No known vulnerabilities** (`pip-audit-pypi.json`; runtime-core skipped: not published on PyPI) |
| pip-audit 2.10.1 | OSV | same 45 | **No known vulnerabilities** (`pip-audit-osv.json`) |

Not yet done: a container-image scan (e.g. Trivy) of the eventual runtime image. That belongs to the release pipeline, not Phase 4.

## 3. Tracing and outbound network (runtime behaviour, measured)

Probe: `evidence/phase4_0/network_probe.py`, run with `python -I` in the evaluation environment.
- A two-node `StateGraph` compiled with `checkpointer=None, cache=None, store=None`, run via `ainvoke`.
- A socket guard records and refuses every non-loopback connection. Loopback is allowed and counted, because Windows asyncio uses a loopback self-pipe.
- Fake tracing endpoint: `http://203.0.113.1:9` (TEST-NET-3, non-routable).
- After the run the probe waits 5 s and does not touch any LangSmith client itself.

| Scenario | Tracing environment | Control | Tracing enabled during run | Outbound attempts | Checkpointer |
|---|---|---|---|---|---|
| default | unset | none | false | **0** | None |
| control | `LANGSMITH_TRACING=true`, `LANGCHAIN_TRACING_V2=true`, key + endpoint set | none | **true** | **7** (all to `203.0.113.1:9`) | None |
| guarded | same as control | `langsmith.run_helpers.tracing_context(enabled=False)` around execution | false | **0** | None |

**Conclusions:**
1. LangGraph executes with no outbound connection when tracing is off.
2. **Environment variables alone switch on outbound tracing** (7 attempts in one tiny run). The P4-D9 control is therefore mandatory, not optional.
3. `tracing_context(enabled=False)` fully suppresses it even when the environment enables tracing.
4. A first probe version produced false positives because the probe itself created a LangSmith client (which calls `GET /info` on creation); this was removed. It confirms the forbidden-import rule: the adapter must never construct LangSmith clients.

## 4. Checkpoint serialization

- `compile(checkpointer=None, cache=None, store=None)` works: `graph.checkpointer is None` in all scenarios. LangGraph runs without any LangGraph persistence.
- Static review (`P0_DRAFT4_REVIEW.md` §5.2): LangGraph's default checkpoint serializer is permissive (its docstring says stored callables are imported and executed on load unless `LANGGRAPH_STRICT_MSGPACK=true`); the in-memory saver uses `pickle.load`; the node cache uses `pickle.dumps`.
- With P4-D9 (no LangGraph checkpointer, cache or store; Panasa JSON-only `RunState` persistence through `CheckpointPayloadStore` + CAS `StateProvider`), none of these code paths is reachable. `LANGGRAPH_STRICT_MSGPACK=true` stays in the image as defence in depth.

## 5. Runtime Core independence and P4-D10

| Check | Result |
|---|---|
| Runtime Core suite against the adapter environment's pydantic **2.14.0** (installed package, not source) | **1082 passed** |
| Import boundary (runtime-core never imports `langgraph`, `litellm`, cloud SDKs, etc.), run with LangGraph installed in the same environment | Passed (part of the 1082) |
| Runtime Core dependency tree (`uv tree --no-dev` in the repository) | pydantic only (unchanged) |
| Runtime Core contracts and source | Unchanged |

## 6. Required adapter tests (carried into steps 4.1–4.4; DT-29)

The probe above becomes these permanent tests in the adapter package:
1. a socket-guard fixture around the full engine kit;
2. the three tracing scenarios;
3. an AST forbidden-import test (no `langgraph_sdk`, `langgraph.pregel.remote`, LangSmith clients, LangGraph checkpointer/serializer modules, `pickle`);
4. a `checkpointer is None` assertion;
5. PRODUCTION construction refuses when a tracing variable is `true`.

## 7. P4-D2 status and remaining blockers

| Final-approval condition (2026-10-09 decision) | Status |
|---|---|
| Vulnerability scan of the built environment | **Done:** no known vulnerabilities (pip-audit, PyPI + OSV) |
| External tracing disabled | **Demonstrated** with `tracing_context(enabled=False)`; to be enforced by adapter tests (DT-29) |
| No unauthorized outbound network | **Demonstrated** for graph execution (0 attempts); to be enforced by adapter tests (DT-29) |
| Legal review (MPL-2.0: certifi, orjson) | **Open** — blocker for final approval |

**P4-D2 cannot be finalized until legal review is complete.** All technical conditions are met at evaluation level. The adapter's permanent tests (DT-29) then make them enforced rather than demonstrated.
