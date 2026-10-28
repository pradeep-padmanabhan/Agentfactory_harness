# Tool idempotency: implementation record

**Design baseline:** `D16C_TOOL_IDEMPOTENCY_REVIEW_AND_PLAN.md` revision 3 (commit `c85cd4a`), approved for implementation on 2026-10-28.

**Status:** IN PROGRESS. F-1 and F-10 are **open** until their implementation and tests pass (§4).

## 1. Affected packages and migration (inspection, 2026-10-28)

| Package | Files | Work |
|---|---|---|
| `runtime-core` | `contracts/tools.py`, new `contracts/tool_idempotency.py`, `config/agent_definition.py`, `__init__.py` (draft.16), testing kits | Contract additions; capability, business-dedupe and duplicate-approval models; validators; `exposed_operations` |
| `providers-postgres` | new `migrations/0010_tool_idempotency.sql`, `tool_journal.py`, new `business_operations.py` | `OperationJournal` (T1–T5), `BusinessOperationGuard`, durable duplicate approvals, lookup recording, **atomic resolution + audit (F-10)** |
| `agent-harness` | `execution.py`, `tool_journal.py`, `boundaries.py`, `composition.py` | Failure classification (**F-1**), the operation path, retry policy, takeover rule, capability checks, business guard |
| `providers-local` | `tools.py`, `faults.py`, `stores.py` | Key-honouring fake external system for tests; fault points; wiring |
| `runtime` | `app.py`, `composition.py` | Resolution endpoint uses the atomic path (**F-10**); operator fields; optional `business_reference`; sweep lookup |
| `control-plane` | `registry.py` and a new module | Capability record type, four-eyes approval API, embedding into published definitions |

**Migration requirement:** one additive migration, `0010`. It extends `tool_attempts` and `reconciliation_items` and adds `business_operations` and `duplicate_approvals`. Every new table gets the same forced-RLS `tenant_isolation` policy and the 0009 grants. A Factory-side table for capability records lives in the Factory's own schema migration.

## 2. Implementation sequence and acceptance gates

| Phase | Content | Acceptance gate |
|---|---|---|
| P1 | `runtime-core` contracts and models | `runtime-core` suite (ruff, format, mypy, pytest); definition hash of every existing fixture unchanged (pinned); kit cases for classification and identifiers |
| P2 | `providers-postgres` migration 0010, journal, guard, approvals, atomic resolution | Suite against the real PostgreSQL container; isolation catalogue invariants and a new catalogue dump; cross-tenant raw-SQL tests; concurrent CAS tests |
| P3 | `agent-harness` execution changes | Harness suite on both engines (native, and LangGraph under `panasa_lg_guard`); the F-1 test rewritten; S-scenario tests |
| P4 | `providers-local` and `runtime` | Runtime suites, including real-process crash and takeover tests against PostgreSQL |
| P5 | `control-plane` capability records | Control-plane suite against PostgreSQL |
| P6 | Full gate, evidence, documentation | All packages, Harness on LangGraph, tracing-on classification; evidence in `evidence/d16c_idempotency/` |

## 3. Clarifications made during implementation (no approved decision reopened)

| # | Topic | Revision 3 says | Implemented as | Why |
|---|---|---|---|---|
| C-1 | Where approved capability records travel | "Embedded in the activation bundle; digests covered by the verified definition" | Embedded in the definition itself (`ToolSettings.idempotency_capabilities`), omitted from the canonical form when empty | The definition artifact is the bundle the runtime verifies; its hash is what the customer-signed activation record covers. No new artifact type or loader is needed, and existing hashes are unchanged |
| C-2 | Capability identity | `provider` and `operation` | `provider` is the binding's `executor_ref`; the record also names `tool_name`, since operation names (for example `invoke`) repeat across tools | Prevents a record for one tool's `invoke` matching another tool's |
| C-3 | How an unknown outcome stops a run | "The run stops (fails closed)" | `ToolError` (existing error code `tool_error`), as for today's "attempt already exists" path | No new public error code |

## 4. Status of F-1 and F-10

| Finding | Status |
|---|---|
| F-1 (provider exception returned to the model as a definite error) | **Open**: implementation in P3 |
| F-10 (resolution audited best-effort, after commit) | **Open**: implementation in P2 and P4 |

## 5. Evidence and outstanding risks

To be completed at P6.
