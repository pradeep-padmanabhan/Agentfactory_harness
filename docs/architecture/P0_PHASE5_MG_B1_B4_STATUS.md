# Phase 5 — Bedrock model gateway MG-B1 to MG-B4: implementation status

Status: **implemented and committed on branch `p0/phase5-bedrock-gateway-mg-b1-b4`; awaiting architecture review.** Not pushed, not merged.

Approval basis: Phase 5 Bedrock Gateway Review, 2026-10-14. MB-1 to MB-4 were approved, with corrections 1 to 10, under the instruction "proceed with MG-B1 through MG-B4 only". Plan: `P0_PHASE5_BEDROCK_GATEWAY_PLAN.md`.

## 1. Commits

| Step | Commit | Packages |
|---|---|---|
| MG-B1 | `26973f3` | Agent Harness `0.7.0` (H-1 to H-4) |
| MG-B2 | `4d5d602` | `panasa-model-gateway` `0.1.0` (new), Harness `0.7.1` |
| MG-B3 | `1ba85a4` | `panasa-providers-local` `0.1.0` (new), gateway `0.1.1` |
| MG-B4 | `e0f5ce0` | `panasa-providers-aws` `0.3.0`, providers-local `0.2.0` |

Runtime Core is unchanged at `0.4.8` (contract `1.0.0-draft.10`).

No new third-party runtime dependency was added. SQLite is the Python standard library; `boto3`/`botocore` `1.43.78` were already pinned in `panasa-providers-aws`.

The old project is unchanged: `dc1c9b4` with 17 uncommitted status entries.

## 2. What was built

### MG-B1 — Agent Harness `0.7.0` / `0.7.1`

**H-1: deployment target and model mode.** `PANASA_DEPLOYMENT_TARGET` (`local` / `panasa_aws` / `customer_aws`) and `PANASA_MODEL_MODE` (`mock` / `bedrock`).
- PRODUCTION requires both and refuses `local` and `mock`.
- TEST refuses `bedrock`.
- Outside production, `mock` requires `local`.
- Development and test default to LOCAL_MOCK.

**H-2: model selection in every request.** Every `ModelRequest` carries the verified definition's model selection: provider, model id, temperature, top_p, `max_tokens`, stop sequences, and optionally timeout, retries and fallback.
- It also carries `run_id`, an identifier only, used for the gateway's per-run limit; adapters never forward it.
- `ModelReply.route_pin` is stored with the run and sent back as `options.model_pin` on every later call, including after a resume.
- A different pin fails the run after its usage is accounted.

**H-3: production engine refusal.** PRODUCTION refuses an engine factory without `production_grade = True`, and any model gateway that declares `local_test_only`.

**H-4: cost-estimate holds.** `CostEstimatingGateway.estimate_max_cost`. The Harness hold is `max(QUOTA_MODEL_CALL_RESERVATION_USD, estimate)`. An unknown estimate refuses the call before any hold.

**Uncertain billing and rejected replies.**
- `ModelBillingUncertainError`: the hold is kept (never released or reconciled automatically), with a `quota.reconciliation.deferred` audit (`billing_uncertain`) and a `quota_billing_uncertain` alert.
- `ModelReplyRejectedError(usage)`: a billed but unusable reply is reconciled once, then the run fails.

**`arguments.check_tool_arguments`.** A fail-closed JSON-Schema subset with no dependency. Every model-proposed tool call is validated against its binding's `input_schema` before HITL and execution. Unsupported schema keywords deny the call.

### MG-B2 — `panasa-model-gateway`

Depends only on Core, the Harness and the standard library. It provides:
- `ModelGatewayService`;
- a versioned route catalog, where paid routes require prices and a region;
- conversation normalisation, keeping the trusted system prompt separate;
- bijective provider-safe tool-name mapping;
- a worst-case estimator (provider count, or ⌈UTF-8 bytes / 2⌉);
- `max_tokens` capped by the route, with the context window enforced;
- a SQLite local spend ledger;
- retries for unbilled retryable errors only (at most 2, with backoff), timeouts, and explicit fallback (R38);
- `MockAdapter`;
- a gateway contract kit.

### MG-B3 — `panasa-providers-local`

Development and test only. The providers:
- SQLite state (compare-and-set) and payloads;
- HITL (CS-1 latch, single-use claim, reviewer API);
- quota (atomic, idempotent, typed reconciliation);
- memory (subject and session isolation);
- JSONL audit, recovery and alerts;
- rules guardrails (fail closed) and local telemetry;
- tenant-checked synthetic tools;
- a local subject-key file;
- a local developer authenticator (constant-time token check);
- an advisory context provider.

Also:
- `LocalProviderFactory` refuses production, non-local targets and AWS infrastructure settings, and declares every capability not production-ready.
- `LocalTestEngineFactory` wraps the `ReferenceEngine` and is not production-grade.
- `LocalRunner` composes the **real** Harness through `compose_harness`.
- The `panasa-local` CLI: `init`, `run`, `reviews`, `approve`, `reject`, `resume`, `spend`, `audit`, `preflight`.

### MG-B4 — `panasa-providers-aws` `0.3.0`

**`BedrockConverseAdapter`.** Pure Converse request and response mapping.
- `system=[{"text": definition prompt}]` only.
- Merged user turns; paired `toolUse` / `toolResult`; tool configuration; `inferenceConfig`.
- CountTokens where supported.
- Temporary credentials only.
- Errors become codes with billing certainty.

**`_sdk` additions.** `_sdk` is still the only module that imports the AWS SDK.
- `bedrock_client` enforces an allow-list (`bedrock-runtime`, `bedrock`, `sts`) and disables botocore retries.
- `credential_kind` never returns values.
- `bedrock_failure` classifies errors.

**Preflight and IAM.**
- `bedrock_preflight` is read-only and makes no inference calls.
- `iam.bedrock_local_invoke_policy` allows invoke and CountTokens only on catalog ARNs, read-only preflight metadata, and denies everything else.

**providers-local.** Optional extra `bedrock`, not installed by default.

## 3. Approved corrections — where each is enforced

| # | Correction | Enforcement | Tests |
|---|---|---|---|
| 1 | Trusted system instructions separate from untrusted user, tool and RAG content | Harness: the system role holds only the definition prompt. Gateway `split_system`: exactly one leading system message, and a second one is refused. Converse `system` field only | `test_phase5_mgb1` (injection, tool output claiming system); gateway `test_conversation`, `test_service`; `test_bedrock_adapter` (request validity) |
| 2 | Harness quota authoritative; local ledger an additional limit, no double charging | The ledger is gateway-local and never feeds the Harness quota; one ledger record per attempt; idempotent | `test_ledger`, `test_service`; end to end: Harness spend equals ledger settled ($0.003885) |
| 3 | Pin model selection, inference profile, pricing and catalog version for resumed runs | `selection_pin` covers routes, prices, profile, region and catalog version. Harness stores and replays it; both sides refuse a mismatch | `test_phase5_mgb1` (resume with changed settings); gateway pin tests; contract kit |
| 4 | Reject paid calls with unknown pricing or usage-limit information | The catalog refuses unpriced or region-less paid routes at load. Unknown estimate means the Harness refuses before any hold | `test_catalog`; `test_phase5_mgb1` (unknown cost); local end to end (`unknown_pricing`) |
| 5 | Provider-side token limits and conservative pre-call estimates | `max_tokens = min(definition, route cap)`; context window enforced before the call; over-count fallback | `test_service` |
| 6 | Timeout and uncertain-billing holds kept until reconciled | Harness `hold_uncertain`; ledger state `uncertain` (only an operator settles it); never retried | `test_phase5_mgb1`, `test_ledger`, `test_service`; local end to end (both holds kept, alert) |
| 7 | All tool calls through Harness authorization, argument validation, HITL and audit | Order: exposure/policy check, argument validation, HITL, activation re-check (RV-1), execution. Every denial is audited. The gateway never executes tools | `test_phase5_mgb1`; local end to end (invalid arguments never reach review) |
| 8 | LOCAL_MOCK / LOCAL_BEDROCK test engines never start in production | H-1 deployment refusal matrix; H-3 engine and gateway refusal; local factory refuses production and non-local targets; providers declared not production-ready | `test_phase5_mgb1`; providers-local `test_factory_and_isolation` |
| 9 | LOCAL_MOCK needs no AWS credentials, AWS SDK or network | providers-local default install has no `boto3` or `panasa_providers_aws`; `MockAdapter` | Local end to end with AWS variables removed, the AWS SDK import blocked and non-loopback sockets refused |
| 10 | All Bedrock SDK access inside `panasa-providers-aws` | Adapter and preflight call only `_sdk`; the gateway and providers-local import no SDK | providers-aws `test_dependency_isolation`; gateway and local import-isolation tests |

## 4. Tests (final gate run for commit `e0f5ce0`)

| Suite | Result |
|---|---|
| Runtime Core (includes the legacy parity and engine kits) | 1340 passed |
| Agent Harness | 384 passed |
| `panasa-model-gateway` | 86 passed |
| `panasa-providers-local` | 45 passed |
| `panasa-providers-aws` | 169 passed, 3 skipped (opt-in live suite, DT-50) |

Every package also passes ruff (lint and format) and mypy strict.

Required negative tests:

| Required case | Where |
|---|---|
| Production use of a local test engine | `test_phase5_mgb1::test_production_refuses_*`; providers-local `test_local_mode_never_starts_outside_local_development`, factory refusals |
| Missing or invalid model pricing | gateway `test_catalog`; Harness `test_unknown_cost_refuses_the_call_before_any_hold`; local `test_unknown_pricing_is_refused_at_start` |
| Cross-tenant memory and tool access | providers-local `test_kits` (Core memory, state, HITL and quota isolation kits; tools denied for other tenants and agents) |
| Unauthorized tool execution | Harness existing default-deny tests, plus invalid-argument and unsupported-schema denials; local end to end |
| Prompt injection overriding trusted instructions | Harness (user and tool output); gateway (second system message refused); Bedrock request mapping; local guardrail block |
| HITL expiry and resume | providers-local CS-1 kits; `test_hitl_expiry_then_resume_is_denied` (no execution, `human.approval.timeout`) |
| Budget exhaustion and uncertain billing | Harness, ledger and service tests; local run cap, Harness budget and uncertain-billing end-to-end tests |
| Incorrect Bedrock tool-name mapping | gateway lookalike and unknown names (rejected after accounting); Bedrock published name pattern check |
| AWS SDK dependency leakage | providers-aws `test_dependency_isolation`; gateway and local AST and import tests; local venv has no `boto3` |
| Resumed runs with changed model settings | `test_a_resumed_run_refuses_changed_model_settings`; gateway `test_a_changed_catalog_refuses_a_pinned_run` |

## 5. LOCAL_MOCK end-to-end evidence

Transcript: `evidence/phase5_mgb/local_mock_cli_transcript.txt`.

It was produced by the `panasa-local` CLI at commit `e0f5ce0`, with:
- zero `AWS_*` variables set;
- `boto3` not importable;
- a fresh data directory.

Each command ran as a separate process: the real Harness was composed per command over the same SQLite store.

| Step | Outcome |
|---|---|
| Plain question | `completed`: `mock answer (31 characters received)` |
| `#tool lookup …` (LOW) | `completed`; `tool.invoked` audited |
| `#tool wire_transfer {"amount": 10}` (HIGH) | `pending_review`; `human.approval.requested` |
| `reviews` / `approve` | review listed (ids and tool name only); decision recorded |
| `resume` | `completed`; `human.approval.granted`, then `tool.invoked` |
| Second `resume` | refused (`checkpoint_error`, `run.resume_refused`); the tool was not run again |
| Prompt injection | refusal text; `guardrail.input_blocked` (`prompt_injection`); no model call |
| `#tool wire_transfer {"amount": 5000}` | argument validation denies before review; `tool.denied` |
| `spend` | Harness quota spent `$0.003885` equals local ledger settled `$0.003885`; nothing held or uncertain |
| `preflight` | `bedrock_adapter_not_installed` (LOCAL_MOCK has no AWS package) |

The audit trail contains ids and codes only. Checks for prompt, tool argument and system-prompt text in the audit file found none.

**Additional evidence (not committed as a test).** LOCAL_BEDROCK ran through the same runner with a botocore `Stubber` Bedrock client and fake temporary credentials. It completed a tool round trip; only `bedrock-runtime` clients were requested; Harness spend equalled ledger spend; no credential sentinel appeared in the audit.

## 6. Deviations from the plan text, and design notes

1. **H-3 location.** The refusal lives in `HarnessExecutionLoop.__init__`, so it also covers `compose_harness`, not just the composition function. It is stricter than the plan text.
2. **`InternalServerException` and `ModelErrorException`** are classified as *uncertain billing* (never retried). Review MGR-1 keeps this as a **conservative local policy, not a definitive statement about AWS billing**. The plan had `InternalServerException` as retryable; correction 6 takes precedence. `ServiceUnavailableException`, `ThrottlingException` and `ModelNotReadyException` stay retryable (not billed).
3. **Gateway timeouts are uncertain billing.** This covers the gateway's own `wait_for` timeout and botocore read timeouts. Connect failures before sending are not billed.
4. **`run_id` in model options** (Harness `0.7.1`) is needed for the approved per-run cap. It is an identifier, not content; adapters never send it to the provider.
5. **Activation in local modes is pin-only** (`PANASA_ALLOW_PIN_ONLY=true`, MB-4). The local runner sets this by default. In production it is refused twice: the local settings refuse to start, and the Harness rejects the variable (`forbidden_in_production:PANASA_ALLOW_PIN_ONLY`).
6. **Local authentication.** The local developer authenticates through a registered `Authenticator`: a random token in the local data directory, compared in constant time. No code path issues a `SecurityContext` directly.
7. **Test fix in providers-aws (`GatedWriter`).** One intermittent failure appeared in the gate. Root cause: moto restores a whole-table snapshot when a transaction fails, which can undo a concurrent winner. This is an emulator artifact; DynamoDB transactions are serializable. Only the emulated commit step is now serialized; the read race under test is unchanged. Production code is unchanged.

## 7. Remaining risks

1. **No Bedrock account verification yet.** Model availability, access, entitlement, inference-profile routing, CountTokens support and pricing are unverified until MG-B5. Catalog prices must be copied from AWS pricing by the account owner.
2. **IAM resource scoping** of `bedrock:CountTokens` and `GetFoundationModelAvailability` is assumed resource-level and must be confirmed by the preflight in MG-B5.
3. **Uncertain-billing resolution is manual.** Uncertain ledger attempts and Harness holds stay until an operator settles them. A CLI `settle` command for ledger attempts is not built yet; the ledger API exists.
4. **The local guardrails are rules only.** They are not representative of production guardrail quality.
5. **The local engine is `ReferenceEngine`**, validated by the Core engine kit only; LangGraph is pending P4-D2.
6. **The tool-argument validator is a subset.** Definitions using keywords outside it (for example `pattern` or `$ref`) are denied until the subset is extended.
7. **Per-process quota quarantine** (DT-51) and **DT-50** (AWS live tests) remain open.
8. **The local key and token files** rely on file-system permissions (best-effort `0600`; Windows user profile).

## 8. Readiness for MG-B5

**Ready.** The preflight is implemented and tested offline. It is read-only and makes no inference calls; `--probe` adds only one CountTokens call. To run it:

```bash
uv sync --extra bedrock            # in packages/providers-local
aws sso login --profile <dev-profile>
export AWS_PROFILE=<dev-profile> AWS_REGION=<region> RUNTIME_ENVIRONMENT=development \
       PANASA_DEPLOYMENT_TARGET=local PANASA_MODEL_MODE=bedrock \
       PANASA_LOCAL_DATA_DIR=... PANASA_MODEL_CATALOG_FILE=<catalog with bedrock routes>
panasa-local preflight [--probe]
```

Inputs needed from the account owner:
- the AWS account and Region;
- an SSO permission set built from `iam.bedrock_local_invoke_policy`;
- the chosen model or inference profile ids;
- per-token prices copied from AWS pricing;
- confirmation that the $20 credit applies to Bedrock usage.

No paid inference has been run. MG-B6 (opt-in live tests) needs a separate approval.
