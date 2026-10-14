# Phase 5 — Local Bedrock Model Gateway: implementation plan

> Status: **PLAN — for architecture review. Nothing implemented.**
> Branch `p0/phase5-local-model-gateway-plan`. Baseline: Runtime Core `0.4.8` (contract `1.0.0-draft.10`), Agent Harness `0.6.1`, `panasa-providers-aws` `0.2.0`.
> Supersedes the adapter-selection parts of `P0_PHASE5_LOCAL_MODEL_GATEWAY_PLAN.md` (MG-D1 = Amazon Bedrock; LiteLLM not used). Execution-mode dimensions, budget guards, secrets and testing principles from that plan stay.
> Out of scope: LangGraph (separate adapter, P4-D2 pending), DT-50 live DynamoDB/KMS, AWS infrastructure providers, Factory integration, the old project.

## 1. Approved design (2026-10-14)

Boto3 Bedrock Runtime (not LiteLLM) · provider-neutral gateway interface · Bedrock adapter in `panasa-providers-aws` (AWS SDK isolation kept) · Converse API for messages, tool use and usage · model IDs and inference profiles via a local catalog · AWS temporary credentials / SSO profiles only · SQLite for local persistence · Harness keeps activation, authorization, guardrails, quotas, tools, HITL and audit · local test engine, LangGraph later via its own adapter · $20 local allocation, $0.50 estimated maximum per run, conservative estimates plus AWS budget monitoring · synthetic data only · LOCAL_MOCK works without AWS credentials · new LOCAL_BEDROCK mode needing AWS credentials for inference only · DT-50 pending · no real AWS infrastructure providers for local Bedrock testing.

## 2. Pre-implementation verification

### 2.1 Verified in this environment (offline)

| Item | Finding |
|---|---|
| SDK capability | Cached `boto3 1.43.78`: `bedrock-runtime` has `Converse`, `ConverseStream`, `CountTokens`, `InvokeModel`, `ApplyGuardrail`; `bedrock` control plane has `ListFoundationModels`, `GetFoundationModel`, `GetFoundationModelAvailability`, `ListInferenceProfiles`, `GetInferenceProfile` |
| Tool names | Converse `ToolSpecification.name` is `[a-zA-Z0-9_-]{1,64}`; Core `ToolName` also allows `.` and up to 128 chars → the gateway refuses non-representable names at start-up (no rewriting) |
| Provider identity | Core `ModelProvider` already contains `bedrock`; `ModelId` (`^[A-Za-z0-9][\x21-\x7e]*$`, ≤ 256) accepts Bedrock model ids and inference-profile ids/ARNs → **no Core contract change** (former MG-D3 is moot) |
| Package boundaries | `boto3`/`botocore` imported only in `panasa_providers_aws._sdk` (AST + runtime-probe tests); Core and Harness neither import nor declare them; Harness exposes the `ModelGateway` Protocol (`complete(ModelRequest) -> ModelReply`) |
| **Gap** | `ModelRequest.options` currently carries only `max_tokens`; the gateway never receives the definition's `model_id`, temperature, top_p, stop sequences, timeout, retry count or fallback → Harness change H-2 (§4) |
| **Gap** | The only Core engine is `testing.ReferenceEngine`; nothing stops a test engine from being composed in production → Harness change H-3 |
| No AWS access here | No `AWS_*` variables, no `~/.aws`, no AWS CLI on this machine. Nothing below in §2.2 could be checked |

### 2.2 To verify with your AWS account before MG-B4 (live adapter run)

These are performed by you (or with credentials you provide) — a preflight command (§5, MG-B2) automates the API parts and is read-only except one optional 1-token `Converse` call.

| Check | How |
|---|---|
| Identity and credential type | `sts:GetCallerIdentity`; credentials must carry a session token (SSO / assumed role / temporary). Long-term keys (`AKIA…`, no session token) are refused |
| Model availability in the region | `bedrock:GetFoundationModel` / `ListFoundationModels` for each catalog entry (lifecycle `ACTIVE`, Converse + tool use supported) |
| Access / entitlement | `bedrock:GetFoundationModelAvailability` (agreement / entitlement / authorization status) for each model; for third-party models, any required one-time use-case or agreement step in the Bedrock console |
| Inference profiles | `bedrock:GetInferenceProfile` for profile entries; note the destination regions (cross-region inference can process data in other regions — acceptable for synthetic data only) |
| Inference permission | optional `--probe`: one `Converse` call with `maxTokens=1` per catalog entry (cost: a fraction of a cent each, charged to the ledger) |
| **Credit applicability** | Billing console → Credits: confirm the $100 credit's eligible services include **Amazon Bedrock** and whether it covers the **specific models** chosen (credits can exclude some charges, e.g. third-party models sold through AWS Marketplace); confirm expiry date. Not checkable through Bedrock APIs |
| Budget monitoring | Create an AWS Budgets cost budget for Amazon Bedrock ($20, alerts at 50/80/100 %). Billing data lags by hours, so the local ledger (§3.5) is the enforcing control and AWS Budgets the backstop |

## 3. Architecture

```
LOCAL runner (panasa-providers-local)          compose_harness (unchanged boundaries)
        │                                               │
        ▼                                               ▼
HarnessExecutionLoop._model_step ──ModelRequest──► ModelGateway (Harness Protocol)
   activation / auth / guardrails / quota                │
   reservation / tools / HITL / audit                    ▼
   (all unchanged, Harness-owned)            ModelGatewayService  [panasa-model-gateway]
                                               route catalog · budget ledger (SQLite)
                                               retries · timeouts · usage · metrics
                                                         │ ProviderCall
                                       ┌─────────────────┴─────────────────┐
                                       ▼                                   ▼
                              MockAdapter (offline)          BedrockConverseAdapter
                              [panasa-model-gateway]         [panasa-providers-aws]
                                                             boto3 bedrock-runtime via _sdk
```

### 3.1 Packages and dependency direction

| Package | Contents | Depends on |
|---|---|---|
| `panasa-model-gateway` (new, provider-neutral) | `ModelGatewayService` (implements Harness `ModelGateway`), `ModelProviderAdapter` Protocol, `ProviderCall`/`ProviderResult`, `MockAdapter`, route catalog loader, budget ledger (SQLite), retry/timeout policy, cost estimator, gateway contract kit | Core, Harness, stdlib |
| `panasa-providers-aws` (extended) | `bedrock_adapter.BedrockConverseAdapter`, credential policy, `bedrock_preflight`, `iam.bedrock_local_invoke_policy` | Core, Harness, **model-gateway**, boto3 (via `_sdk` only) |
| `panasa-providers-local` (new) | SQLite local providers (State/payloads, HITL + reviewer CLI, audit JSONL, memory, quota, subject-key file, rules guardrails, redacted telemetry, time reference), local definition source, `LocalProviderFactory`, local runner CLI (`run`, `review`, `spend`, `preflight`) | Core, Harness, model-gateway; **optional extra `bedrock` → providers-aws** (lazy import, LOCAL_BEDROCK only) |

Runtime Core and Agent Harness import none of these. LOCAL_MOCK installs and runs with `providers-aws` absent and no AWS environment (tested by blocking the import).

### 3.2 Execution modes

| Mode | `RUNTIME_ENVIRONMENT` | `PANASA_DEPLOYMENT_TARGET` | `PANASA_MODEL_MODE` | AWS credentials |
|---|---|---|---|---|
| LOCAL_MOCK | development / test | `local` | `mock` | never read |
| **LOCAL_BEDROCK** | development | `local` | `bedrock` | inference only (`bedrock-runtime`; plus `sts`/`bedrock` for preflight) |
| PANASA_PROTOTYPE | production | `panasa_aws` | `bedrock` | later phase |
| CUSTOMER_PRODUCTION | production | `customer_aws` | `bedrock` | later phase |

Refused: production with `local`; production with `mock`; `local` with any AWS infrastructure factory. In LOCAL_BEDROCK the gateway's client factory may create only `bedrock-runtime` clients (preflight additionally `sts` and `bedrock`); any other service client request raises — a test proves DynamoDB, KMS, Secrets Manager, S3 are never contacted.

### 3.3 Local model catalog

A local JSON file (`PANASA_MODEL_CATALOG_FILE`), validated at start-up:

```json
{"routes": [{
  "model_id": "claude-test",                       // what the definition's ModelSettings.model_id names
  "adapter": "bedrock",                            // bedrock | mock
  "invoke_id": "<Bedrock model id or inference profile id/ARN>",
  "region": "<region>",
  "input_price_per_mtok_usd": 0.0, "output_price_per_mtok_usd": 0.0,   // copied from AWS pricing
  "max_output_tokens_cap": 1024, "context_window_tokens": 200000,
  "supports_tool_use": true, "supports_system_prompt": true
}]}
```

Rules: a definition whose `model_id` is not in the catalog is refused; `provider` must be `bedrock` for a `bedrock` route; fallback (R38) only if the definition's `fallback_model` is itself in the catalog; prices are required for live routes (unpriced ⇒ refused).

### 3.4 Converse mapping (BedrockConverseAdapter)

| Harness | Converse |
|---|---|
| `system` message (trusted, definition prompt) | `system=[{"text": …}]` |
| labelled context messages (`user` role, untrusted) + user turn | consecutive same-role messages merged into **one** `user` message with several `text` blocks (Converse requires alternating roles, starting with `user`) — labels preserved |
| assistant `content` + `tool_calls` | `assistant` message: `text` block + `toolUse{toolUseId=call_id, name, input=arguments}` |
| `tool` messages (`tool_call_id`, `outcome`, `content`) | next `user` message with `toolResult{toolUseId, content=[{json}|{text}], status="success"|"error"}` (denied/error outcomes → `error`) |
| `ToolDefinition` | `toolConfig.tools[].toolSpec{name, description, inputSchema.json}` |
| `options.max_tokens`, temperature, top_p, stop sequences | `inferenceConfig{maxTokens, temperature, topP, stopSequences}` |
| reply `output.message.content` | `text` → `ModelReply.text`; `toolUse` → Core `ToolCall`s (invalid JSON input, unknown or non-catalog tool → `ModelError` after accounting) |
| `usage.inputTokens/outputTokens`, `stopReason` | `ModelReply.input_tokens/output_tokens`, `finish_reason` (`end_turn`→`stop`, `max_tokens`, `tool_use`, `guardrail_intervened`/`content_filtered`→ blocked code) |

Errors → reason codes, never messages: `ThrottlingException`/`ServiceQuotaExceededException`→`model_rate_limited` (retryable), `ModelTimeoutException`/timeouts→`model_timeout` (retryable), `ServiceUnavailableException`/`InternalServerException`→`model_unavailable` (retryable), `AccessDeniedException`→`model_access_denied`, `ResourceNotFoundException`→`model_not_found`, `ValidationException`→`model_request_invalid`, credential errors→`model_credentials_unavailable` (all non-retryable).

### 3.5 Limits, cost and budget

- **Max output tokens:** `min(definition max_tokens, route cap)` on every call; Harness fails a reply above it after accounting (existing).
- **Timeouts:** botocore `read_timeout` = definition `request_timeout_ms` or 60 s (cap 120 s), `connect_timeout` 10 s; botocore retries **disabled** (`max_attempts=1`) — the gateway retries (≤ 2, only retryable codes, exponential backoff with jitter).
- **Usage and cost:** tokens from Converse `usage`; cost = tokens × catalog price; reported to the Harness reconcile (typed outcome, overruns counted).
- **Conservative estimate before every attempt:** input tokens = `CountTokens` when the model supports it, else ⌈UTF-8 characters / 2⌉ of system + messages + tool schemas (deliberately over-counting); output = max tokens; worst case = input × input price + output × output price.
- **Budget ledger (SQLite, persisted):** global allocation `PANASA_MODEL_BUDGET_USD=20`; per run `PANASA_MODEL_RUN_BUDGET_USD=0.50`. An attempt is refused (`BudgetExceededError`, before any call) if `spent + held + worst_case` exceeds either the allocation or the run cap. Every attempt holds its worst case; success reconciles to actual; a failed/timed-out attempt keeps its worst case (it may have been billed). Fallback calls are budgeted the same way.
- **Harness reservation:** H-4 lets the Harness size its quota hold from the gateway estimate (`max(fixed hold, estimate)`), so the Harness quota and the gateway ledger agree.
- `spend` CLI: allocation used / remaining, per-run totals, per-model totals.

### 3.6 Credentials

- Default boto3 chain with `AWS_PROFILE` (SSO) or temporary environment credentials; `AWS_REGION` required. Resolved credentials without a session token (long-term keys) are **refused** (`long_term_aws_keys_refused`); expired SSO sessions → `model_credentials_unavailable` with "run aws sso login" guidance (code only in logs).
- No keys in source, catalog, definitions, checkpoints, prompts, logs, metrics or audit; credentials are never read in LOCAL_MOCK. Tests assert this (fake credentials sentinel never appears anywhere).
- Least-privilege IAM for the local developer (`iam.bedrock_local_invoke_policy(model_arns, profile_arns)`): `bedrock:InvokeModel` (covers Converse) on the catalog's foundation-model and inference-profile ARNs (and the profile's destination-region model ARNs); `bedrock:CountTokens`; read-only `GetFoundationModel`, `GetFoundationModelAvailability`, `GetInferenceProfile`, `ListFoundationModels` for preflight; nothing else. Recommended as a dedicated SSO permission set.

### 3.7 What stays in the Harness (unchanged)

Activation (development: pin-only via `PANASA_ALLOW_PIN_ONLY`, or a locally signed test activation), authentication/`SecurityContext`, input/context/output guardrails (local rules provider — not Bedrock Guardrails in this phase), quota reservation and typed reconciliation, tool policy and default-deny, HITL, checkpoints, audit. The gateway is reachable only from `_model_step`.

## 4. Changes to Runtime Core and Agent Harness

| ID | Package | Change |
|---|---|---|
| — | Runtime Core | **None expected.** (`ReferenceEngine` stays test support; `bedrock` already a provider value) |
| H-1 | Harness `deployment` | `PANASA_DEPLOYMENT_TARGET`, `PANASA_MODEL_MODE`, refusal matrix (§3.2) |
| H-2 | Harness `execution` | Model step passes the verified definition's model selection in `ModelRequest.options`: `model_id`, `temperature`, `top_p`, `stop_sequences`, `max_tokens`, `request_timeout_ms`, `retry_count`, `fallback_model` (plain JSON; still through the isolation filter). Correct across resumes because a resumed run uses its original definition |
| H-3 | Harness `composition` | `compose_harness` refuses, in production, an engine factory not declared production-grade (`ReferenceEngine` never reaches production) |
| H-4 | Harness `controls` | Optional `CostEstimatingGateway.estimate_max_cost(request)`; reservation = `max(QUOTA_MODEL_CALL_RESERVATION_USD, estimate)` |

## 5. Implementation sequence (each step separately reviewed)

| Step | Content | Exit criteria |
|---|---|---|
| MG-B1 | Harness H-1..H-4 | Harness suite, engine kit, legacy parity green |
| MG-B2 | `panasa-model-gateway`: service, `MockAdapter`, catalog, ledger, retries/timeouts, estimator, contract kit | Offline unit + contract tests |
| MG-B3 | `panasa-providers-local`: SQLite providers, local factory, runner CLI (`run`, `review`, `spend`) | All Core kits on local providers; LOCAL_MOCK end to end without AWS (providers-aws import blocked) |
| MG-B4 | `providers-aws`: `BedrockConverseAdapter`, credential policy, client allow-list, preflight command, IAM policy | Offline mapping tests with botocore `Stubber` (no network); credential and isolation tests |
| MG-B5 | You run the preflight with your account (§2.2); fill catalog prices | Preflight report: models available, access granted, credit applicability confirmed |
| MG-B6 | Opt-in live tests (`PANASA_LIVE_BEDROCK_TESTS=1`): plain answer, tool round trip through the Harness, `max_tokens` enforcement, budget stop before the call, missing/long-term credential refusal | Live report with spend (each run ≤ $0.50) |

## 6. Testing approach

| Level | Content | When |
|---|---|---|
| Unit | Converse request/response mapping (merging, tool use/results, stop reasons, errors) via botocore `Stubber`; retry/timeout/backoff; estimator; ledger (allocation, run cap, worst-case on failure); credential policy; client allow-list | every commit (offline) |
| Contract | Gateway kit (max tokens respected, usage reported, tool calls well-formed and paired, over-budget refusal before call); Core kits on local providers; engine kit | every commit |
| Local end to end | LOCAL_MOCK: answer, tool round trip, HITL pause → `review approve` → resume, guardrail block, budget exhaustion — with no AWS variables and providers-aws not importable | every commit |
| Live Bedrock (opt-in) | §5 MG-B6, synthetic prompts only, cheapest catalog model, run cap enforced by the ledger | manual |

## 7. Dependencies

No new third-party runtime dependency: `boto3`/`botocore 1.43.78` already in `panasa-providers-aws` (cached); SQLite is stdlib. New internal edges: providers-aws → model-gateway; providers-local → model-gateway (+ optional providers-aws).

## 8. Risks and open points

1. Model availability, access, permissions and credit applicability are **unverified** until MG-B5 (no AWS access here).
2. Converse feature support varies by model (tool use, system prompts, `CountTokens`); the catalog's capability flags and the preflight guard against unsupported routes, and an unsupported `CountTokens` falls back to the over-counting estimate.
3. Cross-region inference profiles may process requests outside the local region; synthetic data only.
4. Local rules guardrails do not represent production guardrail quality.
5. The local test engine is not LangGraph; behaviour is validated against the Core engine kit only.

## 9. Decisions requested

| ID | Question | Recommendation |
|---|---|---|
| MB-1 | Package placement (§3.1): new `panasa-model-gateway` + `panasa-providers-local`; Bedrock adapter in `providers-aws` | Approve |
| MB-2 | Harness changes H-1..H-4 | Approve |
| MB-3 | Which models (and region / inference profiles) go in the initial catalog | Your choice after MG-B5; recommend one low-cost model with tool use for tests |
| MB-4 | Local activation: pin-only (`PANASA_ALLOW_PIN_ONLY`, development) or locally signed test activations | Pin-only for MG-B3; signed path optional later |
