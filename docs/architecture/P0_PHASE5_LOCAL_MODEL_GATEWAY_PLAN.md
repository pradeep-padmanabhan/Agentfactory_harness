# Phase 5 (local scope) — Local Live Model Gateway plan

> Status: **PARTLY SUPERSEDED 2026-10-14** — MG-D1 = Amazon Bedrock; adapter design replaced by `P0_PHASE5_BEDROCK_GATEWAY_PLAN.md`. Execution-mode, budget, secrets and testing principles still apply.
> Branch `p0/phase5-local-model-gateway-plan` from `2986894`. Baseline: Runtime Core `0.4.8` (contract `1.0.0-draft.10`), Agent Harness `0.6.1`, `panasa-providers-aws` `0.2.0`.
> Revised priority (2026-10-13): run the Agent Factory runtime locally with a real model API, no AWS account. Phase 4A.5-1 and its tests are kept; DT-50 stays open; Phase 4A.5-2 is not started for this.
> Out of scope: LangGraph (P4-D2 pending legal review), Factory integration, AWS adapters, the old project.

## 1. Execution modes — two (three) independent dimensions

| Dimension | Variable | Values | Governs |
|---|---|---|---|
| Security posture | `RUNTIME_ENVIRONMENT` (existing) | `production` / `development` / `test` | Which controls are mandatory (signed activation, status provider, recovery, production-ready providers…) |
| Deployment target | `PANASA_DEPLOYMENT_TARGET` (new) | `local` / `panasa_aws` / `customer_aws` | Which provider factory may be used (local, AWS) |
| Model execution | `PANASA_MODEL_MODE` (new) | `mock` / `live` | Which model adapter the gateway uses |

| Mode | Environment | Target | Model | Notes |
|---|---|---|---|---|
| LOCAL_MOCK | `development` or `test` | `local` | `mock` | Fully offline; CI default |
| LOCAL_LIVE_MODEL | `development` | `local` | `live` | Real model API; all infrastructure local; no AWS credentials read or required |
| PANASA_PROTOTYPE | `production` | `panasa_aws` | `live` | Panasa's AWS account (`DEPLOYMENT_MODE=prototype`); later phase |
| CUSTOMER_PRODUCTION | `production` | `customer_aws` | `live` | Canonical enterprise target; later phase |

**Refused combinations (start-up refusal, codes only):** `production` with `local`; `production` with `mock`; `local` with any AWS factory; `mock` with a live adapter configured. Production controls are unchanged — the local modes run only with a non-production posture, so nothing in production is relaxed to make them work. The new variables are parsed in `agent_harness.deployment` (provider-neutral strings; no SDKs).

## 2. Architecture

```
HarnessExecutionLoop._model_step  (unchanged boundaries: entry checks, guardrails,
        │                           budget reservation, ModelRequest isolation filter)
        ▼
ModelGateway (Harness Protocol)  ◄── implemented by panasa-model-gateway
        │
   ModelGatewayService ── budget guard (worst-case estimate before the call; ledger)
        │               ── retries (bounded) / timeouts / usage + cost capture
        │               ── route resolution (definition model_id → configured route)
        ▼
ModelProviderAdapter (replaceable)
   ├── MockAdapter            offline, deterministic (scripted / schema-shaped / tool calls)
   └── <LiveAdapter>          the confirmed provider (MG-D1/MG-D2)
```

New packages (Runtime Core and Agent Harness stay provider-neutral; neither imports them):

| Package | Contents | Runtime deps |
|---|---|---|
| `panasa-model-gateway` | `ModelGatewayService` (implements Harness `ModelGateway`), `ModelProviderAdapter` Protocol, `MockAdapter`, live adapter, route catalog, budget ledger, secret loader, retry/timeout policy, fixture-recording test helpers | Core, Harness, `httpx` (cached) + the adapter's SDK if MG-D2 picks one |
| `panasa-providers-local` | Local `ProviderFactory` for `compose_harness`: definition source (local files), State + payload store, HITL (+ reviewer CLI), audit (JSONL), memory, guardrails (rules), quota (test budget), key store, telemetry (redacted stdout), time reference; a local runner CLI | Core, Harness, stdlib (`sqlite3`) |

Every local provider is registered **not production-ready**; the local factory itself refuses `RUNTIME_ENVIRONMENT=production`. Production composition (Phase 4A.4-b rules) would refuse it anyway.

### 2.1 ModelProviderAdapter (provider-neutral seam)

```python
class ProviderCall(CoreModel):          # built by the gateway from ModelRequest only
    route: ModelRoute                   # provider model name, endpoint, limits (no secrets)
    messages: tuple[JsonValue, ...]     # Harness format (system/user/assistant/tool)
    tools: tuple[JsonValue, ...]        # ToolDefinition JSON
    max_output_tokens: PositiveInt
    temperature: float; top_p: float; stop: tuple[str, ...]

class ProviderResult(CoreModel):
    text: str | None
    tool_calls: tuple[ToolCall, ...]
    input_tokens: NonNegativeInt; output_tokens: NonNegativeInt
    finish_reason: ReasonCode           # stop | max_tokens | tool_use | error code

class ModelProviderAdapter(Protocol):
    async def complete(self, call: ProviderCall, credential: Credential, timeout: float) -> ProviderResult: ...
    def count_input_tokens(self, call: ProviderCall) -> int | None: ...   # None = use conservative estimate
```

The adapter owns only format translation and transport; budget, retries, timeouts, redaction and metrics stay in the gateway so they behave identically for every provider.

### 2.2 Structured tool calling

- Harness messages → provider format and back: assistant `tool_calls` (`call_id`, `tool_name`, `arguments`) and `tool` results (`tool_call_id`, `outcome`, `content`) map to the provider's tool-use / tool-result shapes; replies map back to Core `ToolCall`s. The Harness already validates call/result pairing before every model call (D9-3) and refuses duplicate ids.
- Tool specs: `ToolDefinition` (`name`, `description`, `input_schema`) → provider tool schema. Core `ToolName` allows `.` and 128 chars; typical provider APIs allow `[A-Za-z0-9_-]{1,64}`. The gateway **refuses** (configuration error, before any call) a tool name the provider cannot represent instead of rewriting it (no reversible-encoding ambiguity).
- Malformed provider tool calls (bad JSON arguments, unknown tool, missing id) → `ModelError` after usage is accounted (existing Harness behaviour), never executed.

### 2.3 Model selection

- The definition keeps `ModelSettings` (`provider`, `model_id`, temperature, top_p, `max_tokens`, `request_timeout_ms`, `retry_count`, `fallback_model`, stop sequences).
- A local **route catalog** (deployment file, R37 "backend-authoritative catalog") maps an allowed `model_id` to `{adapter, provider_model, input_price, output_price, max_output_tokens_cap, context_window}`. A definition whose `model_id` is not in the catalog is refused at start-up. Fallback only when `fallback_model` is set and also in the catalog (R38).
- Core `ModelProvider` keeps its three values (`bedrock`, `azure_openai`, `self_hosted`; standing decision). How a direct API (e.g. Anthropic or OpenAI) is expressed is decision MG-D3.

### 2.4 Limits

| Control | Rule |
|---|---|
| Max output tokens | `min(definition max_tokens, route cap)` sent on every call (A43-3 already sends `max_tokens`; the Harness fails a reply above it after accounting) |
| Timeout | per attempt: `request_timeout_ms` or default 60 s, capped at 120 s; connect 10 s |
| Retries | at most 2, only on 429 / 5xx / timeout / connection errors, exponential backoff with jitter, `Retry-After` honoured up to 20 s; never on 4xx (auth, validation) |
| Concurrency | local default 1 in-flight call (avoids parallel budget races during tests) |

### 2.5 Usage, cost and the test budget

- Usage: input/output tokens from the provider response; cost = tokens × catalog prices (prices are deployment data, never hard-coded; the operator copies them from the provider's published pricing). Unknown price ⇒ `cost_usd=None` and, in live mode with budget enforcement, the call is **refused** (an unpriced call cannot be budgeted).
- **Two independent guards:**
  1. Harness quota (existing reserve → reconcile with typed outcomes) backed by the local quota provider. Harness change (small): an optional `CostEstimatingGateway.estimate_max_cost(request)`; when present, the reservation is `max(QUOTA_MODEL_CALL_RESERVATION_USD, estimate)` instead of the fixed hold.
  2. Gateway test-budget ledger (`PANASA_MODEL_TEST_BUDGET_USD`, persisted locally so restarts do not reset it): before every attempt, worst case = estimated input tokens × input price + max output tokens × output price; the call is refused if `spent + worst_case > budget`. After the call the actual cost is recorded. A timed-out or failed attempt is charged its worst case (it may have been billed).
- "Reliably estimable": input tokens via the provider's token counter when available, otherwise a conservative bound (characters ÷ 2); output tokens are bounded by `max_tokens`. If neither price nor bound is known, live calls are refused.
- Recommend also setting a hard spend limit in the provider's console (outside our control, but the real backstop).

### 2.6 Secrets

- Sources, in order: provider-standard environment variable (e.g. `ANTHROPIC_API_KEY` / `OPENAI_API_KEY`, per MG-D1), or `PANASA_MODEL_API_KEY_FILE` pointing to a file **outside the repository** that is not group/world-readable (checked). Optional OS keyring is MG-D6.
- The key is read once into a `Credential` value (redacted `repr`, not picklable/copyable, never JSON-serialisable) held only by the gateway; it is passed to the adapter for header construction and never enters `ModelRequest`, prompts, checkpoints, audit, telemetry or exceptions. HTTP client debug logging is disabled; provider exceptions are mapped to reason codes (`model_auth_failed`, `model_rate_limited`, `model_timeout`, …) without the original message.
- Tests assert the key never appears in logs, audit events, metrics, checkpoints, the composed bundle or exception text.

### 2.7 Authorization and audit

No new call path: the gateway is reachable only through `HarnessExecutionLoop._model_step`, after authentication/`SecurityContext`, activation and quota entry checks, input/context guardrails and the budget reservation, and before the output guardrail. Existing audit events cover the run (`agent.invoked`, `budget.exceeded`, guardrail and tool events); the gateway adds metrics only (model id, route, tokens, latency, cost, outcome code — allow-listed by Core redaction). Operator-facing: a local spend report command.

### 2.8 Local providers (`panasa-providers-local`)

| Provider | Local implementation | Contract checks |
|---|---|---|
| Definitions | JSON definition files in a local folder; Core validation; pin-only allowed only in development (`PANASA_ALLOW_PIN_ONLY`) or locally signed with a generated Ed25519 test anchor (option) | Core definition validation |
| State + payloads | SQLite (stdlib), CAS in a transaction; payloads in SQLite | State kits incl. concurrent create; engine kit |
| HITL | SQLite + `panasa-local review approve|reject <id>` CLI; CS-1 expiry | HITL kits incl. CS-1 kit |
| Audit | JSONL file, ids/codes only, append-only | — |
| Memory | SQLite with session filter | memory + session-isolation kits |
| Guardrails | rule-based (deny lists, length limits, simple injection patterns); fails closed; **not** a substitute for the production classifier | guardrail fail-closed kit |
| Quota | SQLite test budget (reserve / typed reconcile / release) | quota kits incl. typed outcome and overrun |
| Subject keys | 32-byte local key file generated on first run (restricted permissions) | key-ring kit |
| Telemetry | redacted JSON to stdout | — |

### 2.9 Execution engine for local runs

The Harness needs a Core `ExecutionEngine`. The only one today is `panasa_runtime_core.testing.ReferenceEngine` (passes the 16-check engine kit); LangGraph is blocked by P4-D2. Proposal (MG-D4): the local runner may use `ReferenceEngine` in LOCAL modes only, and `compose_harness` refuses an engine factory not declared production-grade when `RUNTIME_ENVIRONMENT=production` (small Harness change), so the test engine can never reach production.

## 3. Dependencies

| Need | Candidate | Offline-cached here | Note |
|---|---|---|---|
| HTTP client | `httpx 0.28.1` | yes | Needed by any direct adapter |
| LiteLLM route | `litellm 1.97.0` | wheel cached, **dependency tree not resolvable offline** | Matches the fixed decision "LiteLLM is the model-provider abstraction" (repo CLAUDE.md, R27/R28); large dependency surface; telemetry must be disabled |
| OpenAI SDK | `openai 2.54.0` | yes (18 packages resolve offline) | Only if the credit is OpenAI |
| Anthropic SDK | `anthropic` | no | Only if the credit is Anthropic; or call the HTTP API directly with `httpx` |
| JSON Schema validation | `jsonschema 4.26.0` | yes | Optional: validate tool arguments against `input_schema` before execution |
| Local persistence | `sqlite3` | stdlib | — |

Any new dependency requires approval (MG-D8); installing anything not cached needs network access.

## 4. Testing approach

| Level | What | When |
|---|---|---|
| Unit (deterministic, offline) | Mock adapter; request/response mapping against recorded provider fixtures via `httpx.MockTransport` (no network); retry/timeout/backoff; budget refusal at the boundary; unknown-price refusal; secret redaction; tool-name refusal; malformed tool calls | Every commit |
| Contract | New gateway kit `check_model_gateway_contract` (respects `max_tokens`, reports usage, tool calls paired and well-formed, refuses when over budget); all Core kits against the local providers | Every commit |
| Local end-to-end (offline) | LOCAL_MOCK through the composed Harness: plain answer, tool round-trip, HITL pause → CLI approve → resume, guardrail block, budget exhaustion | Every commit |
| **Live-model integration (opt-in, separate)** | Marker `live_model`, `PANASA_LIVE_MODEL_TESTS=1`, cheapest catalog model, per-run cap (e.g. $0.50) enforced by the ledger: plain answer; tool round-trip through the Harness; `max_tokens` enforcement; budget stop before the call; invalid key → `model_auth_failed` with no key leakage; spend report at the end | Manually, by you |

Live tests are never part of the default suite or the commit gate.

## 5. Implementation sequence (each step reviewed)

| Step | Content | Exit criteria |
|---|---|---|
| MG-0 | Decisions MG-D1..D8 | Provider confirmed; dependencies approved |
| MG-1 | Execution-mode dimensions + refusal matrix in `agent_harness.deployment`; production-grade engine check | Harness suite green; refusal tests |
| MG-2 | `panasa-providers-local` + local `ProviderFactory` | All Core kits pass on local providers |
| MG-3 | `panasa-model-gateway` core: service, `MockAdapter`, route catalog, credential loader, budget ledger, retries/timeouts, metrics; Harness optional cost-estimate hook | Unit + contract tests offline |
| MG-4 | Live adapter for the confirmed provider + recorded-fixture tests | Offline mapping tests green |
| MG-5 | Local runner CLI (`panasa-local run`, `review`, `spend`) — LOCAL_MOCK end to end | E2E offline green |
| MG-6 | Opt-in live-model integration tests; first real run within a small cap | Live run report (spend, results) |

## 6. Decisions requested

| ID | Question | Recommendation |
|---|---|---|
| **MG-D1** | Which model API holds the $100 credit (Anthropic API, OpenAI API, Azure OpenAI, Bedrock, other) and which models should be used? | **Needed before MG-4** — not assumed |
| MG-D2 | Adapter strategy | LiteLLM if its dependency set is approved (matches the fixed architecture decision, one path from local to production); gateway keeps its own retries/budget (LiteLLM `num_retries=0`, telemetry off). Alternative: a thin direct `httpx` adapter for the confirmed provider (small, cached, fully controlled) |
| MG-D3 | Expressing a direct API in the definition while Core keeps three providers | Local route catalog maps the definition's `model_id` to the route — no Core change. Alternative: add provider values to Core (contract change; conflicts with the standing "keep the existing three providers" decision) |
| MG-D4 | Local execution engine | `ReferenceEngine` for local modes only + production refusal of non-production-grade engines |
| MG-D5 | Local persistence | SQLite (stdlib) so HITL pause/resume and budget survive restarts |
| MG-D6 | Local secret store | Environment variable or permission-checked key file (no new dependency); OS keyring later |
| MG-D7 | Test budget | Global local budget e.g. $20 of the $100 credit, live-test run cap $0.50; plus a provider-console spend limit |
| MG-D8 | New dependencies | Approve per MG-D1/MG-D2 (`httpx`, and `litellm` or the provider SDK; optionally `jsonschema`) |

## 7. Risks

1. Without the real provider confirmed, the live adapter cannot be designed in detail (MG-D1).
2. LiteLLM brings a large dependency surface and its own telemetry/retry behaviour that must be pinned down; a direct adapter diverges from the fixed decision for production.
3. Budget enforcement is only as good as the configured prices and the input-token bound; provider-side spend limits remain the final backstop.
4. Local guardrails are rule-based, not the production classifier; results from local runs do not validate production guardrail quality.
5. Real model calls send prompts and test data to the chosen provider (outside any customer VPC); only synthetic test data should be used locally (R15/R30 apply to customer data, not to local test fixtures).
