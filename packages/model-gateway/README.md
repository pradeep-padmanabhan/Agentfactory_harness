# panasa-model-gateway

Provider-neutral model gateway for the Panasa Agent Harness (Phase 5, MG-B2).

It implements the Harness `ModelGateway` and `CostEstimatingGateway` protocols and depends
only on Runtime Core, the Agent Harness and the Python standard library.

| Module | Purpose |
|---|---|
| `catalog` | Versioned route catalog. Paid routes require prices and a region. `selection_pin` digests the resolved selection. |
| `conversation` | One trusted system string; alternating user/assistant turns; tool uses and results paired by id. A second `system` message is refused. |
| `tool_names` | Bijective Harness ↔ provider tool-name mapping. Unsafe names get an encoded alias; collisions are refused; unknown reply names are rejected. |
| `ledger` | SQLite local spend ledger: global allocation and per-run cap, worst-case holds, uncertain attempts kept until an operator settles them. An additional local limit only; it never feeds the Harness quota. |
| `service` | `ModelGatewayService`: route resolution, pin check, request limits, worst-case estimate, retries (unbilled failures only), fallback (R38), timeouts. |
| `mock` | `MockAdapter`: deterministic, offline, no SDK and no credentials (LOCAL_MOCK). |
| `testing.kit` | Gateway contract kit for any adapter. |

Provider adapters (for example `BedrockConverseAdapter` in `panasa-providers-aws`) implement
`adapter.ModelProviderAdapter`. This package contains no cloud SDK, HTTP client or LLM
framework.
