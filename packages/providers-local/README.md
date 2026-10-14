# panasa-providers-local

Local developer providers and runner for **LOCAL_MOCK** (offline) and, from MG-B4 onwards,
**LOCAL_BEDROCK**. Development and test only. They refuse production, a non-local
deployment target and AWS infrastructure settings. Every capability is registered as
not production-ready.

It composes the real Agent Harness (`compose_harness`), so activation (pin-only, development
only), guardrails, quota, tool policy, argument validation, HITL, checkpoints and audit all
run exactly as in a deployment. LOCAL_MOCK needs no AWS credentials, no AWS SDK and no
network.

## Quick start (LOCAL_MOCK)

```bash
export RUNTIME_ENVIRONMENT=development PANASA_DEPLOYMENT_TARGET=local PANASA_MODEL_MODE=mock
export PANASA_LOCAL_DATA_DIR=./.panasa-local PANASA_MODEL_CATALOG_FILE=./.panasa-local/catalog.json
panasa-local init                                   # synthetic definition + mock catalog + pin
panasa-local run "What is the status of order 42?"
panasa-local run '#tool lookup {"q": "order 42"}'   # mock tool directive (LOW risk)
panasa-local run '#tool wire_transfer {"amount": 10}'   # HIGH risk → pending_review
panasa-local reviews
panasa-local approve <review_id>
panasa-local resume <run_id> <review_id>
panasa-local spend
panasa-local audit --tail 10
```

## Stores (in `PANASA_LOCAL_DATA_DIR`)

| File | Content |
|---|---|
| `local.sqlite` | checkpoints (compare-and-set), payloads, reviews, quota reservations and spend, memory, rate-limit windows |
| `spend.sqlite` | model-gateway local spend ledger: allocation `PANASA_MODEL_BUDGET_USD` (default 20), run cap `PANASA_MODEL_RUN_BUDGET_USD` (default 0.50) |
| `audit.jsonl`, `alerts.jsonl`, `pending_reconciliations.jsonl` | ids and codes only |
| `subject_keys.json` | random local subject key (never commit) |
| `definitions/` | definition artifacts `<tenant>/<agent>/<version>.json` |

Guardrails are deterministic local rules. They are not representative of production
guardrail quality.
