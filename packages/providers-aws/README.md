# Panasa AWS providers

Customer-account AWS providers for the Agent Harness.

- Package version: `0.2.0` (Phase 4A.5-1) · Runtime Core `0.4.8` (contract `1.0.0-draft.10`) · Agent Harness `0.6.1`
- **Real adapters:** activation status / record source on DynamoDB, customer KMS activation signing. Every other store is still a placeholder declared *not production-ready*; `compose_harness` therefore refuses PRODUCTION start-up until Phase 4A.5-2+ lands.
- The only Panasa package allowed to import the AWS SDK (`boto3`), and only in `panasa_providers_aws._sdk` (enforced by `tests/test_dependency_isolation.py`).
- Never contacts the Panasa Factory; runs with the ECS task role (static keys refused in production).
- Plan and decisions: `../../docs/architecture/P0_PHASE4A4_PROVIDER_PLAN.md`, `P0_PHASE4A4A_RESOLUTIONS.md`, `P0_PHASE4A4B_SKELETON.md`.

| Module | Purpose |
|---|---|
| `settings` | Deployment configuration validation (production: all stores, TLS Redis, trust anchors, no endpoint override, no static keys; KR-1 / OR-1 bounds) |
| `factory` | `AwsProviderFactory` → `agent_harness.composition.ProviderBundle` |
| `activation_store` | DynamoDB activation status / record source (runtime) and writer (approval system) |
| `kms_signing` | Customer KMS ECDSA P-256 activation signing and trust-anchor export |
| `iam` | Signer / approval-writer / runtime-reader IAM policy documents |
| `pending` | Protocol-shaped placeholders raising `ProviderNotImplementedError` |
| `_sdk` | The single AWS SDK import; blocking calls via `asyncio.to_thread` |

## Configuration

| Variable | Production | Purpose |
|---|---|---|
| `RUNTIME_ENVIRONMENT` | required | `production` / `development` / `test` |
| `AWS_REGION` | required | Region of every resource |
| `PANASA_AWS_{DEFINITIONS,ACTIVATIONS,RUN_STATE,REVIEWS,BUDGETS,RECONCILIATION,SUBJECT_KEYS,AUDIT}_TABLE` | required | DynamoDB tables |
| `PANASA_AWS_RUN_PAYLOAD_BUCKET` | required | Checkpoint payload bucket |
| `PANASA_AWS_ALERTS_TOPIC_ARN` | required | Operational alerts (same region) |
| `PANASA_AWS_INVALIDATION_TOPIC_ARN` | optional | Key-invalidation fan-out (P4A4-D6) |
| `PANASA_RATE_LIMIT_REDIS_URL` | required, `rediss://` | Rate-limit counters only (PC-2) |
| `PANASA_TRUST_ANCHORS_FILE` | required | Customer activation-signing public keys |
| `PANASA_AWS_ENDPOINT_URL` | forbidden | Emulation endpoint (development/test only) |
| `PANASA_SUBJECT_KEY_ROTATION_MAX_DAYS` | ≤ 90 (default 90) | KR-1 |
| `PANASA_ORPHAN_MIN_AGE_SECONDS` | ≥ 3600 (default 3600) | OR-1 |
| `PANASA_ORPHAN_SWEEP_INTERVAL_HOURS` | ≤ 24 (default 24) | OR-1 |

## Development

```powershell
uv sync
uv run pytest            # includes in-process AWS emulation (moto); never contacts AWS
# Live test account only (never production): PANASA_AWS_LIVE_TESTS=1 + PANASA_LIVE_* variables
uv run mypy
uv run ruff check src tests
```
