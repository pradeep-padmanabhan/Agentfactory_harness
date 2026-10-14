# Changelog — panasa-model-gateway

## 0.1.0 — Phase 5 MG-B2 (2026-10-14)

Runtime Core `0.4.8`, Agent Harness `0.7.1`.

Added
- `ModelGatewayService` (Harness `ModelGateway` + `CostEstimatingGateway`).
- Versioned route catalog (`load_catalog`, `selection_pin`); unpriced paid routes are refused.
- Conversation normalisation that keeps the trusted system prompt separate.
- Bijective provider-safe tool-name mapping.
- SQLite local spend ledger (allocation, run cap, uncertain attempts).
- `MockAdapter`, deterministic and offline.
- Gateway contract kit.
