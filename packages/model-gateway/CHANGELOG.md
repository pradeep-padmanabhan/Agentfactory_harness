# Changelog — panasa-model-gateway

## 0.2.0 — H-5 run identity (2026-10-14)

Changed
- Requests must carry the Harness-bound `run_ref` (`lr1-v<n>-<64 hex>`); a plain or
  caller-chosen `run_id` is refused. The ledger and attempt ids are keyed by `run_ref`;
  it never enters a `ProviderCall`.

## 0.1.1 — MG-B3 support (2026-10-14)

Fixed
- `py.typed` marker (typed downstream use).
- `MockAdapter` tool-call ids are unique per call, so a resumed run in a new process never
  reuses an id within one conversation.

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
