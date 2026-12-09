# P2-R1 — Exact Decisions for Implementation Approval (SEC-F01, SEC-F03)

| Item | Value |
|---|---|
| Request | AR-20261209-P2R1-CONTINUATION-01 §8 and §9: "If the exact design decisions have not been approved, submit only those decisions for approval." |
| Status | **For approval. No F01 or F03 production change made.** The approved decisions are D-F25-1, D-F25-2, D-F02-1 and D-F02-2 only (`P2R1_DECISIONS_FOR_APPROVAL.md`). |
| Full designs (not repeated) | `P2R1_SEC-F01_SCHEMA_SEMANTICS.md`, `P2R1_SEC-F03_CHECKPOINT_INTEGRITY.md` |

## SEC-F01 — tool-argument schemas

### Compatibility assessment (done first, as required)

Source: the repository only. Stored tenant definitions live in the persistent databases, which this work may not read, so they need a separate, approved scan before rollout.

| Source | Schemas | Effect of D-F01-1/D-F01-2 |
|---|---|---|
| Control-plane seed registry (`registry.py` `LOCAL_EXECUTORS`) | 2 | None: already closed (`additionalProperties: false`) |
| Local runner definition (`providers-local/runner.py`) | 2 | None: already closed |
| Orchestration route schema (`orchestration.py` `_ROUTE_SCHEMA`) | 1 | None: already closed |
| Legacy adapter (`legacy_adapter.py:633`, `tool.get("input_schema") or {}`) | n/a | **Changes:** a schema-less legacy tool becomes "not configured" and its definition is refused (D-F01-1) |
| Legacy reference catalog, skills and task planner (`legacy-reference/agent-factory-api`) | 8 | **Changes:** none declares `additionalProperties`, so all 8 become closed (D-F01-2). The legacy connector and skill APIs default `input_schema` to `{}`, so tenant-created connectors and skills without a schema are refused (D-F01-1). |
| Product unit test `test_phase5_mgb1.py:385` `({}, {}, VALID)` | 1 | Updated to the approved semantics |

### D-F01-1 — A missing or empty schema never permits arguments

> At definition validation, an exposable binding whose `input_schema` is absent (`None`, "not configured") or the empty mapping `{}` is **refused** (`schema_not_configured` / `schema_empty_ambiguous`). The run-time validator treats `{}` as invalid, not as "accept anything". A tool that takes no arguments declares `{"type":"object","properties":{},"additionalProperties":false}` and then accepts only `{}`.

Alternative: interpret `{}` as "no arguments permitted". **Recommended: refuse.** No definition then changes meaning silently.

### D-F01-2 — Object schemas are closed by default; malformed schemas fail closed

> An object schema without `additionalProperties` is treated as `additionalProperties: false` at every nesting level. A non-list `required` returns `UNSUPPORTED_SCHEMA`. Unknown keywords, malformed types and non-mapping schemas keep failing closed. Validation also runs at definition validation, Factory publish and signed activation; the run-time check stays as defence in depth.

### D-F01-4 — Unrestricted arguments only through an explicit, reviewed, signed policy

> `{"type":"object","additionalProperties":true}` is accepted only with an `unrestricted_arguments` policy marker on the binding (reason, reviewer, risk ceiling) inside the **signed** definition, and only when every operation of the binding is LOW risk. Without the marker, or with a HIGH/DESTRUCTIVE operation, the definition is refused.

(D-F01-3, per-operation schemas, stays deferred to P2-R2 with SEC-F07/F13. P2-R1 does not depend on it.)

**Unchanged:** exact-call approval binding (digest over the exact arguments, re-validated on resume, immutable digest column).

**Feature preservation:** a FEATURE_PRESERVATION_MATRIX entry stating that legacy schema-less and implicitly open tools need an explicit migration (declare the properties, or the reviewed unrestricted form) before they can be activated.

**Acceptance tests:** `P2R1_SEC-F01_SCHEMA_SEMANTICS.md` §4, items 1–9. These cover nested arguments, additional properties, type mismatches, malformed values, post-approval modification and the ledger. The original S-001 is preserved as the historical reproduction.

## SEC-F03 — checkpoint integrity

### D-F03-1 — Keyed payload integrity under the existing runtime key ring

> On every checkpoint save, the runtime stores `payload_digest` and `payload_mac` in the checkpoint body, inside the existing compare-and-set:
> `mac = HMAC-SHA256(K_payload, "panasa.checkpoint_payload.v1" ‖ tenant ‖ agent ‖ run ‖ sequence ‖ payload_ref ‖ sha256(payload))`, together with the key version.
> On every load path (resume, standard recovery, specialist resume, cancellation finalisation) it verifies the MAC before parsing. A failure refuses the load with `checkpoint_integrity_failed` and writes the mandatory refusal event. The run goes to reconciliation and is never executed.

**Independent protection of the signing authority**, as §9 requires ("do not introduce cryptographic signing without establishing independent protection of the signing authority"):

- `K_payload` is derived, with its own domain separator, from the **same protected key ring as the subject binder** (`ProtectedKeyMaterial`, held in the customer secret store or KMS). It is **never stored in the database** and there is no database function that computes it.
- The threat model's actionable attacker is the **tenant-scoped database identity**: a leaked runtime DB credential without the runtime's key store. That attacker cannot produce a valid MAC.
- A compromised runtime process is explicitly **not** claimed to be stopped by this. It remains bounded by the independent controls: signed tool allowlist, exact-call approval, the decision authority (F25), the DB-authoritative journal and recovery identities.
- The existing subject binding (S-005 T5 held) already relies on this key separation.
- **Residual in local development:** the local key store is a file under the runtime data directory, so "DB credential without the key" holds only where file and database access are actually separated.

Key rotation: the MAC records the key version; old versions verify until retired.

### D-F03-2 — Append-only payload rows (optional; migration)

> A `BEFORE UPDATE` trigger on `panasa.checkpoint_payloads` allows an update only when `NEW.body = OLD.body`, so the idempotent upsert retry still works. A `BEFORE DELETE` guard limits deletion to retention purge.

This needs a new migration. Under §11, persistent migrations are **not approved**, so if D-F03-2 is approved it would be built and tested **only on disposable databases**; applying it to the persistent databases would need a separate approval. Recommendation: approve D-F03-1 now; D-F03-2 is defence in depth.

**Preserved:** B6 (single sweep instant, journal-authoritative settlement), lease and fencing, compare-and-set, ambiguous-commit recognition, F7.2, terminal-state protection, no resurrection (a forged non-terminal status fails verification), and no replay of an earlier sequence or payload.

**Acceptance tests:** `P2R1_SEC-F03_CHECKPOINT_INTEGRITY.md` §5, items 1–8. They run against the approved threat model's attacker privileges: the tenant runtime login with no key access. The original S-005 T3 is preserved as the historical reproduction.

## Requested approvals

| Decision | Recommendation |
|---|---|
| D-F01-1 | Approve option **refuse** |
| D-F01-2 | Approve |
| D-F01-4 | Approve |
| D-F03-1 | Approve |
| D-F03-2 | Optional. If approved, implement and test on disposable databases only |
