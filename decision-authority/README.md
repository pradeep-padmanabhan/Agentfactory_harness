# Panasa Decision Authority (D16-C D-B)

The only service that records operator decisions and reconciliation resolutions for a tenant
whose decision enforcement is `authority_enabled` or `authority_enforced`
(`docs/architecture/D16C_DB_FINAL_REVIEW.md`).

- One instance per tenant deployment, with its own database login (`pt_<digest>_decider`).
- Mutual TLS only, and LOOPBACK only (SP-1): its client CA is a task-local CA that issues only
  the identity proxy's certificate.
- `python -m panasa_decision_authority.identity_proxy`: the trusted sidecar and only ingress.
  It admits only an X.509-SVID from the SPIFFE trust bundle whose single URI SAN is exactly
  `PANASA_IDP_AUTHORIZED_SPIFFE_ID`, then relays bytes unchanged to the Decision Authority.
- A heartbeat through its own login every `PANASA_DA_HEARTBEAT_SECONDS` (0018), and the
  tenant's operator-assertion nonce retention every `PANASA_DA_PRUNE_EVERY_BEATS` beats.
- Every decision needs a valid, bound, single-use `pa1` operator assertion.
- Run: `python -m panasa_decision_authority`; configuration is in `src/panasa_decision_authority/__main__.py`.

Status: PET local only. Not production-validated.
