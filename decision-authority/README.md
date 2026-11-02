# Panasa Decision Authority (D16-C D-B)

The only service that records operator decisions and reconciliation resolutions for a tenant
whose decision enforcement is `authority_enabled` or `authority_enforced`
(`docs/architecture/D16C_DB_FINAL_REVIEW.md`).

- One instance per tenant deployment, with its own database login (`pt_<digest>_decider`).
- Mutual TLS only: the client CA issues only the Factory's certificate.
- Every decision needs a valid, bound, single-use `pa1` operator assertion.
- Run: `python -m panasa_decision_authority`; configuration is in `src/panasa_decision_authority/__main__.py`.

Status: PET local only. Not production-validated.
