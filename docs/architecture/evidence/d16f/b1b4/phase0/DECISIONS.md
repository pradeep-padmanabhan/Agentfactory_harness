# B1–B4 phase 0: decisions applied (2026-12-03)

Basis: the user's instruction "proceed" on 2026-12-03, given in reply to the proposed next
approval in `D16F_AWS_NONPROD_READINESS_PLAN.md` §19 (commit `1b87334`). It is read as approval of
the **recommended** option: decisions D-1 to D-5 as recommended in §15.2, and phases 1–6 within the
destinations of `docs/security/RELEASE_READINESS_APPROVAL_REQUEST.md` §R, stopping after phase 6
with a results report.

| ID | Decision applied | Effect on execution |
|---|---|---|
| D-1 | (a) refresh `python:3.12-slim` only | R-N1 performed; R-N1h (hybrid distroless) **not** performed. No `apt` fallback. If the refreshed base does not carry `libzstd1 1.5.7+dfsg-1+deb13u1`, the run stops at that point for B1 and reports |
| D-2 | deferred to after phase 3 | no exception drafted |
| D-3 | approve the evaluation-only lock bump | R-D3 performed: `filelock` and `setuptools` in `packages/rag-engine/evaluation/semantic/uv.lock` only |
| D-4 | workflow decisions recorded only | no workflow file changed (phase 7 is excluded) |
| D-5 | no local registry rehearsal | R-B4a **not** performed; B4 stays open for the customer registry (B4b) |

Still excluded: workflow changes, Git push or merge, CI activation, AWS access, Terraform apply,
vulnerability exceptions, persistent migrations, credential rotation, production keys, H-6
activation, DAST and penetration testing. The container gate result is recorded as measured.
