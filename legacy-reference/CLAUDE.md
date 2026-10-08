# legacy-reference — READ-ONLY functional baseline

`agent-factory-api/` is a snapshot of the existing FastAPI Agent Factory
(`panasa-agent-builder-runtime`). It is the **functional baseline** for the new
modular runtime: inspect it to inventory existing behavior, API contracts and
tests before extracting/moving anything into `packages/` or `control-plane/`.

Rules:

- **Do not modify, refactor, reformat or delete anything under this folder.**
- Do not import from it in new code. Reuse means: read it, then port/wrap the
  behavior into the new package with legacy-parity tests.
- Do not assume every piece belongs in `packages/runtime-core`. Most of this
  project is control-plane functionality (registry, IaC, deployment, Git,
  auth, connectors, admin). Classify each piece first: control-plane vs.
  Generated Agent Runtime (`services/agent-runtime/`, `app/modules/harness/`,
  `harness/`) vs. shared contracts.
- Report conflicts with `docs/architecture/00_AGENT_RUNTIME_CORE.md` before
  changing behavior; record approved decisions in
  `docs/architecture/DECISIONS_AND_CONFLICTS.md`.

See `README.md` in this folder for snapshot provenance.
