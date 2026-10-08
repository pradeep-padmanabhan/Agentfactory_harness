# Generic Agent Runtime Integration — Claude Instructions

Read:

- `../CLAUDE.md`
- `../docs/architecture/CLAUDE_COMMON.md`
- `../docs/architecture/00_AGENT_RUNTIME_CORE.md`
- `../docs/architecture/DECISIONS_AND_CONFLICTS.md`
- `../docs/architecture/FEATURE_PRESERVATION_MATRIX.md`

## Scope

This workspace composes approved package versions into the Generic Agent Runtime.

Own:
- dependency wiring/bootstrap
- runtime API composition
- integration/E2E/security/performance tests
- runtime Docker image
- package/version lock
- build/scanning/SBOM/signing integration

Do not implement capability business logic here. Capability logic belongs in its package.
