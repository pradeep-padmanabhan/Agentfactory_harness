# Legacy reference snapshot — provenance

| Field | Value |
|---|---|
| Source | `E:\Generic Agent Creation\Worspace\Agent builder factory API\panasa-agent-builder-runtime` |
| Snapshot taken | 2026-10-08 |
| Git branch / HEAD | `main` @ `dc1c9b4389084b1dd1b34a3f4fe59aac7eef0846` ("Add Sprint 4 (Phases 3-9) security hardening") |
| Copy type | Working tree (includes uncommitted changes below) |
| Excluded | `.env` (may contain secrets — use `.env.example`), `.venv`, `.git`, `.mypy_cache`, `.pytest_cache`, `.ruff_cache`, `__pycache__`, `*.pyc` |

## Uncommitted changes captured in this snapshot (not in HEAD)

Modified:
`.gitignore`, `Dockerfile`, `docker-compose.yml`, `app/api/v1/__init__.py`,
`app/api/v1/playground.py`, `app/api/v1/prompt_generation.py`, `app/config.py`,
`app/dependencies.py`, `app/main.py`, `app/modules/task_planner/analyzer.py`,
`app/services/model_router.py`, `tests/conftest.py`, `tests/test_playground_api.py`

Untracked (new, never committed):
`app/api/v1/harness.py`, `app/modules/harness/`, `harness/`, `tests/test_harness_api.py`

> The untracked harness work is an earlier Harness implementation attempt and
> overlaps directly with `packages/agent-harness` / `packages/runtime-core`.
> Review it explicitly during the legacy inventory.

## Refreshing

The original project is the live source of truth; this copy does not update
itself. If the original changes, re-snapshot (same exclusions) and update this
file's HEAD/date/change list.
