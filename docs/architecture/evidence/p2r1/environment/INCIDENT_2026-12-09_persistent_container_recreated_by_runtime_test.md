# Incident 2026-12-09 — persistent PostgreSQL container recreated by a product test

| Item | Value |
|---|---|
| Severity | Environment incident (persistent local environment unavailable). No data volume removed. |
| Detected | 2026-12-09, after gate attempt 3 in the disposable regression worktree `E:\p2r1-regress` (commit `13e8ee4`) |
| Status | **Persistent container NOT restored.** Restoration changes the persistent environment and is outside AR-20261209-P2R1-CONTINUATION-01 §11. It is requested separately. |

## What happened

1. The §5 product regression ran `deploy/local/run_gate.py` in a git worktree. It had freshly generated `deploy/local/secrets` and a disposable compose project `p2r1-regress` (`docker compose -p p2r1-regress`, PostgreSQL on `127.0.0.1:55642`, clamd on `3312`). The environment set `PANASA_PG_PORT=55642` and `PANASA_CLAMD_PORT=3312`. `COMPOSE_PROJECT_NAME` was **not** set.
2. `runtime/tests/test_processes_pg_stores.py::_restart_database` (test `test_a_database_restart_mid_review_loses_nothing_and_executes_once`, two parameters) runs
   `docker compose -f <repo>/deploy/local/compose.yaml restart postgres`, then `... up -d --wait postgres`.
   It passes **no `-p`**. The compose file declares `name: panasa-local`, so both commands targeted the **persistent** project `panasa-local`, not the disposable one.
3. `restart` restarted the persistent container `panasa-local-postgres-1` (which published `127.0.0.1:55532`).
4. `up` detected a changed configuration (the worktree's bind-mount paths, plus port `55642` from the environment) and **recreated** the container at 2026-12-09T10:50:28Z. The new container could not bind `55642`, which the disposable container held, so it remains in state `Created` (never started). Both test parameters failed with `CalledProcessError`. Gate attempt 3: runtime `2 failed, 399 passed, 1 skipped`.

## Read-only state after the incident

| Object | State |
|---|---|
| Volume `panasa-local_pgdata` | **Present**, created 2026-10-19T11:20:40Z, unchanged labels; attached to the recreated container at `/var/lib/postgresql/data` |
| `panasa-local-postgres-1` | Recreated, status `Created`, `PortBindings 127.0.0.1:55642`; bind mounts point to `E:\p2r1-regress\deploy\local\secrets\*` and `...\postgres\initdb` (the worktree) |
| `panasa-local-clamav-1`, `panasa-local-clamd-gateway-1` | Unaffected, running |
| Persistent credentials (`<repo>/deploy/local/secrets`) | Not read and not modified |
| Disposable stack `p2r1-regress` | Removed with `docker compose -p p2r1-regress down -v` (its own volume only) |
| Database fingerprint | **Not taken.** The persistent database is not running; starting it is outside approval. |

The PostgreSQL data directory was not re-initialised. `docker-entrypoint-initdb.d` and `POSTGRES_PASSWORD_FILE` take effect only on an empty data directory, and the container never started.

## Probable link to the earlier incident

`INCIDENT_2026-12-09_persistent_container_restart.md` recorded an unexplained restart of the same container at 09:26:17Z. The same test's `docker compose restart postgres` against `panasa-local` is a probable cause, from an earlier product-suite run, but this is **not confirmed**.

## Contributing causes

- The product test is hard-wired to the persistent compose project. The regression gate was historically run against the persistent cluster with `PANASA_PG_PORT=55532`, where this restart is intended.
- My isolation plan overrode the port and the secrets directory but not the compose project name. `COMPOSE_PROJECT_NAME=p2r1-regress` in the gate environment overrides the file's `name:` and keeps the test on the disposable project, with **no product change**. This was an omission in my procedure.

## Restoration (requires approval; not performed)

Recreating the container from the original repository directory restores the pre-incident definition: the same volume, the original bind mounts, and port 55532.

```
cd "<repo>/deploy/local"
PANASA_PG_PORT=55532 docker compose -f compose.yaml up -d --wait postgres
```

After that, run the read-only fingerprint (`persistent_db_fingerprint.py`) and compare it with `db_fingerprint_after_docker_restart.txt`. The worktree `E:\p2r1-regress` is kept until then, because the recreated container references its files.

## Corrective action for the rerun

Set `COMPOSE_PROJECT_NAME=p2r1-regress` (in addition to the port, clamd port and worktree secrets) before rerunning the gate, and verify before running that `docker compose -f <worktree compose> ps` lists only `p2r1-regress` containers.
