# Environment incident — persistent PostgreSQL container restarted (2026-12-09)

**Reference:** AR-20261209-P2R1-CONTINUATION-01 §6

## What happened

On 2026-12-09, while P2-R1 grey-box testing was being prepared, Docker Desktop was started on
this host. Docker started every container with a restart policy. That included the persistent
local stack (`panasa-local-postgres-1`, `panasa-local-clamav-1` and
`panasa-local-clamd-gateway-1`; compose `restart: unless-stopped`). All three show
`StartedAt 2026-12-09T09:26:17Z` and `RestartCount 0`. This was a daemon start, not a crash
loop. No command in this session targeted, stopped, recreated or reconfigured these containers.
None of them was connected to by the security test suite or the product tests.

## Verification (read-only)

| Check | Result | Evidence |
|---|---|---|
| Persistent database fingerprints | Unchanged. `panasa`: 0 migrations, 0 tables, `e3b0c442…b855`. `panasa_devact_0019`: 23 migrations, 55 tables, 89 rows, `5cead44c…2052`. Identical to the last recorded baseline (`d16f/b1b4_remediation/final/db_fingerprint_after.txt`). | `db_fingerprint_after_docker_restart.txt` |
| Schema or data modification | None (covered by the table, row and digest fingerprint above) | same |
| Persistent credential files | Unchanged: `deploy/local/secrets/pg_*`, last modified 2026-12-01 (B7 rotation). Contents not read. | `container_volume_secret_metadata.txt` |
| Database role passwords | Not separately verified. Doing so would mean reading `pg_authid`, which is beyond the approved read-only mechanism. No command in this session can change them: nothing connected with a credential. | — |
| Volumes | `panasa-local_pgdata` still present (created 2026-10-19). No volume removed (17 present). | `container_volume_secret_metadata.txt` |
| Unrelated containers | Not modified. The exited legacy containers stayed exited. | same |

Fingerprint tool: `deploy/local/persistent_db_fingerprint.py`, the same read-only tool used
before and after every earlier gate (`docker exec -u postgres … psql`, peer authentication, no
password, `SELECT` only).

## Temporary directory `E:\sectest-tmp`

The directory was created by this session at 2026-12-09 15:12:02 +0530, for the
providers-aws `test_secret_files.py` rerun with `TMP` on E:. It is **not empty**: it holds
`pytest-of-panasa156user/` and a zero-byte `uv-*.lock`. The only approved operation is a
non-recursive removal of an empty directory, so the directory was left untouched. It can be
removed manually once those two entries are reviewed.
