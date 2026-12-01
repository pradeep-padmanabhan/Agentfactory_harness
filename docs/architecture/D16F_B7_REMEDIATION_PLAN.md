# D16F: B7 remediation plan (for architecture approval)

> **Status 2026-12-01:** approved on 2026-11-30 (B6 Final Acceptance and B7 Remediation
> Approval). Implemented and validated locally; see `D16F_B7_IMPLEMENTATION_REPORT.md`. The
> active credential rotation has **not** been executed and awaits its own execution approval
> (report §4.6). The text below is the original plan, kept unchanged.

> **Plan only.** Nothing in this document is implemented. No credential has been rotated, no lock
> file changed and no dependency upgraded. The investigation in §2 and §5 was read-only:
> - the scans printed names and counts only, never secret values;
> - the role attributes were read with peer authentication.
>
> Each change below needs its own approval.

B7 has two parts: (A) local database passwords exposed in pytest output, and (B) the
`security-trust` AWS provider lock mismatch.

## Part A: local password exposure

### 1. Findings

| # | When | Credential | Where it appeared | Handling so far |
|---|---|---|---|---|
| A1 | D16F release-readiness gate attempt 1 (2026-11-27) | `panasa_provisioner` | pytest failure traceback (`failure_runtime.txt`) | redacted before commit; found by gitleaks (3 matches) |
| A2 | B6 diagnosis run 5 (2026-11-28) | `panasa_ops` | pytest failure traceback (`run5.txt`) | redacted before commit |

### 2. Investigation (2026-11-30, read-only)

**Mechanism (confirmed from the two redacted tracebacks).**
- pytest's default `--tb=auto` uses the *long* style for the reported frames, and the long style
  prints every frame's **argument values**.
- A connection failure inside asyncpg therefore prints:
  - the `password=` keyword argument of `asyncpg.connect` / `create_pool`;
  - asyncpg's own `ConnectionParameters(..., password='…')`, in `params` and `params_input`.
- The project's own `DatabaseSettings.password` is already `repr=False`. That does not help,
  because the plaintext is passed on as an argument to asyncpg.
- Both failures happened when a connection broke during a host-standby stall. Any connection
  error in a test can trigger it.
- The single production call boundary is `panasa_providers_postgres.connection.connect` /
  `create_pool` (`connection.py:85-110`). Tests reach it through `tests/conftest.py`
  `role_settings`, which reads `deploy/local/secrets/` and passes the password as a plain
  string.

**Exposure search.** For each of the five secret files in `deploy/local/secrets/`, the scan
looked for an exact match of the current value in:

| Location | Files / objects scanned | Matches |
|---|---|---|
| Repository working tree (excluding `.git`, virtual environments, caches) | 3,233 files | 0 |
| Every git object, including unreachable ones (`git cat-file --batch-all-objects`) | 4,503 blobs + commit messages | 0 |
| Test temp area `E:\pgt` | 888 files | 0 |
| Claude Code transcripts for this workspace | 80 files | 0 |
| Claude Code task-output temp area | 1,336 files | 0 |

- The values were **never committed** and do not remain in any retained file on this host.
- They were displayed in terminal output during test runs, and that cannot be recalled.
- Not searched: terminal scrollback (not persisted), and anything copied off-host (none known).

**Are the credentials still active?** **Yes.**
- All five secret files are unchanged since the last local rotation (2026-11-11 16:07 IST,
  `rotate_local_secrets.py`).
- Both exposures happened after that, so the exposed values are the **current, working local
  passwords**.

**Scope.**
- Both roles exist only on the local development cluster, which listens on `127.0.0.1` only.
- They are not customer, shared, CI or production credentials; none of those exist in this
  environment.
- Within that cluster:

| Role | Attributes (read with peer auth) | What a holder can do locally |
|---|---|---|
| `panasa_ops` | LOGIN, **BYPASSRLS**, `pg_read_all_data`, default read-only transactions | read **every tenant's rows** in every local database, including the persistent `panasa_devact_0019` |
| `panasa_provisioner` | LOGIN, **CREATEROLE**, ADMIN over the workload group roles, `pg_signal_backend`, `pg_read_all_stats` | create and bind tenant logins, terminate sessions. The local passwords of **all 1,066 tenant logins** (`pt_<digest>_<workload>`) are derived from this secret (`sha256(seed:role)[:48]`), so they count as exposed too. |

**Severity.** HIGH within the local environment, which mirrors the production RLS model. LOW
outside it: loopback only, single-user workstation, synthetic data.

### 3. Proposed remediation

**3.1 Rotation (needs approval; touches the local cluster's roles, not table data).**
- Use the existing, already-reviewed `deploy/local/rotate_local_secrets.py`. It:
  - rotates all five administrative logins and every tenant login;
  - sends SCRAM verifiers on stdin, never plaintext;
  - uses peer authentication as the recovery path;
  - verifies that each new password works and each old one is refused.
- Rotate **after** the masking (3.2) is merged, so the new values are not exposed the same way.
- Run the persistent-database fingerprint before and after. Rotation changes role verifiers
  only; the row fingerprints of `panasa` and `panasa_devact_0019` must not change.
- Evidence goes to a new `rotation.json` (no values), as in 2026-11-11.

**3.2 Centralised sanitisation of database connection errors.**
- Fix it once, at `panasa_providers_postgres.connection`:
  - `connect` / `create_pool` catch connection-establishment errors and raise a sanitised
    `DatabaseConnectionError(code, host, port, database, user)` **`from None`**. This
    suppresses the chained asyncpg frames (where `ConnectionParameters` lives) in tracebacks
    and in logging.
  - `password_source()` always returns a callable (a closure over the value). The
    `asyncpg.connect(password=…)` frame then shows a function object, not the value. This is
    already the behaviour for `password_file`.
- Same treatment for the scripts in `deploy/local/` and `decision-authority/scripts/` that call
  asyncpg directly: route them through the central functions instead of copying the fix.

**3.3 Sanitisation of test and subprocess output (safety net).**
- One shared pytest plugin, loaded by every package's `conftest.py`. It reads the local secret
  files once and replaces any exact occurrence in test reports (`pytest_runtest_logreport`,
  long-repr text and captured output) with `[REDACTED:<role>]`. It also covers derived tenant
  passwords seen in the process.
- `deploy/local/run_gate.py` applies the same redaction before writing `failure_*.txt` and
  `gate_run.txt`.
- Consider `--tb=short` in `addopts`. It drops argument values entirely, at the cost of less
  debugging detail. Recommended only for the gate runner, not for interactive runs.

**3.4 Regression tests.**
- Connect to a closed port with a known password. Assert the value is absent from:
  - the long traceback with arguments (`excinfo.getrepr(style="long", funcargs=True)`);
  - `str(exc)` and `repr(exc)`;
  - structlog/stdlib log output.
- Same test for `create_pool`, and for a refused authentication (wrong password).
- Plugin test: a deliberately failing inner test whose locals include a secret produces a report
  without it (`pytester`).
- Gate-runner test: a fake child whose output contains a secret produces evidence files without
  it.
- A gitleaks/secret scan of each new evidence directory stays part of the commit checklist.

**3.5 Not proposed.** No change to production secret delivery: AWS uses Secrets Manager plus
password files, read through `password_source`, which is unchanged in behaviour. No new
dependency.

## Part B: `security-trust` AWS provider lock mismatch

### 4. Finding

- `deploy/aws/environments/nonprod/security-trust/.terraform.lock.hcl` locks
  `hashicorp/aws 5.100.0` (constraint `~> 5.0`).
- All ten other non-production stacks lock `6.73.0` (`~> 6.0`).

### 5. Root cause (read-only investigation)

- `security-trust` wraps `deploy/aws/k2_trust` (D16-C, 2026-11-10/11). That module pins
  `~> 5.0`; every module written later pins `~> 6.0`.
- The stack's own `main.tf` states the stack was split out *because* of that pin (separate
  root, separate state).
- So the mismatch is a known design carry-over, not lock drift.
- `k2_trust` uses one attribute that provider 6 deprecated: `data.aws_region.current.name`
  (now `.region`), in `main.tf:23`. Its resources are all stable in v6: IAM policy/role/policy
  attachment/role policy, SSM parameter, partition, caller identity.

### 6. Proposed correction (needs approval; it is a provider version change)

1. In `k2_trust/main.tf`: `version = "~> 6.0"`, and `data.aws_region.current.region` in place
   of `.name`.
2. In `security-trust/versions.tf`: `~> 6.0`.
3. Regenerate the lock with `terraform providers lock` for 6.73.0. That is the version already
   locked, with hashes, by the other stacks. Use the existing local plugin cache or mirror, or
   an approved download if the platform hashes are not cached. **No version other than 6.73.0.**
4. Run `terraform validate` plus the existing mocked tests for `k2_trust` and the
   `decision-authority` trust-distribution tests. Compare the rendered IAM/SSM plan against
   provider 5 using mocked plan output.
5. Update the stack comment. Optionally fold `security-trust` back into the common pattern,
   keeping separate state for the publisher role.

**Alternative (no upgrade):** keep 5.100.0 and record it as an accepted, owned exception, with a
reason and a review date. This keeps two provider majors in the estate and is not recommended.

## 7. Approvals needed

1. Part A code changes (3.2–3.4): local, no dependency change.
2. Local credential rotation (3.1): after (1) is merged.
3. Part B provider alignment (§6): a dependency/provider version change, plus a download if the
   hashes are not cached.

No dependency upgrade, rotation or lock change is made without the matching approval.
