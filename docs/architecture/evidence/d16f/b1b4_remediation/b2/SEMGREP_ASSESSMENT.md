# B2 — Semgrep assessment (6 warnings, 2 parse errors)

Date: 2026-12-03. Read-only analysis; no source, test, rule or configuration change; no
`nosemgrep` or ignore added.

**Input:** `docs/architecture/evidence/d16f/b1b4/phase1/semgrep.json` — semgrep 1.136.0 (OSS
engine), saved packs `p/python` and `p/security-audit`, 311 files scanned (packages 254,
control-plane 32, decision-authority 17, runtime 8), 6 results (all `WARNING`), 2 errors.

**Path mapping:** the scan ran on a clean clone at another path; the report's paths are
repository-relative and map 1:1 onto this repository root
(`E:\Generic Agent Creation\Worspace\Agent Hareness\Panasa Agent Factory`). Line numbers in the
report were checked against the current files and match.

**The report's `extra.lines` field is `requires login`** (OSS output without a Semgrep login);
the excerpts below were taken from the source files. `dataflow_trace` is `null` for every result,
so the taint path had to be reconstructed by hand.

## Summary

| ID | Rule (short) | Location | Classification |
|---|---|---|---|
| S-01 | `httpsconnection-detected` | `control-plane/src/panasa_factory_api/decision_authority_client.py:91-93` | false positive |
| S-02 | `insecure-file-permissions` | `packages/providers-aws/src/panasa_providers_aws/secret_files.py:158` | false positive (the rule's advice would weaken security) |
| S-03 | `sql-injection-db-cursor-execute` | `packages/providers-postgres/src/panasa_providers_postgres/business_operations.py:139-155` | false positive |
| S-04 | `sql-injection-db-cursor-execute` | `business_operations.py:186-196` | false positive |
| S-05 | `sql-injection-db-cursor-execute` | `business_operations.py:197-211` | false positive |
| S-06 | `sql-injection-db-cursor-execute` | `packages/providers-postgres/src/panasa_providers_postgres/runtime_stores.py:433-451` | false positive |

No genuine weakness was found in the six results. No remediation is proposed; the validation
items below are about keeping the reasons true. The two parse errors create a **partial coverage
gap** (§ Parse errors) worth closing.

---

## S-01 — `python.lang.security.audit.httpsconnection-detected`

- **Rule metadata:** CWE-295; confidence LOW, likelihood LOW, impact LOW; subcategory `audit`.
  The rule fires on any `http.client.HTTPSConnection(...)` and asks the reader to confirm the
  Python version verifies certificates.
- **Location:** `control-plane/src/panasa_factory_api/decision_authority_client.py:91-93`
  ```python
  connection = http.client.HTTPSConnection(
      settings.host, settings.port, context=settings.context(), timeout=TIMEOUT_SECONDS
  )
  ```
- **Data flow:**
  - `host`/`port` come from `DecisionAuthoritySettings.from_env` (`:51-77`): deployment
    environment variables (set by IaC, not by tenants or request data); the URL must be
    `https`, have a hostname and an explicit port, and an empty or `/` path, otherwise
    `DecisionAuthoritySettingsError` (`:60-70`).
  - `context` is `ssl.create_default_context(cafile=<pinned CA>)` with
    `minimum_version = TLSv1_2` and a client certificate/key for mTLS (`:79-83`).
    `create_default_context` sets `CERT_REQUIRED` and `check_hostname = True`.
  - `path` is a constant at every call site (`proxies.py:545-546` `"/v1/decisions/reconciliations"`,
    `:641-642` `"/v1/decisions/reviews"`, through `_via_authority` `:127-135`); the body is
    JSON-encoded; the assertion header is produced by the Factory's signer.
- **Classification:** **false positive.** Certificate and hostname verification are explicit,
  the trust store is a pinned private CA, TLS ≥ 1.2, mutual TLS; the project targets Python 3.12
  (far beyond the < 3.4.3 concern in the rule message).
- **Existing controls:** as above; plus the network design (Decision Authority reachable only
  inside the workload SG, `deploy/aws/modules/network/main.tf:193-213`).
- **Remediation:** none.
- **Validation:** keep (or add, if absent) a unit test asserting `context()` returns
  `verify_mode == CERT_REQUIRED`, `check_hostname is True` and `minimum_version >= TLSv1_2`,
  so the reason for this classification cannot silently regress.
- **Side observation (outside the rule, uncertain):** `post()` retries once on
  `OSError`/`SSLError`/`HTTPException` (`:90-110`), including after the request may already have
  reached the Decision Authority. Whether that is safe depends on the Decision Authority's
  endpoints being idempotent for a repeated assertion; settle by checking the DA's
  `/v1/decisions/*` handlers for replay/idempotency handling. Not a semgrep finding.

## S-02 — `python.lang.security.audit.insecure-file-permissions`

- **Rule metadata:** CWE-276; confidence MEDIUM, likelihood LOW, impact MEDIUM. Message: "These
  permissions `0o700` are widely permissive … A good default is `0o644`."
- **Location:** `packages/providers-aws/src/panasa_providers_aws/secret_files.py:158`, in
  `ensure_root` (`:151-160`):
  ```python
  os.mkdir(root, 0o700)
  os.chmod(root, 0o700)  # independent of the process umask
  ```
- **Data flow:** `root` is the secret root **directory** from the secret-delivery manifest
  (`PANASA_SECRET_MANIFEST` env var, `:39`, written into the task definition by IaC; example root `/dev/shm/panasa-secrets`,
  `:21`). `parse_manifest` requires an absolute path without `..` segments (`:79-81`). The mode is
  a fixed literal; nothing tenant- or request-controlled reaches it.
- **Classification:** **false positive.** `0o700` on a directory is owner-only
  (rwx for the owner; execute is required to traverse a directory). The rule's suggested `0o644`
  would make the directory listable by group/other and is *less* secure for a secrets directory.
- **Existing controls:** after creation, `check_root` (`:122-148`) refuses the root unless it is
  a directory (not a symlink, `lstat`), owned by the process uid, has no group/other bits
  (`& 0o077`), and is covered by a tmpfs mount. `ensure_root` returns early if the path exists or
  is a symlink (`:154-155`), so a pre-created path is never chmod-ed but is still subject to
  `check_root`'s owner/mode/tmpfs checks — the TOCTOU window cannot yield a usable foreign
  directory.
- **Remediation:** none.
- **Validation:** keep tests that `check_root` rejects group/other bits, wrong owner, symlink and
  non-tmpfs roots (the module documents injectable `lstat`/`uid` for exactly this).

## S-03 — `python.django.security.injection.sql.sql-injection-using-db-cursor-execute` (INSERT duplicate approval)

- **Rule metadata:** CWE-89; confidence MEDIUM, likelihood MEDIUM, impact HIGH. A **Django**
  rule whose source is "user-controlled data from a `request`" reaching `execute()`.
- **Location:** `packages/providers-postgres/src/panasa_providers_postgres/business_operations.py:139-155`
  (in `consume_duplicate_approval`, `:105-215`):
  ```python
  await db.execute(
      "INSERT INTO panasa.duplicate_approvals (tenant_id, agent_id, approval_id, "
      "review_id, provider, tool_name, operation, business_reference, "
      "arguments_digest, approved_by, approved_at, expires_at) VALUES ($1, $2, "
      "$3, $3, $4, $5, $6, $7, $8, $9, $10, $11) ON CONFLICT DO NOTHING",
      tenant, agent, request.review_id, request.provider, call.tool_name, ...
  )
  ```
- **Data flow / why it matched:** the function has a parameter literally named `request`
  (a `DuplicateApprovalRequest` pydantic model, `runtime-core/.../contracts/tool_idempotency.py:300-313`),
  which matches the Django rule's `request.$ATTR` source pattern. Its fields **do** carry
  caller-influenced values (`provider`, `business_reference`, `operation`, tool name), but they
  reach `execute()` only as **bind parameters** (`$4`…`$11`), never in the SQL text. The SQL
  text is a concatenation of string literals only (implicit literal concatenation at compile
  time). `db` is an `asyncpg` connection (`pools.py:15`, `tenant_tx`), which sends the statement
  and parameters separately (server-side prepared statement), so values cannot change the
  statement's structure.
- **Classification:** **false positive.** Django is not used; the query is fully parameterised.
- **Existing controls:** parameterisation; pydantic constraints on the request fields
  (`Identifier`, `BusinessReference`, `ArgumentsDigest`, length limits, `:304-313`); every
  statement is scoped by `tenant_id = $1` and runs inside `tenant_tx` (tenant-scoped transaction
  used for row-level security, D16C).
- **Remediation:** none.
- **Validation:** an optional repository-local lint/test that the first argument of every
  `execute`/`fetch*` call in `providers-postgres` is a string literal (or `psycopg`/`asyncpg`
  composed object), which would turn this reasoning into a guard.

## S-04 — same rule (UPDATE consume approval)

- **Location:** `business_operations.py:186-196`:
  ```python
  await db.execute(
      "UPDATE panasa.duplicate_approvals SET consumed_run_id = $4, "
      "consumed_call_id = $5, consumed_at = clock_timestamp() WHERE "
      "tenant_id = $1 AND agent_id = $2 AND approval_id = $3 AND "
      "consumed_run_id IS NULL",
      tenant, agent, request.review_id, request.run_id, call.call_id,
  )
  ```
- **Data flow:** `request.review_id`, `request.run_id`, `call.call_id` → bind parameters only.
  SQL text is literal.
- **Classification:** **false positive** (same reasons as S-03). Controls/validation: as S-03.

## S-05 — same rule (INSERT business operation claim)

- **Location:** `business_operations.py:197-211`:
  ```python
  await db.execute(
      "INSERT INTO panasa.business_operations (tenant_id, scope_agent, "
      "operation_class, reference, generation, agent_id, run_id, call_id, state, "
      "claimed_at, expires_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'claimed', "
      "clock_timestamp(), clock_timestamp() + make_interval(secs => $9))",
      tenant, request.scope_agent, request.operation_class, request.business_reference,
      request.review_id, agent, request.run_id, call.call_id, float(request.window_s),
  )
  ```
- **Data flow:** request fields → bind parameters; `window_s` is a `PositiveInt` coerced to
  `float` and passed as `$9` into `make_interval(secs => $9)` (parameter, not text). `'claimed'`
  is a constant literal.
- **Classification:** **false positive.** Controls/validation: as S-03.

## S-06 — same rule (INSERT review)

- **Location:** `packages/providers-postgres/src/panasa_providers_postgres/runtime_stores.py:433-451`
  (in `_insert_review`, `:421-450`):
  ```python
  await db.execute(
      "INSERT INTO panasa.reviews (tenant_id, agent_id, review_id, run_id, kind, "
      "tool_name, digest, status, requested_at, expires_at, agent_version, "
      "requested_by, requested_subject, requested_subject_source) VALUES ($1, $2, $3, "
      "$4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)",
      ctx.tenant_id, ctx.agent_id, review_id, request.run_id, request.kind.value, ...,
      ctx.principal_id, *named_subject(ctx),
  )
  ```
- **Data flow:** again a parameter named `request` (`HITLRequest`) triggers the Django source
  pattern. `request.run_id`, `request.kind.value` (an enum value), `tool`, `digest`, timestamps,
  `ctx.principal_id` (authenticated principal, "never a body field") and
  `named_subject(ctx)` (returns a 2-tuple of subject id and source, `operator_identity.py:86-92`;
  the star-expansion supplies `$13`, `$14`) are all bind parameters. SQL text is literal.
- **Classification:** **false positive.** Controls: parameterisation, `tenant_id` from the
  security context, tenant-scoped transaction. Validation: as S-03.

---

## Parse errors (2) and coverage

| File | Reported location | Construct at that line |
|---|---|---|
| `packages/runtime-core/src/panasa_runtime_core/config/legacy_adapter.py` | `:234` — "`[` was unexpected" | `def _resolve[T](` — PEP 695 generic function (Python 3.12 type-parameter syntax) |
| `packages/providers-aws/src/panasa_providers_aws/_sdk.py` | `:68` — "`def` was unexpected" | `async def call[T](fn: Callable[..., T], /, *args: Any, **kwargs: Any) -> T:` — PEP 695 generic async function |

- **Why:** both errors sit on PEP 695 type-parameter syntax. The exact trigger is **uncertain**:
  other scanned files use the same syntax without an error (`control-plane/.../offload.py:82`
  `async def off[R](...)`, `control-plane/.../pgdb.py:226`,
  `providers-postgres/.../pools.py:357,397`, `runtime-core/.../testing/virtual_time.py:56`),
  so semgrep 1.136.0's Python parsing of this syntax is inconsistent rather than uniformly
  unsupported. What would settle it: re-run semgrep `--verbose` on each file alone, and on a
  copy with the type parameters removed.
- **Coverage effect:** semgrep reports these as `level: warn` syntax errors (code 3) and still
  lists both files under `paths.scanned`. Semgrep normally recovers from such errors by skipping
  the unparsable region, but which region is skipped is not visible in the JSON; the safe reading
  is that **at least the reported function and possibly the rest of each file were not analysed**
  by semgrep's rules.
  - `_sdk.py` is security-relevant: it is the single place that constructs boto3 sessions and
    clients (`:34-39` platform client with endpoint override, `:77-80`, `:101-104`, `:256-259`
    profile-based sessions for PV-K1, `:173-176` credential lookup). A gap here is worth closing.
  - `legacy_adapter.py` maps legacy configuration (1,119 lines); lower risk, but large.
- **Partial compensation:** bandit 1.9.4 (same phase, `phase1/bandit.json`) parsed both files
  without errors (`errors: []`; metrics present: `_sdk.py` loc 216, `legacy_adapter.py` loc 1022,
  0 findings each). Bandit's rule set differs from `p/security-audit`, so this reduces but does
  not remove the gap.
- **Proposed closure (not implemented):** (1) re-scan the two files with a newer semgrep that
  supports PEP 695 generics consistently, or with `--verbose` to see the skipped span; (2) if a
  parser upgrade is not possible offline, record the gap and keep bandit + code review as the
  coverage for these two files. Rewriting the code to avoid PEP 695 purely for the scanner is
  not recommended.

## Notes

- All six results come from generic patterns (an `audit` rule and a Django rule applied to a
  non-Django asyncpg codebase); none is backed by a semgrep data-flow trace.
- No secret, credential or password value appears in this document.

## Spot-check (main session, 2026-12-03)

S-02 (`secret_files.py:158`, `os.chmod(root, 0o700)`, owner-only) and S-03
(`business_operations.py:139-155`: a constant SQL string with `$1…$11` bound parameters, no string
interpolation) were re-read and match the classification above.
