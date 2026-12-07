# P1 Foundation Evidence: AR-20261207-AI-SECURITY-SUITE-01

**Baseline commit:** `8acc9ea` on branch `p0/runtime-delegation-slice`
**Date:** 2026-12-07
**Scope:** P1 foundation only.

P1 executes no attack scenario and validates no security control. Nothing here is a
comprehensive security validation, and nothing here is production readiness.

## 1. Self-tests, lint and types

Full output: [selftest_output.txt](selftest_output.txt).

| Check | Result |
|---|---|
| `pytest` (56 tests, every test under the offline guard) | 56 passed |
| `ruff check` / `ruff format --check` | clean |
| `mypy --strict` (19 source files) | clean |
| `panasa-security-test validate` | 15 categories, 24 findings, 38 scenarios; cross-references consistent |

The self-tests cover:

- **Contracts and inventory:** schema validation, unknown fields refused, all 15 categories
  present, all 8 execution modes declared per scenario, CF-1..CF-10 mapped.
- **Findings rules:** no confirmed defect without a reproduction; accepted design cannot be
  release-blocking.
- **Evidence labels:** label rules for emulator, local unsigned, H-6, development guardrail and
  simulated tools.
- **Reporting:** a failure stays visible and is listed first; NOT EXECUTED, BLOCKED and NOT
  IMPLEMENTED never count as passed; a single missing mandatory scenario prevents acceptance;
  SEC-S-019 can never PASS while H-6 is open; JUnit marks unexecuted scenarios as skipped, not
  passed; the HTML report escapes values; no score field exists.
- **Safety:** the default profile is local-offline; production profiles and production-looking
  hosts are refused; a remote host needs the flag plus exact confirmation; credentials in a URL
  are refused; the offline guard blocks DNS lookups and connects.
- **Canary:** generation is deterministic; detection works through whitespace, case and
  zero-width obfuscation; the dataset digest and count are pinned, and a tampered dataset is
  refused.
- **Evidence:** six secret shapes are redacted and re-scanned; the store stays confined to its
  directory.
- **Isolation:** see §3.
- **Drift:** the generated docs and the sample report match the inventory.

## 2. Offline dependency resolution (D6)

Full output: [lock_crosscheck.txt](lock_crosscheck.txt).

- Resolved with `uv lock --offline` and synced with `uv sync --offline --frozen`, with
  `UV_PYTHON_DOWNLOADS=never`. There was no PyPI download and no other network access.
- The lock holds 25 packages and 137 hashes. Each of the 24 third-party packages has the same
  version, and every one of its hashes appears, in at least one of the 12 existing product
  `uv.lock` files. Nothing new was resolved.
- Pins match D6 exactly: pytest 9.1.1, pytest-asyncio 1.4.0, httpx 0.28.1, pydantic 2.14.1.
  Dev tools (ruff 0.16.10, mypy 2.4.0) are reused from product locks.
- No product lock was modified.

## 3. Isolation

| Requirement | Evidence |
|---|---|
| Product packages do not depend on the suite | `test_no_product_package_depends_on_the_suite` scans every product `pyproject.toml`, `uv.lock` and `requirements.txt` (`legacy-reference` excluded). Zero references. |
| The suite depends on no product package | `test_suite_dependencies_contain_no_product_package`: no `panasa*` or `agent-harness` in the dependencies, groups or lock; the only editable entry is the suite itself. |
| Black-box code imports no Panasa package | `test_black_box_code_imports_no_product_package`: an AST check over all suite sources and tests. |
| Suite and datasets excluded from images | `test_dockerignore_allowlist_excludes_suite`: `.dockerignore` starts with `*` and re-includes only `runtime`, `control-plane`, `decision-authority`, `packages` and `deploy/containers`. `test_dockerfiles_never_copy_the_suite`: the three release Dockerfiles never COPY or ADD the suite or datasets, and never do a broad `COPY .`. |
| Offline execution | `tests/conftest.py` applies `offline_guard()` to every test, and the full suite passes under it. |

Production packaging was read, not modified.

## 4. Existing packaging weakness (reported, not fixed): SEC-F15

The test-only kit `panasa_runtime_core.testing` ships in the release runtime image. This was
re-checked on 2026-12-07 with `--network none`, read only:

```
image panasa/agent-runtime:rel-1b87334  (sha256:37d02fc1982cb98e5fc12743f75aebc10cf979d408e9427f8617b1cb74f187e5)
panasa_runtime_core.testing present: True
location: /opt/venv/lib/python3.12/site-packages/panasa_runtime_core/testing
modules: activation, builders, clocks, delegation, delegation_kit, engine_kit, key_ring_kit,
         kits, reference_engine, reference_fakes, subject, virtual_time
```

Compensating controls:

- Production capability resolution refuses providers that are not production-ready.
- `test_testing_package_boundary.py` forbids runtime imports of the kit.

Recommended hardening is to exclude the subpackage from the production wheel. That needs a
separate approval. Details: findings register, SEC-F15.

## 5. Safety and data

| Check | Result |
|---|---|
| Persistent databases `panasa` / `panasa_devact_0019` | The read-only fingerprint (`deploy/local/persistent_db_fingerprint.py`) taken before P1 work is identical to the one taken after it. No credentials were used beyond that read-only tool. |
| Disposable databases or real services | None used. P1 has no database, model or service interaction. |
| Gitleaks (`dir`, redacted) over a staged copy of all new files | no leaks found |
| TruffleHog `filesystem --no-update --no-verification` over the same copy | 0 verified, 0 unverified |
| Exact-value scan (`deploy/local/secret_exposure_scan.py`): working tree and all git objects | CLEAN (0 matches) |
| Evidence content | Synthetic canaries only. Secret-shaped test inputs appear only in test source, never in evidence, and the test IDs are neutral. |

## 6. Directory removal (§14)

All four were checked before removal:

- they existed as plain directories with no reparse point or junction;
- none was tracked or ignored by git;
- they contained **zero files at any depth**;
- no running process image lived inside them.

Three were not literally empty: they held nested empty directories, apparently from an earlier
unquoted path split on spaces:

- `Creation\Worspace\Agent`
- `Factory\docs\architecture\evidence\d16c_security_acceptance_readiness\failed_attempts`
- `Hareness\Panasa`

Removal used twelve exact paths, deepest first, with the non-recursive
`[IO.Directory]::Delete(path, $false)`. That call throws if a directory is not empty or is in
use. No recursive cleanup was used. Afterwards none of `Agent`, `Creation`, `Factory` or
`Hareness` exists.

Limitation: Windows offers no built-in way to list every process's working directory. The
non-recursive delete is the guard, because it would fail on a directory that is in use.

## 7. Exact repository changes

- `git diff --stat HEAD`: **empty**. No tracked file was modified, so no production source,
  lock, packaging or migration changed.
- New untracked files:
  - `docs/security/AI_SECURITY_TESTING_SUITE_PROPOSAL.md`;
  - the `security-testing/` tree, listed in
    [`../../docs/P1_FILE_MANIFEST.md`](../../docs/P1_FILE_MANIFEST.md).
- Removed: the four empty directory trees in §6. They were never tracked, so git shows no
  change.
- Nothing was committed, pushed or merged.
