# SEC-F15 Packaging Assessment — Test-only Package in Production Images

**Status:** OPEN — CANDIDATE FINDING (presence confirmed by inspection; not an exploit), severity LOW, release blocking CONDITIONAL
**Approval:** AR-20261208-AI-SECURITY-P2-01 §5 (assessment and proposal only)
**No packaging change has been made.**

## 1. Facts (read from source at commit `28d6f90`)

| # | Fact | Location |
|---|---|---|
| 1 | The runtime-core wheel packages the whole package tree, `testing/` included | `packages/runtime-core/pyproject.toml` `[tool.hatch.build.targets.wheel] packages = ["src/panasa_runtime_core"]` |
| 2 | The production providers package imports the test engine at module level | `packages/providers-local/src/panasa_providers_local/engine.py:15` imports `panasa_runtime_core.testing.reference_engine.ReferenceEngine` |
| 3 | A second test import from the same package | `packages/providers-local/src/panasa_providers_local/orchestra_testing.py:20` imports `panasa_runtime_core.testing.clocks.AnchoredClock` |
| 4 | The test engine is reached from both runtime entry paths | `runner.py:36,277` and `orchestrator.py:44,107` call `local_engine_factory(...)` |
| 5 | The runtime hard-depends on the providers package | `runtime/pyproject.toml:19` `panasa-providers-local==0.12.0` |
| 6 | The boundary test checks runtime-core modules only | `packages/runtime-core/tests/security/test_testing_package_boundary.py` (`test_runtime_modules_never_import_testing` walks `PACKAGE` only, not other distributions) |
| 7 | The release image contains the package | `panasa/agent-runtime:rel-1b87334` (observed in P1) |
| 8 | Production readiness is self-declared | `production_ready` flag; S-004 observed it is not independently verified |

## 2. Assessment

- **Exploitability.** It is not directly exploitable from the API. The production start-up
  gate refuses `local_providers` in production (`forbidden_in_production:local_providers`,
  observed in S-018). The defect is that this gate is the **only** barrier. The deterministic
  test engine, the anchored clock and the reference stores are importable inside the
  production image, so a single configuration or gate regression would make them reachable.
- **Why a plain exclusion is not a fix.** Excluding `testing/` from the runtime-core wheel
  would break the runtime at import time, because of facts 2, 4 and 5.
- **Why the boundary test missed it.** The P4-D7 invariant is enforced inside runtime-core
  only. The cross-distribution import (fact 2) is outside its scan.
- **Severity.** LOW (as registered). Release blocking CONDITIONAL: it blocks if a production
  image carries a test-only package that a production code path can import. The
  classification stays `candidate_finding` because presence is observed by inspection, not
  reproduced as an exploit.

## 3. Focused remediation proposal (for the runtime-core / providers owners)

Options are listed in the recommended order. Each needs owner approval; none is implemented.

1. **Split the test engine out of the production dependency path.** Move
   `LocalTestEngineFactory`, the `ReferenceEngine` consumer and `orchestra_testing` into a
   test-only distribution (for example `panasa-providers-local-testing`). Keep it out of
   `runtime/pyproject.toml`'s production dependencies; it is loaded only in development and
   test builds.
2. **Then exclude `testing/` from the runtime-core production wheel.** Use a separate
   `panasa-runtime-core-testing` distribution, or a hatch exclude plus a test-extra build.
   This is safe only after option 1.
3. **Release image-content check.** Add a build gate that fails if
   `importlib.util.find_spec("panasa_runtime_core.testing")` (or the providers test modules)
   resolves inside the production image.
4. **Extend the boundary test across distributions.** Scan every installed `panasa_*`
   production package for `panasa_runtime_core.testing` imports, not only runtime-core.
5. **Replace self-declared `production_ready`.** Use an independent production allowlist that
   the image check asserts against (relates to S-004 / SEC-F02).

**Verification after remediation (proposed, independent suite):** add a P3/P4 black-box image
check that asserts the absence of the test modules in the release image, and keep S-018's
production refusal check.

**Owners:** runtime-core maintainers (wheel layout, boundary test); providers-local
maintainers (engine factory split); release engineering (image-content gate).
