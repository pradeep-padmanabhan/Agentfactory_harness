# G2 — Locking the PEP 517 build backend (hatchling)

**Status: IMPLEMENTED** (approved 2026-11-17, "D16E — Container Remediation and Final Local
Verification", item 3). **Date:** 2026-11-17. Evidence: `hatchling/` and
`remediated_2026-11-17/` in this folder.

## 0. Implementation record

- `runtime/pyproject.toml`, `control-plane/pyproject.toml`, `decision-authority/pyproject.toml`:
  `[tool.uv] build-constraint-dependencies` exactly as in §2 (six pins).
- `uv lock --offline` in each service: the only lock change is the `[manifest]
  build-constraints` block (six entries); no runtime package version changed.
  `uv lock --check --offline` passes for all three (`remediated_2026-11-17/uv_lock_check.txt`:
  68 / 34 / 33 packages).
- The local uv cache was given the pinned closure once (`uv build --build-constraint` of
  `packages/runtime-core`, online), so offline `uv run` / the gate can rebuild the editable
  projects with hatchling 1.33.0; `uv run --offline` in `runtime` rebuilt the project offline.
- Image builds: a fresh `uv sync -v --frozen` in each builder stage selects exactly
  `hatchling==1.33.0`, `packaging==26.3`, `pathspec==1.1.1`, `pluggy==1.7.0`, `tomlkit==0.15.2`,
  `trove-classifiers==2026.9.21.13` (`remediated_2026-11-17/hatchling_build_selection.txt`).
- Version/source/hash/licence/scan: §4 below (unchanged; licences confirmed from each wheel's
  METADATA). Residual gap unchanged: build constraints pin versions, not hashes (§5).

The original proposal follows unchanged.

## 1. Problem

The 11 Panasa packages that the service images build (`runtime`, `control-plane`,
`decision-authority` and 8 path packages under `packages/`) all declare
`[build-system] requires = ["hatchling>=1.25"]`, `build-backend = "hatchling.build"`.
`uv.lock` does not lock build requirements, so `uv sync --frozen --no-editable` resolves
hatchling from PyPI at build time: **1.33.0** on 2026-11-16/17, plus its closure. These
build-time packages are not in the final image (only the built wheels are), but they run
inside the builder with access to our source and could change the built artifact.

Tested and **not** honoured by `uv sync` 0.12.3 (see `g2_container_design.md` B-1):
`--build-constraints` (no such flag on `sync`), `UV_BUILD_CONSTRAINT`, and
`build-constraint-dependencies` in a separate `UV_CONFIG_FILE`.

## 2. Proposed change (exact)

In each **service** pyproject (`runtime/pyproject.toml`, `control-plane/pyproject.toml`,
`decision-authority/pyproject.toml`), inside the existing `[tool.uv]` table:

```toml
[tool.uv]
required-version = ">=0.12.3"
build-constraint-dependencies = [
    "hatchling==1.33.0",
    "packaging==26.3",
    "pathspec==1.1.1",
    "pluggy==1.7.0",
    "tomlkit==0.15.2",
    "trove-classifiers==2026.9.21.13",
]
```

then `uv lock` in each service (offline is not possible for the first run if the cache lacks
these wheels). Only the service projects need it: the path packages are built during the
**service's** resolution, and the setting is applied there (proven in §3). The packages' own
`[build-system] requires` stay as they are.

Expected lock diff per service (observed for decision-authority, §3): one line in
`[manifest]`:

```toml
build-constraints = [{ name = "hatchling", specifier = "==1.33.0" }, ...]
```

No runtime package version changes. `packaging==26.3` is the same version already in the
runtime lock's reviewed constraint set.

**Why the whole closure:** pinning only hatchling leaves `packaging`, `pathspec`, `pluggy`,
`tomlkit`, `trove-classifiers` floating (hatchling 1.33.0 declares `>=` ranges). Pinning all
six makes the build environment fully determined by version.

## 3. Proof that it works (throwaway copy, not the repo)

`hatchling/uv_build_constraint_test.sh` ran in a container on a **copy** of
`decision-authority` + `runtime-core` + `providers-postgres` with uv 0.12.3
(`hatchling/uv_build_constraint_test.txt`):

| Step | Result |
|---|---|
| `uv lock --check` on the unmodified copy | passes ("Resolved 33 packages") |
| add `build-constraint-dependencies = ["hatchling==1.33.0"]` | `uv lock --check` fails ("To update the lockfile, run `uv lock`") — the lock records it, so drift is detected |
| `uv lock`, then diff | only `[manifest] build-constraints = [{ name = "hatchling", specifier = "==1.33.0" }]` added |
| `uv sync --frozen --no-editable -v` | `Selecting: hatchling==1.33.0` |
| negative control: constraint `==1.26.3`, relock, sync | `Selecting: hatchling==1.26.3` — the constraint really drives the build backend |

## 4. Proposed versions, source and hashes

Source: PyPI (`https://pypi.org/simple/`), wheels only (`--only-binary=:all:`), downloaded
2026-11-17 (`hatchling/build_backend_wheels.sha256`):

| Wheel | SHA-256 | Licence |
|---|---|---|
| `hatchling-1.33.0-py3-none-any.whl` (newest release; Requires-Python >=3.10) | `415290b84f464d2884303fca8974d38e7b85579069fab02a15db0828fbb1446d` | MIT |
| `packaging-26.3-py3-none-any.whl` | `d7193f7c8e4e93f444fde0262bf90af30e16fa0ad0ad44cb553c87339b23cd1c` | Apache-2.0 OR BSD-2-Clause |
| `pathspec-1.1.1-py3-none-any.whl` | `a00ce642f577bf7f473932318056212bc4f8bfdf53128c78bbd5af0b9b20b189` | MPL-2.0 |
| `pluggy-1.7.0-py3-none-any.whl` | `7dd7b0d8832ba3cb632c306926ded123429211b83641b35dc5c41ad2d34f9bec` | MIT |
| `tomlkit-0.15.2-py3-none-any.whl` | `05562412163a3037b94497385fb7f9204c637bc605af7a48199e41cf2272f437` | MIT |
| `trove_classifiers-2026.9.21.13-py3-none-any.whl` | `8b1ff4f9c191b1040b71c37f1e445ab99732911e3cd91de52838453a854d7a17` | Apache-2.0 |

Licences are from each wheel's METADATA (License-Expression / classifiers); pathspec is
MPL-2.0 (file-level copyleft, build-time only, never shipped in an image) — note for the
licence register. hatchling 1.32.4 (already in the local uv cache) is a fallback if 1.33.0 is
not accepted.

**Vulnerability check:** the six wheels were installed into a scratch directory and scanned
offline with the pinned grype (DB v6.1.10, built 2026-11-16): **no vulnerabilities found**
(`hatchling/grype_hatchling_1.33.0_closure.{txt,json}`); syft confirms all six packages were
catalogued (`hatchling/syft_hatchling_1.33.0_closure.txt`). OSV was not queried separately
(grype's DB includes the GitHub Advisory Database for PyPI).

## 5. Residual gap and alternatives

- **Versions, not hashes.** uv records build constraints by specifier only; it does not
  hash-lock build dependencies. With the change, a substituted artifact under the same
  version on the index would still be accepted (TLS to PyPI is the trust). Options if hash
  pinning is required:
  1. **Hashed wheelhouse in the builder:** commit the six wheels' SHA-256 (table above) in
     `deploy/containers/`, fetch the wheels in a first builder step, verify with
     `sha256sum -c`, and point uv at them with `--find-links` for build isolation. More
     moving parts; still needs the constraint above so uv picks those versions.
  2. **Pre-built wheels of the 11 path packages** produced in a separate, reviewed CI step
     and consumed by digest — moves the problem to that step.
  3. **Switch the build backend to `uv_build`** (uv's built-in backend, no download when the
     version matches uv): a change to 11 `[build-system]` tables, an owner decision.
- **Upgrades:** bumping hatchling becomes an explicit lock change (reviewable), which is the
  point. Renovate/Dependabot would need to handle `build-constraint-dependencies`.

## 6. Approval (granted 2026-11-17; implemented, see §0)

Apply §2 to the three service pyprojects and relock (owner: runtime/control-plane/DA
maintainers); then rebuild the images and confirm the build log selects `hatchling==1.33.0`.
