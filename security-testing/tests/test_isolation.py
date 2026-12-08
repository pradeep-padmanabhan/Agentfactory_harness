"""Isolation self-tests (AR D1, D2, §8, §15).

- No product package depends on the suite.
- The suite's runtime dependencies contain no Panasa product package.
- Black-box (Tier 1) code imports no Panasa product package.
- The suite and its datasets are excluded from product images by the existing build
  configuration (read only; production packaging is not modified to make these pass).
"""

from __future__ import annotations

import ast
import re
import tomllib
from pathlib import Path

SUITE = Path(__file__).resolve().parents[1]
REPO = SUITE.parent
SRC = SUITE / "src" / "panasa_security_testing"
SUITE_DIST = "panasa-security-testing"
SUITE_MODULE = "panasa_security_testing"
PRODUCT_IMPORT_PREFIXES = ("panasa_", "agent_harness")
_SKIP_DIRS = {".venv", "node_modules", ".git", "__pycache__", "legacy-reference"}


def _product_manifests() -> list[Path]:
    found = []
    for name in ("pyproject.toml", "uv.lock", "requirements.txt"):
        for p in REPO.rglob(name):
            parts = set(p.relative_to(REPO).parts)
            if parts & _SKIP_DIRS or p.is_relative_to(SUITE):
                continue
            found.append(p)
    return found


def test_product_manifests_exist_for_the_scan() -> None:
    assert len(_product_manifests()) >= 5


def test_no_product_package_depends_on_the_suite() -> None:
    offenders = [
        str(p.relative_to(REPO))
        for p in _product_manifests()
        if SUITE_DIST in (text := p.read_text(encoding="utf-8", errors="replace"))
        or SUITE_MODULE in text
        or "security-testing" in text
    ]
    assert offenders == []


def _names(deps: list[str]) -> set[str]:
    return {re.split(r"[=<>!~\[ ;]", d, maxsplit=1)[0].lower() for d in deps}


def _is_product(name: str) -> bool:
    return name.startswith("panasa") or name == "agent-harness"


GREYBOX_GROUP = "greybox"


def test_suite_dependencies_contain_no_product_package() -> None:
    """Runtime dependencies and every DEFAULT group are product-free. Product packages appear
    ONLY in the optional ``greybox`` group (approval R1), which is never installed by default."""
    data = tomllib.loads((SUITE / "pyproject.toml").read_text(encoding="utf-8"))
    groups = data.get("dependency-groups", {})
    assert not {n for n in _names(list(data["project"]["dependencies"])) if _is_product(n)}
    for name, deps in groups.items():
        if name != GREYBOX_GROUP:
            assert not {n for n in _names(deps) if _is_product(n)}, name
    assert GREYBOX_GROUP not in data["tool"]["uv"].get("default-groups", [])


def test_product_sources_are_offline_editable_product_paths_only() -> None:
    data = tomllib.loads((SUITE / "pyproject.toml").read_text(encoding="utf-8"))
    sources = data["tool"]["uv"].get("sources", {})
    for name, src in sources.items():
        assert _is_product(name), name
        assert set(src) == {"path", "editable"} and src["editable"] is True, name
        target = (SUITE / src["path"]).resolve()
        assert target.is_relative_to(REPO) and not target.is_relative_to(SUITE), name
    lock = (SUITE / "uv.lock").read_text(encoding="utf-8")
    editable = set(re.findall(r'editable = "([^"]+)"', lock)) - {"."}
    allowed = {src["path"] for src in sources.values()}
    assert editable <= allowed, editable - allowed
    assert "registry" not in "".join(
        ln for ln in lock.splitlines() if re.search(r'name = "panasa', ln)
    ), "a product package resolved from a registry"


def test_greybox_results_module_is_product_free() -> None:
    """The CLI may import ``greybox.results`` (aggregation only) in the black-box environment."""
    bad = {
        m for m in _imports(SRC / "greybox" / "results.py") if m.startswith(PRODUCT_IMPORT_PREFIXES)
    }
    assert bad == set()
    assert _imports(SRC / "greybox" / "__init__.py") == set()  # importing the package is inert


def test_only_greybox_code_imports_greybox_modules() -> None:
    allowed_from_outside = {"panasa_security_testing.greybox.results"}
    offenders = {}
    for path in [*SRC.rglob("*.py"), *(SUITE / "tests").rglob("*.py")]:
        if "greybox" in path.parts:
            continue
        text = path.read_text(encoding="utf-8")
        mods = _imports(path) | {
            f"panasa_security_testing.{m}" for m in re.findall(r"from \.(greybox[\w.]*)", text)
        }
        bad = {m for m in mods if "greybox" in m and m not in allowed_from_outside}
        if bad:
            offenders[str(path.relative_to(SUITE))] = sorted(bad)
    assert offenders == {}


def _imports(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    mods: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            mods |= {a.name for a in node.names}
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            mods.add(node.module)
    return mods


def test_black_box_code_imports_no_product_package() -> None:
    """Tier 1 code imports no product package; grey-box code lives only in ``greybox`` dirs."""
    offenders = {}
    for path in [*SRC.rglob("*.py"), *(SUITE / "tests").rglob("*.py")]:
        if "greybox" in path.parts:
            continue
        bad = {
            m
            for m in _imports(path)
            if m.startswith(PRODUCT_IMPORT_PREFIXES) and not m.startswith(SUITE_MODULE)
        }
        if bad:
            offenders[str(path.relative_to(SUITE))] = sorted(bad)
    assert offenders == {}


def test_dockerignore_allowlist_excludes_suite() -> None:
    lines = [ln.strip() for ln in (REPO / ".dockerignore").read_text(encoding="utf-8").splitlines()]
    active = [ln for ln in lines if ln and not ln.startswith("#")]
    assert active and active[0] in ("*", "**"), "expected a deny-all allowlist .dockerignore"
    reincluded = [ln[1:] for ln in active if ln.startswith("!")]
    assert not any(r.lstrip("/").startswith(("security-testing", "**")) for r in reincluded)


def test_dockerfiles_never_copy_the_suite() -> None:
    # The three release images (build context = repo root, governed by .dockerignore).
    dockerfiles = [
        REPO / d / "Dockerfile" for d in ("runtime", "control-plane", "decision-authority")
    ]
    assert all(p.is_file() for p in dockerfiles)
    for df in dockerfiles:
        for line in df.read_text(encoding="utf-8").splitlines():
            if line.strip().upper().startswith(("COPY", "ADD")):
                assert "security-testing" not in line and "datasets" not in line, f"{df}: {line}"
                assert not re.search(r"\bCOPY\s+(--\S+\s+)*\.\s", line), (
                    f"{df}: broad COPY . ({line})"
                )
