"""READ-ONLY exact-value scan for the local database secrets (D16F B7 evidence tool).

For each file in ``deploy/local/secrets/`` it looks for that exact value in:
- the repository working tree (excluding ``.git``, virtual environments and caches);
- EVERY git object, including unreachable ones and commit messages;
- any extra directories given (for example the test temp area).

With ``--derived-tenants`` it also lists the current ``pt_*`` login roles of the local
cluster (read-only, peer authentication, no password) and checks the locally derived password of
each one (the test helpers' ``sha256(provisioner:role)[:48]``), computed in memory only.

It prints secret NAMES, locations and counts only, never a value. Exit code 1 if anything
matches.

    python -I deploy/local/secret_exposure_scan.py [--derived-tenants] [extra dir ...]
"""

import hashlib
import re
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
SECRET_DIR = REPO / "deploy/local/secrets"
SKIP_DIRS = {".git", "node_modules", ".venv", "__pycache__", ".mypy_cache", ".ruff_cache"}
MAX_BYTES = 50 * 1024 * 1024
CONTAINER = "panasa-local-postgres-1"


def secrets() -> dict[str, bytes]:
    values = {p.name: p.read_bytes().strip() for p in sorted(SECRET_DIR.iterdir()) if p.is_file()}
    if any(len(v) < 20 for v in values.values()):
        raise SystemExit("unexpected short secret value; refusing to scan")
    return values


def derived_tenant_secrets(provisioner: bytes) -> dict[str, bytes]:
    roles = subprocess.run(  # noqa: S603 - fixed argv, read-only catalog query
        ["docker", "exec", "-i", "-u", "postgres", CONTAINER, "psql", "-X", "-q", "-At",
         "-d", "postgres", "-c", "SELECT rolname FROM pg_roles WHERE rolname LIKE 'pt\\_%'"],
        capture_output=True, text=True, check=True, timeout=120,
    ).stdout.split()
    seed = provisioner.decode()
    return {
        f"derived:{role}": hashlib.sha256(f"{seed}:{role}".encode()).hexdigest()[:48].encode()
        for role in roles
    }


HEX_RUN = re.compile(rb"[0-9a-f]{48,}")


class Matcher:
    """Exact substring matching, in one pass for the 48-hex-character derived values: every
    48-byte window of every lowercase hex run is looked up in a set, so a value embedded in a
    longer hex string is still found. Other values use plain substring search."""

    def __init__(self, values: dict[str, bytes]) -> None:
        self.hex48 = {v: k for k, v in values.items() if re.fullmatch(rb"[0-9a-f]{48}", v)}
        self.other = {k: v for k, v in values.items() if v not in self.hex48}

    def names_in(self, data: bytes) -> set[str]:
        found = {name for name, value in self.other.items() if value in data}
        if self.hex48:
            for run in HEX_RUN.finditer(data):
                chunk = run.group()
                for start in range(len(chunk) - 47):
                    name = self.hex48.get(chunk[start : start + 48])
                    if name:
                        found.add(name)
        return found


def scan_tree(root: Path, values: dict[str, bytes]) -> tuple[int, dict[str, list[str]]]:
    hits: dict[str, list[str]] = {k: [] for k in values}
    matcher = Matcher(values)
    scanned = 0
    for path in root.rglob("*"):
        if any(part in SKIP_DIRS for part in path.parts) or SECRET_DIR in path.parents:
            continue
        try:
            if not path.is_file() or path.stat().st_size > MAX_BYTES:
                continue
            data = path.read_bytes()
        except OSError:
            continue
        scanned += 1
        for name in matcher.names_in(data):
            hits[name].append(str(path.relative_to(root)))
    return scanned, hits


def scan_git(values: dict[str, bytes]) -> tuple[int, dict[str, list[str]]]:
    names: dict[str, str] = {}
    listing = subprocess.run(  # noqa: S603 - fixed argv
        ["git", "rev-list", "--objects", "--all"], cwd=REPO, capture_output=True, check=True
    ).stdout.decode("utf-8", "replace")
    for line in listing.splitlines():
        sha, _, path = line.partition(" ")
        if path:
            names.setdefault(sha, path)
    process = subprocess.Popen(  # noqa: S603 - fixed argv
        ["git", "cat-file", "--batch-all-objects", "--batch"], cwd=REPO, stdout=subprocess.PIPE
    )
    assert process.stdout is not None
    hits: dict[str, list[str]] = {k: [] for k in values}
    matcher = Matcher(values)
    blobs = 0
    while header := process.stdout.readline():
        sha, kind, size = header.decode().split()
        data = process.stdout.read(int(size))
        process.stdout.read(1)
        if kind not in ("blob", "commit"):
            continue
        blobs += kind == "blob"
        for name in matcher.names_in(data):
            where = names.get(sha, "(unreachable/unnamed)") if kind == "blob" else "(commit)"
            hits[name].append(f"{kind} {sha[:12]} {where}")
    process.wait()
    return blobs, hits


def main() -> int:
    args = sys.argv[1:]
    values = secrets()
    derived = 0
    if "--derived-tenants" in args:
        args.remove("--derived-tenants")
        extra = derived_tenant_secrets(values["pg_provisioner"])
        derived = len(extra)
        values.update(extra)
    total = 0
    results = [("working tree", *scan_tree(REPO, values)), ("git objects", *scan_git(values))]
    for extra in args:
        if Path(extra).is_dir():
            results.append((extra, *scan_tree(Path(extra), values)))
    for label, scanned, hits in results:
        found = sum(len(v) for v in hits.values())
        total += found
        print(f"{label}: {scanned} scanned, {found} match(es)")
        for name, where in hits.items():
            for location in where:
                print(f"    {name}: {location}")
    files = [name for name in values if not name.startswith("derived:")]
    print(f"secret files checked: {len(files)} (names only: {', '.join(files)})")
    print(f"derived tenant passwords checked: {derived}")
    print("RESULT:", "CLEAN" if total == 0 else f"{total} MATCH(ES)")
    return 0 if total == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
