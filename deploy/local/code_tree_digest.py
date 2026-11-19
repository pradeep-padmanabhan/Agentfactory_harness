"""Digest of the CODE tree (evidence tool): SHA-256 over the path and content of every
tracked or untracked, non-ignored file outside ``docs/`` (so recording evidence never
changes it), in path order. Prints ``<digest> files=<n>`` and the HEAD commit.

    python deploy/local/code_tree_digest.py
"""

import hashlib
import subprocess
from pathlib import Path


def main() -> int:
    root = Path(
        subprocess.run(  # noqa: S603, S607 - fixed git argv
            ["git", "rev-parse", "--show-toplevel"], capture_output=True, text=True, check=True
        ).stdout.strip()
    )
    listed = subprocess.run(  # noqa: S603, S607 - fixed git argv
        ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
        cwd=root,
        capture_output=True,
        check=True,
    ).stdout.split(b"\0")
    paths = sorted({p.decode() for p in listed if p and not p.startswith(b"docs/")})
    digest = hashlib.sha256()
    count = 0
    for rel in paths:
        path = root / rel
        if not path.is_file():
            continue  # deleted in the working tree
        digest.update(rel.encode() + b"\0" + path.read_bytes().replace(b"\r\n", b"\n") + b"\0")
        count += 1
    head = subprocess.run(  # noqa: S603, S607 - fixed git argv
        ["git", "rev-parse", "HEAD"], cwd=root, capture_output=True, text=True, check=True
    ).stdout.strip()
    print(f"{digest.hexdigest()} files={count}")
    print(head)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
