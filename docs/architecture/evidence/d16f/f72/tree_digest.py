"""Code tree digest: sha256 over sorted (path, git blob id) of every non-doc file.

Mode "work": tracked + untracked-not-ignored files in the working tree (blob ids via
git hash-object). Mode "head": the committed tree (git ls-tree -r HEAD). The two are
equal exactly when the committed code equals the tested working tree.
"""
import hashlib
import subprocess
import sys

EXCLUDE = ("docs/",)


def git(*args: str) -> str:
    return subprocess.run(["git", *args], check=True, capture_output=True, text=True,
                          encoding="utf-8").stdout


def work() -> dict[str, str]:
    paths = [p for p in git("ls-files", "-co", "--exclude-standard", "-z").split("\0") if p]
    paths = sorted({p for p in paths if not p.startswith(EXCLUDE)})
    import os
    paths = [p for p in paths if os.path.isfile(p)]
    out = subprocess.run(["git", "hash-object", "--stdin-paths"], input="\n".join(paths),
                         check=True, capture_output=True, text=True).stdout.split()
    return dict(zip(paths, out))


def head() -> dict[str, str]:
    result = {}
    for line in git("ls-tree", "-r", "-z", "HEAD").split("\0"):
        if not line:
            continue
        meta, path = line.split("\t", 1)
        if path.startswith(EXCLUDE):
            continue
        result[path] = meta.split()[2]
    return result


def digest(entries: dict[str, str]) -> str:
    h = hashlib.sha256()
    for path in sorted(entries):
        h.update(f"{path}\0{entries[path]}\n".encode())
    return h.hexdigest()


if __name__ == "__main__":
    entries = work() if sys.argv[1] == "work" else head()
    print(f"{digest(entries)} files={len(entries)} mode={sys.argv[1]} excludes=docs/")
