"""Download the pinned D16-D evaluation models (standard library only).

Only the files allow-listed in ``models.lock.json`` are fetched, at the pinned revision,
over HTTPS from huggingface.co. Each file is written to a ``.partial`` name, verified
(size plus LFS SHA-256, or git blob SHA-1 for small files) and only then renamed. A file
that fails verification is deleted. The SHA-256 of every verified file is written to
``<models>/<key>/MANIFEST.json``; workers refuse to start without a matching manifest.

Usage: python -I fetch_models.py <models_dir> [model_key ...]
"""

import hashlib
import json
import sys
import time
import urllib.request
from pathlib import Path

LOCK = Path(__file__).resolve().parent / "models.lock.json"
HOST = "https://huggingface.co"
CHUNK = 1 << 20


def git_blob_sha1(path: Path) -> str:
    digest = hashlib.sha1(usedforsecurity=False)
    digest.update(f"blob {path.stat().st_size}\0".encode())
    with path.open("rb") as handle:
        while block := handle.read(CHUNK):
            digest.update(block)
    return digest.hexdigest()


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while block := handle.read(CHUNK):
            digest.update(block)
    return digest.hexdigest()


def verified(path: Path, entry: dict[str, object]) -> bool:
    if not path.is_file() or path.stat().st_size != entry["size"]:
        return False
    if "sha256" in entry:
        return sha256(path) == entry["sha256"]
    return git_blob_sha1(path) == entry["git_blob_sha1"]


def download(url: str, target: Path) -> None:
    partial = target.with_name(target.name + ".partial")
    request = urllib.request.Request(url, headers={"User-Agent": "panasa-d16d-eval/1"})
    with urllib.request.urlopen(request, timeout=120) as response, partial.open("wb") as out:  # noqa: S310
        if not response.geturl().startswith("https://"):
            raise RuntimeError("non-https redirect refused")
        while block := response.read(CHUNK):
            out.write(block)
    partial.replace(target)


def fetch(models_dir: Path, key: str, spec: dict[str, object]) -> dict[str, object]:
    root = models_dir / key
    root.mkdir(parents=True, exist_ok=True)
    manifest: dict[str, object] = {
        "key": key,
        "repo": spec["repo"],
        "revision": spec["revision"],
        "license": spec["license"],
        "files": {},
    }
    for entry in spec["files"]:  # type: ignore[attr-defined]
        target = root / entry["name"]
        target.parent.mkdir(parents=True, exist_ok=True)
        if not verified(target, entry):
            url = f"{HOST}/{spec['repo']}/resolve/{spec['revision']}/{entry['name']}"
            started = time.monotonic()
            download(url, target)
            if not verified(target, entry):
                target.unlink(missing_ok=True)
                raise RuntimeError(f"verification failed: {key}/{entry['name']}")
            print(f"  {key}/{entry['name']}: {entry['size']} bytes in "
                  f"{time.monotonic() - started:.0f}s, verified", flush=True)
        manifest["files"][entry["name"]] = {"size": entry["size"], "sha256": sha256(target)}  # type: ignore[index]
    unexpected = sorted(
        str(p.relative_to(root)).replace("\\", "/")
        for p in root.rglob("*")
        if p.is_file() and p.name != "MANIFEST.json"
        and str(p.relative_to(root)).replace("\\", "/") not in manifest["files"]  # type: ignore[operator]
    )
    if unexpected:
        raise RuntimeError(f"unexpected files in {key}: {unexpected}")
    (root / "MANIFEST.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return manifest


def main() -> None:
    models_dir = Path(sys.argv[1])
    lock = json.loads(LOCK.read_text(encoding="utf-8"))["models"]
    keys = sys.argv[2:] or list(lock)
    for key in keys:
        print(f"{key} @ {lock[key]['revision']}", flush=True)
        fetch(models_dir, key, lock[key])
    print("all verified")


if __name__ == "__main__":
    main()
