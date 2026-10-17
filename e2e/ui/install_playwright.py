"""Install the REVIEWED Playwright packages into ``e2e/ui/node_modules`` without npm.

Reviewed 2026-10-17 (NP-D10, approved after review): @playwright/test, playwright and
playwright-core 1.62.0, Apache-2.0, published 2026-07-24, no known OSV advisories, no
runtime dependencies beyond the chain itself (``fsevents`` is macOS-only and optional, not
installed). 1.62.0 uses Chromium build 1234, already present in the local Playwright browser
cache, so NO browser is downloaded (PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1).

Every tarball must match the SHA-512 integrity recorded in ``dependencies.json`` (taken from
the npm registry metadata at review time); a mismatch aborts without extracting anything.
Standard library only. Never touches the UI repository.
"""

import base64
import hashlib
import io
import json
import shutil
import sys
import tarfile
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
LOCK = HERE / "dependencies.json"
TARGET = HERE / "node_modules"


def _fetch(url: str) -> bytes:
    if not url.startswith("https://registry.npmjs.org/"):
        raise SystemExit(f"refused: unexpected download origin {url}")
    with urllib.request.urlopen(url, timeout=120) as response:  # noqa: S310 - fixed origin
        return bytes(response.read())


def _verify(data: bytes, integrity: str) -> None:
    algorithm, _, expected = integrity.partition("-")
    if algorithm != "sha512":
        raise SystemExit("refused: only sha512 integrity is accepted")
    actual = base64.b64encode(hashlib.sha512(data).digest()).decode()
    if actual != expected:
        raise SystemExit("refused: integrity mismatch")


def _extract(data: bytes, name: str) -> None:
    destination = TARGET / name
    if destination.exists():
        shutil.rmtree(destination)
    destination.mkdir(parents=True)
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
        for member in archive.getmembers():
            if not member.name.startswith("package/") or member.issym() or member.islnk():
                continue
            relative = Path(member.name).relative_to("package")
            if ".." in relative.parts:
                raise SystemExit("refused: unsafe path in tarball")
            target = destination / relative
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
            elif member.isfile():
                target.parent.mkdir(parents=True, exist_ok=True)
                source = archive.extractfile(member)
                if source is None:
                    continue
                target.write_bytes(source.read())


def main() -> int:
    lock = json.loads(LOCK.read_text(encoding="utf-8"))
    for package in lock["packages"]:
        data = _fetch(package["resolved"])
        _verify(data, package["integrity"])
        _extract(data, package["name"])
        print(f"installed {package['name']}@{package['version']} (sha512 verified)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
