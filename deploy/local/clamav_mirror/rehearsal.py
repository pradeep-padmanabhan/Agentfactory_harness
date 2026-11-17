"""D16-E G4 local rehearsal of the private ClamAV signature mirror (NOT part of the gate).

Real ``sigtool`` from the pinned ClamAV image, run with ``--network none``, against the CVDs
bundled in that same image; a local directory plays the private bucket (write-once semantics
emulated: ``If-None-Match: *`` is refused for an existing key). No internet download, no AWS.

Run from ``packages/providers-aws``::

    uv run --offline python ../../deploy/local/clamav_mirror/rehearsal.py <empty work dir>

Prints a sanitised JSON transcript (run reports and checks) to stdout.
"""

import io
import json
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric import ec

from panasa_providers_aws import clamav_signatures as cs

IMAGE = (
    "clamav/clamav:1.5.4@sha256:7054e3f34308c384ea43cd786ea17abf899bd44af40af9f1b099853d7a5c214e"
)


class _ClientError(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.response = {"Error": {"Code": code}}


class DirectoryBucket:
    """The subset of the S3 client API ``SignatureStore`` uses, on a local directory."""

    def __init__(self, root: Path) -> None:
        self.root = root

    def _path(self, key: str) -> Path:
        path = (self.root / key).resolve()
        if self.root.resolve() not in path.parents:
            raise _ClientError("InvalidKey")
        return path

    def put_object(self, *, Key: str, Body: Any, IfNoneMatch: str | None = None, **_: Any) -> None:  # noqa: N803
        path = self._path(Key)
        if IfNoneMatch == "*" and path.exists():
            raise _ClientError("PreconditionFailed")
        path.parent.mkdir(parents=True, exist_ok=True)
        data = Body if isinstance(Body, bytes) else Body.read()
        path.write_bytes(data)

    def overwrite_for_test(self, key: str, data: bytes) -> None:
        self._path(key).write_bytes(data)

    def get_object(self, *, Key: str, **_: Any) -> dict[str, Any]:  # noqa: N803
        path = self._path(Key)
        if not path.is_file():
            raise _ClientError("NoSuchKey")
        return {"Body": io.BytesIO(path.read_bytes())}

    def head_object(self, *, Key: str, **_: Any) -> dict[str, Any]:  # noqa: N803
        if not self._path(Key).is_file():
            raise _ClientError("404")
        return {}

    def list_objects_v2(self, *, Prefix: str, **_: Any) -> dict[str, Any]:  # noqa: N803
        keys = sorted(
            p.relative_to(self.root).as_posix() for p in self.root.rglob("*") if p.is_file()
        )
        return {
            "Contents": [{"Key": k} for k in keys if k.startswith(Prefix)],
            "IsTruncated": False,
        }


def docker_sigtool(directory: Path, args: list[str]) -> "subprocess.CompletedProcess[str]":
    return subprocess.run(
        [
            "docker", "run", "--rm", "--network", "none", "--read-only",
            "-v", f"{directory}:/work:ro", "-w", "/work", "--entrypoint", "sigtool",
            IMAGE, *args,
        ],
        capture_output=True, text=True, timeout=600, check=False,
    )  # fmt: skip


class ImageFetcher:
    """Acquisition stand-in: copies the CVDs bundled in the pinned image (no network)."""

    def __init__(self, tamper_sign: str | None = None) -> None:
        self.tamper_sign = tamper_sign

    def fetch(self, destination: Path) -> None:
        container = subprocess.run(
            ["docker", "create", "--network", "none", IMAGE],
            capture_output=True, text=True, check=True,
        ).stdout.strip()  # fmt: skip
        try:
            subprocess.run(
                ["docker", "cp", f"{container}:/var/lib/clamav/.", str(destination)],
                capture_output=True, check=True,
            )  # fmt: skip
        finally:
            subprocess.run(["docker", "rm", container], capture_output=True, check=False)
        if self.tamper_sign:
            path = destination / self.tamper_sign
            data = bytearray(path.read_bytes())
            data[len(data) // 2] ^= 0x01
            path.write_bytes(bytes(data))


def main(work: Path) -> int:
    if work.exists() and any(work.iterdir()):
        print("work dir must be empty", file=sys.stderr)
        return 2
    work.mkdir(parents=True, exist_ok=True)
    bucket = DirectoryBucket(work / "bucket")
    (work / "bucket").mkdir()
    store = cs.SignatureStore(bucket, "local-directory-bucket")
    key = ec.generate_private_key(ec.SECP256R1())
    signer = cs.EcdsaManifestSigner(key, "rehearsal-key")
    manifest_verifier = cs.ManifestVerifier({"rehearsal-key": key.public_key()})
    sigtool = cs.SigtoolVerifier(docker_sigtool)
    transcript: dict[str, Any] = {
        "image": IMAGE,
        "started_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "steps": [],
    }

    def step(name: str, report: cs.RunReport, expect: str) -> None:
        data = report.to_json()
        transcript["steps"].append({"step": name, "expected": expect, "report": data})
        print(
            f"{name}: {data['status']} {data['reason'] or ''} (expected {expect})", file=sys.stderr
        )

    def acquisition(fetcher: Any) -> cs.SignatureAcquisition:
        return cs.SignatureAcquisition(
            store, fetcher, sigtool, signer, manifest_verifier, work_dir=work / "acquire"
        )

    # 1. a tampered detached signature: sigtool --verify refuses, nothing is published
    tampered = acquisition(ImageFetcher(tamper_sign="daily-28184.cvd.sign")).run()
    step("acquire_tampered_sign", tampered, "refused cvd_signature_invalid")
    # 2. the genuine bundled set: verified by sigtool and published
    step("acquire_genuine", acquisition(ImageFetcher()).run(), "published")
    # 3. same set again: unchanged, no new manifest
    step("acquire_again", acquisition(ImageFetcher()).run(), "unchanged")
    # 4. install into an empty database directory: sigtool re-verifies locally
    db = work / "clamav-db"
    installer = cs.SignatureInstaller(store, manifest_verifier, sigtool, db)
    step("install", installer.install(), "installed")
    transcript["installed_files"] = sorted(p.name for p in db.iterdir())
    # 5. corrupt the bucket object (simulated store tampering): refused, previous set kept
    manifest = manifest_verifier.open(store.read_manifest(1))
    entry = manifest.entry("bytecode")
    before = (db / "bytecode.cvd").read_bytes()
    original = (work / "bucket" / store.object_key(entry.sha256)).read_bytes()
    bucket.overwrite_for_test(
        store.object_key(entry.sha256), original[:-1] + bytes([original[-1] ^ 0x01])
    )
    (db / cs.STATE_FILE).unlink()  # force a fresh install attempt
    (db / "daily.cvd").unlink()  # the scanner lost its daily database; the bucket must restore it
    report = installer.install()
    step("install_from_corrupt_bucket", report, "refused sha256_mismatch")
    transcript["previous_bytecode_intact"] = (db / "bytecode.cvd").read_bytes() == before
    bucket.overwrite_for_test(store.object_key(entry.sha256), original)
    step("install_after_repair", installer.install(), "installed")
    transcript["finished_at"] = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    print(json.dumps(transcript, indent=2, sort_keys=True))
    ok = [s["report"]["status"] for s in transcript["steps"]] == [
        "refused",
        "published",
        "unchanged",
        "installed",
        "refused",
        "installed",
    ] and transcript["previous_bytecode_intact"]
    print("REHEARSAL", "PASS" if ok else "FAIL", file=sys.stderr)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1])))
