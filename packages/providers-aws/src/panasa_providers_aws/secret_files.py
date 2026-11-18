"""Service-specific secret delivery for ECS (D16F-C2, AR-1118-9; closes F-E2 locally).

ECS injects Secrets Manager values only as environment variables, which leaves them in the
task metadata and the process environment. The Panasa services instead read keys,
certificates and trust documents from FILES (the existing, unchanged interfaces). This module
bridges the two without environment injection: at container start-up, BEFORE the service
starts, it reads exactly the secrets named in the service's manifest through the task role
(``secretsmanager:GetSecretValue`` on those named ARNs only) and writes each to an owner-only
file on a memory-backed (tmpfs) mount. The service then reads its files as today.

Fail closed (C2): a missing, unreadable, wrongly scoped, empty or oversized secret, a malformed
manifest, a target outside the secret root, a root that is not tmpfs or not owner-only, or any
SDK error stops start-up with a non-zero exit and an error CODE. Nothing is ever replaced by a
default, and files written before the failure are removed.

Never: a secret value in argv, environment, logs, exceptions or this module's output; a
wildcard or partial ARN; a secret read that the manifest does not name.

Manifest (JSON, non-secret; ARNs and file names only), from ``PANASA_SECRET_MANIFEST``::

    {"root": "/dev/shm/panasa-secrets",
     "files": [{"name": "db_password", "arn": "arn:aws:secretsmanager:...:secret:x-AbCdEf",
                "json_key": "password"}]}

``json_key`` (optional) selects one string member of a JSON secret (e.g. an RDS-managed
credential). ``name`` is a plain file name inside ``root`` (no separators)."""

import contextlib
import json
import os
import re
import stat
import sys
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

ENV_MANIFEST: Final = "PANASA_SECRET_MANIFEST"
ENV_REGION: Final = "AWS_REGION"
MAX_SECRET_BYTES: Final = 64 * 1024
MAX_FILES: Final = 32
SECRET_ARN: Final = re.compile(
    r"arn:aws[a-z-]*:secretsmanager:(?P<region>[a-z]{2}(-[a-z]+)+-\d):(?P<account>\d{12}):"
    r"secret:[A-Za-z0-9/_+=.@-]+"
)
FILE_NAME: Final = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
JSON_KEY: Final = re.compile(r"[A-Za-z0-9_.-]{1,64}")


class SecretDeliveryError(RuntimeError):
    """A refused delivery. ``code`` is safe to log; it never contains a secret value."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True, slots=True)
class SecretFile:
    name: str
    arn: str
    json_key: str | None = None


@dataclass(frozen=True, slots=True)
class Manifest:
    root: Path
    files: tuple[SecretFile, ...]


def parse_manifest(text: str) -> Manifest:
    try:
        raw = json.loads(text)
    except ValueError:
        raise SecretDeliveryError("manifest_malformed") from None
    if not isinstance(raw, dict) or set(raw) != {"root", "files"}:
        raise SecretDeliveryError("manifest_malformed")
    root, entries = raw["root"], raw["files"]
    if not isinstance(root, str) or not root.startswith("/") or ".." in root.split("/"):
        raise SecretDeliveryError("manifest_root_invalid")
    if not isinstance(entries, list) or not 1 <= len(entries) <= MAX_FILES:
        raise SecretDeliveryError("manifest_files_invalid")
    files: list[SecretFile] = []
    for entry in entries:
        if not isinstance(entry, dict) or not {"name", "arn"} <= set(entry) <= {
            "name",
            "arn",
            "json_key",
        }:
            raise SecretDeliveryError("manifest_entry_malformed")
        name, arn, key = entry["name"], entry["arn"], entry.get("json_key")
        if not isinstance(name, str) or not FILE_NAME.fullmatch(name):
            raise SecretDeliveryError("manifest_file_name_invalid")
        if not isinstance(arn, str) or not SECRET_ARN.fullmatch(arn):
            raise SecretDeliveryError("manifest_arn_invalid")  # full ARNs only, no wildcards
        if key is not None and (not isinstance(key, str) or not JSON_KEY.fullmatch(key)):
            raise SecretDeliveryError("manifest_json_key_invalid")
        files.append(SecretFile(name, arn, key))
    if len({f.name for f in files}) != len(files):
        raise SecretDeliveryError("manifest_duplicate_file")
    return Manifest(Path(root), tuple(files))


def _covering_mount(path: Path, mountinfo: str) -> bool:
    """True if the deepest mount containing ``path`` is tmpfs."""
    all_points: list[tuple[str, bool]] = []
    for line in mountinfo.splitlines():
        left, sep, right = line.partition(" - ")
        fields = left.split()
        if sep and len(fields) >= 5:
            all_points.append((fields[4].replace("\\040", " "), right.split()[:1] == ["tmpfs"]))
    text = path.as_posix()
    best: tuple[int, bool] | None = None
    for point, is_tmpfs in all_points:
        contains = text == point or text.startswith(point.rstrip("/") + "/") or point == "/"
        if contains and (best is None or len(point) >= best[0]):
            best = (len(point), is_tmpfs)
    return best is not None and best[1]


def check_root(
    root: Path,
    mountinfo: Callable[[], str],
    *,
    lstat: Callable[[Path], os.stat_result] = Path.lstat,
    uid: int | None = None,
) -> None:
    """The root must exist, be a real directory (a symlink is refused) owned by this user,
    mode 0700, and its deepest covering mount must be tmpfs. ``lstat``/``uid`` are
    injectable for tests only."""
    try:
        info = lstat(root)
    except OSError:
        raise SecretDeliveryError("secret_root_missing") from None
    if not stat.S_ISDIR(info.st_mode):
        raise SecretDeliveryError("secret_root_not_directory")
    owner = uid if uid is not None else (os.getuid() if hasattr(os, "getuid") else None)
    if owner is not None and info.st_uid != owner:
        raise SecretDeliveryError("secret_root_wrong_owner")
    if stat.S_IMODE(info.st_mode) & 0o077:
        raise SecretDeliveryError("secret_root_not_owner_only")
    try:
        mounts = mountinfo()
    except OSError:
        raise SecretDeliveryError("secret_root_mounts_unreadable") from None
    if not _covering_mount(Path(root.as_posix()), mounts):
        raise SecretDeliveryError("secret_root_not_tmpfs")


def ensure_root(root: Path) -> None:
    """Create the secret root (owner-only) if it does not exist yet. Its parent must exist
    (``/dev/shm``); whether it is really tmpfs is verified by ``check_root`` afterwards."""
    if root.exists() or root.is_symlink():
        return
    try:
        os.mkdir(root, 0o700)
        os.chmod(root, 0o700)  # independent of the process umask
    except OSError:
        raise SecretDeliveryError("secret_root_not_creatable") from None


def _value(response: Mapping[str, Any], json_key: str | None) -> bytes:
    if "SecretString" in response and isinstance(response["SecretString"], str):
        data = response["SecretString"].encode("utf-8")
    elif "SecretBinary" in response and isinstance(response["SecretBinary"], bytes | bytearray):
        data = bytes(response["SecretBinary"])
    else:
        raise SecretDeliveryError("secret_value_missing")
    if not data:
        raise SecretDeliveryError("secret_value_empty")
    if len(data) > MAX_SECRET_BYTES:
        raise SecretDeliveryError("secret_value_too_large")
    if json_key is None:
        return data
    try:
        document = json.loads(data)
    except ValueError:
        raise SecretDeliveryError("secret_not_json") from None
    member = document.get(json_key) if isinstance(document, dict) else None
    if not isinstance(member, str) or not member:
        raise SecretDeliveryError("secret_json_key_missing")
    return member.encode("utf-8")


def _write(path: Path, data: bytes) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags, 0o400)
    try:
        view = memoryview(data)
        while view:
            written = os.write(descriptor, view)
            view = view[written:]
    finally:
        os.close(descriptor)


def deliver(
    manifest: Manifest,
    get_secret: Callable[[str], Mapping[str, Any]],
    *,
    mountinfo: Callable[[], str],
    expected_region: str | None = None,
    expected_account: str | None = None,
    root_check: Callable[[Path, Callable[[], str]], None] = check_root,
) -> list[Path]:
    """Write every manifest file or none. ``get_secret(arn)`` is Secrets Manager
    ``GetSecretValue`` through the task role; any exception it raises refuses delivery.
    Returns the written paths (never their content)."""
    root_check(manifest.root, mountinfo)
    for entry in manifest.files:
        match = SECRET_ARN.fullmatch(entry.arn)
        if match is None:  # parse_manifest already refused; kept for direct callers
            raise SecretDeliveryError("manifest_arn_invalid")
        if expected_region is not None and match["region"] != expected_region:
            raise SecretDeliveryError("secret_wrong_region")
        if expected_account is not None and match["account"] != expected_account:
            raise SecretDeliveryError("secret_wrong_account")
    written: list[Path] = []
    try:
        for entry in manifest.files:
            target = manifest.root / entry.name
            if target.exists() or target.is_symlink():
                raise SecretDeliveryError("secret_file_exists")
            try:
                response = get_secret(entry.arn)
            except SecretDeliveryError:
                raise
            except Exception as error:  # SDK/permission/transport: refuse, codes only
                raise SecretDeliveryError(_sdk_code(error)) from None
            _write(target, _value(response, entry.json_key))
            written.append(target)
    except BaseException:
        for path in written:  # all or none; the files are read-only (0400)
            with contextlib.suppress(OSError):
                os.chmod(path, 0o600)
            with contextlib.suppress(OSError):
                path.unlink()
        raise
    return written


def _sdk_code(error: BaseException) -> str:
    response = getattr(error, "response", None)
    code = response.get("Error", {}).get("Code") if isinstance(response, dict) else None
    known = {
        "AccessDeniedException": "secret_access_denied",
        "ResourceNotFoundException": "secret_not_found",
        "DecryptionFailure": "secret_decryption_failed",
        "InvalidRequestException": "secret_unavailable",
    }
    if isinstance(code, str):
        return known.get(code, "secret_read_failed")
    return "secret_read_failed"


def _read_mountinfo() -> str:
    return Path("/proc/self/mountinfo").read_text(encoding="utf-8")


def main(argv: Sequence[str] | None = None, env: Mapping[str, str] | None = None) -> int:
    """Container entrypoint step: ``python -m panasa_providers_aws.secret_files``. Exit 0
    when every file is written; exit 2 with ``secret_delivery_refused:<code>`` otherwise."""
    del argv  # no arguments: configuration never travels in argv
    values = os.environ if env is None else env
    try:
        manifest_text = values.get(ENV_MANIFEST)
        region = values.get(ENV_REGION)
        if not manifest_text:
            raise SecretDeliveryError("manifest_missing")
        if not region:
            raise SecretDeliveryError("region_missing")
        manifest = parse_manifest(manifest_text)
        ensure_root(manifest.root)
        from panasa_providers_aws import _sdk

        client = _sdk.platform_client("secretsmanager", region)
        written = deliver(
            manifest,
            lambda arn: client.get_secret_value(SecretId=arn),
            mountinfo=_read_mountinfo,
            expected_region=region,
        )
    except SecretDeliveryError as refused:
        print(f"secret_delivery_refused:{refused.code}", file=sys.stderr)
        return 2
    print(f"secret_delivery_ok:{len(written)}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())


__all__ = [
    "ENV_MANIFEST",
    "Manifest",
    "SecretDeliveryError",
    "SecretFile",
    "check_root",
    "deliver",
    "ensure_root",
    "main",
    "parse_manifest",
]
