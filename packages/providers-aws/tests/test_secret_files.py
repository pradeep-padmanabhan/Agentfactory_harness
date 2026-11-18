"""D16F-C2 (AR-1118-9, 2026-11-18): service-specific secret delivery to tmpfs files.

Proven locally (no AWS account): only named, full ARNs; every file or none; fail closed on
every error, with codes that never contain the value; owner-only file mode; refusal of a root
that is not tmpfs, not owner-only, a symlink, or missing; JSON member extraction; no secret in
stdout/stderr; Secrets Manager behaviour through moto (no network)."""

import json
import os
import stat
import sys
from pathlib import Path
from typing import Any

import pytest

from panasa_providers_aws import secret_files
from panasa_providers_aws.secret_files import (
    Manifest,
    SecretDeliveryError,
    SecretFile,
    check_root,
    deliver,
    parse_manifest,
)

REGION = "eu-west-2"
ACCOUNT = "123456789012"
ARN = f"arn:aws:secretsmanager:{REGION}:{ACCOUNT}:secret:panasa/nonprod/db-AbCdEf"
ARN2 = f"arn:aws:secretsmanager:{REGION}:{ACCOUNT}:secret:panasa/nonprod/tls-key-GhIjKl"
SECRET = "s3cr3t-value-never-logged"
TMPFS_ROOT = "/dev/shm/panasa-secrets"
MOUNTS = (
    "22 1 0:21 / / rw,relatime - overlay overlay rw\n"
    "30 22 0:25 / /dev/shm rw,nosuid,nodev - tmpfs shm rw,size=65536k\n"
    "31 22 0:26 / /data rw - ext4 /dev/xvda1 rw\n"
)


def no_root_check(root: Path, mountinfo: Any) -> None:
    del root, mountinfo  # the root checks are tested separately below (portable)


def manifest(tmp_path: Path, *files: SecretFile) -> Manifest:
    return Manifest(tmp_path, files or (SecretFile("db_password", ARN),))


def fake(values: dict[str, Any]) -> Any:
    def get(arn: str) -> Any:
        if arn not in values:
            raise AssertionError("an ARN outside the manifest was read")
        value = values[arn]
        if isinstance(value, Exception):
            raise value
        return value

    return get


class ClientError(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.response = {"Error": {"Code": code}}


# --- manifest ---------------------------------------------------------------------------


def test_manifest_accepts_named_full_arns() -> None:
    parsed = parse_manifest(
        json.dumps(
            {
                "root": TMPFS_ROOT,
                "files": [
                    {"name": "db_password", "arn": ARN, "json_key": "password"},
                    {"name": "tls.key", "arn": ARN2},
                ],
            }
        )
    )
    assert parsed.root == Path(TMPFS_ROOT)
    assert [f.name for f in parsed.files] == ["db_password", "tls.key"]


@pytest.mark.parametrize(
    ("document", "code"),
    [
        ("not json", "manifest_malformed"),
        ({"root": TMPFS_ROOT}, "manifest_malformed"),
        ({"root": "relative", "files": [{"name": "a", "arn": ARN}]}, "manifest_root_invalid"),
        ({"root": "/a/../b", "files": [{"name": "a", "arn": ARN}]}, "manifest_root_invalid"),
        ({"root": TMPFS_ROOT, "files": []}, "manifest_files_invalid"),
        (
            {"root": TMPFS_ROOT, "files": [{"name": "../x", "arn": ARN}]},
            "manifest_file_name_invalid",
        ),
        (
            {"root": TMPFS_ROOT, "files": [{"name": "a/b", "arn": ARN}]},
            "manifest_file_name_invalid",
        ),
        ({"root": TMPFS_ROOT, "files": [{"name": "a", "arn": "*"}]}, "manifest_arn_invalid"),
        (
            {"root": TMPFS_ROOT, "files": [{"name": "a", "arn": ARN.rsplit(":", 1)[0] + ":*"}]},
            "manifest_arn_invalid",
        ),
        (
            {"root": TMPFS_ROOT, "files": [{"name": "a", "arn": "panasa/db"}]},
            "manifest_arn_invalid",
        ),
        (
            {"root": TMPFS_ROOT, "files": [{"name": "a", "arn": ARN, "value": "x"}]},
            "manifest_entry_malformed",
        ),
        (
            {"root": TMPFS_ROOT, "files": [{"name": "a", "arn": ARN}, {"name": "a", "arn": ARN2}]},
            "manifest_duplicate_file",
        ),
    ],
)
def test_manifest_refusals(document: Any, code: str) -> None:
    text = document if isinstance(document, str) else json.dumps(document)
    with pytest.raises(SecretDeliveryError) as refused:
        parse_manifest(text)
    assert refused.value.code == code


# --- root checks (portable: lstat and uid injected) ------------------------------------


def result(mode: int, uid: int = 1000) -> os.stat_result:
    return os.stat_result((mode, 0, 0, 1, uid, 0, 0, 0, 0, 0))


def lstat_of(value: os.stat_result | Exception) -> Any:
    def lstat(_: Path) -> os.stat_result:
        if isinstance(value, Exception):
            raise value
        return value

    return lstat


def test_root_on_owner_only_tmpfs_is_accepted() -> None:
    check_root(
        Path(TMPFS_ROOT),
        lambda: MOUNTS,
        lstat=lstat_of(result(stat.S_IFDIR | 0o700)),
        uid=1000,
    )


@pytest.mark.parametrize(
    ("root", "info", "code"),
    [
        (TMPFS_ROOT, FileNotFoundError(), "secret_root_missing"),
        (TMPFS_ROOT, result(stat.S_IFLNK | 0o777), "secret_root_not_directory"),  # symlink
        (TMPFS_ROOT, result(stat.S_IFREG | 0o600), "secret_root_not_directory"),
        (TMPFS_ROOT, result(stat.S_IFDIR | 0o700, uid=0), "secret_root_wrong_owner"),
        (TMPFS_ROOT, result(stat.S_IFDIR | 0o750), "secret_root_not_owner_only"),
        ("/data/secrets", result(stat.S_IFDIR | 0o700), "secret_root_not_tmpfs"),  # disk
        ("/run/secrets", result(stat.S_IFDIR | 0o700), "secret_root_not_tmpfs"),  # overlay
    ],
)
def test_root_refusals(root: str, info: Any, code: str) -> None:
    with pytest.raises(SecretDeliveryError) as refused:
        check_root(Path(root), lambda: MOUNTS, lstat=lstat_of(info), uid=1000)
    assert refused.value.code == code


def test_unreadable_mount_table_refuses() -> None:
    def broken() -> str:
        raise OSError("no /proc")

    with pytest.raises(SecretDeliveryError, match="secret_root_mounts_unreadable"):
        check_root(Path(TMPFS_ROOT), broken, lstat=lstat_of(result(stat.S_IFDIR | 0o700)), uid=1000)


# --- delivery ---------------------------------------------------------------------------


def test_delivers_owner_only_files(tmp_path: Path) -> None:
    files = (SecretFile("db_password", ARN, "password"), SecretFile("tls.key", ARN2))
    written = deliver(
        manifest(tmp_path, *files),
        fake(
            {
                ARN: {"SecretString": json.dumps({"username": "u", "password": SECRET})},
                ARN2: {"SecretBinary": b"-----KEY-----"},
            }
        ),
        mountinfo=lambda: MOUNTS,
        expected_region=REGION,
        expected_account=ACCOUNT,
        root_check=no_root_check,
    )
    assert written == [tmp_path / "db_password", tmp_path / "tls.key"]
    assert (tmp_path / "db_password").read_text(encoding="utf-8") == SECRET
    assert (tmp_path / "tls.key").read_bytes() == b"-----KEY-----"
    if os.name == "posix":
        assert stat.S_IMODE((tmp_path / "db_password").stat().st_mode) == 0o400


@pytest.mark.parametrize(
    ("response", "code"),
    [
        (ClientError("AccessDeniedException"), "secret_access_denied"),  # wrongly scoped role
        (ClientError("ResourceNotFoundException"), "secret_not_found"),
        (ClientError("DecryptionFailure"), "secret_decryption_failed"),
        (ClientError("SomethingElse"), "secret_read_failed"),
        (TimeoutError(), "secret_read_failed"),
        ({}, "secret_value_missing"),
        ({"SecretString": ""}, "secret_value_empty"),
        ({"SecretString": "x" * (64 * 1024 + 1)}, "secret_value_too_large"),
    ],
)
def test_every_failure_refuses_and_leaves_nothing(tmp_path: Path, response: Any, code: str) -> None:
    files = (SecretFile("first", ARN2), SecretFile("second", ARN))
    with pytest.raises(SecretDeliveryError) as refused:
        deliver(
            manifest(tmp_path, *files),
            fake({ARN2: {"SecretString": "ok"}, ARN: response}),
            mountinfo=lambda: MOUNTS,
            root_check=no_root_check,
        )
    assert refused.value.code == code
    assert SECRET not in str(refused.value)
    assert list(tmp_path.iterdir()) == []  # the first file was removed again: all or none


def test_json_member_refusals(tmp_path: Path) -> None:
    for value, code in (
        ("not json", "secret_not_json"),
        ('{"user": "u"}', "secret_json_key_missing"),
    ):
        with pytest.raises(SecretDeliveryError, match=code):
            deliver(
                manifest(tmp_path, SecretFile("p", ARN, "password")),
                fake({ARN: {"SecretString": value}}),
                mountinfo=lambda: MOUNTS,
                root_check=no_root_check,
            )


def test_region_account_and_existing_file_refusals(tmp_path: Path) -> None:
    other = ARN.replace(REGION, "us-east-1")
    with pytest.raises(SecretDeliveryError, match="secret_wrong_region"):
        deliver(
            manifest(tmp_path, SecretFile("a", other)),
            fake({}),
            mountinfo=lambda: MOUNTS,
            expected_region=REGION,
            root_check=no_root_check,
        )
    with pytest.raises(SecretDeliveryError, match="secret_wrong_account"):
        deliver(
            manifest(tmp_path),
            fake({}),
            mountinfo=lambda: MOUNTS,
            expected_account="999999999999",
            root_check=no_root_check,
        )
    (tmp_path / "db_password").write_text("stale", encoding="utf-8")
    with pytest.raises(SecretDeliveryError, match="secret_file_exists"):
        deliver(
            manifest(tmp_path),
            fake({ARN: {"SecretString": SECRET}}),
            mountinfo=lambda: MOUNTS,
            root_check=no_root_check,
        )


def test_the_root_check_runs_before_any_secret_is_read(tmp_path: Path) -> None:
    def refuse(root: Path, mountinfo: Any) -> None:
        raise SecretDeliveryError("secret_root_not_tmpfs")

    with pytest.raises(SecretDeliveryError, match="secret_root_not_tmpfs"):
        deliver(manifest(tmp_path), fake({}), mountinfo=lambda: MOUNTS, root_check=refuse)


# --- entrypoint -------------------------------------------------------------------------


def test_main_refuses_without_manifest_or_region(capsys: pytest.CaptureFixture[str]) -> None:
    assert secret_files.main([], {}) == 2
    assert "secret_delivery_refused:manifest_missing" in capsys.readouterr().err
    assert secret_files.main([], {"PANASA_SECRET_MANIFEST": "{}"}) == 2
    assert "secret_delivery_refused:region_missing" in capsys.readouterr().err


def test_main_with_moto_never_prints_the_value(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    from moto import mock_aws

    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_SESSION_TOKEN", "testing")
    with mock_aws():
        import boto3

        created = boto3.client("secretsmanager", region_name=REGION).create_secret(
            Name="panasa/nonprod/db", SecretString=json.dumps({"password": SECRET})
        )
        arn = created["ARN"]
        env = {
            "AWS_REGION": REGION,
            "PANASA_SECRET_MANIFEST": json.dumps(
                {
                    "root": posix(tmp_path),
                    "files": [{"name": "db_password", "arn": arn, "json_key": "password"}],
                }
            ),
        }
        monkeypatch.setattr(
            secret_files,
            "deliver",
            _deliver_with(no_root_check),
        )
        assert secret_files.main([], env) == 0
        missing = dict(env)
        missing["PANASA_SECRET_MANIFEST"] = json.dumps(
            {
                "root": posix(tmp_path / "x"),
                "files": [{"name": "p", "arn": arn.replace("panasa/nonprod/db", "nope")}],
            }
        )
        (tmp_path / "x").mkdir()
        assert secret_files.main([], missing) == 2
    out = capsys.readouterr()
    assert (tmp_path / "db_password").read_text(encoding="utf-8") == SECRET
    assert SECRET not in out.out + out.err
    assert "secret_delivery_ok:1" in out.err
    assert "secret_delivery_refused:secret_not_found" in out.err


_REAL_DELIVER = secret_files.deliver


def posix(path: Path) -> str:
    """An absolute POSIX path (the manifest format); on Windows the drive is the current one."""
    text = path.as_posix()
    return text.split(":", 1)[1] if path.drive else text


def _deliver_with(check: Any) -> Any:
    def wrapped(*args: Any, **kwargs: Any) -> Any:
        kwargs["root_check"] = check
        return _REAL_DELIVER(*args, **kwargs)

    return wrapped


# --- launcher (separate start-up step, D16F-C7) -----------------------------------------


def test_launcher_without_manifest_execs_the_service() -> None:
    from panasa_providers_aws import launch

    calls: list[tuple[str, list[str]]] = []
    assert (
        launch.main(["--", sys.executable, "-V"], {}, execv=lambda p, a: calls.append((p, a))) == 0
    )
    assert calls == [(sys.executable, [sys.executable, "-V"])]


def test_launcher_refuses_before_the_service_starts(capsys: pytest.CaptureFixture[str]) -> None:
    from panasa_providers_aws import launch

    calls: list[Any] = []
    env = {"PANASA_SECRET_MANIFEST": "not json", "AWS_REGION": REGION}
    assert launch.main(["--", sys.executable], env, execv=lambda *a: calls.append(a)) == 2
    assert calls == []
    assert "secret_delivery_refused:manifest_malformed" in capsys.readouterr().err
    assert launch.main([], {}, execv=lambda *a: calls.append(a)) == 2
    assert launch.main(["--", "no-such-command-xyz"], {}, execv=lambda *a: calls.append(a)) == 2
    assert calls == []


def test_the_root_is_created_owner_only_and_never_through_a_missing_parent(tmp_path: Path) -> None:
    from panasa_providers_aws.secret_files import ensure_root

    root = tmp_path / "panasa-secrets"
    ensure_root(root)
    assert root.is_dir()
    if os.name == "posix":
        assert stat.S_IMODE(root.stat().st_mode) == 0o700
    ensure_root(root)  # idempotent; an existing root is checked, never altered
    with pytest.raises(SecretDeliveryError, match="secret_root_not_creatable"):
        ensure_root(tmp_path / "missing-parent" / "panasa-secrets")
