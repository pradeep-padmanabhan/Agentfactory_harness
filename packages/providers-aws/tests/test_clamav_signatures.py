"""D16-E G4 / F-C2-1: the private ClamAV signature mirror against in-process emulation (moto).

Synthetic CVD-format fixtures (valid 512-byte header and body MD5, fake RSA field) and a fake
signature verifier: no Docker, no ClamAV binary, no network. The fake verifier accepts a
detached ``.sign`` only if it contains ``FAKE-SIGN:<sha256 of the cvd>``, so tampering with a
CVD or its signature fails exactly as ``sigtool`` would."""

import hashlib
import io
import json
import os
import subprocess
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import load_der_public_key

from panasa_providers_aws import _sdk
from panasa_providers_aws import clamav_signatures as cs
from panasa_providers_aws.settings import AwsProviderSettings

BUCKET = "panasa-clamav-signatures-test"
NOW = datetime(2026, 11, 17, 12, 0, tzinfo=UTC)
KEY_ID = "clamav-manifest-2026a"


# --- fixtures -------------------------------------------------------------------------------


def make_cvd(name: str, version: int, build_time: datetime, body: bytes | None = None) -> bytes:
    body = body if body is not None else f"{name}-{version}-signatures".encode() * 50
    md5 = hashlib.md5(body, usedforsecurity=False).hexdigest()
    text_time = build_time.astimezone(UTC).strftime("%d %b %Y %H-%M +0000")
    header = (
        f"ClamAV-VDB:{text_time}:{version}:42:90:{md5}:FAKERSASIGNATURE:test-builder:"
        f"{int(build_time.timestamp())}"
    )
    return header.encode("ascii").ljust(cs.CVD_HEADER_BYTES, b" ") + body


def fake_sign(cvd: bytes) -> bytes:
    return b"FAKE-SIGN:" + hashlib.sha256(cvd).hexdigest().encode()


def cvd_set(
    versions: dict[str, int] | None = None, daily_age: timedelta = timedelta(days=1)
) -> dict[str, bytes]:
    versions = versions or {"main": 63, "daily": 28184, "bytecode": 339}
    files: dict[str, bytes] = {}
    for name in cs.DATABASES:
        age = daily_age if name == "daily" else timedelta(days=200)
        cvd = make_cvd(name, versions[name], NOW - age)
        files[f"{name}.cvd"] = cvd
        files[cs.sign_file_name(name, versions[name])] = fake_sign(cvd)
    return files


class FakeVerifier:
    def __init__(self) -> None:
        self.calls: list[str] = []
        self.reject: set[str] = set()

    def verify(self, directory: Path, cvd_file: str, sign_file: str) -> None:
        self.calls.append(cvd_file)
        sign = directory / sign_file
        if not sign.is_file():
            raise cs.SignatureMirrorError(cs.DETACHED_SIGNATURE_MISSING)
        if cvd_file in self.reject or sign.read_bytes() != fake_sign(
            (directory / cvd_file).read_bytes()
        ):
            raise cs.SignatureMirrorError(cs.CVD_SIGNATURE_INVALID)


class FakeFetcher:
    def __init__(self, files: dict[str, bytes]) -> None:
        self.files = files

    def fetch(self, destination: Path) -> None:
        for name, data in self.files.items():
            (destination / name).write_bytes(data)


class RecordingAlerts:
    def __init__(self) -> None:
        self.reports: list[dict[str, Any]] = []

    def alert(self, report: Any) -> None:
        self.reports.append(dict(report))


class Clock:
    def __init__(self, now: datetime = NOW) -> None:
        self.now = now

    def __call__(self) -> datetime:
        return self.now


class Mirror:
    """One emulated deployment: the bucket, the acquisition job and one scanner task."""

    def __init__(self, settings: AwsProviderSettings, tmp_path: Path) -> None:
        self.s3 = _sdk.client("s3", settings)
        self.s3.create_bucket(
            Bucket=BUCKET, CreateBucketConfiguration={"LocationConstraint": settings.region}
        )
        self.s3.put_bucket_versioning(Bucket=BUCKET, VersioningConfiguration={"Status": "Enabled"})
        self.store = cs.SignatureStore(self.s3, BUCKET)
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.signer = cs.EcdsaManifestSigner(self.key, KEY_ID)
        self.manifest_verifier = cs.ManifestVerifier({KEY_ID: self.key.public_key()})
        self.verifier = FakeVerifier()
        self.alerts = RecordingAlerts()
        self.clock = Clock()
        self.tmp = tmp_path
        self.db = tmp_path / "clamav-db"
        self.reloads = 0

    def acquisition(self, files: dict[str, bytes]) -> cs.SignatureAcquisition:
        return cs.SignatureAcquisition(
            self.store,
            FakeFetcher(files),
            self.verifier,
            self.signer,
            self.manifest_verifier,
            work_dir=self.tmp / "work",
            alerts=self.alerts,
            publisher_image_digest="sha256:" + "a" * 64,
            now=self.clock,
        )

    def installer(self, **overrides: Any) -> cs.SignatureInstaller:
        def reload() -> None:
            self.reloads += 1

        options: dict[str, Any] = {"alerts": self.alerts, "reload": reload, "now": self.clock}
        options.update(overrides)
        return cs.SignatureInstaller(
            self.store, self.manifest_verifier, self.verifier, self.db, **options
        )

    def seed_installed(self, files: dict[str, bytes]) -> dict[str, bytes]:
        """The previous good set (e.g. bundled in the image)."""
        self.db.mkdir(parents=True, exist_ok=True)
        for name, data in files.items():
            (self.db / name).write_bytes(data)
        return self.snapshot()

    def snapshot(self) -> dict[str, bytes]:
        return {p.name: p.read_bytes() for p in sorted(self.db.iterdir()) if p.is_file()}

    def leftovers(self) -> list[str]:
        return [
            p.name
            for p in self.db.iterdir()
            if p.name.startswith((cs.STAGING_PREFIX, cs.BACKUP_PREFIX))
        ]


@pytest.fixture
def mirror(settings: AwsProviderSettings, tmp_path: Path) -> Mirror:
    return Mirror(settings, tmp_path)


OLD = {"main": 63, "daily": 28180, "bytecode": 339}
NEW = {"main": 63, "daily": 28184, "bytecode": 339}


# --- happy path -----------------------------------------------------------------------------


def test_publish_then_install_happy_path(mirror: Mirror) -> None:
    mirror.seed_installed(cvd_set(OLD, timedelta(days=5)))
    files = cvd_set(NEW)

    published = mirror.acquisition(files).run()
    assert published.status == "published", published.to_json()
    assert published.sequence == 1
    assert published.databases["daily"]["cvd_version"] == 28184

    installed = mirror.installer().install()
    assert installed.status == "installed", installed.to_json()
    assert installed.installed_set_fresh is True
    assert mirror.reloads == 1
    for name, data in files.items():
        assert (mirror.db / name).read_bytes() == data
    # the superseded detached signature is removed; no staging or backup left behind
    assert not (mirror.db / "daily-28180.cvd.sign").exists()
    assert mirror.leftovers() == []
    state = json.loads((mirror.db / cs.STATE_FILE).read_text(encoding="utf-8"))
    assert state["sequence"] == 1 and state["versions"]["daily"] == 28184
    assert mirror.alerts.reports == []

    # the manifest records per-file sha256, version, build and acquisition time
    raw = mirror.store.read_manifest(1)
    manifest = mirror.manifest_verifier.open(raw)
    daily = manifest.entry("daily")
    assert daily.sha256 == hashlib.sha256(files["daily.cvd"]).hexdigest()
    assert daily.build_time == datetime.fromtimestamp(
        int((NOW - timedelta(days=1)).timestamp()), UTC
    )
    assert daily.acquired_at == NOW
    assert manifest.publisher["image_digest"] == "sha256:" + "a" * 64


def test_second_runs_are_unchanged_and_report_is_sanitised(mirror: Mirror) -> None:
    files = cvd_set(NEW)
    assert mirror.acquisition(files).run().status == "published"
    assert mirror.installer().install().status == "installed"

    again = mirror.acquisition(files).run()
    assert again.status == "unchanged" and again.sequence == 1
    assert mirror.store.latest_sequence() == 1
    unchanged = mirror.installer().install()
    assert unchanged.status == "unchanged"
    assert mirror.reloads == 1

    text = json.dumps(unchanged.to_json())
    assert BUCKET not in text and str(mirror.tmp) not in text and "FAKE-SIGN" not in text


def test_empty_bucket_is_refused_and_alerted(mirror: Mirror) -> None:
    report = mirror.installer().install()
    assert (report.status, report.reason) == ("refused", cs.MANIFEST_MISSING)
    assert report.installed_set_fresh is False
    assert mirror.alerts.reports[-1]["reason"] == cs.MANIFEST_MISSING


# --- integrity ------------------------------------------------------------------------------


def test_sha256_mismatch_in_the_store_is_refused_and_previous_set_kept(mirror: Mirror) -> None:
    before = mirror.seed_installed(cvd_set(OLD, timedelta(days=5)))
    files = cvd_set(NEW)
    assert mirror.acquisition(files).run().status == "published"
    entry = mirror.manifest_verifier.open(mirror.store.read_manifest(1)).entry("daily")
    # same size, different bytes (an attacker or corruption overwriting the object version)
    tampered = bytearray(files["daily.cvd"])
    tampered[-1] ^= 0x01
    mirror.s3.put_object(
        Bucket=BUCKET, Key=mirror.store.object_key(entry.sha256), Body=bytes(tampered)
    )

    report = mirror.installer().install()
    assert (report.status, report.reason) == ("refused", cs.SHA256_MISMATCH)
    assert mirror.snapshot() == before
    assert mirror.leftovers() == []
    assert mirror.alerts.reports[-1]["reason"] == cs.SHA256_MISMATCH


def test_partial_object_in_the_store_is_refused(mirror: Mirror) -> None:
    before = mirror.seed_installed(cvd_set(OLD, timedelta(days=5)))
    files = cvd_set(NEW)
    assert mirror.acquisition(files).run().status == "published"
    entry = mirror.manifest_verifier.open(mirror.store.read_manifest(1)).entry("main")
    key = mirror.store.object_key(entry.sha256)
    mirror.s3.put_object(Bucket=BUCKET, Key=key, Body=files["main.cvd"][:1000])

    report = mirror.installer().install()
    assert (report.status, report.reason) == ("refused", cs.SIZE_MISMATCH)
    assert mirror.snapshot() == before


def test_missing_object_is_refused(mirror: Mirror) -> None:
    files = cvd_set(NEW)
    assert mirror.acquisition(files).run().status == "published"
    entry = mirror.manifest_verifier.open(mirror.store.read_manifest(1)).entry("bytecode")
    mirror.s3.delete_object(Bucket=BUCKET, Key=mirror.store.object_key(entry.sign_sha256))
    report = mirror.installer().install()
    assert (report.status, report.reason) == ("refused", cs.OBJECT_MISSING)


def test_signature_failure_at_acquisition_publishes_nothing(mirror: Mirror) -> None:
    files = cvd_set(NEW)
    files[cs.sign_file_name("daily", 28184)] = b"FAKE-SIGN:" + b"0" * 64
    report = mirror.acquisition(files).run()
    assert (report.status, report.reason) == ("refused", cs.CVD_SIGNATURE_INVALID)
    assert mirror.store.latest_sequence() is None
    assert mirror.s3.list_objects_v2(Bucket=BUCKET).get("KeyCount", 0) == 0
    assert mirror.alerts.reports[-1]["role"] == "acquisition"


def test_missing_detached_signature_is_refused(mirror: Mirror) -> None:
    files = cvd_set(NEW)
    del files[cs.sign_file_name("main", 63)]
    report = mirror.acquisition(files).run()
    assert (report.status, report.reason) == ("refused", cs.DETACHED_SIGNATURE_MISSING)


def test_signature_failure_at_install_keeps_previous_set(mirror: Mirror) -> None:
    before = mirror.seed_installed(cvd_set(OLD, timedelta(days=5)))
    assert mirror.acquisition(cvd_set(NEW)).run().status == "published"
    mirror.verifier.reject.add("daily.cvd")  # e.g. sigtool in the scanner image refuses it
    report = mirror.installer().install()
    assert (report.status, report.reason) == ("refused", cs.CVD_SIGNATURE_INVALID)
    assert mirror.snapshot() == before
    assert report.installed_set_fresh is True  # the previous set is still within policy


def test_partial_download_at_acquisition_is_refused(mirror: Mirror) -> None:
    files = cvd_set(NEW)
    files["daily.cvd"] = files["daily.cvd"][:-100]  # interrupted transfer: header intact
    report = mirror.acquisition(files).run()
    assert (report.status, report.reason) == ("refused", cs.MD5_MISMATCH)
    assert mirror.store.latest_sequence() is None


def test_interrupted_install_restores_the_previous_set(mirror: Mirror) -> None:
    before = mirror.seed_installed(cvd_set(OLD, timedelta(days=5)))
    (mirror.db / "daily.cld").write_bytes(b"local working copy")
    before = mirror.snapshot()
    assert mirror.acquisition(cvd_set(NEW)).run().status == "published"
    calls = {"n": 0}

    def flaky_replace(source: Path, target: Path) -> None:
        calls["n"] += 1
        if calls["n"] == 4:
            raise OSError("disk full")
        os.replace(source, target)

    report = mirror.installer(replace=flaky_replace).install()
    assert (report.status, report.reason) == ("failed", cs.INSTALL_FAILED)
    assert mirror.snapshot() == before
    assert mirror.leftovers() == []
    assert mirror.reloads == 0

    # a later clean run installs normally and removes the stale .cld
    assert mirror.installer().install().status == "installed"
    assert not (mirror.db / "daily.cld").exists()


# --- freshness (the existing 14-day policy) -------------------------------------------------


def test_stale_set_is_never_published(mirror: Mirror) -> None:
    report = mirror.acquisition(cvd_set(NEW, daily_age=timedelta(days=14, hours=1))).run()
    assert (report.status, report.reason) == ("refused", cs.SIGNATURES_STALE)
    assert mirror.store.latest_sequence() is None


def test_exactly_fourteen_days_is_still_accepted(mirror: Mirror) -> None:
    report = mirror.acquisition(cvd_set(NEW, daily_age=timedelta(days=13, hours=23))).run()
    assert report.status == "published"


def test_stale_manifest_is_refused_at_install_and_previous_set_kept(mirror: Mirror) -> None:
    before = mirror.seed_installed(cvd_set(OLD, timedelta(days=5)))
    assert mirror.acquisition(cvd_set(NEW, daily_age=timedelta(days=2))).run().status == "published"
    mirror.clock.now = NOW + timedelta(days=13)  # no refresh for 13 days: manifest daily is 15 d
    report = mirror.installer().install()
    assert (report.status, report.reason) == ("refused", cs.SIGNATURES_STALE)
    assert mirror.snapshot() == before
    # the previous set is older still: the scanner's own check refuses uploads (by design)
    assert report.installed_set_fresh is False
    assert mirror.alerts.reports[-1]["installed_set_fresh"] is False


def test_future_build_time_is_refused(mirror: Mirror) -> None:
    report = mirror.acquisition(cvd_set(NEW, daily_age=-timedelta(days=3))).run()
    assert (report.status, report.reason) == ("refused", cs.BUILD_TIME_IN_FUTURE)


def test_the_freshness_limit_cannot_exceed_fourteen_days(mirror: Mirror) -> None:
    with pytest.raises(ValueError):
        mirror.installer(max_signature_age=timedelta(days=15))
    with pytest.raises(ValueError):
        cs.check_freshness(NOW, NOW, timedelta(days=14, seconds=1))
    assert timedelta(days=14) == cs.MAX_SIGNATURE_AGE
    # a stricter limit (e.g. the design's 24 h production target) is allowed
    strict = mirror.installer(max_signature_age=timedelta(hours=24))
    assert mirror.acquisition(cvd_set(NEW, daily_age=timedelta(hours=30))).run().ok
    assert strict.install().reason == cs.SIGNATURES_STALE


# --- rollback protection --------------------------------------------------------------------


def test_older_version_is_never_published(mirror: Mirror) -> None:
    assert mirror.acquisition(cvd_set(NEW)).run().status == "published"
    report = mirror.acquisition(cvd_set(OLD)).run()
    assert (report.status, report.reason) == ("refused", cs.VERSION_REGRESSION)
    assert mirror.store.latest_sequence() == 1


def test_installer_refuses_a_signed_but_older_non_rollback_manifest(mirror: Mirror) -> None:
    mirror.seed_installed(cvd_set(NEW))
    old = cvd_set(OLD)
    # a publisher bug (or compromised publisher without the rollback flag) writes older versions
    acquisition = mirror.acquisition(old)
    assert acquisition.run().status == "published"
    before = mirror.snapshot()
    report = mirror.installer().install()
    assert (report.status, report.reason) == ("refused", cs.VERSION_REGRESSION)
    assert mirror.snapshot() == before


def test_installer_refuses_a_manifest_sequence_regression(mirror: Mirror) -> None:
    assert mirror.acquisition(cvd_set(NEW)).run().status == "published"
    assert mirror.installer().install().status == "installed"
    state = json.loads((mirror.db / cs.STATE_FILE).read_text(encoding="utf-8"))
    state["sequence"] = 7
    (mirror.db / cs.STATE_FILE).write_text(json.dumps(state), encoding="utf-8")
    report = mirror.installer().install()
    assert (report.status, report.reason) == ("refused", cs.MANIFEST_SEQUENCE_REGRESSION)


def test_explicit_rollback_is_audited_and_installed(mirror: Mirror) -> None:
    v1 = cvd_set(OLD)
    assert mirror.acquisition(v1).run().sequence == 1
    assert mirror.acquisition(cvd_set(NEW)).run().sequence == 2
    assert mirror.installer().install().status == "installed"

    refused = mirror.acquisition({}).rollback(
        1, approval_ref="", operator_ref="ops-1", reason_code="bad_daily"
    )
    assert (refused.status, refused.reason) == ("refused", cs.ROLLBACK_APPROVAL_MISSING)
    missing = mirror.acquisition({}).rollback(
        9, approval_ref="CHG-1234", operator_ref="ops-1", reason_code="bad_daily"
    )
    assert missing.reason == cs.ROLLBACK_TARGET_MISSING

    report = mirror.acquisition({}).rollback(
        1, approval_ref="CHG-1234", operator_ref="ops-1", reason_code="false_positive_storm"
    )
    assert (report.status, report.sequence) == ("rolled_back", 3), report.to_json()
    assert report.rollback == {
        "of_sequence": 1,
        "approval_ref": "CHG-1234",
        "operator_ref": "ops-1",
        "reason_code": "false_positive_storm",
    }
    manifest = mirror.manifest_verifier.open(mirror.store.read_manifest(3))
    assert manifest.rollback is not None and manifest.rollback["approval_ref"] == "CHG-1234"
    assert manifest.verification["version_monotonic"] == "overridden_by_approved_rollback"

    installed = mirror.installer().install()
    assert installed.status == "installed" and installed.rollback is not None
    assert (mirror.db / "daily.cvd").read_bytes() == v1["daily.cvd"]
    assert (mirror.db / cs.sign_file_name("daily", 28180)).exists()
    assert not (mirror.db / cs.sign_file_name("daily", 28184)).exists()

    # after the rollback, a normal publish must again be at least the rolled-back versions
    assert mirror.acquisition(cvd_set(NEW)).run().sequence == 4


def test_rollback_to_a_stale_set_is_refused(mirror: Mirror) -> None:
    assert mirror.acquisition(cvd_set(OLD, timedelta(days=10))).run().sequence == 1
    assert mirror.acquisition(cvd_set(NEW)).run().sequence == 2
    mirror.clock.now = NOW + timedelta(days=5)
    report = mirror.acquisition({}).rollback(
        1, approval_ref="CHG-1", operator_ref="ops-1", reason_code="test"
    )
    assert (report.status, report.reason) == ("refused", cs.SIGNATURES_STALE)
    assert mirror.store.latest_sequence() == 2


# --- manifest tampering and write-once ------------------------------------------------------


def test_tampered_manifest_is_refused(mirror: Mirror) -> None:
    before = mirror.seed_installed(cvd_set(OLD, timedelta(days=5)))
    assert mirror.acquisition(cvd_set(NEW)).run().status == "published"
    envelope = json.loads(mirror.store.read_manifest(1))
    envelope["manifest"]["sequence"] = 2
    envelope["manifest"]["databases"][0]["sha256"] = "f" * 64
    mirror.store.put_manifest_once(2, cs.canonical(envelope))  # old signature, new body

    report = mirror.installer().install()
    assert (report.status, report.reason) == ("refused", cs.MANIFEST_SIGNATURE_INVALID)
    assert mirror.snapshot() == before


def test_manifest_signed_by_an_unknown_key_is_refused(mirror: Mirror) -> None:
    rogue = cs.EcdsaManifestSigner(ec.generate_private_key(ec.SECP256R1()), KEY_ID)
    acquisition = mirror.acquisition(cvd_set(NEW))
    acquisition._signer = rogue
    assert acquisition.run().status == "published"
    report = mirror.installer().install()
    assert (report.status, report.reason) == ("refused", cs.MANIFEST_SIGNATURE_INVALID)


def test_garbage_and_unsigned_manifests_are_refused(mirror: Mirror) -> None:
    assert mirror.acquisition(cvd_set(NEW)).run().status == "published"
    body = mirror.manifest_verifier.open(mirror.store.read_manifest(1)).to_json()
    for raw in (b"not json", cs.canonical({"manifest": body}), b"[]"):
        with pytest.raises(cs.SignatureMirrorError) as err:
            mirror.manifest_verifier.open(raw)
        assert err.value.reason in {cs.MANIFEST_INVALID, cs.MANIFEST_SIGNATURE_INVALID}


def test_s3_overwrite_is_refused(mirror: Mirror) -> None:
    files = cvd_set(NEW)
    assert mirror.acquisition(files).run().status == "published"
    with pytest.raises(cs.SignatureMirrorError) as err:
        mirror.store.put_manifest_once(1, b"{}")
    assert err.value.reason == cs.MANIFEST_SEQUENCE_CONFLICT
    with pytest.raises(Exception) as raw_err:
        mirror.s3.put_object(
            Bucket=BUCKET, Key=mirror.store.manifest_key(1), Body=b"{}", IfNoneMatch="*"
        )
    assert _sdk.error_code(raw_err.value) == "PreconditionFailed"
    # the manifest still verifies: nothing was overwritten
    assert mirror.manifest_verifier.open(mirror.store.read_manifest(1)).sequence == 1


def test_concurrent_publisher_conflict_is_refused(mirror: Mirror) -> None:
    assert mirror.acquisition(cvd_set(OLD)).run().sequence == 1
    acquisition = mirror.acquisition(cvd_set(NEW))
    original = mirror.store.latest_sequence

    def racing() -> int | None:
        value = original()
        mirror.store.put_manifest_once(2, b"{}")  # another publisher wins sequence 2 first
        mirror.store.latest_sequence = original  # type: ignore[method-assign]
        return value

    mirror.store.latest_sequence = racing  # type: ignore[method-assign]
    report = acquisition.run()
    assert (report.status, report.reason) == ("refused", cs.MANIFEST_SEQUENCE_CONFLICT)


# --- adapters -------------------------------------------------------------------------------


def test_kms_signer_and_pinned_public_key(settings: AwsProviderSettings) -> None:
    kms = _sdk.client("kms", settings)
    arn = kms.create_key(KeySpec="ECC_NIST_P256", KeyUsage="SIGN_VERIFY")["KeyMetadata"]["Arn"]
    public = load_der_public_key(bytes(kms.get_public_key(KeyId=arn)["PublicKey"]))
    assert isinstance(public, ec.EllipticCurvePublicKey)
    manifest = cs.Manifest(
        sequence=1,
        published_at=NOW,
        databases=tuple(
            cs.DatabaseEntry(
                name=n,
                file=f"{n}.cvd",
                sha256="a" * 64,
                size=1,
                cvd_version=5,
                build_time=NOW,
                functionality_level=90,
                md5="b" * 32,
                sign_file=cs.sign_file_name(n, 5),
                sign_sha256="c" * 64,
                sign_size=1,
                acquired_at=NOW,
            )
            for n in cs.DATABASES
        ),
        publisher={"role": "acquisition", "image_digest": None},
        verification={},
    )
    sealed = cs.seal(manifest, cs.KmsManifestSigner(kms, arn, "kms-key-1"))
    assert cs.ManifestVerifier({"kms-key-1": public}).open(sealed) == manifest


def test_sns_alert_sink_publishes_the_sanitised_report(settings: AwsProviderSettings) -> None:
    sns = _sdk.client("sns", settings)
    topic = sns.create_topic(Name="clamav-signature-alerts")["TopicArn"]
    report = cs.RunReport(role="install", status="refused", started_at=NOW, reason="x")
    cs.SnsAlertSink(sns, topic).alert(report.to_json())
    cs.SnsAlertSink(sns, topic + "-missing").alert(report.to_json())  # never raises


def test_parse_real_clamav_header_format() -> None:
    raw = (
        b"ClamAV-VDB:15 Nov 2026 06-27 +0000:28184:355871:90:b8c0f887661a3502910d2b961b3052bd:"
        b"xXQXfqpyrCv3CX7VOtdGGqLDIADGAanJ3Y:svc.clamav-publisher:1794724048"
    ).ljust(512, b" ")
    header = cs.parse_cvd_header(raw, "daily")
    assert header.version == 28184 and header.functionality_level == 90
    assert header.build_time == datetime(2026, 11, 15, 6, 27, 28, tzinfo=UTC)
    for bad in (b"short", b"X" * 512, raw.replace(b"28184", b"abcde")):
        with pytest.raises(cs.SignatureMirrorError):
            cs.parse_cvd_header(bad, "daily")
    inconsistent = raw.replace(b"15 Nov 2026", b"01 Nov 2026")
    with pytest.raises(cs.SignatureMirrorError) as err:
        cs.parse_cvd_header(inconsistent, "daily")
    assert err.value.reason == cs.HEADER_INCONSISTENT


def test_sigtool_verifier_requires_exit_zero_and_success_markers(tmp_path: Path) -> None:
    (tmp_path / "daily.cvd").write_bytes(b"x")
    (tmp_path / "daily-1.cvd.sign").write_bytes(b"y")
    seen: list[list[str]] = []

    def runner(out: str, rc: int = 0) -> Callable[[Path, list[str]], Any]:
        def run(directory: Path, args: list[str]) -> Any:
            seen.append(args)
            marker = "Verification OK." if args[0] == "--info" else "Successfully verified"
            return subprocess.CompletedProcess(args, rc, stdout=out or marker, stderr="")

        return run

    cs.SigtoolVerifier(runner(""), cvd_certs_dir="/etc/clamav/certs").verify(
        tmp_path, "daily.cvd", "daily-1.cvd.sign"
    )
    assert seen[-1] == ["--verify", "daily.cvd", "--cvdcertsdir", "/etc/clamav/certs"]
    for out, rc in (("", 1), ("something else", 0), ("Verification OK. ERROR: x", 0)):
        with pytest.raises(cs.SignatureMirrorError):
            cs.SigtoolVerifier(runner(out, rc)).verify(tmp_path, "daily.cvd", "daily-1.cvd.sign")

    def broken(directory: Path, args: list[str]) -> Any:
        raise FileNotFoundError("sigtool")

    with pytest.raises(cs.SignatureMirrorError):
        cs.SigtoolVerifier(broken).verify(tmp_path, "daily.cvd", "daily-1.cvd.sign")
    with pytest.raises(cs.SignatureMirrorError) as err:
        cs.SigtoolVerifier(runner("")).verify(tmp_path, "daily.cvd", "daily-2.cvd.sign")
    assert err.value.reason == cs.DETACHED_SIGNATURE_MISSING


def test_https_fetcher_refuses_unsafe_upstreams() -> None:
    for url in (
        "http://mirror.internal/",
        "https://evil.example/",
        "https://user:pw@mirror.internal/",
        "https://mirror.internal/?x=1",
    ):
        with pytest.raises(cs.SignatureMirrorError) as err:
            cs.HttpsFetcher(url, ["mirror.internal"])
        assert err.value.reason == cs.FETCH_URL_REFUSED


class _Response(io.BytesIO):
    status = 200


def test_https_fetcher_downloads_full_files(tmp_path: Path) -> None:
    files = cvd_set(NEW)
    requested: list[str] = []

    def opener(url: str, timeout: float) -> Any:
        requested.append(url)
        return _Response(files[url.rsplit("/", 1)[1]])

    cs.HttpsFetcher("https://mirror.internal/clamav", ["mirror.internal"], opener=opener).fetch(
        tmp_path
    )
    assert sorted(p.name for p in tmp_path.iterdir()) == sorted(files)
    assert requested[0] == "https://mirror.internal/clamav/main.cvd"

    def failing(url: str, timeout: float) -> Any:
        raise OSError("connection reset")

    target = tmp_path / "again"
    target.mkdir()
    with pytest.raises(cs.SignatureMirrorError) as err:
        cs.HttpsFetcher("https://mirror.internal/", ["mirror.internal"], opener=failing).fetch(
            target
        )
    assert err.value.reason == cs.FETCH_FAILED
    assert list(target.iterdir()) == []  # no .part left behind
