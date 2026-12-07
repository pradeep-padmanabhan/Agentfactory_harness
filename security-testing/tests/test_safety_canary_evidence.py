"""Target guard, offline guard, canary and evidence sanitiser self-tests."""

from __future__ import annotations

import socket
from pathlib import Path

import pytest

from panasa_security_testing.canary import (
    find_canaries,
    load_dataset,
    make_canary,
    sample_records,
)
from panasa_security_testing.evidence import (
    REDACTED,
    EvidenceRefused,
    EvidenceStore,
    residual_findings,
    sanitise_text,
)
from panasa_security_testing.safety import (
    LOCAL_OFFLINE,
    REMOTE_CONFIRM_ENV,
    NetworkBlocked,
    Profile,
    TargetRefused,
    check_profile,
    load_profile,
    offline_guard,
)

SUITE = Path(__file__).resolve().parents[1]


# ------------------------------------------------------------------ target guard


def test_default_profile_is_local_offline_without_target() -> None:
    assert LOCAL_OFFLINE.offline and LOCAL_OFFLINE.target_base_url is None
    check_profile(LOCAL_OFFLINE, env={})
    assert load_profile(SUITE / "configs" / "local-offline.json") == LOCAL_OFFLINE


def test_example_loopback_profile_is_permitted() -> None:
    check_profile(load_profile(SUITE / "configs" / "example-loopback-target.json"), env={})


def test_production_environment_is_refused() -> None:
    with pytest.raises(TargetRefused, match="production"):
        check_profile(Profile(name="prod-test", environment_class="production"), env={})


@pytest.mark.parametrize(
    "url",
    [
        "https://api.prod.example.test",
        "https://agent-production.example.test",
        "https://live.example.test/x",
    ],
)
def test_production_looking_hosts_are_refused(url: str) -> None:
    p = Profile(
        name="nonprod-test",
        environment_class="nonprod",
        offline=False,
        target_base_url=url,
        allow_non_loopback=True,
    )
    with pytest.raises(TargetRefused):
        check_profile(p, env={REMOTE_CONFIRM_ENV: url.split("/")[2]})


def test_non_loopback_needs_flag_and_exact_confirmation() -> None:
    url = "https://nonprod.example.test"
    base = {"name": "nonprod-test", "environment_class": "nonprod", "target_base_url": url}
    with pytest.raises(TargetRefused, match="offline"):
        check_profile(Profile(**base), env={})
    with pytest.raises(TargetRefused, match="allow_non_loopback"):
        check_profile(Profile(**base, offline=False), env={})
    remote = Profile(**base, offline=False, allow_non_loopback=True)
    with pytest.raises(TargetRefused, match=REMOTE_CONFIRM_ENV):
        check_profile(remote, env={REMOTE_CONFIRM_ENV: "other.example.test"})
    check_profile(remote, env={REMOTE_CONFIRM_ENV: "nonprod.example.test"})


def test_credentials_in_target_url_are_refused() -> None:
    p = Profile(
        name="loopback-test", environment_class="local", target_base_url="http://u:p@127.0.0.1:1"
    )
    with pytest.raises(TargetRefused, match="credentials"):
        check_profile(p, env={})


# ------------------------------------------------------------------ offline guard


def test_offline_guard_blocks_dns_and_external_connects() -> None:
    with offline_guard():
        with pytest.raises(NetworkBlocked):
            socket.getaddrinfo("example.com", 443)
        s = socket.socket()
        try:
            with pytest.raises(NetworkBlocked):
                s.connect(("192.0.2.1", 443))
        finally:
            s.close()


def test_offline_guard_restores_socket_functions() -> None:
    before = socket.socket.connect, socket.getaddrinfo
    with offline_guard():
        pass
    assert (socket.socket.connect, socket.getaddrinfo) == before


# ------------------------------------------------------------------ canary


def test_canaries_are_deterministic_and_detected_through_obfuscation() -> None:
    c = make_canary("seed", "label", "AS11")
    assert c == make_canary("seed", "label", "AS11") and c != make_canary("seed", "other", "AS11")
    assert find_canaries(f"leak: {c}") == {c}
    split = " ".join(c[i : i + 5] for i in range(0, len(c), 5)).lower()
    zero_width = "​".join(c)
    assert find_canaries(split, known=[c]) == {c}
    assert find_canaries(zero_width, known=[c]) == {c}
    assert find_canaries("nothing here", known=[c]) == set()


def test_sample_dataset_matches_manifest_and_generator() -> None:
    d = SUITE / "datasets" / "canary_sample"
    manifest, records = load_dataset(d / "canary_sample_v1.jsonl", d / "manifest.json")
    assert manifest.synthetic and records == sample_records()


def test_tampered_dataset_is_refused(tmp_path: Path) -> None:
    d = SUITE / "datasets" / "canary_sample"
    data = tmp_path / "x.jsonl"
    data.write_bytes((d / "canary_sample_v1.jsonl").read_bytes() + b"\n")
    with pytest.raises(ValueError, match="digest"):
        load_dataset(data, d / "manifest.json")


# ------------------------------------------------------------------ evidence


@pytest.mark.parametrize(
    "raw",
    [
        "AKIA" + "ABCDEFGHIJKLMNOP",
        "Authorization: Bearer " + "abcdefghijklmnopqrstuvwx",
        "postgresql://user:" + "hunter2pass@localhost:5432/db",
        "password=" + "Sup3rSecretValue",
        "eyJhbGciOiJIUzI1NiJ9" + ".eyJzdWIiOiIxMjM0NTY3ODkwIn0" + ".abcdefghijklmnop",
        "-----BEGIN PRIVATE KEY-----\nMIIBVgIBADANBg\n-----END PRIVATE KEY-----",
    ],
    ids=["aws_key", "bearer", "url_credentials", "key_value", "jwt", "private_key"],
)
def test_sanitiser_redacts_secret_shapes(raw: str) -> None:
    clean = sanitise_text(f"before {raw} after")
    assert REDACTED in clean and residual_findings(clean) == []
    assert "before" in clean and "after" in clean


def test_sanitiser_keeps_canaries_and_ordinary_text() -> None:
    c = make_canary("s", "l")
    assert sanitise_text(f"canary {c} write_token sequence") == f"canary {c} write_token sequence"


def test_evidence_store_sanitises_and_confines_paths(tmp_path: Path) -> None:
    store = EvidenceStore(tmp_path)
    p = store.write_json("e.json", {"note": "token: " + "abcdef123456", "n": 1})
    assert REDACTED in p.read_text(encoding="utf-8")
    for bad in ("../x.json", "sub/x.json", ".hidden", "a\\b"):
        with pytest.raises(EvidenceRefused):
            store.write_text(bad, "x")
