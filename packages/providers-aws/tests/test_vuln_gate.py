"""D16-E G2 / W8: the container vulnerability gate fails closed; only an exact, signed,
unexpired exception can let a no-fix HIGH through. Keys are generated at test time."""

import base64
import copy
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from panasa_providers_aws import vuln_gate
from panasa_providers_aws.vuln_gate import (
    REGISTER_FORMAT,
    TRUST_FORMAT,
    canonical_register_bytes,
    evaluate,
)

NOW = datetime(2026, 11, 17, 12, 0, tzinfo=UTC)
REPO = "panasa/agent-runtime"
DIGEST = "sha256:" + "ab" * 32
REPO_FILE = Path(__file__).resolve().parents[3]


def _match(vid: str, pkg: str, ver: str, severity: str, state: str, fixes: list[str]) -> dict:
    return {
        "vulnerability": {
            "id": vid,
            "severity": severity,
            "fix": {"state": state, "versions": fixes},
        },
        "artifact": {"name": pkg, "version": ver, "type": "deb"},
    }


WONT_FIX_HIGH = _match("CVE-2026-0001", "libc6", "2.41-12+deb13u4", "High", "wont-fix", [])
FIXED_HIGH = _match(
    "CVE-2026-0002", "zlib1g", "1:1.3.1-1+b1", "High", "fixed", ["1:1.3.1-1+deb13u1"]
)
CRITICAL = _match("CVE-2026-0003", "perl-base", "5.40.1-6", "Critical", "wont-fix", [])
MEDIUM = _match("CVE-2026-0004", "libsqlite3-0", "3.46.1-7", "Medium", "not-fixed", [])


def report(*matches: dict) -> dict:
    return {"matches": list(matches)}


class Approver:
    def __init__(self) -> None:
        self.key = Ed25519PrivateKey.generate()
        self.key_id = "test-approval-key"

    def trust(self) -> dict[str, Any]:
        pem = self.key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        return {"format": TRUST_FORMAT, "keys": {self.key_id: pem.decode("ascii")}}

    def sign(self, register: dict[str, Any]) -> dict[str, Any]:
        body = {k: v for k, v in register.items() if k != "signature"}
        value = base64.b64encode(self.key.sign(canonical_register_bytes(body))).decode("ascii")
        return {
            **body,
            "signature": {"algorithm": "ED25519", "key_id": self.key_id, "value": value},
        }


def entry(**overrides: Any) -> dict[str, Any]:
    base = {
        "vulnerability_id": "CVE-2026-0001",
        "package": "libc6",
        "installed_version": "2.41-12+deb13u4",
        "scope": {"repository": REPO, "digest": DIGEST},
        "reachability": "loaded",
        "justification": "Debian no-DSA; not reachable through the request path (review X).",
        "approver": "security-owner@example.invalid",
        "approved_at": "2026-11-16T00:00:00Z",
        "expires_at": "2027-02-13T00:00:00Z",
    }
    base.update(overrides)
    return base


def register(*entries: dict[str, Any], status: str = "APPROVED") -> dict[str, Any]:
    return {
        "format": REGISTER_FORMAT,
        "status": status,
        "register_id": "g2-test",
        "entries": list(entries),
    }


@pytest.fixture
def approver() -> Approver:
    return Approver()


def gate(rep: Any, reg: Any = None, trust: Any = None, **kw: Any) -> vuln_gate.Decision:
    return evaluate(
        rep,
        repository=kw.get("repository", REPO),
        digest=kw.get("digest", DIGEST),
        register=reg,
        trust=trust,
        now=kw.get("now", NOW),
    )


# --- refusal rules ----------------------------------------------------------------------------


def test_clean_report_passes() -> None:
    assert gate(report(MEDIUM)).passed


def test_critical_always_fails_even_with_a_matching_signed_exception(approver: Approver) -> None:
    reg = approver.sign(
        register(
            entry(
                vulnerability_id="CVE-2026-0003", package="perl-base", installed_version="5.40.1-6"
            )
        )
    )
    decision = gate(report(CRITICAL), reg, approver.trust())
    assert not decision.passed
    assert "critical_never_exceptable" in decision.reasons


def test_high_with_fix_always_fails_even_with_a_matching_signed_exception(
    approver: Approver,
) -> None:
    reg = approver.sign(
        register(
            entry(
                vulnerability_id="CVE-2026-0002", package="zlib1g", installed_version="1:1.3.1-1+b1"
            )
        )
    )
    decision = gate(report(FIXED_HIGH), reg, approver.trust())
    assert not decision.passed
    assert "high_fix_available_never_exceptable" in decision.reasons


def test_high_listing_fix_versions_counts_as_fixable_whatever_the_state() -> None:
    odd = _match("CVE-2026-0005", "openssl", "3.5.7", "High", "unknown", ["3.5.8"])
    assert "high_fix_available_never_exceptable" in gate(report(odd)).reasons


def test_wont_fix_high_without_register_fails() -> None:
    decision = gate(report(WONT_FIX_HIGH))
    assert not decision.passed
    assert decision.reasons == ["high_no_fix_without_valid_exception"]


# --- a valid exception ------------------------------------------------------------------------


def test_valid_signed_exception_lets_exactly_that_finding_pass(approver: Approver) -> None:
    decision = gate(
        report(WONT_FIX_HIGH, MEDIUM), approver.sign(register(entry())), approver.trust()
    )
    assert decision.passed, decision.document()
    assert [e["vulnerability_id"] for e in decision.excepted] == ["CVE-2026-0001"]


def test_valid_register_does_not_hide_other_failures(approver: Approver) -> None:
    decision = gate(
        report(WONT_FIX_HIGH, CRITICAL), approver.sign(register(entry())), approver.trust()
    )
    assert not decision.passed
    assert decision.reasons == ["critical_never_exceptable"]


# --- expiry and validity window -------------------------------------------------------------


def test_expired_entry_fails_the_whole_gate(approver: Approver) -> None:
    reg = approver.sign(
        register(entry(approved_at="2026-08-01T00:00:00Z", expires_at="2026-10-30T00:00:00Z"))
    )
    decision = gate(report(MEDIUM), reg, approver.trust())
    assert not decision.passed
    assert decision.reasons == ["entry_expired"]


def test_entry_expiring_exactly_now_is_expired(approver: Approver) -> None:
    reg = approver.sign(register(entry(expires_at="2026-11-17T12:00:00Z")))
    assert gate(report(WONT_FIX_HIGH), reg, approver.trust()).reasons == ["entry_expired"]


def test_validity_longer_than_90_days_fails(approver: Approver) -> None:
    reg = approver.sign(register(entry(expires_at="2027-02-14T00:00:01Z")))
    assert gate(report(WONT_FIX_HIGH), reg, approver.trust()).reasons == [
        "entry_validity_exceeds_90_days"
    ]


def test_exactly_90_days_is_allowed(approver: Approver) -> None:
    start = datetime(2026, 11, 16, tzinfo=UTC)
    end = (start + timedelta(days=90)).strftime("%Y-%m-%dT%H:%M:%SZ")
    reg = approver.sign(register(entry(expires_at=end)))
    assert gate(report(WONT_FIX_HIGH), reg, approver.trust()).passed


def test_approval_in_the_future_fails(approver: Approver) -> None:
    reg = approver.sign(register(entry(approved_at="2026-11-18T00:00:00Z")))
    assert gate(report(WONT_FIX_HIGH), reg, approver.trust()).reasons == [
        "entry_approved_in_future"
    ]


@pytest.mark.parametrize("value", ["2027-01-01T00:00:00", "2027-01-01", "tomorrow", 20270101])
def test_non_utc_or_invalid_timestamps_fail(approver: Approver, value: Any) -> None:
    reg = approver.sign(register(entry(expires_at=value)))
    decision = gate(report(WONT_FIX_HIGH), reg, approver.trust())
    assert not decision.passed
    assert decision.reasons[0].startswith("entry_expires_at_")


# --- scope -------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "overrides",
    [
        {"vulnerability_id": "CVE-2026-9999"},
        {"package": "libc-bin"},
        {"installed_version": "2.41-12+deb13u3"},
        {"scope": {"repository": "panasa/decision-authority", "digest": DIGEST}},
        {"scope": {"repository": REPO, "digest": "sha256:" + "cd" * 32}},
    ],
)
def test_scope_mismatch_does_not_except(approver: Approver, overrides: dict[str, Any]) -> None:
    reg = approver.sign(register(entry(**overrides)))
    decision = gate(report(WONT_FIX_HIGH), reg, approver.trust())
    assert not decision.passed
    assert decision.reasons == ["high_no_fix_without_valid_exception"]


def test_missing_image_scope_fails() -> None:
    assert gate(report(MEDIUM), digest="").reasons == ["image_scope_missing"]


# --- signature and register integrity ------------------------------------------------------


def test_tampered_register_fails(approver: Approver) -> None:
    reg = approver.sign(register(entry()))
    reg["entries"][0]["expires_at"] = "2027-02-14T00:00:00Z"
    assert gate(report(WONT_FIX_HIGH), reg, approver.trust()).reasons == ["signature_invalid"]


def test_tampered_scope_fails(approver: Approver) -> None:
    reg = approver.sign(
        register(entry(scope={"repository": REPO, "digest": "sha256:" + "00" * 32}))
    )
    reg["entries"][0]["scope"]["digest"] = DIGEST
    assert gate(report(WONT_FIX_HIGH), reg, approver.trust()).reasons == ["signature_invalid"]


def test_missing_signature_fails(approver: Approver) -> None:
    reg = register(entry())
    assert gate(report(WONT_FIX_HIGH), reg, approver.trust()).reasons == ["register_fields"]


def test_signature_by_an_untrusted_key_fails(approver: Approver) -> None:
    other = Approver()
    other.key_id = approver.key_id  # same key id, different key
    reg = other.sign(register(entry()))
    assert gate(report(WONT_FIX_HIGH), reg, approver.trust()).reasons == ["signature_invalid"]


def test_unknown_key_id_fails(approver: Approver) -> None:
    reg = approver.sign(register(entry()))
    reg["signature"]["key_id"] = "someone-else"
    assert gate(report(WONT_FIX_HIGH), reg, approver.trust()).reasons == [
        "signature_key_not_trusted"
    ]


@pytest.mark.parametrize("value", ["", "!!notbase64!!", base64.b64encode(b"x" * 64).decode()])
def test_garbage_signature_fails(approver: Approver, value: str) -> None:
    reg = approver.sign(register(entry()))
    reg["signature"]["value"] = value
    assert gate(report(WONT_FIX_HIGH), reg, approver.trust()).reasons == ["signature_invalid"]


def test_proposed_unsigned_register_fails(approver: Approver) -> None:
    reg = register(entry(), status="PROPOSED")
    reg["signature"] = None
    assert gate(report(WONT_FIX_HIGH), reg, approver.trust()).reasons == ["register_not_approved"]


def test_signed_but_not_approved_status_fails(approver: Approver) -> None:
    reg = approver.sign(register(entry(), status="PROPOSED"))
    assert gate(report(WONT_FIX_HIGH), reg, approver.trust()).reasons == ["register_not_approved"]


def test_unknown_register_field_fails(approver: Approver) -> None:
    reg = register(entry())
    reg["override"] = True
    reg = approver.sign(reg)
    assert gate(report(MEDIUM), reg, approver.trust()).reasons == ["register_fields"]


def test_unknown_entry_field_fails(approver: Approver) -> None:
    reg = approver.sign(register({**entry(), "severity_override": "Low"}))
    assert gate(report(MEDIUM), reg, approver.trust()).reasons == ["entry_fields"]


@pytest.mark.parametrize("name", ["approver", "justification"])
def test_missing_approver_or_reason_fails(approver: Approver, name: str) -> None:
    reg = approver.sign(register(entry(**{name: "  "})))
    assert gate(report(WONT_FIX_HIGH), reg, approver.trust()).reasons == [f"entry_{name}_missing"]


def test_invalid_reachability_fails(approver: Approver) -> None:
    reg = approver.sign(register(entry(reachability="maybe")))
    assert gate(report(WONT_FIX_HIGH), reg, approver.trust()).reasons == ["entry_reachability"]


def test_duplicate_entries_fail(approver: Approver) -> None:
    reg = approver.sign(register(entry(), entry()))
    assert gate(report(WONT_FIX_HIGH), reg, approver.trust()).reasons == ["entry_duplicate"]


def test_wrong_register_format_fails(approver: Approver) -> None:
    reg = register(entry())
    reg["format"] = "something/v2"
    assert gate(report(MEDIUM), approver.sign(reg), approver.trust()).reasons == ["register_format"]


def test_trust_with_a_private_key_is_refused(approver: Approver) -> None:
    trust = approver.trust()
    pem = approver.key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    trust["keys"][approver.key_id] = pem.decode("ascii")
    reg = approver.sign(register(entry()))
    assert gate(report(WONT_FIX_HIGH), reg, trust).reasons == ["trust_contains_private_key"]


def test_malformed_trust_fails(approver: Approver) -> None:
    reg = approver.sign(register(entry()))
    assert gate(report(WONT_FIX_HIGH), reg, {"keys": {}}).reasons == ["trust_fields"]
    assert gate(report(WONT_FIX_HIGH), reg, None).reasons == ["trust_fields"]


# --- report parsing -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad",
    [
        None,
        [],
        {},
        {"matches": "x"},
        {"matches": [{"vulnerability": {"id": "CVE-1"}}]},
        {
            "matches": [
                {
                    "vulnerability": {"id": "CVE-1", "severity": "Severe"},
                    "artifact": {"name": "a", "version": "1"},
                }
            ]
        },
        {"matches": [_match("CVE-1", "a", "1", "High", "patched-maybe", [])]},
    ],
)
def test_malformed_report_fails(bad: Any) -> None:
    decision = gate(bad)
    assert not decision.passed
    assert decision.reasons[0].startswith("report_")


def test_duplicate_matches_keep_the_strictest_view() -> None:
    dup = copy.deepcopy(WONT_FIX_HIGH)
    dup["vulnerability"]["fix"] = {"state": "fixed", "versions": ["2.41-12+deb13u5"]}
    assert gate(report(WONT_FIX_HIGH, dup)).reasons == ["high_fix_available_never_exceptable"]


# --- CLI ----------------------------------------------------------------------------------------


def _write(tmp_path: Path, name: str, data: Any) -> Path:
    path = tmp_path / name
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def test_cli_exit_codes(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    clean = _write(tmp_path, "clean.json", report(MEDIUM))
    failing = _write(tmp_path, "high.json", report(WONT_FIX_HIGH))
    common = ["--image-repository", REPO, "--image-digest", DIGEST]
    assert vuln_gate.main(["--report", str(clean), *common]) == 0
    assert json.loads(capsys.readouterr().out)["decision"] == "PASS"
    assert vuln_gate.main(["--report", str(failing), *common]) == 1
    assert json.loads(capsys.readouterr().out)["decision"] == "FAIL"
    assert vuln_gate.main(["--report", str(tmp_path / "missing.json"), *common]) == 1
    assert vuln_gate.main(["--report", str(clean)]) == 2


def test_cli_register_requires_trust(tmp_path: Path, approver: Approver) -> None:
    rep = _write(tmp_path, "high.json", report(WONT_FIX_HIGH))
    reg = _write(tmp_path, "reg.json", approver.sign(register(entry())))
    trust = _write(tmp_path, "trust.json", approver.trust())
    common = ["--report", str(rep), "--image-repository", REPO, "--image-digest", DIGEST]
    assert vuln_gate.main([*common, "--exceptions", str(reg)]) == 1
    # with a real clock the 2026-11-16 approval is still within its window until 2027-02-13
    result = vuln_gate.main([*common, "--exceptions", str(reg), "--trust", str(trust)])
    expected = 0 if datetime.now(UTC) < datetime(2027, 2, 13, tzinfo=UTC) else 1
    assert result == expected


def test_repository_pinned_trust_file_is_valid_and_holds_no_private_key() -> None:
    path = REPO_FILE / "deploy/containers/vulnerability-exception-trust.json"
    document = json.loads(path.read_text(encoding="utf-8"))
    assert vuln_gate.load_trust(document) is not None
    assert "PRIVATE" not in path.read_text(encoding="utf-8")
