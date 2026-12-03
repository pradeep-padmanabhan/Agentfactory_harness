"""D16-C D4: local validation of the K-2 trust document v2 rules (``trust_v2``, NOT wired into
the service). The design's listed tests (D16C_D1_FOLLOWUP_DESIGNS.md §1.6) that need no
infrastructure: rotation overlap, retirement, rollback refusal, staleness fail-closed,
rate-limited unknown-kid refresh, plus document validation."""

import ast
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

import panasa_decision_authority
from panasa_decision_authority.trust_v2 import (
    FORMAT,
    MAX_STALENESS,
    POLL_INTERVAL,
    UNKNOWN_KID_REFRESH_INTERVAL,
    TrustCache,
    TrustUnavailableError,
)

ISSUER = "panasa-factory:k2-test"
T0 = datetime(2026, 11, 10, 12, 0, tzinfo=UTC)


def _pem(key: Any) -> str:
    return (
        key.public_key()
        .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        .decode("ascii")
    )


KEY_A, KEY_B = ed25519.Ed25519PrivateKey.generate(), ed25519.Ed25519PrivateKey.generate()


def _entry(key: Any, **overrides: Any) -> dict[str, Any]:
    return {
        "alg": "EdDSA",
        "public_key_pem": _pem(key),
        "not_before": (T0 - timedelta(days=1)).isoformat(),
        "not_after": (T0 + timedelta(days=30)).isoformat(),
        **overrides,
    }


def _document(version: int, keys: dict[str, Any], **overrides: Any) -> bytes:
    document = {
        "format": FORMAT,
        "issuer": ISSUER,
        "version": version,
        "not_after": (T0 + timedelta(days=7)).isoformat(),
        "keys": keys,
        **overrides,
    }
    return json.dumps(document).encode("utf-8")


def test_rotation_overlap_and_retirement() -> None:
    cache = TrustCache(ISSUER)
    assert cache.offer(_document(1, {"a": _entry(KEY_A)}), T0).accepted
    assert cache.key("a", T0) is not None
    # step 1: old and new keys published together (no valid assertion refused)
    later = T0 + POLL_INTERVAL
    assert cache.offer(_document(2, {"a": _entry(KEY_A), "b": _entry(KEY_B)}), later).accepted
    assert cache.key("a", later) is not None and cache.key("b", later) is not None
    # step 3: the old key retired at the next poll
    retired = later + POLL_INTERVAL
    assert cache.offer(_document(3, {"b": _entry(KEY_B)}), retired).accepted
    assert cache.key("a", retired) is None
    assert cache.key("b", retired) is not None


def test_a_version_rollback_or_conflict_is_refused_and_keeps_the_last_good() -> None:
    cache = TrustCache(ISSUER)
    assert cache.offer(_document(5, {"b": _entry(KEY_B)}), T0).accepted
    rollback = cache.offer(_document(4, {"a": _entry(KEY_A), "b": _entry(KEY_B)}), T0)
    assert (rollback.accepted, rollback.reason, rollback.security_alert) == (
        False,
        "version_rollback",
        True,
    )
    conflict = cache.offer(_document(5, {"a": _entry(KEY_A)}), T0)
    assert (conflict.accepted, conflict.reason) == (False, "version_conflict")
    assert cache.key("a", T0) is None and cache.key("b", T0) is not None
    assert cache.version == 5
    assert cache.offer(_document(5, {"b": _entry(KEY_B)}), T0).accepted  # re-confirmation


def test_staleness_and_expiry_fail_closed() -> None:
    cache = TrustCache(ISSUER)
    with pytest.raises(TrustUnavailableError, match="no_trust_document"):
        cache.key("a", T0)
    assert cache.offer(_document(1, {"a": _entry(KEY_A)}), T0).accepted
    cache.refresh_failed()
    assert cache.key("a", T0 + MAX_STALENESS) is not None  # still within S
    with pytest.raises(TrustUnavailableError, match="document_stale"):
        cache.key("a", T0 + MAX_STALENESS + timedelta(seconds=1))
    # a re-confirmation restores it; the document's own not_after is still absolute
    assert cache.offer(_document(1, {"a": _entry(KEY_A)}), T0 + timedelta(minutes=20)).accepted
    short = TrustCache(ISSUER)
    expires = (T0 + timedelta(minutes=5)).isoformat()
    assert short.offer(_document(1, {"a": _entry(KEY_A)}, not_after=expires), T0).accepted
    with pytest.raises(TrustUnavailableError, match="document_expired"):
        short.key("a", T0 + timedelta(minutes=5))
    assert not short.offer(
        _document(2, {"a": _entry(KEY_A)}, not_after=expires), T0 + timedelta(minutes=6)
    ).accepted


def test_a_key_is_usable_only_inside_its_window() -> None:
    cache = TrustCache(ISSUER)
    future = _entry(KEY_B, not_before=(T0 + timedelta(hours=1)).isoformat())
    assert cache.offer(_document(1, {"a": _entry(KEY_A), "b": future}), T0).accepted
    assert cache.key("b", T0) is None
    hour = T0 + timedelta(hours=1)  # the same document, re-confirmed by the poll
    assert cache.offer(_document(1, {"a": _entry(KEY_A), "b": future}), hour).accepted
    assert cache.key("b", hour) is not None


def test_an_expired_or_removed_key_is_refused_while_the_document_is_valid() -> None:
    """A key past its own not_after, or removed from the next version (retired or revoked by
    the publisher), verifies nothing; the rest of the document stays usable."""
    cache = TrustCache(ISSUER)
    short = _entry(KEY_B, not_after=(T0 + timedelta(minutes=5)).isoformat())
    assert cache.offer(_document(1, {"a": _entry(KEY_A), "b": short}), T0).accepted
    at = T0 + timedelta(minutes=5)
    assert cache.key("b", at) is None and cache.key("a", at) is not None
    assert cache.offer(_document(2, {"b": _entry(KEY_B)}), at).accepted
    assert cache.key("a", at) is None  # removed in version 2
    assert not cache.offer(_document(1, {"a": _entry(KEY_A)}), at).accepted  # cannot return


def test_unknown_kid_refresh_is_rate_limited() -> None:
    cache = TrustCache(ISSUER)
    assert cache.offer(_document(1, {"a": _entry(KEY_A)}), T0).accepted
    assert cache.key("unknown", T0) is None  # never accepted without a refresh
    assert cache.may_refresh_for_unknown_kid(T0)
    assert not cache.may_refresh_for_unknown_kid(T0 + timedelta(seconds=1))
    assert cache.may_refresh_for_unknown_kid(T0 + UNKNOWN_KID_REFRESH_INTERVAL)


def test_poll_is_due_every_interval() -> None:
    cache = TrustCache(ISSUER)
    assert cache.poll_due(T0)
    assert cache.offer(_document(1, {"a": _entry(KEY_A)}), T0).accepted
    assert not cache.poll_due(T0 + timedelta(seconds=59))
    assert cache.poll_due(T0 + POLL_INTERVAL)


def _private_pem() -> str:
    return KEY_A.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode("ascii")


# Explicit ids: the default ids would embed the documents, including a generated private key
# (B1-B4 remediation, AR-20261203-RELEASE-SECURITY-02).
INVALID_DOCUMENTS = [
    (_document(1, {"a": _entry(KEY_A)}, issuer="panasa-factory:other"), "issuer_mismatch"),
    (_document(1, {"a": _entry(KEY_A)}, format="v1"), "unknown_format"),
    (_document(0, {"a": _entry(KEY_A)}), "invalid_version"),
    (_document(1, {}), "key_count"),
    (_document(1, {f"k{i}": _entry(KEY_A) for i in range(9)}), "key_count"),
    (_document(1, {"a": _entry(KEY_A, alg="ES256")}), "algorithm_not_allowed"),
    (
        _document(1, {"a": _entry(KEY_A, public_key_pem=_private_pem())}),
        "private_key_not_allowed",
    ),
    (
        _document(1, {"a": _entry(ec.generate_private_key(ec.SECP256R1()))}),
        "key_type_does_not_match_algorithm",
    ),
    (
        _document(1, {"a": _entry(KEY_A, not_before=(T0 + timedelta(days=60)).isoformat())}),
        "invalid_key_window",
    ),
    (_document(1, {"a": _entry(KEY_A)}, not_after="2026-11-10T12:00:00"), "invalid_not_after"),
    (_document(1, {"a": _entry(KEY_A)}, extra=1), "invalid_document"),
    (b"\xff", "unparsable"),
]


@pytest.mark.parametrize(
    "raw, reason",
    INVALID_DOCUMENTS,
    ids=[f"{n}-{reason}" for n, (_, reason) in enumerate(INVALID_DOCUMENTS)],
)
def test_invalid_documents_are_refused_with_a_security_alert(raw: bytes, reason: str) -> None:
    cache = TrustCache(ISSUER)
    assert cache.offer(_document(1, {"b": _entry(KEY_B)}), T0).accepted
    offer = cache.offer(raw, T0)
    assert (offer.accepted, offer.reason, offer.security_alert) == (False, reason, True)
    assert cache.key("b", T0) is not None  # the last good document is kept


def test_trust_v2_is_not_wired_into_the_service() -> None:
    """D4: local validation only. No service module imports it."""
    package = Path(panasa_decision_authority.__file__).parent
    for module in package.glob("*.py"):
        if module.name in (  # unwired
            "trust_v2.py",
            "trust_distribution.py",
            "trust_signed.py",
            "trust_floor.py",
        ):
            continue
        tree = ast.parse(module.read_text(encoding="utf-8"))
        imported = {
            node.module or "" for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)
        } | {
            alias.name
            for node in ast.walk(tree)
            if isinstance(node, ast.Import)
            for alias in node.names
        }
        assert not any("trust_v2" in name for name in imported), module.name
