"""D16-E G2 / W8: the container vulnerability gate (fail closed, CVE-specific signed exceptions).

    python -m panasa_providers_aws.vuln_gate --report grype.json \\
        --image-repository panasa/agent-runtime --image-digest sha256:<id> \\
        [--exceptions register.json] [--trust trust.json]

Build/CI tooling only: it is in no product image (the runtime, Factory and Decision Authority
locks do not contain this package) and it never contacts AWS or the network. It lives here
because this package is the deployment-provider package, already locks ``cryptography`` and its
tests run in ``deploy/local/run_gate.py``.

Rules, evaluated over a grype JSON report (``grype -o json``):

1. any CRITICAL finding FAILS; it can never be excepted;
2. any HIGH finding with a fix available (grype ``fix.state == "fixed"`` or listed fix
   versions) FAILS; it can never be excepted;
3. a HIGH finding without an available fix (``wont-fix``, ``not-fixed``, ``unknown``) passes ONLY
   if a valid exception matches it EXACTLY: vulnerability id + package name + installed
   version + the image repository AND digest being gated;
4. Medium, Low, Negligible and Unknown severities are reported, not gated.

An exception register is valid only if ALL hold, otherwise the WHOLE gate FAILS (even if no
finding needs an exception): known format and fields only (unknown fields refused);
``status == "APPROVED"``; an Ed25519 signature over the canonical register bytes (the register
without ``signature``, JSON with sorted keys, no whitespace, UTF-8) by a key listed in the
pinned trust file (public keys only); every entry has an approver identity, a justification,
``approved_at`` not in the future, ``expires_at`` in the future and at most 90 days after
``approved_at``; no duplicate entries. Any parse error FAILS.

The CLI prints one JSON decision document (reason codes, counts, finding identifiers; no
secrets) and exits 0 only on PASS (1 = FAIL, 2 = usage)."""

import argparse
import base64
import binascii
import json
import sys
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Final

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import load_pem_public_key

REGISTER_FORMAT: Final = "panasa-vulnerability-exceptions/v1"
TRUST_FORMAT: Final = "panasa-vulnerability-exception-trust/v1"
MAX_VALIDITY: Final = timedelta(days=90)
REGISTER_FIELDS: Final = frozenset({"format", "status", "register_id", "entries", "signature"})
ENTRY_FIELDS: Final = frozenset(
    {
        "vulnerability_id",
        "package",
        "installed_version",
        "scope",
        "reachability",
        "justification",
        "approver",
        "approved_at",
        "expires_at",
    }
)
SCOPE_FIELDS: Final = frozenset({"repository", "digest"})
SIGNATURE_FIELDS: Final = frozenset({"algorithm", "key_id", "value"})
TRUST_FIELDS: Final = frozenset({"format", "keys"})
REACHABILITY: Final = frozenset({"loaded", "present-not-loaded"})
NO_FIX_STATES: Final = frozenset({"wont-fix", "not-fixed", "unknown", ""})
SEVERITIES: Final = ("Critical", "High", "Medium", "Low", "Negligible", "Unknown")


class GateInputError(ValueError):
    """A malformed report, register or trust file: the gate fails closed."""


@dataclass(frozen=True, slots=True)
class Finding:
    vulnerability_id: str
    package: str
    installed_version: str
    severity: str
    fix_available: bool

    def key(self) -> tuple[str, str, str]:
        return (self.vulnerability_id, self.package, self.installed_version)


@dataclass(frozen=True, slots=True)
class ExceptionEntry:
    vulnerability_id: str
    package: str
    installed_version: str
    repository: str
    digest: str
    reachability: str
    justification: str
    approver: str
    approved_at: datetime
    expires_at: datetime


@dataclass
class Decision:
    passed: bool
    reasons: list[str] = field(default_factory=list)
    counts: dict[str, int] = field(default_factory=dict)
    blocking: list[dict[str, str]] = field(default_factory=list)
    excepted: list[dict[str, str]] = field(default_factory=list)

    def document(self) -> dict[str, Any]:
        return {
            "decision": "PASS" if self.passed else "FAIL",
            "reasons": sorted(set(self.reasons)),
            "counts": self.counts,
            "blocking": self.blocking,
            "excepted": self.excepted,
        }


# --- canonical bytes and signatures --------------------------------------------------------


def canonical_register_bytes(register: Mapping[str, Any]) -> bytes:
    """The bytes the register signature covers: everything but ``signature``."""
    body = {k: v for k, v in register.items() if k != "signature"}
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def load_trust(document: Any) -> dict[str, Ed25519PublicKey]:
    if not isinstance(document, dict) or set(document) != TRUST_FIELDS:
        raise GateInputError("trust_fields")
    if document["format"] != TRUST_FORMAT or not isinstance(document["keys"], dict):
        raise GateInputError("trust_format")
    keys: dict[str, Ed25519PublicKey] = {}
    for key_id, pem in document["keys"].items():
        if not isinstance(key_id, str) or not key_id or not isinstance(pem, str):
            raise GateInputError("trust_key_entry")
        if "PRIVATE" in pem:
            raise GateInputError("trust_contains_private_key")
        try:
            key = load_pem_public_key(pem.encode("ascii"))
        except (ValueError, TypeError, UnicodeEncodeError):
            raise GateInputError("trust_key_unreadable") from None
        if not isinstance(key, Ed25519PublicKey):
            raise GateInputError("trust_key_not_ed25519")
        keys[key_id] = key
    return keys


def _timestamp(value: Any, name: str) -> datetime:
    if not isinstance(value, str) or not value.endswith("Z"):
        raise GateInputError(f"entry_{name}_not_utc")
    try:
        parsed = datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError:
        raise GateInputError(f"entry_{name}_invalid") from None
    return parsed


def _text(entry: Mapping[str, Any], name: str) -> str:
    value = entry[name]
    if not isinstance(value, str) or not value.strip():
        raise GateInputError(f"entry_{name}_missing")
    return value


def load_register(
    document: Any, trust: Mapping[str, Ed25519PublicKey], now: datetime
) -> list[ExceptionEntry]:
    """Validate a register completely or raise ``GateInputError`` (fail closed)."""
    if not isinstance(document, dict) or set(document) != REGISTER_FIELDS:
        raise GateInputError("register_fields")
    if document["format"] != REGISTER_FORMAT:
        raise GateInputError("register_format")
    if document["status"] != "APPROVED":
        raise GateInputError("register_not_approved")
    if not isinstance(document["register_id"], str) or not document["register_id"]:
        raise GateInputError("register_id_missing")
    signature = document["signature"]
    if not isinstance(signature, dict) or set(signature) != SIGNATURE_FIELDS:
        raise GateInputError("signature_missing")
    if signature["algorithm"] != "ED25519":
        raise GateInputError("signature_algorithm")
    key = trust.get(signature["key_id"]) if isinstance(signature["key_id"], str) else None
    if key is None:
        raise GateInputError("signature_key_not_trusted")
    try:
        raw = base64.b64decode(signature["value"], validate=True)
        key.verify(raw, canonical_register_bytes(document))
    except (InvalidSignature, binascii.Error, TypeError, ValueError):
        raise GateInputError("signature_invalid") from None
    entries = document["entries"]
    if not isinstance(entries, list):
        raise GateInputError("register_entries")
    result: list[ExceptionEntry] = []
    seen: set[tuple[str, str, str, str, str]] = set()
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) != ENTRY_FIELDS:
            raise GateInputError("entry_fields")
        scope = entry["scope"]
        if not isinstance(scope, dict) or set(scope) != SCOPE_FIELDS:
            raise GateInputError("entry_scope_fields")
        approved_at = _timestamp(entry["approved_at"], "approved_at")
        expires_at = _timestamp(entry["expires_at"], "expires_at")
        if approved_at > now:
            raise GateInputError("entry_approved_in_future")
        if expires_at <= approved_at or expires_at - approved_at > MAX_VALIDITY:
            raise GateInputError("entry_validity_exceeds_90_days")
        if expires_at <= now:
            raise GateInputError("entry_expired")
        if entry["reachability"] not in REACHABILITY:
            raise GateInputError("entry_reachability")
        item = ExceptionEntry(
            vulnerability_id=_text(entry, "vulnerability_id"),
            package=_text(entry, "package"),
            installed_version=_text(entry, "installed_version"),
            repository=_text(scope, "repository"),
            digest=_text(scope, "digest"),
            reachability=entry["reachability"],
            justification=_text(entry, "justification"),
            approver=_text(entry, "approver"),
            approved_at=approved_at,
            expires_at=expires_at,
        )
        identity = (
            item.vulnerability_id,
            item.package,
            item.installed_version,
            item.repository,
            item.digest,
        )
        if identity in seen:
            raise GateInputError("entry_duplicate")
        seen.add(identity)
        result.append(item)
    return result


# --- the report -----------------------------------------------------------------------------


def parse_report(document: Any) -> list[Finding]:
    if not isinstance(document, dict) or not isinstance(document.get("matches"), list):
        raise GateInputError("report_matches")
    findings: dict[tuple[str, str, str], Finding] = {}
    for match in document["matches"]:
        try:
            vulnerability, artifact = match["vulnerability"], match["artifact"]
            vid, severity = vulnerability["id"], vulnerability.get("severity", "Unknown")
            package, version = artifact["name"], artifact["version"]
            fix = vulnerability.get("fix") or {}
            state, versions = fix.get("state", ""), fix.get("versions") or []
        except (KeyError, TypeError, AttributeError):
            raise GateInputError("report_match_malformed") from None
        if not all(isinstance(v, str) for v in (vid, severity, package, version, state)):
            raise GateInputError("report_match_malformed")
        if not isinstance(versions, list) or severity not in SEVERITIES:
            raise GateInputError("report_match_malformed")
        fix_available = state == "fixed" or bool(versions)
        if not fix_available and state not in NO_FIX_STATES:
            raise GateInputError("report_fix_state_unknown")
        finding = Finding(vid, package, version, severity, fix_available)
        previous = findings.get(finding.key())
        # the same CVE/package/version may be matched more than once: keep the strictest view
        if previous is None or (finding.fix_available and not previous.fix_available):
            findings[finding.key()] = finding
    return list(findings.values())


def evaluate(
    report: Any,
    *,
    repository: str,
    digest: str,
    register: Any | None,
    trust: Any | None,
    now: datetime | None = None,
) -> Decision:
    """The gate. Any input problem is a FAIL with a reason code, never an exception."""
    now = now or datetime.now(UTC)
    decision = Decision(passed=False)
    if not repository or not digest:
        decision.reasons.append("image_scope_missing")
        return decision
    try:
        findings = parse_report(report)
    except GateInputError as error:
        decision.reasons.append(str(error))
        return decision
    decision.counts = dict(Counter(f.severity for f in findings))
    exceptions: list[ExceptionEntry] = []
    if register is not None:
        try:
            keys = load_trust(trust)
            exceptions = load_register(register, keys, now)
        except GateInputError as error:
            decision.reasons.append(str(error))
            return decision
    allowed = {
        (e.vulnerability_id, e.package, e.installed_version): e
        for e in exceptions
        if e.repository == repository and e.digest == digest
    }
    for finding in sorted(findings, key=lambda f: f.key()):
        ident = {
            "vulnerability_id": finding.vulnerability_id,
            "package": finding.package,
            "installed_version": finding.installed_version,
            "severity": finding.severity,
        }
        if finding.severity == "Critical":
            decision.blocking.append({**ident, "rule": "critical_never_exceptable"})
        elif finding.severity == "High" and finding.fix_available:
            decision.blocking.append({**ident, "rule": "high_fix_available_never_exceptable"})
        elif finding.severity == "High":
            match = allowed.get(finding.key())
            if match is None:
                decision.blocking.append({**ident, "rule": "high_no_fix_without_valid_exception"})
            else:
                decision.excepted.append({**ident, "expires_at": match.expires_at.isoformat()})
    decision.reasons.extend(b["rule"] for b in decision.blocking)
    decision.passed = not decision.blocking and not decision.reasons
    return decision


# --- CLI --------------------------------------------------------------------------------------


def _read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="panasa_providers_aws.vuln_gate")
    parser.add_argument("--report", required=True, type=Path)
    parser.add_argument("--image-repository", required=True)
    parser.add_argument("--image-digest", required=True)
    parser.add_argument("--exceptions", type=Path)
    parser.add_argument("--trust", type=Path)
    try:
        args = parser.parse_args(argv)
    except SystemExit:
        return 2
    try:
        report = _read_json(args.report)
        register = _read_json(args.exceptions) if args.exceptions else None
        trust = _read_json(args.trust) if args.trust else None
    except (OSError, ValueError):
        print(json.dumps({"decision": "FAIL", "reasons": ["input_unreadable"]}))
        return 1
    if register is not None and trust is None:
        print(json.dumps({"decision": "FAIL", "reasons": ["trust_missing"]}))
        return 1
    decision = evaluate(
        report,
        repository=args.image_repository,
        digest=args.image_digest,
        register=register,
        trust=trust,
    )
    print(json.dumps(decision.document(), indent=2, sort_keys=True))
    return 0 if decision.passed else 1


if __name__ == "__main__":
    sys.exit(main())


__all__ = [
    "MAX_VALIDITY",
    "REGISTER_FORMAT",
    "TRUST_FORMAT",
    "Decision",
    "GateInputError",
    "canonical_register_bytes",
    "evaluate",
    "load_register",
    "load_trust",
    "main",
    "parse_report",
]
