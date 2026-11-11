"""PV-K1: target-account validation of the K-1 signing keys (D16-C, 2026-11-11).
PREPARED, NEVER RUN: it needs the customer's target account and separate approval. Run by the
customer (or with them), read-only except an optional single signature over a fixed,
domain-separated validation message that no verifier accepts as an item.

For each configured key it records PASS/FAIL evidence for:

1. key metadata: ARN, account and region; enabled; ``SIGN_VERIFY``; the expected key spec;
   not multi-region; origin ``AWS_KMS``/``AWS_CLOUDHSM``; tags binding purpose, tenant,
   environment and key id;
2. the public key: DER SubjectPublicKeyInfo of the expected type; the expected signing
   algorithm offered (this is where Ed25519 availability in the region is confirmed);
3. the key policy (``analyze_key_policy``): only the bound signer may sign, every other
   principal is explicitly denied, the algorithm and message type are pinned, other accounts
   are denied, no wildcard allow;
4. permissions in practice: the signer's ``Sign`` with ``DryRun`` is permitted
   (``DryRunOperationException``) and an UNAUTHORISED principal's is denied
   (``AccessDeniedException``): cross-account and wrong-role refusal;
5. optionally (``live_sign``): one real signature, which must verify locally with the
   exported key and have the expected encoding (raw 64-byte Ed25519 / DER ECDSA). For ECDSA it
   also proves ``MessageType=DIGEST`` is single-hash (the emulator double-hashes).

The report holds ids, ARNs and PASS/FAIL details only, never key material or signatures."""

import argparse
import hashlib
import json
import sys
from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Final

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.serialization import load_der_public_key
from panasa_runtime_core.config import SignatureAlgorithm

from panasa_providers_aws import _sdk
from panasa_providers_aws.kms_bound_signing import (
    ALLOWED_ORIGINS,
    KEY_ARN,
    KMS_PROFILES,
    KeyBinding,
)

PV_DOMAIN: Final = b"panasa.pv-k1.validation.v1\n"
"""Domain of the validation message: no verifier accepts it as an item."""
TAG_PURPOSE: Final = "panasa:purpose"
TAG_TENANT: Final = "panasa:tenant"
TAG_ENVIRONMENT: Final = "panasa:environment"
TAG_KEY_ID: Final = "panasa:key-id"


@dataclass(frozen=True, slots=True)
class Check:
    name: str
    passed: bool
    detail: str = ""


def _as_list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else [value]


def _principals(statement: Mapping[str, Any]) -> list[str]:
    principal = statement.get("Principal")
    if principal == "*":
        return ["*"]
    if isinstance(principal, dict):
        return [str(p) for p in _as_list(principal.get("AWS", []))]
    return []


def _actions(statement: Mapping[str, Any]) -> set[str]:
    return {str(a) for a in _as_list(statement.get("Action", []))}


def _covers_sign(actions: set[str]) -> bool:
    return bool(actions & {"kms:Sign", "kms:*", "*"})


def _condition(statement: Mapping[str, Any], operator: str, key: str) -> list[str]:
    block = statement.get("Condition", {}).get(operator, {})
    return [str(v) for v in _as_list(block.get(key, []))]


def analyze_key_policy(
    policy: Mapping[str, Any],
    *,
    signer_role_arn: str,
    account_id: str,
    signing_algorithm: str,
    message_type: str,
) -> list[Check]:
    """Static default-deny analysis of one signing key's policy."""
    statements = [s for s in _as_list(policy.get("Statement", [])) if isinstance(s, dict)]
    allows = [s for s in statements if s.get("Effect") == "Allow"]
    denies = [s for s in statements if s.get("Effect") == "Deny"]
    sign_allows = [s for s in allows if _covers_sign(_actions(s))]
    checks = [
        Check(
            "signer_allowed_to_sign",
            any(_principals(s) == [signer_role_arn] for s in sign_allows),
        ),
        Check(
            "no_other_principal_allowed_to_sign",
            all(_principals(s) == [signer_role_arn] for s in sign_allows),
            "every Allow covering kms:Sign names exactly the signer role",
        ),
        Check(
            "no_wildcard_principal_allow",
            not any("*" in _principals(s) for s in allows),
        ),
        Check(
            "sign_denied_to_every_other_principal",
            any(
                _covers_sign(_actions(s))
                and "*" in _principals(s)
                and _condition(s, "ArnNotEquals", "aws:PrincipalArn") == [signer_role_arn]
                for s in denies
            ),
        ),
        Check(
            "signing_algorithm_pinned",
            any(
                _covers_sign(_actions(s))
                and _condition(s, "StringNotEquals", "kms:SigningAlgorithm") == [signing_algorithm]
                for s in denies
            ),
        ),
        Check(
            "message_type_pinned",
            any(
                _covers_sign(_actions(s))
                and _condition(s, "StringNotEquals", "kms:MessageType") == [message_type]
                for s in denies
            ),
        ),
        Check(
            "other_accounts_denied",
            any(
                "*" in _principals(s)
                and _actions(s) & {"kms:*", "*"}
                and _condition(s, "StringNotEquals", "kms:CallerAccount") == [account_id]
                for s in denies
            ),
        ),
    ]
    return checks


def _code(exc: BaseException) -> str:
    return _sdk.error_code(exc) or type(exc).__name__


def _dry_run(client: Any, binding: KeyBinding) -> str:
    profile = KMS_PROFILES[binding.algorithm]
    message = PV_DOMAIN + binding.key_arn.encode()
    if profile.message_type == "DIGEST":
        message = hashlib.sha256(message).digest()
    try:
        client.sign(
            KeyId=binding.key_arn,
            Message=message,
            MessageType=profile.message_type,
            SigningAlgorithm=profile.signing_algorithm,
            DryRun=True,
        )
    except Exception as exc:
        return _code(exc)
    return "no_error"  # a real KMS always answers DryRun with an error code


def validate_key(
    kms: Any,
    binding: KeyBinding,
    *,
    account_id: str,
    region: str,
    signer_role_arn: str,
    signer_kms: Any | None = None,
    unauthorised_kms: Any | None = None,
    live_sign: bool = False,
) -> dict[str, Any]:
    profile = KMS_PROFILES[binding.algorithm]
    checks: list[Check] = []
    match = KEY_ARN.fullmatch(binding.key_arn)
    checks.append(
        Check(
            "key_arn_in_target_account_and_region",
            bool(match) and match.group(3) == account_id and match.group(2) == region
            if match
            else False,
        )
    )
    public_key: Any = None
    try:
        meta = kms.describe_key(KeyId=binding.key_arn)["KeyMetadata"]
        spec = meta.get("KeySpec", meta.get("CustomerMasterKeySpec"))
        checks += [
            Check("key_enabled", meta.get("KeyState") == "Enabled", str(meta.get("KeyState"))),
            Check("key_usage_sign_verify", meta.get("KeyUsage") == "SIGN_VERIFY"),
            Check("key_spec", spec == profile.key_spec, f"{spec} (expected {profile.key_spec})"),
            Check("single_region", not meta.get("MultiRegion")),
            Check("origin", meta.get("Origin") in ALLOWED_ORIGINS, str(meta.get("Origin"))),
        ]
        tags = {
            t["TagKey"]: t["TagValue"]
            for t in kms.list_resource_tags(KeyId=binding.key_arn).get("Tags", [])
        }
        expected = {
            TAG_PURPOSE: binding.purpose.value,
            TAG_TENANT: binding.tenant_id,
            TAG_ENVIRONMENT: binding.environment.value,
            TAG_KEY_ID: binding.key_id,
        }
        checks.append(
            Check(
                "binding_tags",
                all(tags.get(k) == v for k, v in expected.items()),
                ", ".join(f"{k}={tags.get(k)}" for k in expected),
            )
        )
        public = kms.get_public_key(KeyId=binding.key_arn)
        checks.append(
            Check(
                "public_key_names_the_key",
                public.get("KeyId") == binding.key_arn,
                "KMS documents the key ARN here; record what the account returns",
            )
        )
        checks.append(
            Check(
                "signing_algorithm_offered",
                profile.signing_algorithm in (public.get("SigningAlgorithms") or []),
                f"{profile.signing_algorithm} in {public.get('SigningAlgorithms')}",
            )
        )
        public_key = load_der_public_key(bytes(public["PublicKey"]))
        expected_type = (
            isinstance(public_key, ed25519.Ed25519PublicKey)
            if binding.algorithm is SignatureAlgorithm.ED25519
            else isinstance(public_key, ec.EllipticCurvePublicKey)
            and isinstance(public_key.curve, ec.SECP256R1)
        )
        checks.append(Check("public_key_type", expected_type))
        policy = json.loads(
            kms.get_key_policy(KeyId=binding.key_arn, PolicyName="default")["Policy"]
        )
        checks += analyze_key_policy(
            policy,
            signer_role_arn=signer_role_arn,
            account_id=account_id,
            signing_algorithm=profile.signing_algorithm,
            message_type=profile.message_type,
        )
    except Exception as exc:
        checks.append(Check("kms_read", False, _code(exc)))
    if signer_kms is not None:
        result = _dry_run(signer_kms, binding)
        checks.append(
            Check("signer_dry_run_permitted", result == "DryRunOperationException", result)
        )
    if unauthorised_kms is not None:
        result = _dry_run(unauthorised_kms, binding)
        checks.append(
            Check("unauthorised_principal_denied", result == "AccessDeniedException", result)
        )
    if live_sign and signer_kms is not None and public_key is not None:
        checks.append(_live_sign(signer_kms, binding, public_key))
    return {
        "key_id": binding.key_id,
        "key_arn": binding.key_arn,
        "purpose": binding.purpose.value,
        "tenant_id": binding.tenant_id,
        "environment": binding.environment.value,
        "algorithm": binding.algorithm.value,
        "checks": [asdict(c) for c in checks],
        "passed": all(c.passed for c in checks),
    }


def _live_sign(client: Any, binding: KeyBinding, public_key: Any) -> Check:
    profile = KMS_PROFILES[binding.algorithm]
    payload = PV_DOMAIN + binding.key_arn.encode()
    message = hashlib.sha256(payload).digest() if profile.message_type == "DIGEST" else payload
    try:
        signature = bytes(
            client.sign(
                KeyId=binding.key_arn,
                Message=message,
                MessageType=profile.message_type,
                SigningAlgorithm=profile.signing_algorithm,
            )["Signature"]
        )
        if binding.algorithm is SignatureAlgorithm.ED25519:
            encoding_ok = len(signature) == 64
            public_key.verify(signature, payload)
        else:
            encoding_ok = signature[:1] == b"\x30"
            public_key.verify(signature, payload, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        return Check("live_signature_verifies", False, "signature_does_not_verify_over_payload")
    except Exception as exc:
        return Check("live_signature_verifies", False, _code(exc))
    return Check(
        "live_signature_verifies", encoding_ok, "encoding ok" if encoding_ok else "encoding"
    )


def run(config: Mapping[str, Any], make_client: Callable[[str | None], Any]) -> dict[str, Any]:
    """``config``: ``{"account_id", "region", "live_sign", "keys": [{"binding": {...},
    "signer_role_arn", "signer_profile", "unauthorised_profile"}]}``. ``make_client(profile)``
    returns a KMS client for a named credential profile (None: the default)."""
    from panasa_runtime_core.registry.descriptors import RuntimeEnvironment

    from panasa_providers_aws.kms_bound_signing import Purpose

    results = []
    reader = make_client(config.get("reader_profile"))
    for entry in config["keys"]:
        b = entry["binding"]
        binding = KeyBinding(
            key_id=b["key_id"],
            key_arn=b["key_arn"],
            purpose=Purpose(b["purpose"]),
            tenant_id=b["tenant_id"],
            environment=RuntimeEnvironment(b["environment"]),
            algorithm=SignatureAlgorithm(b["algorithm"]),
        )
        results.append(
            validate_key(
                reader,
                binding,
                account_id=config["account_id"],
                region=config["region"],
                signer_role_arn=entry["signer_role_arn"],
                signer_kms=make_client(entry["signer_profile"])
                if entry.get("signer_profile")
                else None,
                unauthorised_kms=make_client(entry["unauthorised_profile"])
                if entry.get("unauthorised_profile")
                else None,
                live_sign=bool(config.get("live_sign")),
            )
        )
    return {
        "validation": "PV-K1",
        "account_id": config["account_id"],
        "region": config["region"],
        "keys": results,
        "passed": bool(results) and all(r["passed"] for r in results),
    }


def main(argv: list[str] | None = None) -> int:  # pragma: no cover - needs a real account
    parser = argparse.ArgumentParser(description="PV-K1 target-account key validation")
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)
    config = json.loads(args.config.read_text(encoding="utf-8"))

    def make_client(profile: str | None) -> Any:
        return _sdk.kms_client_for_profile(profile, config["region"])

    report = run(config, make_client)
    args.out.write_text(json.dumps(report, indent=2, sort_keys=True), encoding="utf-8")
    return 0 if report["passed"] else 1


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
