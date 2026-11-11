"""PV-K1 ACCEPTANCE TESTS against REAL AWS KMS in the customer's target account.

SKIPPED unless ``PANASA_PV_K1_CONFIG`` names a PV-K1 configuration file (``pv_k1.run``
format, plus ``signer_bindings`` for the round trip). They never run in the local gate, and
passing local tests never closes PV-K1: only a report from these tests, run by or with the
customer in the target account after separate approval, can.

What they accept:

1. ``pv_k1.run``: every key's metadata, binding tags, offered algorithm (Ed25519 availability
   in the region), default-deny key policy, signer DryRun permitted, unauthorised DryRun
   denied, and one live signature verifying locally with the right encoding (DER ECDSA proves
   ``MessageType=DIGEST`` is single-hash; raw 64-byte Ed25519).
2. ``KmsBoundSigner`` start-up against the real keys (ARN, origin, region, spec, pinning).

The report is written next to the configuration (``pv_k1_report.json``): ids, ARNs and
PASS/FAIL only."""

import json
import os
from pathlib import Path
from typing import Any

import pytest
from panasa_runtime_core.config import SignatureAlgorithm
from panasa_runtime_core.registry.descriptors import RuntimeEnvironment

from panasa_providers_aws import _sdk
from panasa_providers_aws.kms_bound_signing import (
    FileSequenceLedger,
    FileSigningAudit,
    KeyBinding,
    KmsBoundSigner,
    Purpose,
)
from panasa_providers_aws.pv_k1 import run

CONFIG = os.environ.get("PANASA_PV_K1_CONFIG")
pytestmark = pytest.mark.skipif(
    not CONFIG, reason="PV-K1 needs the customer target account (PANASA_PV_K1_CONFIG)"
)


def _config() -> dict[str, Any]:
    assert CONFIG
    data: dict[str, Any] = json.loads(Path(CONFIG).read_text(encoding="utf-8"))
    return data


def test_pv_k1_every_key_passes_in_the_target_account() -> None:
    config = _config()
    report = run(config, lambda profile: _sdk.kms_client_for_profile(profile, config["region"]))
    out = Path(CONFIG or ".").with_name("pv_k1_report.json")
    out.write_text(json.dumps(report, indent=2, sort_keys=True), encoding="utf-8")
    failed = [
        (k["key_id"], c["name"], c["detail"])
        for k in report["keys"]
        for c in k["checks"]
        if not c["passed"]
    ]
    assert report["passed"], failed
    assert config.get("live_sign"), "PV-K1 acceptance requires live_sign=true"


def test_the_bound_signer_starts_against_the_real_keys(tmp_path: Path) -> None:
    config = _config()
    bindings = [
        KeyBinding(
            key_id=entry["binding"]["key_id"],
            key_arn=entry["binding"]["key_arn"],
            purpose=Purpose(entry["binding"]["purpose"]),
            tenant_id=entry["binding"]["tenant_id"],
            environment=RuntimeEnvironment(entry["binding"]["environment"]),
            algorithm=SignatureAlgorithm(entry["binding"]["algorithm"]),
        )
        for entry in config["keys"]
    ]
    KmsBoundSigner(
        _sdk.kms_client_for_profile(config.get("reader_profile"), config["region"]),
        bindings,
        account_id=config["account_id"],
        region=config["region"],
        audit=FileSigningAudit(tmp_path / "audit.jsonl"),
        ledger=FileSequenceLedger(tmp_path / "ledger.json"),
        principal_id="pv-k1",
    )
