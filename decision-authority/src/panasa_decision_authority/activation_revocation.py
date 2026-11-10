"""Customer-signed activation REVOCATIONS (D16-C D3, 2026-11-10; migration 0022).

The customer's approval system withdraws an activation it signed earlier by signing an
``ActivationRevocation`` with a key from the SAME customer trust anchors (the Decision
Authority's ``PANASA_DA_ACTIVATION_TRUST``). A revocation names the exact activation it
withdraws by ``activation_digest`` (``panasa_runtime_core.config.activation.activation_digest``
of the signed record) and takes effect from ``effective_from``:

* work that ran at or after ``effective_from`` (with the runtime's clock skew, judged
  conservatively towards the revocation) is no longer authorised by that activation;
* work that ran before it remains resolvable under it (a planned retirement);
* to withdraw an approval entirely (e.g. it was issued in error), the customer sets
  ``effective_from`` at or before the activation's ``approved_at``.

Only a revocation the Decision Authority itself verifies counts. A row that does not parse,
names another tenant, agent, version or environment, or is not signed by a trusted,
unrevoked key is ignored: it cannot have come from the customer, and ignoring it can never
widen what is authorised. Revocations are append-only and are never undone; re-authorising
the same version needs a NEW activation record (another digest).

The signed bytes are domain-separated from activation records
(``REVOCATION_DOMAIN`` + canonical JSON), so a signature over one can never verify as the
other. No key material and no signing exist in this service: it only verifies."""

import hashlib
import json
from typing import Annotated, Final, Literal

from panasa_runtime_core.config.activation import SignatureAlgorithm
from panasa_runtime_core.contracts.common import AgentId, CoreModel, Identifier, TenantId
from panasa_runtime_core.registry.descriptors import RuntimeEnvironment
from pydantic import AwareDatetime, PositiveInt, StringConstraints

REVOCATION_SCHEMA_VERSION: Final = "1"
REVOCATION_DOMAIN: Final = b"panasa.activation-revocation.v1\n"
MAX_SIGNED_LENGTH: Final = 16384  # the column limit (0021, 0022)

Digest = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]


class ActivationRevocation(CoreModel):
    revocation_schema_version: Literal["1"] = REVOCATION_SCHEMA_VERSION
    tenant_id: TenantId
    agent_id: AgentId
    version: PositiveInt
    environment: RuntimeEnvironment
    activation_digest: Digest
    """The exact activation withdrawn (``activation_digest`` of its record)."""
    effective_from: AwareDatetime
    revoked_by_ref: Identifier
    revoked_at: AwareDatetime
    reason_code: Identifier
    """A short code from the customer's change process; never free text or personal data."""
    key_id: Identifier
    """Selects a key from the verifier's configuration; never a source of trust."""


class SignedActivationRevocation(CoreModel):
    revocation: ActivationRevocation
    algorithm: SignatureAlgorithm
    signature_b64: Annotated[
        str, StringConstraints(min_length=1, max_length=1024, pattern=r"^[A-Za-z0-9+/=]+$")
    ]


def canonical_revocation_payload(revocation: ActivationRevocation) -> bytes:
    """The exact bytes that are signed: the domain label, then UTF-8 JSON with sorted keys and
    no whitespace."""
    return REVOCATION_DOMAIN + json.dumps(
        revocation.model_dump(mode="json"),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def revocation_digest(revocation: ActivationRevocation) -> str:
    """SHA-256 (hex) of the canonical revocation payload."""
    return hashlib.sha256(canonical_revocation_payload(revocation)).hexdigest()


__all__ = [
    "MAX_SIGNED_LENGTH",
    "REVOCATION_DOMAIN",
    "ActivationRevocation",
    "SignedActivationRevocation",
    "canonical_revocation_payload",
    "revocation_digest",
]
