"""LOCAL (development and test) runtime-to-runtime delegation over loopback HTTP.

- ``HttpDelegationTransport``: the parent's ``DelegationProvider``. It POSTs exactly the
  signed call (``encode_call``: operation, assertion, request body) to the specialist
  runtime's ``POST /delegations``. The parent's ``SecurityContext`` is never sent. Only
  ``http://127.0.0.1`` / ``http://localhost`` / ``http://[::1]`` endpoints are accepted, so
  LOCAL_MOCK makes no outbound connection. Standard library only (no ``certifi``).
- ``write_trust_file`` / ``trust_from_file``: the orchestrator's PUBLIC verification key,
  handed to specialist runtimes by the local deployer. The private key never leaves the
  orchestrator's data directory.
"""

import asyncio
import json
import urllib.error
import urllib.request
from collections.abc import Mapping
from pathlib import Path
from typing import Final
from urllib.parse import urlsplit

from agent_harness.delegation_signing import delegation_trust_domain
from agent_harness.signing import AsymmetricSignatureVerifier, TrustAnchor
from panasa_runtime_core.config import SignatureAlgorithm
from panasa_runtime_core.contracts import SecurityContext
from panasa_runtime_core.contracts.delegation import (
    DelegationAssertion,
    DelegationOperation,
    DelegationRequest,
    DelegationResult,
    TenantKeyTrustDomain,
)
from panasa_runtime_core.contracts.lineage import SpecialistPin
from panasa_runtime_core.registry import RuntimeEnvironment

from panasa_providers_local.delegation import LocalDelegationSigner, encode_call

LOOPBACK_HOSTS: Final = frozenset({"127.0.0.1", "localhost", "::1"})
MAX_REPLY_BYTES: Final = 256 * 1024
DELEGATIONS_PATH: Final = "/delegations"


def _pin_key(pin: SpecialistPin) -> tuple[str, int, str]:
    return (pin.agent_id, pin.version, pin.definition_hash)


def loopback_url(url: str) -> str:
    """Refuse anything but plain HTTP to a loopback host (LOCAL modes only)."""
    parts = urlsplit(url)
    if parts.scheme != "http" or parts.hostname not in LOOPBACK_HOSTS or parts.port is None:
        raise ValueError("local delegation endpoints must be http://<loopback>:<port>")
    if parts.path not in ("", "/") or parts.query or parts.fragment or parts.username:
        raise ValueError("local delegation endpoints are a bare origin")
    return f"http://{parts.netloc}"


class HttpDelegationTransport:
    """``DelegationProvider`` to separate specialist runtime PROCESSES. Endpoints are
    bound to exact pins (agent, version, definition hash), so a request can only reach
    the runtime serving that pinned version."""

    def __init__(
        self, endpoints: Mapping[SpecialistPin, str], *, timeout_seconds: float = 30.0
    ) -> None:
        self._endpoints = {_pin_key(pin): loopback_url(url) for pin, url in endpoints.items()}
        self._timeout = timeout_seconds

    def _post(self, origin: str, body: bytes) -> bytes:
        # origin comes only from self._endpoints, each validated by loopback_url (http only)
        request = urllib.request.Request(  # noqa: S310 - scheme fixed to http by loopback_url
            origin + DELEGATIONS_PATH,
            data=body,
            method="POST",
            headers={"Content-Type": "application/json"},
        )
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))  # never a proxy
        with opener.open(request, timeout=self._timeout) as response:
            reply: bytes = response.read(MAX_REPLY_BYTES + 1)
        if len(reply) > MAX_REPLY_BYTES:
            raise ValueError("delegation reply too large")
        return reply

    async def _send(
        self,
        operation: DelegationOperation,
        assertion: DelegationAssertion,
        request: DelegationRequest | None,
    ) -> DelegationResult:
        origin = self._endpoints.get(_pin_key(assertion.claims.audience))
        if origin is None:
            raise ConnectionError("no runtime serves this specialist pin")
        body = encode_call(operation, assertion, request)
        try:
            reply = await asyncio.to_thread(self._post, origin, body)
        except urllib.error.HTTPError as error:
            raise ConnectionError(f"specialist runtime refused: {error.code}") from None
        return DelegationResult.model_validate_json(reply)

    async def delegate(
        self,
        assertion: DelegationAssertion,
        request: DelegationRequest,
        security_context: SecurityContext,
    ) -> DelegationResult:
        return await self._send(DelegationOperation.DELEGATE, assertion, request)

    async def status(
        self, assertion: DelegationAssertion, security_context: SecurityContext
    ) -> DelegationResult:
        return await self._send(DelegationOperation.STATUS, assertion, None)

    async def cancel(
        self, assertion: DelegationAssertion, security_context: SecurityContext
    ) -> DelegationResult:
        return await self._send(DelegationOperation.CANCEL, assertion, None)


def write_trust_file(signer: LocalDelegationSigner, tenant_id: str, path: Path) -> None:
    """Write the orchestrator's PUBLIC key (never the private key) for specialists."""
    document = {
        "key_id": signer.key_id,
        "tenant_id": tenant_id,
        "algorithm": SignatureAlgorithm.ED25519.value,
        "public_key_pem": signer.public_key_pem().decode("ascii"),
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(document, sort_keys=True), encoding="utf-8")


def trust_from_file(paths: list[Path], environment: RuntimeEnvironment) -> TenantKeyTrustDomain:
    """A specialist's trust domain from one or more orchestrator public-key files."""
    anchors: list[TrustAnchor] = []
    tenants: dict[str, str] = {}
    for path in paths:
        document = json.loads(path.read_text(encoding="utf-8"))
        if set(document) != {"key_id", "tenant_id", "algorithm", "public_key_pem"}:
            raise ValueError("malformed delegation trust file")
        anchors.append(
            TrustAnchor(
                document["key_id"],
                SignatureAlgorithm(document["algorithm"]),
                document["public_key_pem"].encode("ascii"),
            )
        )
        tenants[document["key_id"]] = document["tenant_id"]
    return delegation_trust_domain(AsymmetricSignatureVerifier(anchors), tenants, environment)


__all__ = [
    "LOOPBACK_HOSTS",
    "HttpDelegationTransport",
    "loopback_url",
    "trust_from_file",
    "write_trust_file",
]
