"""TEST SUPPORT (D16-C D-B): a REAL Decision Authority process for a Factory under test.

A test CA issues the Decision Authority's server certificate and the Factory's client
certificate. The Decision Authority logs in with the tenant's DECIDER role on the Factory's
database and trusts the Factory key ring's public keys (the same trust document runtimes
get). The Factory reaches it only through ``PANASA_DA_*`` (mutual TLS)."""

import base64
import datetime
import ipaddress
import json
import os
import secrets
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Annotated, Any, Final, Literal

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from panasa_runtime_core.config.activation import (
    ActivationRecord,
    SignatureAlgorithm,
    SignedActivationRecord,
    canonical_activation_payload,
)
from panasa_runtime_core.contracts.common import CoreModel
from panasa_runtime_core.registry.descriptors import RuntimeEnvironment
from pydantic import AwareDatetime, PositiveInt, StringConstraints

from panasa_factory_api import operator_assertion
from panasa_factory_api.operator_assertion import FileKeyRing

REPO: Final = Path(__file__).resolve().parents[2]
DA_PYTHON: Final = (
    REPO
    / "decision-authority"
    / ".venv"
    / ("Scripts/python.exe" if sys.platform == "win32" else "bin/python")
)


def _cert(subject: str, key: Any, issuer: x509.Name, signer: Any, **usage: bool) -> Any:
    now = datetime.datetime.now(datetime.UTC)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject)])
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(issuer if usage else name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=not usage, path_length=None), critical=True)
    )
    if usage.get("server"):
        builder = builder.add_extension(
            x509.SubjectAlternativeName(
                [x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
            ),
            critical=False,
        ).add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
    if usage.get("client"):
        builder = builder.add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False
        )
    return builder.sign(signer, hashes.SHA256())


def _save(folder: Path, name: str, cert: Any, key: Any) -> None:
    (folder / f"{name}.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (folder / f"{name}.key").write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


CHECKPOINT_DOMAIN: Final = b"panasa.revocation-checkpoint.v1\n"


class _Checkpoint(CoreModel):
    """Mirror of the Decision Authority's ``RevocationCheckpoint`` (B-1): this test
    environment cannot import that package; the canonical bytes must be identical."""

    checkpoint_schema_version: Literal["1"] = "1"
    tenant_id: str
    environment: RuntimeEnvironment
    sequence: PositiveInt
    issued_at: AwareDatetime
    valid_until: AwareDatetime
    revocation_digests: list[Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]]
    issuer_ref: str
    key_id: str


class CustomerApprover:
    """The CUSTOMER's approval system (§4.2): signs activation records with a key the
    Factory does not hold; its public key is the Decision Authority's trust file."""

    def __init__(self) -> None:
        self.kid = "cust-" + secrets.token_hex(4)
        self.key = ed25519.Ed25519PrivateKey.generate()

    def trust_document(self) -> dict[str, Any]:
        pem = self.key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        return {
            "anchors": [
                {"key_id": self.kid, "algorithm": "ED25519", "public_key_pem": pem.decode()}
            ]
        }

    def checkpoint(self, tenant: str, sequence: int) -> str:
        """B-1 (0023): the customer's signed revocation checkpoint: nothing revoked."""
        issued = datetime.datetime.now(datetime.UTC)
        checkpoint = _Checkpoint(
            tenant_id=tenant,
            environment=RuntimeEnvironment.DEVELOPMENT,
            sequence=sequence,
            issued_at=issued,
            valid_until=issued + datetime.timedelta(minutes=55),
            revocation_digests=[],
            issuer_ref="approval-system",
            key_id=self.kid,
        )
        payload = CHECKPOINT_DOMAIN + json.dumps(
            checkpoint.model_dump(mode="json"),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
        return json.dumps(
            {
                "checkpoint": checkpoint.model_dump(mode="json"),
                "algorithm": "ED25519",
                "signature_b64": base64.b64encode(self.key.sign(payload)).decode("ascii"),
            }
        )

    def signed(self, tenant: str, agent: str, version: int, definition_hash: str) -> str:
        record = ActivationRecord.model_validate(
            {
                "tenant_id": tenant,
                "agent_id": agent,
                "version": version,
                "definition_hash": definition_hash,
                "environment": "development",
                "approved_by_ref": "cab-approval-1",
                "approved_at": "2026-01-01T00:00:00+00:00",
                "key_id": self.kid,
            }
        )
        signature = self.key.sign(canonical_activation_payload(record))
        return SignedActivationRecord(
            record=record,
            algorithm=SignatureAlgorithm.ED25519,
            signature_b64=base64.b64encode(signature).decode("ascii"),
        ).model_dump_json()


class AuthorityProcess:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.customer = CustomerApprover()
        self.pki = root / "pki"
        self.pki.mkdir(parents=True, exist_ok=True)
        ca_key = ec.generate_private_key(ec.SECP256R1())
        ca = _cert("da-test-ca", ca_key, x509.Name([]), ca_key)
        _save(self.pki, "ca", ca, ca_key)
        server_key = ec.generate_private_key(ec.SECP256R1())
        _save(
            self.pki, "server", _cert("da", server_key, ca.subject, ca_key, server=True), server_key
        )
        client_key = ec.generate_private_key(ec.SECP256R1())
        _save(
            self.pki,
            "factory",
            _cert("factory", client_key, ca.subject, ca_key, client=True),
            client_key,
        )
        self.port = free_port()
        self.process: subprocess.Popen[bytes] | None = None

    def factory_env(self) -> dict[str, str]:
        """What the Factory needs to reach this Decision Authority."""
        return {
            "PANASA_DA_URL": f"https://127.0.0.1:{self.port}",
            "PANASA_DA_CLIENT_CERT": str(self.pki / "factory.pem"),
            "PANASA_DA_CLIENT_KEY": str(self.pki / "factory.key"),
            "PANASA_DA_CA": str(self.pki / "ca.pem"),
        }

    def start(
        self,
        tenant: str,
        database: str,
        port: int,
        decider_role: str,
        password_file: Path,
        ring_folder: Path,
    ) -> None:
        operator_assertion.write_trust(FileKeyRing(ring_folder), self.root)
        activation = self.root / "activation_trust.json"
        activation.write_text(json.dumps(self.customer.trust_document()), encoding="utf-8")
        env = {
            **{k: v for k, v in os.environ.items() if not k.startswith(("PANASA_", "VIRTUAL_ENV"))},
            "PANASA_DA_TENANT": tenant,
            "PANASA_DA_PORT": str(self.port),
            "PANASA_DA_TRUST_FILE": str(self.root / operator_assertion.TRUST_FILE),
            "PANASA_DA_TLS_CERT": str(self.pki / "server.pem"),
            "PANASA_DA_TLS_KEY": str(self.pki / "server.key"),
            "PANASA_DA_CLIENT_CA": str(self.pki / "ca.pem"),
            "PANASA_DA_ACTIVATION_TRUST": str(self.root / "activation_trust.json"),
            "PANASA_DA_ENVIRONMENT": "development",
            "PANASA_DB_HOST": "127.0.0.1",
            "PANASA_DB_PORT": str(port),
            "PANASA_DB_NAME": database,
            "PANASA_DB_USER": decider_role,
            "PANASA_DB_PASSWORD_FILE": str(password_file),
            "PANASA_DB_SSLMODE": "disable",
        }
        log = (self.root / "authority.log").open("ab")
        self.process = subprocess.Popen(  # noqa: S603 - fixed argv, our own module
            [str(DA_PYTHON), "-m", "panasa_decision_authority"],
            env=env,
            stdout=log,
            stderr=subprocess.STDOUT,
        )
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            if self.process.poll() is not None:
                raise RuntimeError("decision authority exited")
            with socket.socket() as probe:
                if probe.connect_ex(("127.0.0.1", self.port)) == 0:
                    return
            time.sleep(0.2)
        raise RuntimeError("decision authority did not start")

    def stop(self) -> None:
        if self.process is not None and self.process.poll() is None:
            self.process.kill()
            self.process.wait(timeout=30)
