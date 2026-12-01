"""TEST SUPPORT: a real Decision Authority process, real mutual TLS, real PostgreSQL.

* A test CA issues the DA's server certificate and the FACTORY's client certificate; a rogue
  CA issues a second client certificate the DA must refuse.
* An isolated database (the same provisioning file and migrations as the container) with the
  tenant's runtime, Factory and DECIDER logins; the DA gets only the decider credential (a
  password FILE).
* A signing key: the private half signs assertions (playing the Factory); the public half is
  in the DA's trust document; the security administrator registers it (K-2a)."""

import base64
import datetime
import hashlib
import http.client
import ipaddress
import json
import os
import secrets
import socket
import ssl
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Final

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from panasa_providers_postgres.connection import connect
from panasa_providers_postgres.disposable import mark_disposable
from panasa_providers_postgres.migrations import migrate
from panasa_providers_postgres.pools import StaticTenantPools, tenant_tx
from panasa_providers_postgres.redaction import register_secret
from panasa_providers_postgres.settings import DatabaseSettings
from panasa_providers_postgres.shared_cluster_lock import claim_shared_cluster
from panasa_providers_postgres.tenancy import TenantCredential, provision, role_name
from panasa_runtime_core.config.activation import (
    ActivationRecord,
    SignatureAlgorithm,
    SignedActivationRecord,
    activation_digest,
    canonical_activation_payload,
)
from panasa_runtime_core.contracts.operator_assertion import (
    HEADER,
    OperatorAction,
    OperatorAssertionClaims,
    assemble,
    audience,
    encode_payload,
    signing_input,
)

from panasa_decision_authority.activation_revocation import (
    ActivationRevocation,
    SignedActivationRevocation,
    canonical_revocation_payload,
    revocation_digest,
)
from panasa_decision_authority.revocation_readiness import (
    RevocationCheckpoint,
    SignedRevocationCheckpoint,
    canonical_checkpoint_payload,
)

REPO: Final = Path(__file__).resolve().parents[2]
LOCAL: Final = REPO / "deploy" / "local"
SECRETS: Final = LOCAL / "secrets"
PORT: Final = int(os.environ.get("PANASA_PG_PORT", "55432"))
ADMIN: Final = {
    "postgres": "pg_bootstrap",
    "panasa_migrator": "pg_migrator",
    "panasa_provisioner": "pg_provisioner",
    "panasa_secadmin_login": "pg_secadmin",
}
ISSUER: Final = "panasa-factory:da-test"
AGENT: Final = "agent-a"
VERSION: Final = 1


def admin(user: str, database: str) -> DatabaseSettings:
    password = (SECRETS / ADMIN[user]).read_text(encoding="utf-8").strip()
    return DatabaseSettings(
        host="127.0.0.1",
        port=PORT,
        database=database,
        user=user,
        password=password,
        sslmode="disable",
    )


def role_password(role: str) -> str:
    seed = (SECRETS / "pg_provisioner").read_text(encoding="utf-8").strip()
    derived = hashlib.sha256(f"{seed}:{role}".encode()).hexdigest()[:48]
    register_secret(derived)  # D16F B7-A: scrubbed from test output
    return derived


# --- certificates ------------------------------------------------------------------------


def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _cert(
    subject: str,
    key: Any,
    issuer_name: x509.Name,
    issuer_key: Any,
    *,
    ca: bool,
    server: bool = False,
    client: bool = False,
) -> x509.Certificate:
    now = datetime.datetime.now(datetime.UTC)
    builder = (
        x509.CertificateBuilder()
        .subject_name(_name(subject))
        .issuer_name(issuer_name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
    )
    if server:
        builder = builder.add_extension(
            x509.SubjectAlternativeName(
                [x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
            ),
            critical=False,
        ).add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
    if client:
        builder = builder.add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False
        )
    return builder.sign(issuer_key, hashes.SHA256())


def _write(path: Path, cert: x509.Certificate, key: Any | None = None) -> None:
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    if key is not None:
        path.with_suffix(".key").write_bytes(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )


class Pki:
    def __init__(self, root: Path) -> None:
        root.mkdir(parents=True, exist_ok=True)
        self.root = root
        ca_key = ec.generate_private_key(ec.SECP256R1())
        ca = _cert("panasa-da-test-ca", ca_key, _name("panasa-da-test-ca"), ca_key, ca=True)
        _write(root / "ca.pem", ca)
        server_key = ec.generate_private_key(ec.SECP256R1())
        _write(
            root / "server.pem",
            _cert("decision-authority", server_key, ca.subject, ca_key, ca=False, server=True),
            server_key,
        )
        client_key = ec.generate_private_key(ec.SECP256R1())
        _write(
            root / "factory.pem",
            _cert("panasa-factory", client_key, ca.subject, ca_key, ca=False, client=True),
            client_key,
        )
        rogue_ca_key = ec.generate_private_key(ec.SECP256R1())
        rogue_ca = _cert("rogue-ca", rogue_ca_key, _name("rogue-ca"), rogue_ca_key, ca=True)
        rogue_key = ec.generate_private_key(ec.SECP256R1())
        _write(
            root / "rogue.pem",
            _cert(
                "panasa-factory", rogue_key, rogue_ca.subject, rogue_ca_key, ca=False, client=True
            ),
            rogue_key,
        )

    def context(self, client: str | None = "factory") -> ssl.SSLContext:
        context = ssl.create_default_context(cafile=str(self.root / "ca.pem"))
        if client is not None:
            context.load_cert_chain(
                str(self.root / f"{client}.pem"), str(self.root / f"{client}.key")
            )
        return context


# --- database ----------------------------------------------------------------------------


class Database:
    def __init__(self, tenants: tuple[str, ...]) -> None:
        self.name = "panasa_da_" + secrets.token_hex(6)
        self.tenants = tenants
        self.credentials: dict[tuple[str, str], TenantCredential] = {}

    async def create(self) -> None:
        claim_shared_cluster(admin("postgres", "panasa"))  # one runner at a time
        boot = await connect(admin("postgres", "panasa"), application_name="test")
        try:
            await boot.execute(f'CREATE DATABASE "{self.name}"')
            await mark_disposable(boot, self.name, "decision-authority")
        finally:
            await boot.close()
        boot = await connect(admin("postgres", self.name), application_name="test")
        try:
            sql = (LOCAL / "postgres" / "initdb" / "20_provision_database.sql").read_text("utf-8")
            await boot.execute(sql)
        finally:
            await boot.close()
        migrator = await connect(admin("panasa_migrator", self.name), application_name="test")
        try:
            await migrate(migrator)
        finally:
            await migrator.close()
        for tenant in self.tenants:
            await self.provision_tenant(tenant)

    async def provision_tenant(self, tenant: str) -> None:
        """The tenant's runtime, Factory, decider and relay (0022) logins (also for a
        tenant registered after the global contract)."""
        provisioner = await connect(admin("panasa_provisioner", self.name), application_name="t")
        try:
            for workload in ("runtime", "factory", "decider", "relay"):
                self.credentials[(tenant, workload)] = await provision(
                    provisioner,
                    tenant,
                    workload,  # type: ignore[arg-type]
                    password=role_password(role_name(tenant, workload)),  # type: ignore[arg-type]
                )
        finally:
            await provisioner.close()

    async def apply_contract(self) -> None:
        """ACTIVATE the bundled, gated global contract (0019) on this throwaway database
        only, exactly as `panasa-db migrate --activate decision_authority_contract` does:
        the runtime role loses every decision-writing privilege."""
        migrator = await connect(admin("panasa_migrator", self.name), application_name="test")
        try:
            await migrate(migrator, activate={"decision_authority_contract"})
        finally:
            await migrator.close()

    def settings(self, tenant: str, workload: str) -> DatabaseSettings:
        credential = self.credentials[(tenant, workload)]
        return admin("postgres", self.name).with_user(credential.role, credential.password)

    def pools(self, tenant: str, workload: str) -> StaticTenantPools:
        return StaticTenantPools({tenant: self.settings(tenant, workload)}, application_name="t")

    async def superuser(self, sql: str, *args: Any) -> Any:
        """Test set-up and inspection only, bypassing row-level security."""
        connection = await connect(admin("postgres", self.name), application_name="test")
        try:
            return await connection.fetch(sql, *args)
        finally:
            await connection.close()

    async def secadmin(self, sql: str, *args: Any) -> Any:
        connection = await connect(admin("panasa_secadmin_login", self.name), application_name="t")
        try:
            return await connection.fetchval(sql, *args)
        finally:
            await connection.close()

    async def drop(self) -> None:
        boot = await connect(admin("postgres", "panasa"), application_name="test")
        try:
            await boot.execute(f'DROP DATABASE IF EXISTS "{self.name}" WITH (FORCE)')
        finally:
            await boot.close()


# --- the customer's activation signing (§4.2) ----------------------------------------------


class Customer:
    """The CUSTOMER's approval system: signs activation records with a key the Factory does
    not hold. Its public key (and one key it has revoked) is the authority's trust file."""

    def __init__(self) -> None:
        self.kid = "cust-" + secrets.token_hex(4)
        self.key = ed25519.Ed25519PrivateKey.generate()
        self.revoked_kid = "cust-revoked-" + secrets.token_hex(4)
        self.revoked_key = ed25519.Ed25519PrivateKey.generate()

    @staticmethod
    def _pem(key: ed25519.Ed25519PrivateKey) -> str:
        return (
            key.public_key()
            .public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
            )
            .decode("ascii")
        )

    def trust_document(self) -> dict[str, Any]:
        return {
            "anchors": [
                {"key_id": self.kid, "algorithm": "ED25519", "public_key_pem": self._pem(self.key)},
                {
                    "key_id": self.revoked_kid,
                    "algorithm": "ED25519",
                    "public_key_pem": self._pem(self.revoked_key),
                },
            ],
            "revoked_key_ids": [self.revoked_kid],
        }

    def signed(
        self,
        tenant: str,
        agent: str,
        version: int,
        definition_hash: str,
        *,
        environment: str = "development",
        approved_at: str = "2026-01-01T00:00:00+00:00",
        not_after: str | None = None,
        key: ed25519.Ed25519PrivateKey | None = None,
        kid: str | None = None,
    ) -> str:
        record = ActivationRecord.model_validate(
            {
                "tenant_id": tenant,
                "agent_id": agent,
                "version": version,
                "definition_hash": definition_hash,
                "environment": environment,
                "approved_by_ref": "cab-approval-1",
                "approved_at": approved_at,
                "not_after": not_after,
                "key_id": kid or self.kid,
            }
        )
        signature = (key or self.key).sign(canonical_activation_payload(record))
        return SignedActivationRecord(
            record=record,
            algorithm=SignatureAlgorithm.ED25519,
            signature_b64=base64.b64encode(signature).decode("ascii"),
        ).model_dump_json()

    def revocation(
        self,
        signed_record: str,
        *,
        effective_from: str = "2026-01-01T00:00:00+00:00",
        tenant: str | None = None,
        environment: str | None = None,
        key: ed25519.Ed25519PrivateKey | None = None,
        kid: str | None = None,
    ) -> str:
        """The customer withdraws the activation ``signed_record`` (D16-C D3, 0022)."""
        record = SignedActivationRecord.model_validate_json(signed_record).record
        revocation = ActivationRevocation.model_validate(
            {
                "tenant_id": tenant or record.tenant_id,
                "agent_id": record.agent_id,
                "version": record.version,
                "environment": environment or record.environment.value,
                "activation_digest": activation_digest(record),
                "effective_from": effective_from,
                "revoked_by_ref": "cab-revocation-1",
                "revoked_at": "2026-11-10T00:00:00+00:00",
                "reason_code": "approval_withdrawn",
                "key_id": kid or self.kid,
            }
        )
        signature = (key or self.key).sign(canonical_revocation_payload(revocation))
        return SignedActivationRevocation(
            revocation=revocation,
            algorithm=SignatureAlgorithm.ED25519,
            signature_b64=base64.b64encode(signature).decode("ascii"),
        ).model_dump_json()

    def checkpoint(
        self,
        tenant: str,
        revocations: list[str],
        sequence: int,
        *,
        environment: str = "development",
        issued_at: datetime.datetime | None = None,
        validity: datetime.timedelta = datetime.timedelta(minutes=55),
        key: ed25519.Ed25519PrivateKey | None = None,
        kid: str | None = None,
    ) -> str:
        """B-1: the customer's signed statement of the COMPLETE set of revocations in force."""
        issued = issued_at or datetime.datetime.now(datetime.UTC)
        checkpoint = RevocationCheckpoint.model_validate(
            {
                "tenant_id": tenant,
                "environment": environment,
                "sequence": sequence,
                "issued_at": issued.isoformat(),
                "valid_until": (issued + validity).isoformat(),
                "revocation_digests": sorted(
                    {
                        revocation_digest(
                            SignedActivationRevocation.model_validate_json(r).revocation
                        )
                        for r in revocations
                    }
                ),
                "issuer_ref": "approval-system",
                "key_id": kid or self.kid,
            }
        )
        signature = (key or self.key).sign(canonical_checkpoint_payload(checkpoint))
        return SignedRevocationCheckpoint(
            checkpoint=checkpoint,
            algorithm=SignatureAlgorithm.ED25519,
            signature_b64=base64.b64encode(signature).decode("ascii"),
        ).model_dump_json()


async def store_checkpoint(pools: Any, tenant: str, signed: str) -> None:
    """Store a signed checkpoint AS GIVEN through the relay login (see ``store_activation``)."""
    checkpoint = SignedRevocationCheckpoint.model_validate_json(signed).checkpoint
    async with tenant_tx(pools, tenant) as db:
        await db.execute(
            "INSERT INTO panasa.activation_revocation_checkpoints (tenant_id, environment, "
            "sequence, checkpoint_digest, signed_checkpoint) VALUES ($1, $2, $3, $4, $5) "
            "ON CONFLICT DO NOTHING",
            tenant,
            checkpoint.environment.value,
            checkpoint.sequence,
            hashlib.sha256(signed.encode("utf-8")).hexdigest(),
            signed,
        )


async def store_activation(pools: Any, tenant: str, signed: str) -> None:
    """Store a signed record AS GIVEN through ``pools`` (the tenant's RELAY login since 0022),
    bypassing the relay's own checks, so the Decision Authority's independent verification
    is what is tested."""
    record = SignedActivationRecord.model_validate_json(signed).record
    async with tenant_tx(pools, tenant) as db:
        await db.execute(
            "INSERT INTO panasa.activation_records (tenant_id, agent_id, version, environment, "
            "record_digest, signed_record) VALUES ($1, $2, $3, $4, $5, $6) "
            "ON CONFLICT DO NOTHING",
            tenant,
            record.agent_id,
            record.version,
            record.environment.value,
            hashlib.sha256(signed.encode("utf-8")).hexdigest(),
            signed,
        )


async def store_revocation(pools: Any, tenant: str, signed: str) -> None:
    """Store a signed revocation AS GIVEN through the relay login (see ``store_activation``)."""
    revocation = SignedActivationRevocation.model_validate_json(signed).revocation
    async with tenant_tx(pools, tenant) as db:
        await db.execute(
            "INSERT INTO panasa.activation_revocations (tenant_id, agent_id, version, "
            "environment, activation_digest, revocation_digest, signed_revocation) "
            "VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT DO NOTHING",
            tenant,
            revocation.agent_id,
            revocation.version,
            revocation.environment.value,
            revocation.activation_digest,
            hashlib.sha256(signed.encode("utf-8")).hexdigest(),
            signed,
        )


# --- signing (the Factory's role in these tests) -----------------------------------------


class Signer:
    def __init__(self) -> None:
        self.kid = "oa-da-" + secrets.token_hex(4)
        self.key = ed25519.Ed25519PrivateKey.generate()

    def trust_document(self) -> dict[str, Any]:
        public = self.key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        return {"issuer": ISSUER, "keys": {self.kid: public.decode("ascii")}}

    def assertion(
        self,
        tenant: str,
        subject: str,
        action: OperatorAction,
        resource: str,
        decision: str,
        **claims: Any,
    ) -> str:
        now = int(time.time())
        data: dict[str, Any] = {
            "kid": self.kid,
            "iss": ISSUER,
            "aud": audience(tenant, AGENT),
            "t": tenant,
            "a": AGENT,
            "v": VERSION,
            "sub": subject,
            "act": action.value,
            "res": resource,
            "dec": decision,
            "iat": now,
            "exp": now + 60,
            "n": secrets.token_urlsafe(24),
        }
        data.update(claims)
        payload = encode_payload(
            OperatorAssertionClaims.model_validate({k: v for k, v in data.items() if v is not None})
        )
        return assemble(payload, self.key.sign(signing_input(payload)))


# --- the process -------------------------------------------------------------------------


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class Authority:
    def __init__(self, root: Path, database: Database, tenant: str, pki: Pki) -> None:
        self.root, self.database, self.tenant, self.pki = root, database, tenant, pki
        self.port = free_port()
        self.trust = root / "trust.json"
        self.process: subprocess.Popen[bytes] | None = None

    def env(self) -> dict[str, str]:
        credential = self.database.credentials[(self.tenant, "decider")]
        secret = self.root / "decider_password"
        secret.write_text(credential.password, encoding="utf-8")
        return {
            **{
                k: v
                for k, v in os.environ.items()
                if not k.startswith(("PANASA_DB_", "PANASA_DA_"))
            },
            "PANASA_DA_TENANT": self.tenant,
            "PANASA_DA_HEARTBEAT_SECONDS": "1",
            "PANASA_DA_PRUNE_EVERY_BEATS": "1",
            "PANASA_DA_PORT": str(self.port),
            "PANASA_DA_TRUST_FILE": str(self.trust),
            "PANASA_DA_TLS_CERT": str(self.pki.root / "server.pem"),
            "PANASA_DA_TLS_KEY": str(self.pki.root / "server.key"),
            "PANASA_DA_CLIENT_CA": str(self.pki.root / "ca.pem"),
            "PANASA_DA_ACTIVATION_TRUST": str(self.root / "activation_trust.json"),
            "PANASA_DA_ENVIRONMENT": "development",
            "PANASA_DB_HOST": "127.0.0.1",
            "PANASA_DB_PORT": str(PORT),
            "PANASA_DB_NAME": self.database.name,
            "PANASA_DB_USER": credential.role,
            "PANASA_DB_PASSWORD_FILE": str(secret),
            "PANASA_DB_SSLMODE": "disable",
        }

    def start(self, timeout: float = 30.0) -> None:
        log = (self.root / "authority.log").open("ab")
        self.process = subprocess.Popen(
            [sys.executable, "-m", "panasa_decision_authority"],
            env=self.env(),
            stdout=log,
            stderr=subprocess.STDOUT,
        )
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.process.poll() is not None:
                raise RuntimeError("decision authority exited: " + self.log())
            try:
                status, _ = self.call("GET", "/v1/health")
                if status in (200, 503):
                    return
            except (OSError, ssl.SSLError, http.client.HTTPException):
                pass
            time.sleep(0.2)
        raise RuntimeError("decision authority did not start: " + self.log())

    def stop(self) -> None:
        if self.process is not None and self.process.poll() is None:
            self.process.kill()
            self.process.wait(timeout=30)

    def log(self) -> str:
        path = self.root / "authority.log"
        return path.read_text(encoding="utf-8", errors="replace") if path.exists() else ""

    def call(
        self,
        method: str,
        path: str,
        body: Any = None,
        *,
        assertion: str | None = None,
        client: str | None = "factory",
    ) -> tuple[int, Any]:
        connection = http.client.HTTPSConnection(
            "127.0.0.1", self.port, context=self.pki.context(client), timeout=30
        )
        try:
            headers = {"Content-Type": "application/json"}
            if assertion is not None:
                headers[HEADER] = assertion
            connection.request(method, path, None if body is None else json.dumps(body), headers)
            response = connection.getresponse()
            raw = response.read()
            return response.status, (json.loads(raw) if raw else None)
        finally:
            connection.close()
