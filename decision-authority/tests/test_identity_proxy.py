"""SP-1: the Factory's identity is a SPIFFE X.509-SVID verified by the trusted sidecar proxy
(``panasa_decision_authority.identity_proxy``), never a CA pin alone. Real processes, real
mutual TLS, real PostgreSQL:

* only an SVID from the SPIFFE trust bundle for EXACTLY the authorised Factory SPIFFE ID gets
  through (a wrong ID, no URI SAN, two URI SANs, a CA certificate, a server-only certificate
  or a correct ID from another CA never reaches the Decision Authority);
* proxy-to-service trust is a task-local CA the Decision Authority pins: the Factory's SVID
  presented to the Decision Authority directly fails the handshake;
* the Decision Authority refuses to listen anywhere but loopback; an unreachable Decision
  Authority closes the connection (fail closed);
* a decision made through the proxy is recorded exactly as a direct one."""

import datetime
import http.client
import ipaddress
import json
import os
import socket
import ssl
import subprocess
import sys
import time
import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import Any, Final

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from panasa_decision_authority import __main__ as authority_main
from panasa_decision_authority import identity_proxy
from tests.test_decision_authority import DECIDE, TENANT, World, run
from tests.world import AGENT, HEADER, Customer, _write

FACTORY_ID: Final = "spiffe://customer.example/panasa/factory/prod"
TRUST_DOMAIN_CA: Final = "spiffe-trust-domain-ca"


def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _svid(
    issuer: tuple[x509.Certificate, Any],
    uris: list[str],
    *,
    ca: bool = False,
    eku: list[x509.ObjectIdentifier] | None = None,
    dns: bool = False,
) -> tuple[x509.Certificate, Any]:
    issuer_cert, issuer_key = issuer
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(datetime.UTC)
    names: list[x509.GeneralName] = [x509.UniformResourceIdentifier(u) for u in uris]
    if dns:
        names += [x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
    builder = (
        x509.CertificateBuilder()
        .subject_name(_name("svid"))
        .issuer_name(issuer_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(hours=1))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        .add_extension(
            x509.ExtendedKeyUsage(eku or [ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False
        )
    )
    if names:
        builder = builder.add_extension(x509.SubjectAlternativeName(names), critical=False)
    return builder.sign(issuer_key, hashes.SHA256()), key


def _ca(cn: str) -> tuple[x509.Certificate, Any]:
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(_name(cn))
        .issuer_name(_name(cn))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    return cert, key


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class Spiffe:
    """The workload-identity side: a trust-domain CA (SPIRE's role) and a rogue one."""

    def __init__(self, root: Path) -> None:
        root.mkdir(parents=True, exist_ok=True)
        self.root = root
        self.ca = _ca(TRUST_DOMAIN_CA)
        _write(root / "bundle.pem", self.ca[0])
        rogue = _ca("rogue-trust-domain-ca")
        proxy_id = "spiffe://customer.example/panasa/decision-authority-proxy/prod"
        server = _svid(self.ca, [proxy_id], eku=[ExtendedKeyUsageOID.SERVER_AUTH], dns=True)
        _write(root / "proxy_server.pem", server[0], server[1])
        variants = {
            "factory": _svid(self.ca, [FACTORY_ID]),
            "wrong_id": _svid(self.ca, ["spiffe://customer.example/panasa/runtime/prod"]),
            "other_domain": _svid(self.ca, ["spiffe://attacker.example/panasa/factory/prod"]),
            "prefix": _svid(self.ca, [FACTORY_ID + "-extra"]),
            "no_uri": _svid(self.ca, [], dns=True),
            "two_uris": _svid(self.ca, [FACTORY_ID, "spiffe://customer.example/x"]),
            "is_ca": _svid(self.ca, [FACTORY_ID], ca=True),
            "server_only": _svid(self.ca, [FACTORY_ID], eku=[ExtendedKeyUsageOID.SERVER_AUTH]),
            "rogue_ca": _svid(rogue, [FACTORY_ID]),
        }
        for name, (cert, key) in variants.items():
            _write(root / f"{name}.pem", cert, key)

    def context(self, client: str | None) -> ssl.SSLContext:
        context = ssl.create_default_context(cafile=str(self.root / "bundle.pem"))
        if client is not None:
            context.load_cert_chain(
                str(self.root / f"{client}.pem"), str(self.root / f"{client}.key")
            )
        return context


class Proxy:
    def __init__(self, root: Path, spiffe: Spiffe, world: World, upstream_port: int) -> None:
        self.root, self.spiffe, self.world = root, spiffe, world
        self.port = _free_port()
        self.upstream_port = upstream_port
        self.process: subprocess.Popen[bytes] | None = None

    def env(self) -> dict[str, str]:
        task_local = self.world.pki.root  # the task-local CA: DA server + proxy client certs
        return {
            **{k: v for k, v in os.environ.items() if not k.startswith("PANASA_")},
            "PANASA_IDP_HOST": "127.0.0.1",
            "PANASA_IDP_PORT": str(self.port),
            "PANASA_IDP_TLS_CERT": str(self.spiffe.root / "proxy_server.pem"),
            "PANASA_IDP_TLS_KEY": str(self.spiffe.root / "proxy_server.key"),
            "PANASA_IDP_TRUST_BUNDLE": str(self.spiffe.root / "bundle.pem"),
            "PANASA_IDP_AUTHORIZED_SPIFFE_ID": FACTORY_ID,
            "PANASA_IDP_UPSTREAM_PORT": str(self.upstream_port),
            "PANASA_IDP_UPSTREAM_CA": str(task_local / "ca.pem"),
            "PANASA_IDP_UPSTREAM_CLIENT_CERT": str(task_local / "factory.pem"),
            "PANASA_IDP_UPSTREAM_CLIENT_KEY": str(task_local / "factory.key"),
        }

    def start(self) -> None:
        log = (self.root / "proxy.log").open("ab")
        self.process = subprocess.Popen(
            [sys.executable, "-m", "panasa_decision_authority.identity_proxy"],
            env=self.env(),
            stdout=log,
            stderr=subprocess.STDOUT,
        )
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            if self.process.poll() is not None:
                raise RuntimeError("identity proxy exited: " + self.log())
            with socket.socket() as probe:
                if probe.connect_ex(("127.0.0.1", self.port)) == 0:
                    return
            time.sleep(0.1)
        raise RuntimeError("identity proxy did not start: " + self.log())

    def stop(self) -> None:
        if self.process is not None and self.process.poll() is None:
            self.process.kill()
            self.process.wait(timeout=30)

    def log(self) -> str:
        path = self.root / "proxy.log"
        return path.read_text(encoding="utf-8", errors="replace") if path.exists() else ""

    def call(
        self, client: str | None, method: str, path: str, body: Any = None, **headers: str
    ) -> tuple[int, Any]:
        connection = http.client.HTTPSConnection(
            "127.0.0.1", self.port, context=self.spiffe.context(client), timeout=30
        )
        try:
            send = {"Content-Type": "application/json", **headers}
            connection.request(method, path, None if body is None else json.dumps(body), send)
            response = connection.getresponse()
            raw = response.read()
            return response.status, (json.loads(raw) if raw else None)
        finally:
            connection.close()


REFUSED: Final = (ssl.SSLError, ConnectionError, http.client.HTTPException, OSError)


@pytest.fixture(scope="module")
def sidecar(tmp_path_factory: pytest.TempPathFactory) -> Iterator[tuple[World, Proxy]]:
    root = tmp_path_factory.mktemp("sp1")
    world = World(root / "world")
    run(world.setup())
    world.authority.start()
    spiffe = Spiffe(root / "spiffe")
    proxy = Proxy(root / "proxy", spiffe, world, world.authority.port)
    proxy.root.mkdir(parents=True, exist_ok=True)
    proxy.start()
    try:
        yield world, proxy
    finally:
        proxy.stop()
        world.authority.stop()
        run(world.database.drop())


def test_the_authorised_factory_svid_reaches_the_authority_and_decides(
    sidecar: tuple[World, Proxy],
) -> None:
    world, proxy = sidecar
    assert proxy.call("factory", "GET", "/v1/health")[0] == 200
    review_id, run_id = run(world.review())
    token = world.signer.assertion(
        TENANT, "reviewer-1", DECIDE, review_id, "approved", run=run_id, tool="pay"
    )
    body = {
        "tenant_id": TENANT,
        "agent_id": AGENT,
        "review_id": review_id,
        "decision": "approved",
        "request_id": uuid.uuid4().hex,
    }
    status, answer = proxy.call("factory", "POST", "/v1/decisions/reviews", body, **{HEADER: token})
    assert status == 200, answer
    assert run(world.status(review_id)) == ("approved", "reviewer-1")


@pytest.mark.parametrize(
    "client, reason",
    [
        ("wrong_id", "unauthorised_spiffe_id"),
        ("other_domain", "unauthorised_spiffe_id"),
        ("prefix", "unauthorised_spiffe_id"),
        ("no_uri", "no_uri_san"),
        ("two_uris", "multiple_uri_sans"),
        ("is_ca", "svid_is_a_ca"),
        ("server_only", None),  # refused by TLS itself (no clientAuth) or by the proxy
        ("rogue_ca", None),  # refused by TLS: not from the trust bundle
        (None, None),  # no certificate: no handshake
    ],
)
def test_any_other_identity_never_reaches_the_authority(
    sidecar: tuple[World, Proxy], client: str | None, reason: str | None
) -> None:
    _, proxy = sidecar
    with pytest.raises(REFUSED):
        proxy.call(client, "GET", "/v1/health")
    if reason is not None:
        deadline = time.monotonic() + 5
        while f"refused: {reason}" not in proxy.log() and time.monotonic() < deadline:
            time.sleep(0.05)
        assert f"refused: {reason}" in proxy.log()


def test_the_factory_svid_presented_directly_to_the_authority_is_refused(
    sidecar: tuple[World, Proxy],
) -> None:
    """Bypass: the Decision Authority pins the task-local CA, not the SPIFFE trust bundle."""
    world, proxy = sidecar
    context = ssl.create_default_context(cafile=str(world.pki.root / "ca.pem"))
    context.load_cert_chain(
        str(proxy.spiffe.root / "factory.pem"), str(proxy.spiffe.root / "factory.key")
    )
    connection = http.client.HTTPSConnection(
        "127.0.0.1", world.authority.port, context=context, timeout=10
    )
    try:
        with pytest.raises(REFUSED):
            connection.request("GET", "/v1/health")
            connection.getresponse().read()
    finally:
        connection.close()


def test_an_unreachable_authority_closes_the_connection(
    sidecar: tuple[World, Proxy], tmp_path: Path
) -> None:
    world, proxy = sidecar
    dead = Proxy(tmp_path, proxy.spiffe, world, _free_port())  # nothing listens upstream
    dead.start()
    try:
        with pytest.raises(REFUSED):
            dead.call("factory", "GET", "/v1/health")
        deadline = time.monotonic() + 5
        while "refused: upstream_unavailable" not in dead.log() and time.monotonic() < deadline:
            time.sleep(0.05)
        assert "refused: upstream_unavailable" in dead.log()
    finally:
        dead.stop()


@pytest.mark.parametrize("host", ["0.0.0.0", "10.0.0.5", "localhost", "::"])
def test_the_authority_refuses_to_listen_beyond_loopback(tmp_path: Path, host: str) -> None:
    files = {}
    for name in ("trust", "cert", "key", "ca"):
        files[name] = tmp_path / name
        files[name].write_text("x", encoding="utf-8")
    activation = tmp_path / "activation_trust.json"
    activation.write_text(json.dumps(Customer().trust_document()), encoding="utf-8")
    env = {
        "PANASA_DA_TENANT": "t",
        "PANASA_DA_PORT": "1",
        "PANASA_DA_TRUST_FILE": str(files["trust"]),
        "PANASA_DA_TLS_CERT": str(files["cert"]),
        "PANASA_DA_TLS_KEY": str(files["key"]),
        "PANASA_DA_CLIENT_CA": str(files["ca"]),
        "PANASA_DA_ACTIVATION_TRUST": str(activation),
        "PANASA_DA_ENVIRONMENT": "development",
        "PANASA_DA_HOST": host,
    }
    assert authority_main.preflight(env) == "panasa_da_host_not_loopback"
    assert authority_main.preflight({**env, "PANASA_DA_HOST": "127.0.0.1"}) is None
    assert authority_main.preflight({**env, "PANASA_DA_HOST": "::1"}) is None


@pytest.mark.parametrize(
    "configured",
    [
        "https://customer.example/panasa/factory/prod",
        "spiffe://customer.example",
        "spiffe://customer.example/",
        "spiffe://Customer.Example/panasa/factory",
        "spiffe://customer.example/panasa/../factory",
        "spiffe://customer.example/panasa/factory?x=1",
        "spiffe://user@customer.example/panasa/factory",
        "spiffe://customer.example:443/panasa/factory",
        "",
    ],
)
def test_the_proxy_refuses_to_start_without_one_exact_valid_spiffe_id(
    sidecar: tuple[World, Proxy], configured: str
) -> None:
    _, proxy = sidecar
    env = {**proxy.env(), "PANASA_IDP_AUTHORIZED_SPIFFE_ID": configured}
    assert identity_proxy.preflight(env) is not None
    assert identity_proxy.preflight(proxy.env()) is None
