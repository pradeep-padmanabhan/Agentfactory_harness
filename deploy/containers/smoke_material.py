"""SYNTHETIC, throwaway smoke-run material for the Decision Authority image (G2).

    python -I smoke_material.py <empty output dir>

Writes an ephemeral EC P-256 CA, a server certificate (localhost/127.0.0.1) and a client
certificate from that CA, an operator-assertion trust document and a customer activation
trust document holding only freshly generated PUBLIC keys (the private halves are discarded),
and a dummy database password file. Valid for two hours. Never real key material; never
written into the repository. Run it inside the image (it needs ``cryptography``)."""

import datetime
import ipaddress
import json
import sys
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _cert(subject, key, issuer, issuer_key, *, ca, server=False, client=False):  # type: ignore[no-untyped-def]
    now = datetime.datetime.now(datetime.UTC)
    builder = (
        x509.CertificateBuilder()
        .subject_name(_name(subject))
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(hours=2))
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


def main(out: Path) -> None:
    def write(stem: str, cert: x509.Certificate, key=None) -> None:  # type: ignore[no-untyped-def]
        (out / f"{stem}.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        if key is not None:
            (out / f"{stem}.key").write_bytes(
                key.private_bytes(
                    serialization.Encoding.PEM,
                    serialization.PrivateFormat.PKCS8,
                    serialization.NoEncryption(),
                )
            )

    def public_only() -> str:
        return (
            ed25519.Ed25519PrivateKey.generate()
            .public_key()
            .public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
            )
            .decode("ascii")
        )

    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca = _cert("g2-smoke-ca", ca_key, _name("g2-smoke-ca"), ca_key, ca=True)
    write("ca", ca)
    server_key = ec.generate_private_key(ec.SECP256R1())
    write("server", _cert("decision-authority", server_key, ca.subject, ca_key, ca=False, server=True), server_key)
    client_key = ec.generate_private_key(ec.SECP256R1())
    write("client", _cert("identity-proxy", client_key, ca.subject, ca_key, ca=False, client=True), client_key)
    (out / "trust.json").write_text(
        json.dumps({"issuer": "panasa-factory:g2-smoke", "keys": {"oa-g2": public_only()}})
    )
    (out / "activation_trust.json").write_text(
        json.dumps(
            {
                "anchors": [
                    {"key_id": "cust-g2", "algorithm": "ED25519", "public_key_pem": public_only()}
                ],
                "revoked_key_ids": [],
            }
        )
    )
    (out / "db_password").write_text("synthetic-not-a-real-password")
    print("generated", sorted(p.name for p in out.iterdir()))


if __name__ == "__main__":
    main(Path(sys.argv[1]))
