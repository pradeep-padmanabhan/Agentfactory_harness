"""``python -m panasa_decision_authority.identity_proxy``: the TRUSTED SIDECAR in front of
the Decision Authority (D16-C SP-1). It is the only ingress; it decides WHO may call.

Trust chain, all inside one customer task:

1. Factory -> proxy (mutual TLS). The client certificate must chain to the SPIFFE trust
   bundle (``PANASA_IDP_TRUST_BUNDLE``, the workload-identity CA, e.g. SPIRE's) and be a
   valid X.509-SVID for EXACTLY the authorised Factory identity
   (``PANASA_IDP_AUTHORIZED_SPIFFE_ID``): exactly one URI SAN, byte-for-byte equal to it;
   a leaf (CA false, no certificate or CRL signing); clientAuth if an EKU is present.
   Chain, signature and validity period are checked by TLS; the SPIFFE rules above by
   :func:`check_svid` before a single byte is forwarded. Anything else: the connection
   is closed with a reason code in the log, nothing reaches the Decision Authority.
2. proxy -> Decision Authority (mutual TLS, loopback only). The proxy presents a client
   certificate from a TASK-LOCAL CA that issues only this proxy's certificate; the
   Decision Authority pins that CA (``PANASA_DA_CLIENT_CA``). The proxy pins the Decision
   Authority's server CA (``PANASA_IDP_UPSTREAM_CA``).
3. Bypass prevention: the Decision Authority listens on loopback only (its preflight
   refuses anything else), so nothing outside the task can reach it; and the Factory's
   SVID is not from the task-local CA, so even a connection that did reach it would fail
   the handshake. The proxy relays bytes unchanged and adds no header: authorisation of
   the decision itself remains the signed operator assertion checked by the Decision
   Authority. No header can confer identity.

Environment: ``PANASA_IDP_HOST``/``PANASA_IDP_PORT`` (listen), ``PANASA_IDP_TLS_CERT``/
``PANASA_IDP_TLS_KEY`` (served to the Factory), ``PANASA_IDP_TRUST_BUNDLE``,
``PANASA_IDP_AUTHORIZED_SPIFFE_ID``, ``PANASA_IDP_UPSTREAM_PORT``,
``PANASA_IDP_UPSTREAM_CA``, ``PANASA_IDP_UPSTREAM_CLIENT_CERT``/``..._KEY`` and
``PANASA_IDP_UPSTREAM_SERVER_NAME`` (default ``localhost``). Refuses to start (status 3)
on any missing or invalid setting: there is no pass-through or unauthenticated mode."""

import asyncio
import contextlib
import os
import re
import ssl
import sys
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Final

from cryptography import x509
from cryptography.x509.oid import ExtendedKeyUsageOID

EXIT_REFUSED: Final = 3
UPSTREAM_HOST: Final = "127.0.0.1"  # the Decision Authority is loopback-only
CHUNK: Final = 64 * 1024
REQUIRED: Final = (
    "PANASA_IDP_PORT",
    "PANASA_IDP_TLS_CERT",
    "PANASA_IDP_TLS_KEY",
    "PANASA_IDP_TRUST_BUNDLE",
    "PANASA_IDP_AUTHORIZED_SPIFFE_ID",
    "PANASA_IDP_UPSTREAM_PORT",
    "PANASA_IDP_UPSTREAM_CA",
    "PANASA_IDP_UPSTREAM_CLIENT_CERT",
    "PANASA_IDP_UPSTREAM_CLIENT_KEY",
)
# spiffe://<trust domain>/<path>: lowercase trust domain of [a-z0-9.-_], a non-empty path of
# segments of [A-Za-z0-9.-_], no query, fragment, port or user info (SPIFFE ID standard).
_SPIFFE_ID: Final = re.compile(r"spiffe://[a-z0-9._-]{1,255}(/[A-Za-z0-9._-]+)+")


def valid_spiffe_id(value: str) -> bool:
    if len(value) > 2048 or not _SPIFFE_ID.fullmatch(value):
        return False
    return not any(segment in (".", "..") for segment in value[len("spiffe://") :].split("/"))


def check_svid(der: bytes | None, authorized: str) -> str | None:
    """The reason this peer certificate is NOT the authorised Factory SVID, or None."""
    if not der:
        return "no_client_certificate"
    try:
        cert = x509.load_der_x509_certificate(der)
    except ValueError:
        return "unparseable_certificate"
    try:
        constraints = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
        if constraints.ca:
            return "svid_is_a_ca"
    except x509.ExtensionNotFound:
        pass
    try:
        usage = cert.extensions.get_extension_for_class(x509.KeyUsage).value
        if usage.key_cert_sign or usage.crl_sign:
            return "svid_can_sign_certificates"
    except x509.ExtensionNotFound:
        pass
    try:
        eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        if ExtendedKeyUsageOID.CLIENT_AUTH not in eku:
            return "svid_not_for_client_auth"
    except x509.ExtensionNotFound:
        pass
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return "no_uri_san"
    uris = san.get_values_for_type(x509.UniformResourceIdentifier)
    if not uris:
        return "no_uri_san"
    if len(uris) != 1:
        return "multiple_uri_sans"
    if uris[0] != authorized:
        return "unauthorised_spiffe_id"
    return None


def preflight(env: dict[str, str]) -> str | None:
    missing = [name for name in REQUIRED if not env.get(name)]
    if missing:
        return "missing " + ",".join(missing)
    if not valid_spiffe_id(env["PANASA_IDP_AUTHORIZED_SPIFFE_ID"]):
        return "invalid_authorized_spiffe_id"
    for name in REQUIRED:
        if name.endswith(("_CERT", "_KEY", "_BUNDLE", "_CA")) and not Path(env[name]).is_file():
            return f"{name.lower()}_unreadable"
    return None


def server_context(env: dict[str, str]) -> ssl.SSLContext:
    context = ssl.create_default_context(
        ssl.Purpose.CLIENT_AUTH, cafile=env["PANASA_IDP_TRUST_BUNDLE"]
    )
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.verify_mode = ssl.CERT_REQUIRED  # no SVID, no handshake
    context.load_cert_chain(env["PANASA_IDP_TLS_CERT"], env["PANASA_IDP_TLS_KEY"])
    return context


def upstream_context(env: dict[str, str]) -> ssl.SSLContext:
    context = ssl.create_default_context(cafile=env["PANASA_IDP_UPSTREAM_CA"])
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(
        env["PANASA_IDP_UPSTREAM_CLIENT_CERT"], env["PANASA_IDP_UPSTREAM_CLIENT_KEY"]
    )
    return context


async def _pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        while data := await reader.read(CHUNK):
            writer.write(data)
            await writer.drain()
    except (ConnectionError, ssl.SSLError, OSError):
        pass
    finally:
        with contextlib.suppress(Exception):
            writer.close()


Handler = Callable[[asyncio.StreamReader, asyncio.StreamWriter], Awaitable[None]]


def make_handler(env: dict[str, str]) -> Handler:
    authorized = env["PANASA_IDP_AUTHORIZED_SPIFFE_ID"]
    upstream = upstream_context(env)
    upstream_port = int(env["PANASA_IDP_UPSTREAM_PORT"])
    server_name = env.get("PANASA_IDP_UPSTREAM_SERVER_NAME", "localhost")

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        tls = writer.get_extra_info("ssl_object")
        reason = check_svid(tls.getpeercert(binary_form=True) if tls else None, authorized)
        if reason is not None:
            print(f"refused: {reason}", file=sys.stderr, flush=True)  # a code, never data
            writer.close()
            return
        try:
            up_reader, up_writer = await asyncio.open_connection(
                UPSTREAM_HOST, upstream_port, ssl=upstream, server_hostname=server_name
            )
        except (OSError, ssl.SSLError):
            print("refused: upstream_unavailable", file=sys.stderr, flush=True)
            writer.close()  # fail closed: the Factory sees a closed connection, retries later
            return
        await asyncio.gather(_pipe(reader, up_writer), _pipe(up_reader, writer))

    return handle


async def serve(env: dict[str, str]) -> int:
    server = await asyncio.start_server(
        make_handler(env),
        # S104: container listener behind mutual TLS (server_context); overridable by env
        host=env.get("PANASA_IDP_HOST", "0.0.0.0"),  # noqa: S104 - container bind, mTLS
        port=int(env["PANASA_IDP_PORT"]),
        ssl=server_context(env),
    )
    print("identity-proxy listening", file=sys.stderr, flush=True)
    async with server:
        await server.serve_forever()
    return 0


def main() -> None:
    env = dict(os.environ)
    refusal = preflight(env)
    if refusal is not None:
        print(f"refused: {refusal}", file=sys.stderr)
        sys.exit(EXIT_REFUSED)
    sys.exit(asyncio.run(serve(env)))


if __name__ == "__main__":
    main()
