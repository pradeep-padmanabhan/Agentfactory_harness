"""The Factory's client for the Decision Authority (D16-C D-B; ``D16C_DB_FINAL_REVIEW.md`` §4.1).

Mutual TLS over a private interface: the Factory presents the client certificate that the
dedicated private CA issued to it, and verifies the Decision Authority's server certificate
against the same CA. The request carries the signed ``pa1`` assertion; the TLS identity only
authenticates the caller.

``post`` is synchronous (call it through ``offload.off``). A transport failure is retried
ONCE with the same body (same ``request_id``) and assertion, which the Decision Authority
recognises as the same request: a lost acknowledgement never records a decision twice.
Anything else raises ``DecisionAuthorityUnavailableError``. There is no fallback to the
runtime: for a tenant in ``authority_enabled`` or later, only the Decision Authority decides.

Configuration (all four, or none): ``PANASA_DA_URL`` (``https://host:port``),
``PANASA_DA_CLIENT_CERT``, ``PANASA_DA_CLIENT_KEY``, ``PANASA_DA_CA``."""

import http.client
import json
import ssl
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final
from urllib.parse import urlsplit

from panasa_runtime_core.contracts.operator_assertion import HEADER

ENV_URL: Final = "PANASA_DA_URL"
ENV_CERT: Final = "PANASA_DA_CLIENT_CERT"
ENV_KEY: Final = "PANASA_DA_CLIENT_KEY"
ENV_CA: Final = "PANASA_DA_CA"
TIMEOUT_SECONDS: Final = 15.0


class DecisionAuthorityUnavailableError(Exception):
    """No answer from the Decision Authority (nothing may be assumed recorded)."""


class DecisionAuthoritySettingsError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class DecisionAuthoritySettings:
    host: str
    port: int
    client_cert: Path
    client_key: Path
    ca: Path

    @classmethod
    def from_env(cls, env: Mapping[str, str]) -> "DecisionAuthoritySettings | None":
        values = {name: env.get(name, "") for name in (ENV_URL, ENV_CERT, ENV_KEY, ENV_CA)}
        if not any(values.values()):
            return None  # no Decision Authority configured: enforced tenants get 503
        missing = [name for name, value in values.items() if not value]
        if missing:
            raise DecisionAuthoritySettingsError("invalid_or_missing:" + ",".join(missing))
        url = urlsplit(values[ENV_URL])
        if (
            url.scheme != "https"
            or not url.hostname
            or url.port is None
            or url.path
            not in (
                "",
                "/",
            )
        ):
            raise DecisionAuthoritySettingsError(f"invalid_or_missing:{ENV_URL}")
        return cls(
            host=url.hostname,
            port=url.port,
            client_cert=Path(values[ENV_CERT]),
            client_key=Path(values[ENV_KEY]),
            ca=Path(values[ENV_CA]),
        )

    def context(self) -> ssl.SSLContext:
        context = ssl.create_default_context(cafile=str(self.ca))
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(str(self.client_cert), str(self.client_key))
        return context


def post(
    settings: DecisionAuthoritySettings, path: str, body: Mapping[str, Any], assertion: str
) -> tuple[int, Any]:
    payload = json.dumps(dict(body))
    for attempt in (1, 2):
        connection = http.client.HTTPSConnection(
            settings.host, settings.port, context=settings.context(), timeout=TIMEOUT_SECONDS
        )
        try:
            connection.request(
                "POST",
                path,
                payload,
                {"Content-Type": "application/json", HEADER: assertion},
            )
            response = connection.getresponse()
            raw = response.read()
            try:
                answer = json.loads(raw) if raw else None
            except ValueError:
                answer = None
            return response.status, answer
        except (OSError, ssl.SSLError, http.client.HTTPException):
            if attempt == 2:
                raise DecisionAuthorityUnavailableError() from None
        finally:
            connection.close()
    raise DecisionAuthorityUnavailableError()  # unreachable


__all__ = [
    "DecisionAuthoritySettings",
    "DecisionAuthoritySettingsError",
    "DecisionAuthorityUnavailableError",
    "post",
]
