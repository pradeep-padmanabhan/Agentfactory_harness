"""Database connection settings from the environment.

Identical code in every environment; only these values differ (D16 §6):

=========================  ============================================================
``PANASA_DB_HOST``         host name or address
``PANASA_DB_PORT``         port (default 5432)
``PANASA_DB_NAME``         database name
``PANASA_DB_USER``         role (one per service: migrator, factory, runtime, ops)
``PANASA_DB_PASSWORD_FILE`` file holding the password (secret manager mount / Docker
                           secret); a password in an environment variable is REFUSED
``PANASA_DB_SSLMODE``      ``verify-full`` (required for any non-loopback host),
                           ``require`` or ``disable`` (loopback only)
``PANASA_DB_SSLROOTCERT``  CA bundle for ``verify-full`` (default: system trust store)
=========================  ============================================================
"""

import ipaddress
import os
import ssl
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final, Literal

from panasa_providers_postgres.redaction import scrub_text

SslMode = Literal["disable", "require", "verify-full"]
SSL_MODES: Final = ("disable", "require", "verify-full")
LOOPBACK_NAMES: Final = frozenset({"localhost"})


class DatabaseSettingsError(ValueError):
    pass


def _is_loopback(host: str) -> bool:
    if host in LOOPBACK_NAMES:
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


@dataclass(frozen=True, slots=True)
class DatabaseSettings:
    host: str
    database: str
    user: str
    password: str = field(repr=False)
    port: int = 5432
    sslmode: SslMode = "verify-full"
    sslrootcert: str | None = None
    password_file: str | None = field(default=None, repr=False, compare=False)
    """When set, every NEW connection re-reads the password from this file (a secret
    manager mount): after a rotation, pools reconnect with the new credential."""

    def __repr__(self) -> str:
        """No password, and host/database/user scrubbed too (D16F B7-A): a misconfigured
        value such as a URL with embedded credentials never reaches a traceback."""
        return scrub_text(
            f"DatabaseSettings(host={self.host!r}, database={self.database!r}, "
            f"user={self.user!r}, port={self.port!r}, sslmode={self.sslmode!r})"
        )

    def __post_init__(self) -> None:
        if self.sslmode not in SSL_MODES:
            raise DatabaseSettingsError("unsupported sslmode")
        if self.sslmode != "verify-full" and not _is_loopback(self.host):
            # Encrypted AND authenticated transport for every non-loopback connection.
            raise DatabaseSettingsError("sslmode must be verify-full for a non-loopback host")
        if not self.password:
            raise DatabaseSettingsError("empty database password")

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> "DatabaseSettings":
        env = os.environ if env is None else env
        if env.get("PANASA_DB_PASSWORD"):
            raise DatabaseSettingsError(
                "PANASA_DB_PASSWORD is refused: mount the secret and set PANASA_DB_PASSWORD_FILE"
            )
        missing = [
            name
            for name in ("PANASA_DB_HOST", "PANASA_DB_NAME", "PANASA_DB_USER")
            if not env.get(name)
        ]
        if missing or not env.get("PANASA_DB_PASSWORD_FILE"):
            raise DatabaseSettingsError(
                "missing database settings: " + ", ".join([*missing, "PANASA_DB_PASSWORD_FILE"])
            )
        password = Path(env["PANASA_DB_PASSWORD_FILE"]).read_text(encoding="utf-8").strip()
        sslmode = env.get("PANASA_DB_SSLMODE", "verify-full")
        if sslmode not in SSL_MODES:
            raise DatabaseSettingsError("unsupported sslmode")
        return cls(
            host=env["PANASA_DB_HOST"],
            port=int(env.get("PANASA_DB_PORT", "5432")),
            database=env["PANASA_DB_NAME"],
            user=env["PANASA_DB_USER"],
            password=password,
            sslmode=sslmode,  # type: ignore[arg-type]
            sslrootcert=env.get("PANASA_DB_SSLROOTCERT") or None,
            password_file=env["PANASA_DB_PASSWORD_FILE"],
        )

    def password_source(self) -> Callable[[], str]:
        """A callable asyncpg evaluates per connection: the mounted secret's reader, or the
        in-memory value. Never the plaintext itself (D16F B7-A): a frame that receives it
        shows a function object, not the password, in a traceback."""
        if self.password_file is None:
            value = self.password

            def held() -> str:
                return value

            return held
        path = Path(self.password_file)

        def read() -> str:
            value = path.read_text(encoding="utf-8").strip()
            if not value:
                raise DatabaseSettingsError("empty database password")
            return value

        return read

    def ssl_context(self) -> ssl.SSLContext | bool:
        if self.sslmode == "disable":
            return False
        if self.sslmode == "require":
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            return context
        context = ssl.create_default_context(cafile=self.sslrootcert)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        return context

    def with_user(self, user: str, password: str) -> "DatabaseSettings":
        return DatabaseSettings(
            host=self.host,
            database=self.database,
            user=user,
            password=password,
            port=self.port,
            sslmode=self.sslmode,
            sslrootcert=self.sslrootcert,
            password_file=None,
        )

    def with_database(self, database: str) -> "DatabaseSettings":
        return DatabaseSettings(
            host=self.host,
            database=database,
            user=self.user,
            password=self.password,
            port=self.port,
            sslmode=self.sslmode,
            sslrootcert=self.sslrootcert,
            password_file=self.password_file,
        )


__all__ = ["DatabaseSettings", "DatabaseSettingsError"]
