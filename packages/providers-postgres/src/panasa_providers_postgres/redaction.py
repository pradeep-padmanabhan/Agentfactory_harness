"""Credential exposure prevention for database errors and diagnostic output (D16F B7-A).

Why: a failed connection used to surface asyncpg's own frames in tracebacks, and pytest's long
traceback style prints every frame's ARGUMENT VALUES, including the plaintext password passed
to ``asyncpg.connect`` and asyncpg's ``ConnectionParameters``. Two local passwords were
exposed that way (2026-11-27, 2026-11-28).

Defence in depth, structural first. Replacing known strings is only the last layer:

1. **Boundary sanitisation** (``sanitize_connect_error``). Every connection opened by
   ``connection.connect`` and ``connection.create_pool`` (including a pool's later, lazy
   connections, through asyncpg's ``connect=`` hook) passes through it. The SAME exception
   object is re-raised, so its type, its ``sqlstate`` and every existing classification and
   retry rule are unchanged. Its traceback below the boundary is cut, its cause and context
   chain are dropped, and its message and string attributes are scrubbed. A note with the safe
   diagnostics is attached: operation, category, SQLSTATE, correlation ID, host, port,
   database and role.
2. **No plaintext in arguments.** ``DatabaseSettings.password_source`` always returns a
   callable, so a frame that receives the password shows a function object, not the value.
3. **Pattern scrubbing** (``scrub_text``) of output that crosses a boundary: logs, test
   reports, subprocess output, gate reports. It covers ``password=...`` and
   ``password: ...``, SQL ``PASSWORD '...'``, DSN user-info (``scheme://user:secret@``) and
   SCRAM verifiers, whether or not the value is known.
4. **Known values** registered by the code that holds them (``register_secret``), replaced
   wherever they appear.

Nothing here logs, prints or stores a secret. ``DbErrorInfo`` holds no credential.
"""

import contextlib
import logging
import re
import socket
import ssl
import threading
import uuid
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

import asyncpg

REDACTED: Final = "[REDACTED]"
MIN_SECRET_LENGTH: Final = 8
"""Shorter values are not registered: replacing them would mangle ordinary text."""

_KEY = r"(?:pg)?(?:password|passwd|pwd)"
_PATTERNS: Final[tuple[tuple[re.Pattern[str], str], ...]] = (
    # SCRAM verifiers first (they also follow ``PASSWORD`` in DDL)
    (re.compile(r"SCRAM-SHA-256\$[^\s'\"]+"), "SCRAM-SHA-256$" + REDACTED),
    # SQL: PASSWORD 'literal' (doubled quotes inside a literal)
    (re.compile(r"(?i)(\bPASSWORD\s+)'(?:[^']|'')*'"), r"\1'" + REDACTED + "'"),
    # key = 'quoted' / "quoted" / bare, and key: value (reprs, DSN keywords, env, YAML)
    (
        re.compile(
            rf"(?i)(\b{_KEY}\b['\"]?\s*[=:]\s*)"
            r"('(?:[^'\\]|\\.)*'|\"(?:[^\"\\]|\\.)*\"|[^\s,;)}&'\"]+)"
        ),
        r"\1" + REDACTED,
    ),
    # URL user-info: scheme://user:secret@host
    (
        re.compile(r"(?i)(\b[a-z][a-z0-9+.-]*://[^\s:/@'\"]*:)([^\s@/'\"]+)(@)"),
        r"\1" + REDACTED + r"\3",
    ),
)

_lock = threading.Lock()
_known: set[str] = set()


def register_secret(value: str | None) -> None:
    """Remember a secret value so ``scrub_text`` replaces it anywhere. Values shorter than
    ``MIN_SECRET_LENGTH`` are ignored. Held in memory only, never written or logged."""
    if value and len(value) >= MIN_SECRET_LENGTH:
        with _lock:
            _known.add(value)


def register_secret_files(paths: Iterable[Path]) -> None:
    """Register the contents of existing secret files (missing or unreadable ones skipped)."""
    for path in paths:
        try:
            register_secret(path.read_text(encoding="utf-8").strip())
        except OSError:
            continue


def known_secret_count() -> int:
    with _lock:
        return len(_known)


def _forget_all_for_tests() -> None:
    with _lock:
        _known.clear()


def scrub_text(text: str) -> str:
    """``text`` with every known secret and every credential-shaped value replaced."""
    if not text:
        return text
    with _lock:
        known = sorted(_known, key=len, reverse=True)
    for value in known:
        if value in text:
            text = text.replace(value, REDACTED)
    for pattern, replacement in _PATTERNS:
        text = pattern.sub(replacement, text)
    return text


def scrub_bytes(data: bytes) -> bytes:
    return scrub_text(data.decode("utf-8", "replace")).encode("utf-8")


@dataclass(frozen=True, slots=True)
class DbErrorInfo:
    """Safe diagnostics of a database connection failure. Never a credential."""

    operation: str
    category: str
    sqlstate: str | None
    correlation_id: str
    error_class: str
    host: str
    port: int
    database: str
    user: str

    def note(self) -> str:
        # scrubbed too: a malformed host or database name can itself carry a credential
        return scrub_text(
            f"panasa.db: operation={self.operation} category={self.category} "
            f"sqlstate={self.sqlstate or '-'} correlation_id={self.correlation_id} "
            f"error={self.error_class} host={self.host} port={self.port} "
            f"database={self.database} user={self.user} (credentials redacted)"
        )


def classify(exc: BaseException) -> str:
    """A stable, coarse category for monitoring and support. Never used for retry
    decisions; those keep using the exception TYPE, which is preserved."""
    if isinstance(
        exc, (asyncpg.InvalidPasswordError, asyncpg.InvalidAuthorizationSpecificationError)
    ):
        return "authentication"
    if isinstance(exc, asyncpg.exceptions.TooManyConnectionsError):
        return "too_many_connections"
    if isinstance(exc, asyncpg.CannotConnectNowError):
        return "cannot_connect_now"
    if isinstance(exc, asyncpg.InvalidCatalogNameError):
        return "database_missing"
    if isinstance(exc, asyncpg.PostgresError):
        return "server_refused"
    if isinstance(exc, TimeoutError):
        return "timeout"
    if isinstance(exc, ConnectionRefusedError):
        return "refused"
    if isinstance(exc, socket.gaierror):
        return "name_resolution"
    if isinstance(exc, ssl.SSLError):
        return "tls"
    if isinstance(exc, (asyncpg.ClientConfigurationError, ValueError, TypeError)):
        return "invalid_configuration"
    if isinstance(exc, OSError):
        return "network"
    if isinstance(exc, asyncpg.InterfaceError):
        return "client_interface"
    return "unknown"


def _scrub_exception(exc: BaseException) -> None:
    args = tuple(scrub_text(a) if isinstance(a, str) else a for a in exc.args)
    if args != exc.args:
        exc.args = args
    for name, value in list(vars(exc).items()):
        if isinstance(value, str) and not name.startswith("__"):
            cleaned = scrub_text(value)
            if cleaned != value:
                setattr(exc, name, cleaned)


def sanitize_connect_error(exc: BaseException, *, operation: str, settings: Any) -> BaseException:
    """Make ``exc`` safe to propagate, then return it for ``raise ... from None``.

    Type and ``sqlstate`` are unchanged. The traceback below the caller, the cause and context
    chain, and any credential-shaped text are removed. An exception that already passed a
    boundary is returned as is (no second note)."""
    if isinstance(getattr(exc, "panasa_db_error", None), DbErrorInfo):
        exc.__traceback__ = None
        return exc
    info = DbErrorInfo(
        operation=operation,
        category=classify(exc),
        sqlstate=getattr(exc, "sqlstate", None),
        correlation_id=uuid.uuid4().hex[:16],
        error_class=type(exc).__name__,
        host=scrub_text(str(getattr(settings, "host", "?"))),
        port=int(getattr(settings, "port", 0) or 0),
        database=scrub_text(str(getattr(settings, "database", "?"))),
        user=scrub_text(str(getattr(settings, "user", "?"))),
    )
    exc.__traceback__ = None
    exc.__cause__ = None
    exc.__context__ = None
    exc.__suppress_context__ = True
    _scrub_exception(exc)
    with contextlib.suppress(AttributeError, TypeError):  # a type without __dict__
        exc.panasa_db_error = info  # type: ignore[attr-defined]
    exc.add_note(info.note())
    return exc


# --- logging ------------------------------------------------------------------------------

_installed = False


def install_log_redaction() -> None:
    """Scrub every log record of the process at creation (idempotent): the message, its
    arguments, the formatted exception and stack. Installed by each service at start-up, so
    an unhandled error logged by the web server is scrubbed as well."""
    global _installed
    with _lock:
        if _installed:
            return
        _installed = True
    previous = logging.getLogRecordFactory()
    formatter = logging.Formatter()

    def factory(*args: Any, **kwargs: Any) -> logging.LogRecord:
        record = previous(*args, **kwargs)
        try:
            message = record.getMessage()
        except Exception:
            message = str(record.msg)
        record.msg = scrub_text(message)
        record.args = None
        if record.exc_info and not record.exc_text:
            record.exc_text = scrub_text(formatter.formatException(record.exc_info))
        if record.stack_info:
            record.stack_info = scrub_text(record.stack_info)
        return record

    logging.setLogRecordFactory(factory)


__all__ = [
    "REDACTED",
    "DbErrorInfo",
    "classify",
    "install_log_redaction",
    "known_secret_count",
    "register_secret",
    "register_secret_files",
    "sanitize_connect_error",
    "scrub_bytes",
    "scrub_text",
]
