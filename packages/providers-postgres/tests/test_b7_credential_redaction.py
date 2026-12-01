"""D16F B7-A: no credential reaches an exception, traceback, log, report or subprocess output.

Every test uses SYNTHETIC canary credentials (``b7canary_<random>``), never a real secret.
A canary is held in a ``Canary`` object whose ``repr`` hides it, and the plaintext is passed
inline, so the test's own frame never holds it in a printable local. The renderings checked
are the strongest pytest and Python produce: the long traceback with frame arguments AND
locals, the full exception chain, ``traceback.format_exception``, ``str`` and ``repr``.

The negative controls (``*_old_behaviour_*``) show that the same rendering of an UNSANITISED
asyncpg failure contains the canary. That is the exposure reported in 2026-11, so these
checks really detect it.
"""

import asyncio
import importlib.util
import io
import logging
import secrets
import socket
import subprocess
import sys
import textwrap
import traceback
from pathlib import Path
from typing import Any

import asyncpg
import pytest

from panasa_providers_postgres import pools
from panasa_providers_postgres.connection import connect, create_pool
from panasa_providers_postgres.redaction import (
    REDACTED,
    DbErrorInfo,
    install_log_redaction,
    register_secret,
    sanitize_connect_error,
    scrub_text,
)
from panasa_providers_postgres.settings import DatabaseSettings
from panasa_providers_postgres.tenancy import _password_literal, scram_verifier
from tests.conftest import HOST, PORT, REPO, ProvisionedDatabase, role_settings


class Canary:
    """A synthetic secret whose repr never shows the value (so test frames stay clean)."""

    def __init__(self) -> None:
        self._value = f"b7canary_{secrets.token_urlsafe(24)}"

    def plain(self) -> str:
        return self._value

    def __repr__(self) -> str:
        return "<canary>"

    def appears_in(self, text: str) -> bool:
        return self._value in text


def rendered(excinfo: pytest.ExceptionInfo[BaseException]) -> str:
    value = excinfo.value
    return "\n".join(
        [
            str(value),
            repr(value),
            str(excinfo.getrepr(style="long", showlocals=True, funcargs=True, chain=True)),
            "".join(traceback.format_exception(value)),
        ]
    )


def free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


def info(exc: BaseException) -> DbErrorInfo:
    found = getattr(exc, "panasa_db_error", None)
    assert isinstance(found, DbErrorInfo)
    return found


def assert_boundary_shape(exc: BaseException, operation: str) -> None:
    assert exc.__cause__ is None and exc.__context__ is None and exc.__suppress_context__
    details = info(exc)
    assert details.operation == operation and len(details.correlation_id) == 16
    assert any("panasa.db:" in note for note in getattr(exc, "__notes__", []))
    frames = traceback.extract_tb(exc.__traceback__)
    files = [f.filename for f in frames]
    assert not any("asyncpg" in Path(name).parts for name in files), files


# --- connection refusal -----------------------------------------------------------------


async def test_a_refused_connection_carries_no_password() -> None:
    canary = Canary()
    with pytest.raises(OSError) as excinfo:
        await connect(
            DatabaseSettings(
                host="127.0.0.1",
                port=free_port(),
                database="panasa",
                user="b7_nobody",
                password=canary.plain(),
                sslmode="disable",
            ),
            application_name="b7-refused",
        )
    assert not canary.appears_in(rendered(excinfo))
    assert_boundary_shape(excinfo.value, "connect")
    assert info(excinfo.value).category == "refused"


async def test_old_behaviour_a_refused_unsanitised_connect_exposes_the_password() -> None:
    """Negative control: the same rendering of asyncpg's own failure shows the canary."""
    canary = Canary()
    with pytest.raises(OSError) as excinfo:
        await asyncpg.connect(
            host="127.0.0.1", port=free_port(), user="b7_nobody", password=canary.plain()
        )
    assert canary.appears_in(rendered(excinfo))


# --- authentication failure ---------------------------------------------------------------


async def test_an_authentication_failure_carries_no_password(
    database: ProvisionedDatabase,
) -> None:
    canary = Canary()
    with pytest.raises(asyncpg.InvalidPasswordError) as excinfo:  # type preserved
        await connect(
            DatabaseSettings(
                host=HOST,
                port=PORT,
                database=database.name,
                user="panasa_ops",
                password=canary.plain(),
                sslmode="disable",
            ),
            application_name="b7-auth",
        )
    assert not canary.appears_in(rendered(excinfo))
    assert_boundary_shape(excinfo.value, "connect")
    details = info(excinfo.value)
    assert (details.category, details.sqlstate) == ("authentication", "28P01")
    assert excinfo.value.sqlstate == "28P01"  # type: ignore[attr-defined]


# --- server-side exhaustion (per-role connection limit) -----------------------------------


async def _canary_role(database: ProvisionedDatabase, canary: Canary) -> str:
    role = f"b7c_{secrets.token_hex(6)}"
    admin = await connect(role_settings("postgres", database.name), application_name="b7-setup")
    try:
        await admin.execute(
            f"CREATE ROLE {role} LOGIN CONNECTION LIMIT 1 "
            f"PASSWORD '{scram_verifier(canary.plain())}'"
        )
        await admin.execute(f"GRANT CONNECT ON DATABASE {database.name} TO {role}")
    finally:
        await admin.close()
    return role


async def _drop_role(database: ProvisionedDatabase, role: str) -> None:
    admin = await connect(role_settings("postgres", database.name), application_name="b7-clean")
    try:
        await admin.execute(
            "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = $1", role
        )
        await admin.execute(f"REVOKE CONNECT ON DATABASE {database.name} FROM {role}")
        await admin.execute(f"DROP ROLE IF EXISTS {role}")
    finally:
        await admin.close()


def _canary_settings(database: ProvisionedDatabase, role: str, canary: Canary) -> DatabaseSettings:
    return DatabaseSettings(
        host=HOST,
        port=PORT,
        database=database.name,
        user=role,
        password=canary.plain(),
        sslmode="disable",
    )


async def test_connection_limit_exhaustion_keeps_its_type_and_carries_no_password(
    database: ProvisionedDatabase,
) -> None:
    canary = Canary()
    role = await _canary_role(database, canary)
    try:
        held = await connect(_canary_settings(database, role, canary), application_name="b7-hold")
        try:
            # a single connection: refused by the server (53300) as the second login
            with pytest.raises(pools.CLUSTER_REFUSED) as single:
                await connect(_canary_settings(database, role, canary), application_name="b7")
            assert not canary.appears_in(rendered(single))
            assert_boundary_shape(single.value, "connect")
            assert info(single.value).sqlstate == "53300"
            assert info(single.value).category == "too_many_connections"

            # a pool created while the limit is used up: refused at creation
            with pytest.raises(pools.CLUSTER_REFUSED) as created:
                await create_pool(
                    _canary_settings(database, role, canary), application_name="b7", min_size=1
                )
            assert not canary.appears_in(rendered(created))
            assert info(created.value).operation == "pool_connect"

            # a lazy pool: the refusal happens later, inside acquire (asyncpg's connect hook)
            lazy = await create_pool(
                _canary_settings(database, role, canary),
                application_name="b7",
                min_size=0,
                max_size=1,
            )
            try:
                with pytest.raises(pools.CLUSTER_REFUSED) as acquired:
                    await lazy.acquire()
                assert not canary.appears_in(rendered(acquired))
                assert info(acquired.value).operation == "pool_connect"
            finally:
                await lazy.close()
        finally:
            await held.close()
    finally:
        await _drop_role(database, role)


async def test_client_side_pool_exhaustion_shows_no_password(
    database: ProvisionedDatabase,
) -> None:
    canary = Canary()
    role = await _canary_role(database, canary)
    try:
        pool = await create_pool(
            _canary_settings(database, role, canary), application_name="b7", min_size=1, max_size=1
        )
        try:
            first = await pool.acquire()
            try:
                with pytest.raises(asyncio.TimeoutError) as excinfo:
                    await pool.acquire(timeout=0.2)
                assert not canary.appears_in(rendered(excinfo))
            finally:
                await pool.release(first)
        finally:
            await pool.close()
    finally:
        await _drop_role(database, role)


# --- malformed connection settings ---------------------------------------------------------


async def test_a_malformed_host_with_embedded_credentials_is_scrubbed_by_pattern() -> None:
    """The canary is NOT registered: only the structural and pattern layers protect it."""
    canary = Canary()
    with pytest.raises(Exception) as excinfo:
        await connect(
            DatabaseSettings(
                host=f"postgres://admin:{canary.plain()}@db.invalid:5432/panasa",
                port=5432,
                database="panasa",
                user="admin",
                password="b7-not-the-canary-xxxxxxxxxxxxxxxxxx",
                sslmode="verify-full",
            ),
            application_name="b7-malformed",
        )
    assert not canary.appears_in(rendered(excinfo))
    assert info(excinfo.value).category in {"name_resolution", "invalid_configuration", "network"}


def test_scrub_text_covers_the_known_shapes_without_registered_values() -> None:
    values = [f"b7canary_{secrets.token_urlsafe(18)}" for _ in range(8)]
    samples = [
        f"ConnectionParameters(user='u', password='{values[0]}', database='d')",
        f"password = '{values[1]}', passfile = None",
        f"ALTER ROLE x PASSWORD '{values[2]}'",
        f"postgresql://user:{values[3]}@host:5432/db",
        f"PGPASSWORD={values[4]} psql",
        f'{{"password": "{values[5]}"}}',
        f"host=h password={values[6]} sslmode=disable",
        f"CREATE ROLE y PASSWORD '{scram_verifier(values[7])}'",
    ]
    for sample in samples:
        cleaned = scrub_text(sample)
        assert REDACTED in cleaned, sample
        assert not any(v in cleaned for v in values), cleaned
    assert "SCRAM-SHA-256$" + REDACTED in scrub_text(scram_verifier(values[0]))
    assert scrub_text("input_token_count=5 latency_ms=3") == "input_token_count=5 latency_ms=3"


def test_registered_values_are_scrubbed_anywhere() -> None:
    canary = Canary()
    register_secret(canary.plain())
    cleaned = scrub_text(f"free text {canary.plain()} in the middle")
    assert not canary.appears_in(cleaned) and REDACTED in cleaned


# --- nested exceptions -------------------------------------------------------------------


async def test_nested_application_errors_around_a_connection_failure_stay_clean() -> None:
    canary = Canary()

    async def store_operation() -> None:
        try:
            await connect(
                DatabaseSettings(
                    host="127.0.0.1",
                    port=free_port(),
                    database="panasa",
                    user="b7_nobody",
                    password=canary.plain(),
                    sslmode="disable",
                ),
                application_name="b7-nested",
            )
        except OSError as failed:
            raise RuntimeError("store unavailable") from failed

    async def request() -> None:
        try:
            await store_operation()
        except RuntimeError as failed:
            raise LookupError("request failed") from failed

    with pytest.raises(LookupError) as excinfo:
        await request()
    text = rendered(excinfo)
    assert not canary.appears_in(text)
    assert "store unavailable" in text and "panasa.db:" in text  # diagnostics survive


def test_sanitising_twice_keeps_one_note() -> None:
    settings = DatabaseSettings(
        host="127.0.0.1", database="d", user="u", password="x" * 32, sslmode="disable"
    )
    error = ConnectionRefusedError("refused")
    sanitize_connect_error(error, operation="connect", settings=settings)
    sanitize_connect_error(error, operation="connect", settings=settings)
    assert sum("panasa.db:" in n for n in error.__notes__) == 1


# --- provisioning: the DDL carries a verifier, never the plaintext ------------------------


def test_provisioning_ddl_carries_a_scram_verifier_not_the_password() -> None:
    canary = Canary()
    literal = _password_literal(canary.plain())
    assert not canary.appears_in(literal)
    assert literal.startswith("'SCRAM-SHA-256$4096:") and literal.endswith("'")


def test_the_password_is_never_handed_over_as_plaintext() -> None:
    canary = Canary()
    settings = DatabaseSettings(
        host="127.0.0.1", database="d", user="u", password=canary.plain(), sslmode="disable"
    )
    source = settings.password_source()
    assert callable(source) and not canary.appears_in(repr(source))
    assert canary.appears_in(source())


# --- logs ------------------------------------------------------------------------------


def test_log_records_are_scrubbed_including_exceptions() -> None:
    install_log_redaction()
    canary = Canary()
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(logging.Formatter("%(levelname)s %(message)s"))
    logger = logging.getLogger("b7.redaction.test")
    logger.addHandler(handler)
    logger.propagate = False
    try:
        logger.error("connect failed: %s", f"password={canary.plain()}")
        try:
            raise ValueError(f"dsn postgres://u:{canary.plain()}@h/db")
        except ValueError:
            logger.exception("unhandled")
    finally:
        logger.removeHandler(handler)
    output = stream.getvalue()
    assert not canary.appears_in(output)
    assert "connect failed" in output and "unhandled" in output and REDACTED in output


# --- subprocess output (the gate runner) ---------------------------------------------------


def _run_gate_module() -> Any:
    spec = importlib.util.spec_from_file_location("b7_run_gate", REPO / "deploy/local/run_gate.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_gate_runner_scrubs_child_output(tmp_path: Path) -> None:
    canaries = [Canary() for _ in range(3)]
    register_secret(canaries[2].plain())  # one known value, two pattern-only
    child = tmp_path / "child.py"
    child.write_text(
        textwrap.dedent(
            f"""
            import sys
            print("params = ConnectionParameters(user='u', password='{canaries[0].plain()}')")
            print("dsn postgresql://u:{canaries[1].plain()}@h/db", file=sys.stderr)
            print("free {canaries[2].plain()}")
            sys.exit(1)
            """
        ),
        encoding="utf-8",
    )
    gate = _run_gate_module()
    children = gate._Children(scrub_text)
    try:
        result = children.run([sys.executable, "-I", str(child)], tmp_path, {})
    finally:
        children.close()
    assert result.returncode == 1
    for canary in canaries:
        assert not canary.appears_in(result.stdout + result.stderr)
    assert REDACTED in result.stdout and REDACTED in result.stderr


def test_old_behaviour_an_unscrubbed_child_shows_its_output(tmp_path: Path) -> None:
    canary = Canary()
    child = tmp_path / "child.py"
    child.write_text(f"print('password={canary.plain()}')\n", encoding="utf-8")
    done = subprocess.run(
        [sys.executable, "-I", str(child)], capture_output=True, text=True, check=False
    )
    assert canary.appears_in(done.stdout)


# --- pytest reports -------------------------------------------------------------------------


def _inner_test(tmp_path: Path, canary: Canary) -> Path:
    test_file = tmp_path / "test_inner_b7.py"
    test_file.write_text(
        textwrap.dedent(
            f"""
            def helper(host, password):
                raise ConnectionRefusedError("refused")

            def test_leaks_in_frame_arguments():
                helper("127.0.0.1", "password={canary.plain()}")
            """
        ),
        encoding="utf-8",
    )
    return test_file


def _run_inner(tmp_path: Path, *plugin: str) -> str:
    done = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "-q",
            "-p",
            "no:cacheprovider",
            "--tb=long",
            "-l",
            *plugin,
            str(tmp_path / "test_inner_b7.py"),
        ],
        capture_output=True,
        text=True,
        check=False,
        cwd=tmp_path,
    )
    assert done.returncode == 1, done.stdout + done.stderr
    return done.stdout + done.stderr


def test_the_pytest_plugin_scrubs_failure_reports(tmp_path: Path) -> None:
    canary = Canary()
    _inner_test(tmp_path, canary)
    assert canary.appears_in(_run_inner(tmp_path))  # negative control: pytest prints it
    scrubbed = _run_inner(tmp_path, "-p", "panasa_providers_postgres.pytest_redaction")
    assert not canary.appears_in(scrubbed)
    assert "test_leaks_in_frame_arguments" in scrubbed and REDACTED in scrubbed
