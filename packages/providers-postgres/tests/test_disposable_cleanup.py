"""Cleanup of test databases left by interrupted or killed runs (``disposable``; D16-C,
2026-11-11). Only positively identified disposable test databases are ever dropped:
marked at creation by a test harness, with a generated test name, not a protected
(persistent) name, and idle. Each test scopes the sweep to its own databases (``only=``) so it
can never touch another test's database or any persistent one."""

import asyncio
import os
import secrets
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from panasa_providers_postgres.connection import connect
from panasa_providers_postgres.disposable import (
    MARKER,
    PROTECTED,
    candidates,
    drop_orphans,
    mark_disposable,
)
from tests.conftest import role_settings

PACKAGE = Path(__file__).resolve().parents[1]


def _name() -> str:
    return "panasa_test_" + secrets.token_hex(6)


async def _admin() -> Any:
    return await connect(role_settings("postgres", "panasa"), application_name="test-cleanup")


async def _exists(name: str) -> bool:
    admin = await _admin()
    try:
        return bool(await admin.fetchval("SELECT 1 FROM pg_database WHERE datname = $1", name))
    finally:
        await admin.close()


async def _create(name: str, *, mark: bool = True, comment: str | None = None) -> None:
    admin = await _admin()
    try:
        await admin.execute(f'CREATE DATABASE "{name}"')
        if mark:
            await mark_disposable(admin, name, "providers-postgres")
        elif comment is not None:
            await admin.execute(f"COMMENT ON DATABASE \"{name}\" IS '{comment}'")
    finally:
        await admin.close()


async def _drop(name: str) -> None:
    admin = await _admin()
    try:
        await admin.execute(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')
    finally:
        await admin.close()


async def _sweep(*names: str) -> dict[str, list[str]]:
    admin = await _admin()
    try:
        return await drop_orphans(admin, only=set(names))
    finally:
        await admin.close()


INTERRUPTED = """
import asyncio, os, sys
sys.path.insert(0, sys.argv[2])
from panasa_providers_postgres.connection import connect
from panasa_providers_postgres.disposable import mark_disposable
from tests.conftest import role_settings

async def main(name):
    admin = await connect(role_settings("postgres", "panasa"), application_name="interrupted")
    await admin.execute(f'CREATE DATABASE "{name}"')
    await mark_disposable(admin, name, "providers-postgres")
    await admin.close()
    os._exit(9)  # killed before its own cleanup (no finally, no drop)

asyncio.run(main(sys.argv[1]))
"""


def test_a_killed_runs_marked_database_is_dropped() -> None:
    name = _name()
    done = subprocess.run(
        [sys.executable, "-c", INTERRUPTED, name, str(PACKAGE)],
        cwd=PACKAGE,
        env={**os.environ},
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert done.returncode == 9, done.stderr  # it really was cut short
    try:
        assert asyncio.run(_exists(name))  # left behind
        result = asyncio.run(_sweep(name))
        assert result == {"dropped": [name], "kept": []}
        assert not asyncio.run(_exists(name))
    finally:
        asyncio.run(_drop(name))


def test_an_unmarked_database_with_a_test_like_name_is_kept() -> None:
    name = _name()
    asyncio.run(_create(name, mark=False))
    try:
        assert asyncio.run(_sweep(name)) == {"dropped": [], "kept": [f"{name} (unmarked)"]}
        assert asyncio.run(_exists(name))
    finally:
        asyncio.run(_drop(name))


def test_a_persistent_name_is_never_dropped_even_with_a_forged_marker() -> None:
    name = "panasa_devact_cleanup_probe_" + secrets.token_hex(3)
    assert PROTECTED.fullmatch(name)
    with pytest.raises(ValueError):
        asyncio.run(_mark_by_helper(name))
    asyncio.run(_create(name, mark=False, comment=f"{MARKER} creator=forged"))
    try:
        result = asyncio.run(_sweep(name))
        assert result["dropped"] == []
        assert result["kept"] == [f"{name} (name_not_disposable, protected)"]
        assert asyncio.run(_exists(name))
    finally:
        asyncio.run(_drop(name))


async def _mark_by_helper(name: str) -> None:
    admin = await _admin()
    try:
        await mark_disposable(admin, name, "providers-postgres")
    finally:
        await admin.close()


def test_a_database_in_use_is_kept() -> None:
    name = _name()
    asyncio.run(_create(name))

    async def while_connected() -> dict[str, list[str]]:
        session = await connect(role_settings("postgres", name), application_name="live-run")
        try:
            return await _sweep(name)
        finally:
            await session.close()

    try:
        assert asyncio.run(while_connected()) == {"dropped": [], "kept": [f"{name} (in_use)"]}
        assert asyncio.run(_sweep(name)) == {"dropped": [name], "kept": []}  # once idle
    finally:
        asyncio.run(_drop(name))


def test_the_persistent_development_databases_are_never_candidates_for_dropping() -> None:
    async def assess() -> list[Any]:
        admin = await _admin()
        try:
            return await candidates(admin)
        finally:
            await admin.close()

    for candidate in asyncio.run(assess()):
        if candidate.name in ("panasa", "postgres") or candidate.name.startswith("panasa_devact_"):
            assert not candidate.drop, candidate


@pytest.mark.parametrize(
    "name", ["panasa", "postgres", "panasa_devact_0019", "panasa_test_x", "other"]
)
def test_only_generated_test_names_can_be_marked(name: str) -> None:
    with pytest.raises(ValueError):
        asyncio.run(_mark_by_helper(name))
