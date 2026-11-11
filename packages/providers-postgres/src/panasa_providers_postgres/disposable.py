"""TEST SUPPORT: positive identification and cleanup of DISPOSABLE test databases (D16-C,
2026-11-11). Never used in production code.

A killed or interrupted test run can leave the databases it created behind (14 were found on
2026-11-10, after a gate attempt was stopped). Cleanup must never touch anything else, so a
database is dropped only when ALL of these hold:

1. it was MARKED at creation by a test harness (``mark_disposable``): its database comment
   starts with ``MARKER`` (only the superuser that created it can set the comment);
2. its name matches ``DISPOSABLE_NAME`` (the generated names of the test harnesses: a known
   prefix and a random hex suffix);
3. its name is not ``PROTECTED`` (``postgres``, ``template*``, ``panasa``, and every
   ``panasa_devact_*`` persistent development database), whatever its comment says;
4. nobody is connected to it (a live run's database is never dropped from under it).

A database that fails any check is reported, never dropped. Databases left before marking
existed (2026-11-11) are therefore never removed automatically."""

import re
from collections.abc import Collection
from dataclasses import dataclass
from typing import Any, Final

import asyncpg

MARKER: Final = "panasa-disposable-test-database:v1"
DISPOSABLE_NAME: Final = re.compile(r"^panasa_(test|rt|da|f)_[0-9a-f]{12}$")
PROTECTED: Final = re.compile(r"^(postgres|template[0-9]*|panasa|panasa_devact_.*)$")


@dataclass(frozen=True, slots=True)
class Candidate:
    name: str
    marked: bool
    name_matches: bool
    protected: bool
    connections: int

    @property
    def drop(self) -> bool:
        return self.marked and self.name_matches and not self.protected and self.connections == 0


async def mark_disposable(connection: Any, name: str, creator: str) -> None:
    """Called by a test harness right after ``CREATE DATABASE``, on its superuser connection."""
    if not DISPOSABLE_NAME.fullmatch(name) or PROTECTED.fullmatch(name):
        raise ValueError("not a disposable test database name")
    if not re.fullmatch(r"[a-z0-9_-]{1,40}", creator):
        raise ValueError("invalid creator")
    await connection.execute(f"COMMENT ON DATABASE \"{name}\" IS '{MARKER} creator={creator}'")


async def candidates(connection: Any) -> list[Candidate]:
    """Every database whose name LOOKS disposable or that carries the marker, assessed."""
    rows = await connection.fetch(
        "SELECT d.datname, coalesce(shobj_description(d.oid, 'pg_database'), '') AS comment, "
        "(SELECT count(*) FROM pg_stat_activity a WHERE a.datname = d.datname "
        "AND a.pid <> pg_backend_pid()) AS connections FROM pg_database d ORDER BY 1"
    )
    found = []
    for row in rows:
        name, comment = str(row["datname"]), str(row["comment"])
        marked = comment.startswith(MARKER)
        matches = bool(DISPOSABLE_NAME.fullmatch(name))
        if not (marked or matches):
            continue
        found.append(
            Candidate(
                name, marked, matches, bool(PROTECTED.fullmatch(name)), int(row["connections"])
            )
        )
    return found


async def drop_orphans(
    connection: Any, *, only: "Collection[str] | None" = None
) -> dict[str, list[str]]:
    """Drop every positively identified, idle, disposable test database. Returns what was
    dropped and what was kept (with the reason), for the gate log. ``only`` restricts the
    sweep to those names (tests; the gate runner sweeps the whole cluster, before and after a
    gate, while it holds the cluster lock and no test is running)."""
    dropped: list[str] = []
    kept: list[str] = []
    for candidate in await candidates(connection):
        if only is not None and candidate.name not in only:
            continue
        if candidate.drop:
            try:  # the server re-checks: it refuses if a session connected in the meantime
                await connection.execute(f'DROP DATABASE IF EXISTS "{candidate.name}"')
            except asyncpg.ObjectInUseError:
                kept.append(f"{candidate.name} (in_use)")
                continue
            dropped.append(candidate.name)
            continue
        reasons = [
            label
            for label, bad in (
                ("unmarked", not candidate.marked),
                ("name_not_disposable", not candidate.name_matches),
                ("protected", candidate.protected),
                ("in_use", candidate.connections > 0),
            )
            if bad
        ]
        kept.append(f"{candidate.name} ({', '.join(reasons)})")
    return {"dropped": dropped, "kept": kept}


__all__ = [
    "DISPOSABLE_NAME",
    "MARKER",
    "PROTECTED",
    "Candidate",
    "candidates",
    "drop_orphans",
    "mark_disposable",
]
