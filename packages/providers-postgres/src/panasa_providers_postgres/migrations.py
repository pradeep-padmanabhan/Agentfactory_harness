"""Forward-only, checksummed schema migrations (D16-7).

* Files ``migrations/NNNN_<name>.sql``, numbered contiguously from 0001.
* Applied by the MIGRATION role only, as a one-shot job, never by a service.
* ``pg_advisory_lock`` serialises concurrent runners (two jobs starting together apply each
  migration once).
* Each migration and its ledger row commit in ONE transaction: a failure leaves neither
  objects nor a ledger row behind, and the runner stops.
* A migration whose first line is ``-- panasa:no-transaction`` (e.g.
  ``CREATE INDEX CONCURRENTLY``) must hold a single statement; it runs outside a transaction
  and is recorded afterwards. A failure there needs operator action (documented).
* The checksum of every applied migration is compared with the file on every run and at
  every service start (``verify_schema``); a changed file or an unknown applied version
  stops everything. Line endings are normalised before hashing.
* Rollback = restore from backup or a new forward migration; there are no down migrations.
* Forward compatibility (D16-C CT-2): a release may name migrations of a LATER release that
  it is known to run correctly against (``FORWARD_COMPATIBLE``: version, name and exact
  checksum). Such a migration, applied by the later release, does not stop this one, so
  redeploying this release is a compatible APPLICATION rollback that leaves the schema, and
  every privilege that migration revoked, exactly as they are. Anything else unknown still
  stops everything.
* Gated activation (D16-C, 2026-11-06): a bundled migration in ``GATED`` is part of the normal
  sequence (numbered, checksummed, ordered) but is applied ONLY when its name is passed to
  ``migrate(..., activate=...)`` (``panasa-db migrate --activate <name>``). A routine run
  SKIPS it and applies every later, ungated migration (amended 2026-11-07 for ACT-1: 0020
  must reach databases where 0019 is not activated). Services accept the complete schema or
  the complete schema minus not-yet-activated gated migrations, so activation is a separate,
  explicit act per database and never a side effect of an upgrade. A gated migration must
  therefore not depend on, or be depended on by, the migrations after it.
"""

import hashlib
import re
import time
from collections.abc import Collection, Sequence
from dataclasses import dataclass
from importlib import resources
from typing import Any, Final

LOCK_KEY: Final = 0x50414E415341  # "PANASA"
_NAME: Final = re.compile(r"^(\d{4})_([a-z0-9_]+)\.sql$")
NO_TRANSACTION: Final = "-- panasa:no-transaction"
BOOTSTRAP: Final = """
CREATE SCHEMA IF NOT EXISTS panasa;
CREATE TABLE IF NOT EXISTS panasa.schema_migrations (
    version integer PRIMARY KEY,
    name text NOT NULL,
    sha256 text NOT NULL,
    applied_at timestamptz NOT NULL DEFAULT now(),
    applied_by text NOT NULL DEFAULT current_user,
    duration_ms integer NOT NULL
);
"""


class MigrationError(RuntimeError):
    pass


class MigrationChecksumError(MigrationError):
    pass


class SchemaVersionError(MigrationError):
    pass


@dataclass(frozen=True, slots=True)
class Migration:
    version: int
    name: str
    sql: str

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.sql.encode("utf-8")).hexdigest()

    @property
    def transactional(self) -> bool:
        return not self.sql.lstrip().startswith(NO_TRANSACTION)


def parse(files: Sequence[tuple[str, str]]) -> list[Migration]:
    """(file name, text) pairs → ordered migrations; contiguous numbering is required."""
    migrations: list[Migration] = []
    for filename, text in files:
        match = _NAME.fullmatch(filename)
        if match is None:
            raise MigrationError(f"invalid migration file name: {filename}")
        migrations.append(
            Migration(int(match.group(1)), match.group(2), text.replace("\r\n", "\n"))
        )
    migrations.sort(key=lambda m: m.version)
    for expected, migration in enumerate(migrations, start=1):
        if migration.version != expected:
            raise MigrationError(f"migration numbering is not contiguous at {expected:04d}")
    return migrations


def bundled() -> list[Migration]:
    root = resources.files("panasa_providers_postgres") / "migrations"
    return parse(
        [
            (entry.name, entry.read_text(encoding="utf-8"))
            for entry in root.iterdir()
            if entry.name.endswith(".sql")
        ]
    )


async def _applied(connection: Any) -> dict[int, tuple[str, str]]:
    rows = await connection.fetch(
        "SELECT version, name, sha256 FROM panasa.schema_migrations ORDER BY version"
    )
    return {int(r["version"]): (str(r["name"]), str(r["sha256"])) for r in rows}


# Later migrations this release runs correctly against (see the module docstring). 0019 is
# the D16-C D-B global contract: it only REVOKES runtime decision privileges and adds a CHECK
# this release already satisfies (proved by the contracted Decision Authority suite and the
# contract tests). Its checksum is pinned; tests/test_decision_authority_contract.py fails if
# the proposed file and this pin ever differ.
FORWARD_COMPATIBLE: Final[dict[int, tuple[str, str]]] = {
    19: (
        "decision_authority_contract",
        "c251570c252ee4bfaa30bdcc5c486731f5df68aab2e2a48fe2322f1b6fc9077d",
    ),
}


# Bundled migrations that only an explicit activation applies (see the module docstring).
# 0019: the D16-C D-B global contract. Its checksum is pinned twice (here and in
# FORWARD_COMPATIBLE): a bundled file that differs from the reviewed one is refused.
GATED: Final[dict[int, tuple[str, str]]] = {
    19: FORWARD_COMPATIBLE[19],
    # 0024 / 0025 (D16-C, 2026-11-12): F3T-D2 recovery identities and the K2-F1 trust version
    # floor. Approved for LOCAL implementation on disposable databases only; never applied by
    # a routine run, so persistent environments keep their schema (and services accept it).
    24: (
        "run_recovery_identities",
        "37b7370bc3403367edb6e7e2316ddc5e71dfbd0931d3996396bf1e0d195f15d9",
    ),
    25: (
        "trust_version_floor",
        "7d635fb84cc5ad963ddb1b5b494b978db2b8b9347747d15451946e7f7ee499bc",
    ),
    # 0026 (D16F-C3/C4, AR-1118-10, 2026-11-18): the Factory account directory and token
    # revocations for identity-provider mode. Approved for LOCAL implementation only; never
    # applied by a routine run or to a persistent database without separate approval.
    26: (
        "factory_account_directory",
        "391be4cca74718d7e562dd0b200210ebe2b855355a37f2b305fe56aa9dd1bb8d",
    ),
    # 0027 (D16F-F2-R3, D-R3-5, AR-1120-1, 2026-11-20): authoritative desired agent versions
    # for the shared tenant runtime's pull reconciliation. Approved for LOCAL implementation
    # only; never applied by a routine run or to a persistent database without approval.
    27: (
        "agent_publications",
        "a87b428b44cffcb09a0241bff43f6ee86485dd81af1737634382a908816460f0",
    ),
    # 0028 (D16F F7.2, F72-D4, 2026-11-26): the audit evidence exporter's read-only tenant role
    # and the run-state sweeps' index. Approved for PREPARATION AND TESTING on disposable
    # databases only; never applied by a routine run or to a persistent database.
    28: (
        "audit_evidence_export",
        "5a0cad7b796bb07b4e16b8cc3f8a2e988d8b199e4cb69623fa023c409e34981f",
    ),
    # 0029 / 0030 (P2-R1 SEC-F03, AR-20261210-P2R1-FINAL-IMPLEMENTATION-01 §2): D-F03-2
    # append-only checkpoint payloads and Gap 2 approval-bound checkpoint commitments.
    # Approved for implementation and testing on DISPOSABLE databases only; never applied by a
    # routine run or to a persistent database without separate approval. Independent of each
    # other and of the later migrations (the runtime works with or without either).
    29: (
        "checkpoint_payload_append_only",
        "2554cfb35a634e50baa44f52ecaab47c4431e166b7f41d18c45bee28cfff9eb7",
    ),
    30: (
        "checkpoint_approval_commitment",
        "24fc90dfbaaefe5acebca7b72512c14989606e10b15aff8eb9e2a228be91946e",
    ),
}


class ActivationError(MigrationError):
    pass


def is_gated(migration: Migration) -> bool:
    """Gated by version AND name; a tampered gated file (same name, other SQL) is caught
    by ``_check_gates``."""
    gate = GATED.get(migration.version)
    return gate is not None and gate[0] == migration.name


def routine(migrations: Sequence[Migration] | None = None) -> list[Migration]:
    """What a routine (non-activating) run applies: every migration that is not gated."""
    release = bundled() if migrations is None else list(migrations)
    return [m for m in release if not is_gated(m)]


def _forward(applied: dict[int, tuple[str, str]], migrations: Sequence[Migration]) -> int:
    """How many applied migrations beyond this release are known forward-compatible: they
    must follow this release's last migration contiguously and match name and checksum."""
    last = max((m.version for m in migrations), default=0)
    extra = sorted(v for v in applied if v > last)
    for offset, version in enumerate(extra, start=1):
        if version != last + offset or FORWARD_COMPATIBLE.get(version) != applied[version]:
            return -1
    return len(extra)


def _check(applied: dict[int, tuple[str, str]], migrations: Sequence[Migration]) -> None:
    known = {m.version: m for m in migrations}
    forward = _forward(applied, migrations)
    for version, (name, digest) in applied.items():
        migration = known.get(version)
        if migration is None:
            if forward > 0 and version > max(known, default=0):
                continue  # a known forward-compatible later migration
            raise SchemaVersionError(
                f"database has migration {version:04d} that this release does not know"
            )
        if migration.sha256 != digest or migration.name != name:
            raise MigrationChecksumError(f"applied migration {version:04d} has been modified")


def _check_gates(migrations: Sequence[Migration], activate: Collection[str]) -> None:
    gated = {m.name: m for m in migrations if is_gated(m)}
    unknown = set(activate) - set(gated)
    if unknown:
        raise ActivationError(f"not a gated migration of this release: {sorted(unknown)}")
    for migration in gated.values():
        if (migration.name, migration.sha256) != GATED[migration.version]:
            raise MigrationChecksumError(
                f"gated migration {migration.version:04d} differs from the reviewed one"
            )


async def migrate(
    connection: Any,
    migrations: Sequence[Migration] | None = None,
    *,
    activate: Collection[str] = (),
) -> list[int]:
    """Apply pending migrations; returns the versions applied by THIS call. A pending gated
    migration is applied only if its name is in ``activate``; otherwise the run stops before
    it (nothing after it is applied)."""
    migrations = bundled() if migrations is None else list(migrations)
    _check_gates(migrations, activate)
    await connection.execute("SELECT pg_advisory_lock($1)", LOCK_KEY)
    try:
        try:
            await connection.execute(BOOTSTRAP)
        except Exception as error:  # e.g. a service role: no CREATE on the database
            raise MigrationError(f"migration bootstrap refused: {type(error).__name__}") from error
        applied = await _applied(connection)
        _check(applied, migrations)
        done: list[int] = []
        for migration in migrations:
            if migration.version in applied:
                continue
            if is_gated(migration) and migration.name not in activate:
                continue  # gated: an explicit activation only; later ones still apply
            started = time.perf_counter()
            try:
                if migration.transactional:
                    async with connection.transaction():
                        await connection.execute("SET LOCAL lock_timeout = '10s'")
                        await connection.execute(migration.sql)
                        await _record(connection, migration, started)
                else:
                    await connection.execute(migration.sql)
                    await _record(connection, migration, started)
            except Exception as error:
                raise MigrationError(
                    f"migration {migration.version:04d}_{migration.name} failed: "
                    f"{type(error).__name__}"
                ) from error
            done.append(migration.version)
        return done
    finally:
        await connection.execute("SELECT pg_advisory_unlock($1)", LOCK_KEY)


async def _record(connection: Any, migration: Migration, started: float) -> None:
    await connection.execute(
        "INSERT INTO panasa.schema_migrations (version, name, sha256, duration_ms) "
        "VALUES ($1, $2, $3, $4)",
        migration.version,
        migration.name,
        migration.sha256,
        int((time.perf_counter() - started) * 1000),
    )


async def verify_schema(connection: Any, migrations: Sequence[Migration] | None = None) -> int:
    """Service start-up check: the database schema is EXACTLY this release's migrations,
    except gated ones not yet activated there (and known forward-compatible later ones).
    Returns the highest applied version; raises ``SchemaVersionError`` /
    ``MigrationChecksumError``."""
    migrations = bundled() if migrations is None else list(migrations)
    try:
        applied = await _applied(connection)
    except Exception as error:
        raise SchemaVersionError("schema ledger not readable") from error
    _check(applied, migrations)
    release = {m.version for m in migrations}
    missing = [m for m in migrations if m.version not in applied]
    if any(not is_gated(m) for m in missing) or (
        _forward(applied, migrations) < 0 and set(applied) - release
    ):
        raise SchemaVersionError(
            f"schema {sorted(applied)} is not release {sorted(release)} (gated optional)"
        )
    return max(applied, default=0)


__all__ = [
    "FORWARD_COMPATIBLE",
    "GATED",
    "ActivationError",
    "Migration",
    "MigrationChecksumError",
    "MigrationError",
    "SchemaVersionError",
    "bundled",
    "is_gated",
    "migrate",
    "parse",
    "routine",
    "verify_schema",
]
