"""The READ-ONLY 0021 / customer-authorisation preflight (``version_preflight``), as the
tenant's decider login, on a disposable database: unresolved work classified, signature
evidence (missing, conflicting) reported per version, configuration gaps reported, nothing
written, the CLI exits 6 when not ready."""

import json
import os
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from panasa_providers_postgres.connection import connect
from panasa_runtime_core.registry.descriptors import RuntimeEnvironment
from panasa_runtime_core.testing.builders import make_artifact

from panasa_decision_authority.activation_trust import ActivationTrust
from panasa_decision_authority.version_preflight import preflight
from tests.test_decision_authority import TENANT, UNAUTHORISED, World, run
from tests.world import AGENT, PORT, VERSION, store_activation


@pytest.fixture(scope="module")
def world(tmp_path_factory: pytest.TempPathFactory) -> Iterator[World]:
    w = World(tmp_path_factory.mktemp("pf"))
    run(w.setup())
    try:
        yield w
    finally:
        run(w.database.drop())


async def _relay(world: World, signed: str) -> None:
    relay = world.database.pools(TENANT, "relay")
    try:
        await store_activation(relay, TENANT, signed)
    finally:
        await relay.close()


def _counts(world: World) -> dict[str, int]:
    rows = run(
        world.database.superuser(
            "SELECT (SELECT count(*) FROM panasa.reviews) AS reviews, "
            "(SELECT count(*) FROM panasa.reconciliation_items) AS items, "
            "(SELECT count(*) FROM panasa.activation_records) AS records, "
            "(SELECT count(*) FROM panasa.audit_events) AS audit"
        )
    )
    return {k: int(v) for k, v in dict(rows[0]).items()}


async def _report(world: World, trust: ActivationTrust | None, env: Any) -> dict[str, Any]:
    connection = await connect(world.database.settings(TENANT, "decider"), application_name="t")
    try:
        return await preflight(connection, TENANT, trust, env, {"test": True})
    finally:
        await connection.close()


def test_unresolved_work_and_signature_evidence_are_reported_and_nothing_is_written(
    world: World,
) -> None:
    authorised_review, _ = run(world.review())
    unauthorised_review, _ = run(world.review(version=UNAUTHORISED))
    unversioned_item = run(world.unknown_item(None))
    conflicting_item = run(world.unknown_item(VERSION + 1))
    # a customer-signed record for VERSION + 1 that approves OTHER content (conflicting)
    other = make_artifact(tenant_id=TENANT, agent_id=AGENT, version=VERSION + 1, name="Other")
    run(_relay(world, world.customer.signed(TENANT, AGENT, VERSION + 1, other.definition_hash)))
    trust = ActivationTrust.from_file(world.authority.root / "activation_trust.json")
    before = _counts(world)
    report = run(_report(world, trust, RuntimeEnvironment.DEVELOPMENT))
    assert _counts(world) == before  # read-only
    by_id = {w["id"]: w for w in report["unresolved_work"]}
    assert by_id[authorised_review]["authorised"] is True
    assert by_id[unauthorised_review]["authorised"] is False
    assert by_id[unauthorised_review]["reasons"] == ["no_signed_record"]
    assert by_id[unversioned_item]["reasons"] == ["version_missing"]
    assert by_id[conflicting_item]["authorised"] is True  # a valid record exists as well
    versions = {(v["agent_id"], v["version"]): v for v in report["versions"]}
    assert versions[(AGENT, VERSION + 1)]["conflicting_evidence"] is True
    assert ["definition_hash_mismatch"] in versions[(AGENT, VERSION + 1)]["record_defects"]
    assert versions[(AGENT, UNAUTHORISED)]["signed_records"] == 0
    assert report["schema"]["migration_0021_applied"] is True
    assert report["configuration_gaps"] == [] and report["ready"] is False


def test_missing_trust_and_environment_are_configuration_gaps(world: World) -> None:
    run(world.review())
    report = run(_report(world, None, None))
    assert report["configuration_gaps"] == ["activation_trust_file", "environment"]
    assert report["ready"] is False
    reasons = {r for w in report["unresolved_work"] for r in w["reasons"]}
    assert "trust_not_configured" in reasons  # no record can be accepted without trust


def test_the_cli_exits_6_when_not_ready(world: World, tmp_path: Path) -> None:
    credential = world.database.credentials[(TENANT, "decider")]
    secret = tmp_path / "decider"
    secret.write_text(credential.password, encoding="utf-8")
    done = subprocess.run(
        [
            sys.executable,
            "-m",
            "panasa_decision_authority.version_preflight",
            "--tenant",
            TENANT,
            "--trust",
            str(world.authority.root / "activation_trust.json"),
            "--environment",
            "development",
        ],
        env={
            **{k: v for k, v in os.environ.items() if not k.startswith("PANASA_DB_")},
            "PANASA_DB_HOST": "127.0.0.1",
            "PANASA_DB_PORT": str(PORT),
            "PANASA_DB_NAME": world.database.name,
            "PANASA_DB_USER": credential.role,
            "PANASA_DB_PASSWORD_FILE": str(secret),
            "PANASA_DB_SSLMODE": "disable",
        },
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert done.returncode == 6, done.stderr
    assert json.loads(done.stdout)["read_only"] is True


def test_the_preflight_reports_revocation_readiness(world: World) -> None:
    """B-1: the readiness state is reported, and ``ready`` requires it."""
    trust = ActivationTrust.from_file(world.authority.root / "activation_trust.json")
    report = run(_report(world, trust, RuntimeEnvironment.DEVELOPMENT))
    assert report["schema"]["migration_0023_applied"] is True
    assert report["revocation_readiness"]["state"] == "ready"
    assert report["revocation_readiness"]["checkpoint_sequence"] >= 1
    # judged as production (the wrong environment), no checkpoint exists: never ready
    strict = run(_report(world, trust, RuntimeEnvironment.PRODUCTION))
    assert strict["revocation_readiness"]["state"] == "no_checkpoint"
    assert strict["ready"] is False
