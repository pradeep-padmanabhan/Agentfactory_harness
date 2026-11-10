"""D16-C D3: the customer approval relay (``relay``) on a disposable database with the tenant's
real RELAY login (0022).

* verified records and revocations are inserted once (idempotent) and audited;
* anything it cannot verify, or that names another tenant or environment, is rejected, never
  inserted, and the rejection is audited with reason codes only;
* it refuses a login that is not its own tenant's relay login;
* the CLI exits 0 / 7 / 3;
* the Decision Authority re-verifies independently: rows the relay accepted with a key the
  authority does not trust, or rows written around the relay, authorise nothing;
* the relay cannot mint an approval: no signing and no private-key code."""

import ast
import asyncio
import json
import os
import secrets
import subprocess
import sys
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from panasa_providers_postgres.decision_authority import DecisionAuthorityStore
from panasa_runtime_core.registry.descriptors import RuntimeEnvironment
from panasa_runtime_core.testing.builders import make_artifact

import panasa_decision_authority
from panasa_decision_authority.activation_trust import ActivationTrust, authorised
from panasa_decision_authority.relay import (
    REFUSED,
    REJECTED,
    DirectorySource,
    check_login,
    relay,
)
from tests.world import AGENT, PORT, Customer, Database, store_activation

TENANT, OTHER = "tenant-rl-" + secrets.token_hex(3), "tenant-rl-o-" + secrets.token_hex(3)
VERSION = 5
DEFINITION = make_artifact(tenant_id=TENANT, agent_id=AGENT, version=VERSION).definition_hash
DEV = RuntimeEnvironment.DEVELOPMENT
PRIVATE_PEM = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"


def run(coroutine: Any) -> Any:
    return asyncio.run(coroutine)


@pytest.fixture(scope="module")
def database() -> Iterator[Database]:
    db = Database((TENANT, OTHER))
    run(db.create())
    try:
        yield db
    finally:
        run(db.drop())


@pytest.fixture
def customer() -> Customer:
    return Customer()


def _trust(path: Path, *customers: Customer) -> ActivationTrust:
    anchors = [a for c in customers for a in c.trust_document()["anchors"]]
    revoked = [r for c in customers for r in c.trust_document()["revoked_key_ids"]]
    path.write_text(json.dumps({"anchors": anchors, "revoked_key_ids": revoked}), "utf-8")
    return ActivationTrust.from_file(path)


def _source(folder: Path, items: dict[str, str | bytes]) -> DirectorySource:
    folder.mkdir(parents=True, exist_ok=True)
    for name, content in items.items():
        data = content if isinstance(content, bytes) else content.encode("utf-8")
        (folder / name).write_bytes(data)
    return DirectorySource(folder)


async def _relay(database: Database, source: DirectorySource, trust: ActivationTrust) -> Any:
    pools = database.pools(TENANT, "relay")
    try:
        return await relay(pools, TENANT, source, trust=trust, environment=DEV)
    finally:
        await pools.close()


async def _stored(database: Database, version: int = VERSION) -> tuple[list[str], list[str]]:
    pools = database.pools(TENANT, "decider")
    try:
        store = DecisionAuthorityStore(pools, TENANT)
        return (
            await store.activation_records(AGENT, version),
            await store.activation_revocations(AGENT, version),
        )
    finally:
        await pools.close()


async def _relay_audit(database: Database) -> list[dict[str, Any]]:
    rows = await database.superuser(
        "SELECT event FROM panasa.audit_events WHERE tenant_id = $1 ORDER BY sequence", TENANT
    )
    events = [json.loads(r["event"]) for r in rows]
    return [e for e in events if str(e.get("type", "")).startswith("activation.relay.")]


def test_verified_items_are_inserted_once_and_audited(
    database: Database, customer: Customer, tmp_path: Path
) -> None:
    trust = _trust(tmp_path / "trust.json", customer)
    record = customer.signed(TENANT, AGENT, VERSION, DEFINITION)
    revocation = customer.revocation(record, effective_from="2026-06-01T00:00:00+00:00")
    source = _source(tmp_path / "in", {"a-record.json": record, "b-revocation.json": revocation})
    before = len(run(_relay_audit(database)))
    first = run(_relay(database, source, trust))
    assert [(o.kind, o.result) for o in first] == [
        ("activation_record", "inserted"),
        ("activation_revocation", "inserted"),
    ]
    second = run(_relay(database, source, trust))  # a re-run changes nothing
    assert [o.result for o in second] == ["duplicate", "duplicate"]
    records, revocations = run(_stored(database))
    assert len(records) == 1 and len(revocations) == 1
    audit = run(_relay_audit(database))[before:]
    assert [e["type"] for e in audit] == [
        "activation.relay.inserted",
        "activation.relay.inserted",
        "activation.relay.duplicate",
        "activation.relay.duplicate",
    ]
    assert all(
        set(e) == {"type", "kind", "agent_id", "version", "digest", "reasons"} for e in audit
    )
    # and what the relay stored is what the authority itself verifies
    assert authorised(
        trust,
        records,
        tenant=TENANT,
        agent=AGENT,
        version=VERSION,
        definition_hash=DEFINITION,
        environment=DEV,
        ran_at=datetime(2026, 3, 1, tzinfo=UTC),
        stored_revocations=revocations,
    )


def _forged(signed: str) -> str:
    document = json.loads(signed)
    document["record"]["approved_by_ref"] = "someone-else"
    return json.dumps(document)


@pytest.mark.parametrize(
    "variant, kind, reasons",
    [
        ("forged_record", "activation_record", ["signature_untrusted_or_invalid"]),
        ("revoked_key_record", "activation_record", ["signature_untrusted_or_invalid"]),
        ("unknown_key_record", "activation_record", ["signature_untrusted_or_invalid"]),
        ("other_tenant_record", "activation_record", ["tenant_mismatch"]),
        ("other_environment_record", "activation_record", ["environment_mismatch"]),
        ("forged_revocation", "activation_revocation", ["signature_untrusted_or_invalid"]),
        ("unparsable", "unknown", ["unparsable"]),
        ("unknown_kind", "unknown", ["unknown_kind"]),
        ("too_large", "unknown", ["too_large"]),
    ],
)
def test_unverifiable_items_are_rejected_audited_and_never_inserted(
    database: Database,
    customer: Customer,
    tmp_path: Path,
    variant: str,
    kind: str,
    reasons: list[str],
) -> None:
    version = 100 + secrets.randbelow(10_000)  # its own version: nothing else is stored there
    definition = make_artifact(tenant_id=TENANT, agent_id=AGENT, version=version).definition_hash
    trust = _trust(tmp_path / "trust.json", customer)
    record = customer.signed(TENANT, AGENT, version, definition)
    item: str | bytes
    if variant == "forged_record":
        item = _forged(record)
    elif variant == "revoked_key_record":
        item = customer.signed(
            TENANT, AGENT, version, definition, key=customer.revoked_key, kid=customer.revoked_kid
        )
    elif variant == "unknown_key_record":
        item = Customer().signed(TENANT, AGENT, version, definition)
    elif variant == "other_tenant_record":
        item = customer.signed(OTHER, AGENT, version, definition)
    elif variant == "other_environment_record":
        item = customer.signed(TENANT, AGENT, version, definition, environment="production")
    elif variant == "forged_revocation":
        document = json.loads(customer.revocation(record))
        document["revocation"]["reason_code"] = "someone_else"
        item = json.dumps(document)
    elif variant == "unparsable":
        item = b"\xff\xfe not json"
    elif variant == "unknown_kind":
        item = json.dumps({"approval": True})
    else:
        item = json.dumps({"record": "x" * 20_000})
    before = len(run(_relay_audit(database)))
    outcomes = run(_relay(database, _source(tmp_path / "in", {"item.json": item}), trust))
    assert [(o.kind, o.result, list(o.reasons)) for o in outcomes] == [(kind, "rejected", reasons)]
    assert run(_stored(database, version)) == ([], [])
    audit = run(_relay_audit(database))[before:]
    assert [(e["type"], e["reasons"]) for e in audit] == [("activation.relay.rejected", reasons)]


def test_the_relay_refuses_a_login_that_is_not_its_tenants_relay(database: Database) -> None:
    async def check(tenant: str, workload: str, claimed: str) -> str | None:
        pools = database.pools(tenant, workload)
        try:
            return await check_login(pools, claimed)
        finally:
            await pools.close()

    assert run(check(TENANT, "relay", TENANT)) is None
    assert run(check(TENANT, "factory", TENANT)) == "not_a_relay_login"
    assert run(check(TENANT, "decider", TENANT)) == "not_a_relay_login"
    # the other tenant's relay login, configured for this tenant: its pool only knows OTHER
    assert run(check(OTHER, "relay", TENANT)) == "database_unavailable_or_not_a_relay_login"


def _cli(database: Database, tmp_path: Path, trust: Path, source: Path) -> subprocess.Popen[Any]:
    credential = database.credentials[(TENANT, "relay")]
    secret = tmp_path / "relay_password"
    secret.write_text(credential.password, encoding="utf-8")
    env = {
        **{k: v for k, v in os.environ.items() if not k.startswith(("PANASA_DB_", "PANASA_R"))},
        "PANASA_RELAY_TENANT": TENANT,
        "PANASA_RELAY_ENVIRONMENT": "development",
        "PANASA_RELAY_ACTIVATION_TRUST": str(trust),
        "PANASA_RELAY_SOURCE": str(source),
        "PANASA_DB_HOST": "127.0.0.1",
        "PANASA_DB_PORT": str(PORT),
        "PANASA_DB_NAME": database.name,
        "PANASA_DB_USER": credential.role,
        "PANASA_DB_PASSWORD_FILE": str(secret),
        "PANASA_DB_SSLMODE": "disable",
    }
    return subprocess.Popen(
        [sys.executable, "-m", "panasa_decision_authority.relay"],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )


def test_the_cli_exits_zero_rejected_or_refused(
    database: Database, customer: Customer, tmp_path: Path
) -> None:
    trust = tmp_path / "trust.json"
    _trust(trust, customer)
    version = 20_000 + secrets.randbelow(10_000)
    definition = make_artifact(tenant_id=TENANT, agent_id=AGENT, version=version).definition_hash
    record = customer.signed(TENANT, AGENT, version, definition)
    good = tmp_path / "good"
    _source(good, {"r.json": record})
    process = _cli(database, tmp_path, trust, good)
    out, err = process.communicate(timeout=60)
    assert process.returncode == 0, err
    assert [o["result"] for o in json.loads(out)] == ["inserted"]
    assert record.encode() not in out  # outcomes only, never content
    mixed = tmp_path / "mixed"
    _source(mixed, {"r.json": record, "x.json": _forged(record)})
    process = _cli(database, tmp_path, trust, mixed)
    out, err = process.communicate(timeout=60)
    assert process.returncode == REJECTED, err
    assert sorted(o["result"] for o in json.loads(out)) == ["duplicate", "rejected"]
    private = tmp_path / "private.json"  # a private key in the relay's trust: refused
    private.write_text(
        json.dumps(
            {
                "anchors": [
                    {
                        "key_id": "k",
                        "algorithm": "ED25519",
                        "public_key_pem": PRIVATE_PEM,
                    }
                ]
            }
        ),
        "utf-8",
    )
    process = _cli(database, tmp_path, private, good)
    _, err = process.communicate(timeout=60)
    assert process.returncode == REFUSED
    assert b"private_key_not_allowed" in err


def test_the_authority_re_verifies_independently_of_the_relay(
    database: Database, customer: Customer, tmp_path: Path
) -> None:
    """The relay's acceptance is never a reason to authorise: the authority's OWN trust file
    decides. A key trusted by the relay but not by the authority, and a forged row written
    around the relay, both authorise nothing."""
    version = 40_000 + secrets.randbelow(10_000)
    definition = make_artifact(tenant_id=TENANT, agent_id=AGENT, version=version).definition_hash
    stranger = Customer()  # trusted by a misconfigured relay only
    relay_trust = _trust(tmp_path / "relay_trust.json", customer, stranger)
    authority_trust = _trust(tmp_path / "authority_trust.json", customer)
    accepted = stranger.signed(TENANT, AGENT, version, definition)
    outcomes = run(_relay(database, _source(tmp_path / "in", {"s.json": accepted}), relay_trust))
    assert [o.result for o in outcomes] == ["inserted"]

    async def write_around_the_relay() -> None:  # the relay login, bypassing the relay's checks
        pools = database.pools(TENANT, "relay")
        try:
            await store_activation(
                pools, TENANT, _forged(customer.signed(TENANT, AGENT, version, definition))
            )
        finally:
            await pools.close()

    run(write_around_the_relay())
    records, revocations = run(_stored(database, version))
    assert len(records) == 2
    when = datetime(2026, 3, 1, tzinfo=UTC)
    assert not authorised(
        authority_trust,
        records,
        tenant=TENANT,
        agent=AGENT,
        version=version,
        definition_hash=definition,
        environment=DEV,
        ran_at=when,
        stored_revocations=revocations,
    )


# The relay cannot mint a customer approval: none of its modules signs, generates or loads a
# private key. (The trust loader also refuses private keys at runtime: see above.)
_MINTING_NAMES = {
    "Ed25519PrivateKey",
    "EllipticCurvePrivateKey",
    "RSAPrivateKey",
    "generate_private_key",
    "load_pem_private_key",
    "load_der_private_key",
    "private_bytes",
    "sign",
}


@pytest.mark.parametrize(
    "module",
    [
        "relay.py",
        "activation_revocation.py",
        "activation_trust.py",
        "delivery.py",
        "revocation_readiness.py",
        "trust_distribution.py",
    ],
)
def test_the_relay_has_no_signing_or_private_key_code(module: str) -> None:
    path = Path(panasa_decision_authority.__file__).parent / module
    tree = ast.parse(path.read_text(encoding="utf-8"))
    used = {
        node.attr if isinstance(node, ast.Attribute) else node.id
        for node in ast.walk(tree)
        if isinstance(node, ast.Attribute | ast.Name)
    } | {
        alias.name.split(".")[-1]
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom | ast.Import)
        for alias in node.names
    }
    assert not used & _MINTING_NAMES, (module, sorted(used & _MINTING_NAMES))


def test_relaying_a_revoked_activation_again_or_out_of_order_does_not_restore_it(
    database: Database, customer: Customer, tmp_path: Path
) -> None:
    """End to end through the relay: the revocation arrives FIRST, then the record, then the
    record again. Every relay run is accepted (append-only, idempotent), and the authority
    still refuses work after the revocation's effective time."""
    version = 60_000 + secrets.randbelow(10_000)
    definition = make_artifact(tenant_id=TENANT, agent_id=AGENT, version=version).definition_hash
    trust = _trust(tmp_path / "trust.json", customer)
    record = customer.signed(TENANT, AGENT, version, definition)
    revocation = customer.revocation(record, effective_from="2026-01-01T00:00:00+00:00")
    first = run(_relay(database, _source(tmp_path / "1", {"v.json": revocation}), trust))
    then = run(_relay(database, _source(tmp_path / "2", {"r.json": record}), trust))
    again = run(
        _relay(
            database,
            _source(tmp_path / "3", {"r.json": record, "r2.json": json.dumps(json.loads(record))}),
            trust,
        )
    )
    assert [o.result for o in first + then] == ["inserted", "inserted"]
    assert {o.result for o in again} <= {"inserted", "duplicate"}
    records, revocations = run(_stored(database, version))
    assert not authorised(
        trust,
        records,
        tenant=TENANT,
        agent=AGENT,
        version=version,
        definition_hash=definition,
        environment=DEV,
        ran_at=datetime(2026, 3, 1, tzinfo=UTC),
        stored_revocations=revocations,
    )
