"""K2-F1 durable trust floor with privilege separation and a controlled emergency reset
(``trust_floor``), locally and unwired. The database rules of gated migration 0025
(privileges, scope, two-person reset, append-only evidence) are proven on a real disposable
database in providers-postgres ``test_recovery_identity_and_floor.py``; here the workload,
updater and recovery behaviour against them."""

import ast
from datetime import timedelta
from pathlib import Path

import pytest

import panasa_decision_authority
from panasa_decision_authority.trust_distribution import publish_signed
from panasa_decision_authority.trust_floor import (
    MAX_FLOOR_VERSION,
    FlooredTrustFetcher,
    InMemoryFloorStore,
    TrustFloorUpdater,
)
from panasa_decision_authority.trust_signed import RootTrust
from panasa_decision_authority.trust_v2 import MAX_STALENESS, TrustUnavailableError
from tests.test_trust_distribution import NAME, FakeSSM, ReadOnly
from tests.test_trust_signed import ENV, ISSUER, T0, TENANT, RootKey, document, root, root_bytes


def workload(
    trust: RootTrust, ssm: FakeSSM, floors: InMemoryFloorStore, pinned: int = 0
) -> FlooredTrustFetcher:
    return FlooredTrustFetcher(
        ReadOnly(ssm),
        NAME,
        ISSUER,
        trust,
        tenant_id=TENANT,
        environment=ENV,
        floor_reader=floors,
        pinned_floor=pinned,
    )


def updater(trust: RootTrust, ssm: FakeSSM, floors: InMemoryFloorStore) -> TrustFloorUpdater:
    return TrustFloorUpdater(
        ReadOnly(ssm),
        NAME,
        ISSUER,
        trust,
        tenant_id=TENANT,
        environment=ENV,
        updater=floors.updater(TENANT, ENV),
    )


def publish(ssm: FakeSSM, trust: RootTrust, envelope: str) -> None:
    publish_signed(
        ssm, NAME, envelope, issuer=ISSUER, root=trust, tenant_id=TENANT, environment=ENV, now=T0
    )


# --- privilege separation ------------------------------------------------------------------


async def test_workloads_never_raise_the_floor_only_the_updater_does() -> None:
    signer = RootKey("root-1")
    trust, ssm, floors = root(signer), FakeSSM(), InMemoryFloorStore()
    publish(ssm, trust, signer.sign(document(4)))
    await workload(trust, ssm, floors).start(T0)
    assert (await floors.state(TENANT, ENV)).floor_version == 0  # reading raised nothing
    assert await updater(trust, ssm, floors).run_once() == "raised"
    assert (await floors.state(TENANT, ENV)).floor_version == 4


async def test_the_updater_verifies_before_raising() -> None:
    signer, forger = RootKey("root-1"), RootKey("root-1")  # same id, another key
    trust, ssm, floors = root(signer), FakeSSM(), InMemoryFloorStore()
    ssm.put(NAME, forger.sign(document(10**9)))
    assert await updater(trust, ssm, floors).run_once() == "signature_invalid"
    assert (await floors.state(TENANT, ENV)).floor_version == 0


async def test_the_updater_is_bound_to_its_tenant_and_environment() -> None:
    floors = InMemoryFloorStore()
    narrow = floors.updater(TENANT, ENV)
    with pytest.raises(PermissionError):
        await narrow.raise_to("tenant-other", ENV, 9, "a" * 64, "root-1")
    with pytest.raises(PermissionError):
        await narrow.raise_to(TENANT, "test", 9, "a" * 64, "root-1")


# --- rollback prevention -------------------------------------------------------------------


async def test_redeployment_with_an_older_configuration_cannot_roll_back() -> None:
    signer = RootKey("root-1")
    trust, ssm, floors = root(signer), FakeSSM(), InMemoryFloorStore()
    old = signer.sign(document(5))
    publish(ssm, trust, old)
    publish(ssm, trust, signer.sign(document(7)))
    assert await updater(trust, ssm, floors).run_once() == "raised"  # floor 7
    ssm.put(NAME, old)
    redeployed = workload(trust, ssm, floors, pinned=2)  # an old configuration
    with pytest.raises(TrustUnavailableError):
        await redeployed.start(T0)
    assert redeployed.alerts == ["version_below_floor"]


async def test_restored_ssm_history_is_refused_after_a_restart() -> None:
    signer = RootKey("root-1")
    trust, ssm, floors = root(signer), FakeSSM(), InMemoryFloorStore()
    publish(ssm, trust, signer.sign(document(3)))
    publish(ssm, trust, signer.sign(document(6)))
    await updater(trust, ssm, floors).run_once()
    ssm.restore(1)
    restarted = workload(trust, ssm, floors)
    with pytest.raises(TrustUnavailableError):
        await restarted.start(T0)
    assert restarted.floor == 6


async def test_the_floor_version_with_another_document_is_a_conflict() -> None:
    signer = RootKey("root-1")
    trust, ssm, floors = root(signer), FakeSSM(), InMemoryFloorStore()
    publish(ssm, trust, signer.sign(document(3)))
    await updater(trust, ssm, floors).run_once()
    ssm.put(NAME, signer.sign(document(3)))  # another version-3 document
    assert await updater(trust, ssm, floors).run_once() == "conflict"
    fetcher = workload(trust, ssm, floors)
    with pytest.raises(TrustUnavailableError):
        await fetcher.start(T0)
    assert fetcher.alerts == ["version_conflict"]


async def test_a_version_the_floor_cannot_represent_is_never_accepted() -> None:
    signer = RootKey("root-1")
    trust, ssm, floors = root(signer), FakeSSM(), InMemoryFloorStore()
    ssm.put(NAME, signer.sign(document(MAX_FLOOR_VERSION + 1)))
    assert await updater(trust, ssm, floors).run_once() == "version_beyond_floor_range"


async def test_an_unverifiable_floor_fails_closed_at_start_and_on_refresh() -> None:
    signer = RootKey("root-1")
    trust, ssm, floors = root(signer), FakeSSM(), InMemoryFloorStore()
    publish(ssm, trust, signer.sign(document(1)))
    floors.down = True
    with pytest.raises(TrustUnavailableError, match="version_floor_unverifiable"):
        await workload(trust, ssm, floors, pinned=1).start(T0)
    floors.down = False
    running = workload(trust, ssm, floors)
    await running.start(T0)
    publish(ssm, trust, signer.sign(document(2)))
    floors.down = True
    assert not await running.refresh(T0)
    assert running.alerts == ["version_floor_unverifiable"]
    with pytest.raises(TrustUnavailableError, match="document_stale"):
        running.key("oa-1", T0 + MAX_STALENESS + timedelta(seconds=1))


# --- the emergency reset -------------------------------------------------------------------


async def test_root_compromise_reset_end_to_end() -> None:
    stolen, good, replacement = RootKey("root-a"), RootKey("root-b"), RootKey("root-c")
    before = RootTrust.from_bytes(root_bytes(stolen, good))
    ssm, floors = FakeSSM(), InMemoryFloorStore()
    publish(ssm, before, good.sign(document(4)))
    await updater(before, ssm, floors).run_once()
    ssm.put(NAME, stolen.sign(document(1_000_000)))  # the attacker, while root-a is trusted
    assert await updater(before, ssm, floors).run_once() == "raised"  # the exposure
    # 1. two DIFFERENT security administrators; the requester cannot approve
    request = floors.request_reset(
        "secadmin-1",
        TENANT,
        ENV,
        5,
        "root_compromise",
        frozenset({"root-a"}),
        "root-a compromised; forged version 1,000,000",
        T0,
    )
    with pytest.raises(PermissionError, match="independent approval"):
        floors.approve_reset("secadmin-1", request, T0)
    floors.approve_reset("secadmin-2", request, T0)
    # 2. incomplete recovery: workloads accept NOTHING, even the old genuine version 4
    ssm.put(NAME, good.sign(document(4)))
    blocked = workload(before, ssm, floors)
    with pytest.raises(TrustUnavailableError):
        await blocked.start(T0)
    assert blocked.alerts == ["trust_recovery_incomplete"]
    # 3. the revoked root never comes back, even from an OLD bootstrap still listing it
    ssm.put(NAME, stolen.sign(document(1_000_001)))
    assert await updater(before, ssm, floors).run_once() == "root_revoked"
    # 4. a new document above the reset value, by a trusted root, completes the recovery
    after = RootTrust.from_bytes(root_bytes(good, replacement))
    ssm.put(NAME, replacement.sign(document(6)))
    assert await updater(after, ssm, floors).run_once() == "raised"
    recovered = workload(after, ssm, floors)
    await recovered.start(T0)
    assert recovered.floor == 6
    ssm.put(NAME, stolen.sign(document(1_000_002)))
    old_bootstrap = workload(before, ssm, floors)  # a redeploy with the old bootstrap
    with pytest.raises(TrustUnavailableError):
        await old_bootstrap.start(T0)
    assert old_bootstrap.alerts == ["root_revoked"]


async def test_a_reset_below_a_still_trusted_version_is_refused() -> None:
    good = RootKey("root-b")
    trust, ssm, floors = root(good), FakeSSM(), InMemoryFloorStore()
    publish(ssm, trust, good.sign(document(7)))
    await updater(trust, ssm, floors).run_once()
    request = floors.request_reset(
        "secadmin-1", TENANT, ENV, 3, "operational", frozenset(), "wants the floor back at 3", T0
    )
    with pytest.raises(PermissionError, match="reactivate older trust"):
        floors.approve_reset("secadmin-2", request, T0)
    assert (await floors.state(TENANT, ENV)).floor_version == 7


async def test_reset_requests_need_reason_category_and_freshness() -> None:
    floors = InMemoryFloorStore()
    with pytest.raises(ValueError):
        floors.request_reset(
            "s1", TENANT, ENV, 1, "root_compromise", frozenset(), "no roots named", T0
        )
    with pytest.raises(ValueError):
        floors.request_reset("s1", TENANT, ENV, 1, "operational", frozenset(), "short", T0)
    request = floors.request_reset(
        "s1", TENANT, ENV, 0, "operational", frozenset(), "a stale request", T0
    )
    with pytest.raises(PermissionError, match="expired"):
        floors.approve_reset("s2", request, T0 + timedelta(hours=25))


def test_the_floor_is_not_wired_into_any_service() -> None:
    """Only the local trust-update job (K2-E1) composes the floor, and nothing imports it."""
    package = Path(panasa_decision_authority.__file__).parent
    allowed = {"trust_floor.py": (), "trust_updater_local.py": ("trust_floor",)}
    for module in package.glob("*.py"):
        tree = ast.parse(module.read_text(encoding="utf-8"))
        imported = {n.module or "" for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
        imported |= {a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
        permitted = allowed.get(module.name, ())
        for name in ("trust_floor", "trust_updater_local"):
            if name in permitted:
                continue
            assert not any(m.endswith(name) for m in imported), (module.name, name)
