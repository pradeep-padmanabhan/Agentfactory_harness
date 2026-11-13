"""K2-F1: the customer-controlled durable monotonic version floor (``trust_floor``), locally
and unwired. The floor store's database rules (0025: raise-only, conflict, bigint bound,
security-administration reset, tenant isolation, privileges) are proven on a real disposable
database in providers-postgres ``test_recovery_identity_and_floor.py``; here the workload
behaviour against them."""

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
        floor_store=floors,
        pinned_floor=pinned,
    )


def publish(ssm: FakeSSM, trust: RootTrust, envelope: str) -> None:
    publish_signed(
        ssm, NAME, envelope, issuer=ISSUER, root=trust, tenant_id=TENANT, environment=ENV, now=T0
    )


async def test_accepting_a_document_raises_the_durable_floor_first() -> None:
    signer = RootKey("root-1")
    trust, ssm, floors = root(signer), FakeSSM(), InMemoryFloorStore()
    publish(ssm, trust, signer.sign(document(4)))
    running = workload(trust, ssm, floors)
    await running.start(T0)
    assert await floors.read(TENANT, ENV) == 4 and running.floor == 4


async def test_redeployment_with_an_older_configuration_cannot_roll_back() -> None:
    """The redeploy pins floor 2 (an old configuration); the durable floor is 7."""
    signer = RootKey("root-1")
    trust, ssm, floors = root(signer), FakeSSM(), InMemoryFloorStore()
    old = signer.sign(document(5))
    publish(ssm, trust, old)
    publish(ssm, trust, signer.sign(document(7)))
    await workload(trust, ssm, floors).start(T0)  # floor 7
    ssm.put(NAME, old)  # and the old document is back in SSM
    redeployed = workload(trust, ssm, floors, pinned=2)
    with pytest.raises(TrustUnavailableError):
        await redeployed.start(T0)
    assert redeployed.alerts == ["version_below_floor"]


async def test_restored_ssm_history_is_refused_after_a_restart() -> None:
    signer = RootKey("root-1")
    trust, ssm, floors = root(signer), FakeSSM(), InMemoryFloorStore()
    publish(ssm, trust, signer.sign(document(3)))
    publish(ssm, trust, signer.sign(document(6)))
    await workload(trust, ssm, floors).start(T0)
    ssm.restore(1)  # SSM history: the version-3 value written back
    restarted = workload(trust, ssm, floors)  # no pinned floor at all
    with pytest.raises(TrustUnavailableError):
        await restarted.start(T0)
    assert restarted.floor == 6


async def test_trust_root_compromise_and_artificially_high_versions() -> None:
    stolen, replacement = RootKey("root-a"), RootKey("root-b")
    before = root(stolen)
    ssm, floors = FakeSSM(), InMemoryFloorStore()
    publish(ssm, before, stolen.sign(document(4)))
    await workload(before, ssm, floors).start(T0)
    ssm.put(NAME, stolen.sign(document(1_000_000)))  # the attacker's high version
    exposed = workload(before, ssm, floors)
    await exposed.start(T0)
    assert await floors.read(TENANT, ENV) == 1_000_000  # the exposure: floor raised
    # emergency root replacement: the old root is gone; the floor stays (monotonic)
    after = RootTrust.from_bytes(root_bytes(replacement))
    ssm.put(NAME, replacement.sign(document(5)))
    responders = workload(after, ssm, floors)
    with pytest.raises(TrustUnavailableError):
        await responders.start(T0)  # 5 < 1,000,000: refused, fail closed
    # recovery option 1: the customer signs above the forged version with the new root
    ssm.put(NAME, replacement.sign(document(1_000_001)))
    await workload(after, ssm, floors).start(T0)
    # recovery option 2: security administration resets the floor, with a reason
    floors.reset(TENANT, ENV, 5, "trust root compromised; forged version raised the floor")
    ssm.put(NAME, replacement.sign(document(6)))
    recovered = workload(after, ssm, floors)
    await recovered.start(T0)
    assert recovered.floor == 6 and floors.history[-2][0] == "reset"


async def test_a_version_the_floor_cannot_represent_is_never_accepted() -> None:
    signer = RootKey("root-1")
    trust, ssm, floors = root(signer), FakeSSM(), InMemoryFloorStore()
    ssm.put(NAME, signer.sign(document(MAX_FLOOR_VERSION + 1)))
    fetcher = workload(trust, ssm, floors)
    with pytest.raises(TrustUnavailableError):
        await fetcher.start(T0)
    assert fetcher.alerts == ["version_beyond_floor_range"]
    assert await floors.read(TENANT, ENV) == 0


async def test_an_unverifiable_floor_fails_closed_at_start_and_on_refresh() -> None:
    signer = RootKey("root-1")
    trust, ssm, floors = root(signer), FakeSSM(), InMemoryFloorStore()
    publish(ssm, trust, signer.sign(document(1)))
    floors.down = True
    with pytest.raises(TrustUnavailableError, match="version_floor_unverifiable"):
        await workload(trust, ssm, floors, pinned=1).start(T0)  # never on the pinned floor alone
    floors.down = False
    running = workload(trust, ssm, floors)
    await running.start(T0)
    publish(ssm, trust, signer.sign(document(2)))
    floors.down = True
    assert not await running.refresh(T0)  # the new document is NOT accepted unrecorded
    assert running.alerts == ["version_floor_unverifiable"]
    assert running.key("oa-1", T0) is not None  # the last good one still serves...
    later = T0 + MAX_STALENESS + timedelta(seconds=1)
    with pytest.raises(TrustUnavailableError, match="document_stale"):
        running.key("oa-1", later)  # ...until its staleness: then fail closed


async def test_the_same_version_with_another_document_is_a_conflict() -> None:
    signer = RootKey("root-1")
    trust, ssm, floors = root(signer), FakeSSM(), InMemoryFloorStore()
    publish(ssm, trust, signer.sign(document(3)))
    await workload(trust, ssm, floors).start(T0)
    ssm.put(NAME, signer.sign(document(3)))  # a second, different version-3 document
    other = workload(trust, ssm, floors)
    with pytest.raises(TrustUnavailableError):
        await other.start(T0)
    assert other.alerts == ["version_conflict"]


async def test_a_forged_document_never_raises_the_floor() -> None:
    signer, forger = RootKey("root-1"), RootKey("root-1")  # same id, another key
    trust, ssm, floors = root(signer), FakeSSM(), InMemoryFloorStore()
    ssm.put(NAME, forger.sign(document(10**9)))
    with pytest.raises(TrustUnavailableError):
        await workload(trust, ssm, floors).start(T0)
    assert await floors.read(TENANT, ENV) == 0  # verification comes BEFORE the raise


def test_the_floor_is_not_wired_into_any_service() -> None:
    package = Path(panasa_decision_authority.__file__).parent
    for module in package.glob("*.py"):
        if module.name in ("trust_floor.py",):
            continue
        tree = ast.parse(module.read_text(encoding="utf-8"))
        imported = {n.module or "" for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
        assert not any(m.endswith("trust_floor") for m in imported), module.name
