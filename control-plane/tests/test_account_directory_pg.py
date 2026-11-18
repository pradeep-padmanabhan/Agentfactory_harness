"""D16F-C3/C4 (AR-1118-10/11, 2026-11-18): the persistent account directory and revocation list
on the REAL local PostgreSQL container, gated migration 0026 activated on a THROWAWAY database
only, wired through ``build_services`` exactly as identity-provider mode composes it.

Proven: the directory is read on every request (status takes effect at once, without token
expiry); a suspended or revoked account is refused while its token is unexpired; revoked is
terminal; a token's tenant claim alone never authorises (no account in that tenant: refused);
an unreachable directory refuses (503), it never admits; revocations persist across Factory
instances; the identity provider's global sign-out is requested, its failure is reported and
audited, and the account stays refused either way; a self status change is refused; the token
never reaches the audit."""

import asyncio
import json
from pathlib import Path
from typing import Any

import pytest
from panasa_providers_postgres.connection import connect
from panasa_providers_postgres.migrations import migrate

from panasa_factory_api.account_directory import PostgresAccountDirectory
from panasa_factory_api.app import build_services, create_app
from panasa_factory_api.local_auth import Role
from panasa_factory_api.operator_assertion import FileKeyRing
from panasa_factory_api.settings import SettingsError
from tests.asgi import call
from tests.conftest import DATABASES_BY_ROOT, LIVE
from tests.pg import FactoryDatabase, admin
from tests.test_oidc_auth import KEYS, SUBJECTS, bearer, cognito_env


class SignOut:
    def __init__(self, fail: bool = False) -> None:
        self.fail = fail
        self.calls: list[str] = []

    def global_sign_out(self, subject: str) -> None:
        self.calls.append(subject)
        if self.fail:
            raise RuntimeError("identity provider unreachable")


async def _database(root: Path) -> FactoryDatabase:
    database = FactoryDatabase(root)
    await database.create()
    DATABASES_BY_ROOT[root] = database
    migrator = await connect(admin("panasa_migrator", database.name), application_name="test")
    try:  # the gated migration, on this throwaway database only
        assert await migrate(migrator, activate={"factory_account_directory"}) == [26]
    finally:
        await migrator.close()
    return database


def _env(root: Path, database: FactoryDatabase, data: str = "data") -> dict[str, str]:
    jwks = root / "jwks.json"
    jwks.write_text(json.dumps(KEYS.jwks()), encoding="utf-8")
    env = cognito_env(
        root,
        PANASA_FACTORY_ACCOUNT_DIRECTORY="postgres",
        PANASA_COGNITO_JWKS_FILE=str(jwks),
        **database.env(),
    )
    env["PANASA_FACTORY_DATA_DIR"] = str(root / data)
    return env


async def _factory(root: Path, sign_out: SignOut | None, data: str = "data") -> tuple[Any, Any]:
    database = DATABASES_BY_ROOT.get(root) or await _database(root)
    services = build_services(_env(root, database, data), sign_out=sign_out)
    LIVE.append(services)
    ring = FileKeyRing(services.settings.data_dir / "operator_assertion")
    await database.register_signing_keys(ring.issuer, sorted(ring.trust_document()["keys"]))
    await asyncio.to_thread(services.registry.seed)
    return services, create_app(services, restore=False)


async def _provision(services: Any) -> None:
    directory: PostgresAccountDirectory = services.accounts
    for name, (subject, tenant, role) in SUBJECTS.items():
        await asyncio.to_thread(
            directory.provision,
            tenant,
            subject,
            f"{name}@{tenant}.test",
            role,
            actor="ops-provisioning",
            reason="test provisioning",
        )


async def test_postgres_directory_requires_explicit_configuration(tmp_path: Path) -> None:
    database = await _database(tmp_path)
    env = _env(tmp_path, database)
    del env["PANASA_FACTORY_ACCOUNT_DIRECTORY"]
    with pytest.raises(SettingsError, match="identity_provider_account_directory_not_configured"):
        build_services(env)
    env["PANASA_FACTORY_ACCOUNT_DIRECTORY"] = "sqlite"
    with pytest.raises(SettingsError, match="PANASA_FACTORY_ACCOUNT_DIRECTORY"):
        build_services(env)


async def test_status_is_read_on_every_request_and_revocation_is_terminal(
    tmp_path: Path,
) -> None:
    sign_out = SignOut()
    services, app = await _factory(tmp_path, sign_out)
    await _provision(services)
    dev = SUBJECTS["dev"][0]

    status, me = await call(app, "GET", "/api/v1/auth/me", token=bearer("dev"))
    assert status == 200 and me["role"] == "developer" and me["tenant_id"] == "tenant-a"

    # suspension: refused at once with the SAME unexpired token
    token = bearer("dev")
    status, body = await call(
        app,
        "PUT",
        f"/api/v1/admin/accounts/{dev}/status",
        body={"status": "suspended", "reason": "investigation"},
        token=bearer("admin"),
    )
    assert status == 200, body
    assert body == {
        "user_id": dev,
        "previous_status": "active",
        "status": "suspended",
        "idp_sign_out": "done",
    }
    assert sign_out.calls == [dev]
    status, _ = await call(app, "GET", "/api/v1/agents", token=token)
    assert status == 401

    # reactivation clears the status, but tokens issued before the sign-out stay revoked
    status, _ = await call(
        app,
        "PUT",
        f"/api/v1/admin/accounts/{dev}/status",
        body={"status": "active", "reason": "cleared"},
        token=bearer("admin"),
    )
    assert status == 200
    status, _ = await call(app, "GET", "/api/v1/agents", token=token)
    assert status == 401  # the subject sign-out is persistent, not only the status

    # revocation is terminal
    status, _ = await call(
        app,
        "PUT",
        f"/api/v1/admin/accounts/{dev}/status",
        body={"status": "revoked", "reason": "left the company"},
        token=bearer("admin"),
    )
    assert status == 200
    status, body = await call(
        app,
        "PUT",
        f"/api/v1/admin/accounts/{dev}/status",
        body={"status": "active", "reason": "undo"},
        token=bearer("admin"),
    )
    assert (status, body) == (409, {"detail": "account_revoked_terminal"})

    # a self change is refused; another tenant's account is not visible
    admin_subject = SUBJECTS["admin"][0]
    status, body = await call(
        app,
        "PUT",
        f"/api/v1/admin/accounts/{admin_subject}/status",
        body={"status": "suspended", "reason": "self"},
        token=bearer("admin"),
    )
    assert (status, body) == (403, {"detail": "self_status_change_refused"})
    status, _ = await call(
        app,
        "PUT",
        f"/api/v1/admin/accounts/{SUBJECTS['dev_b'][0]}/status",
        body={"status": "suspended", "reason": "cross tenant"},
        token=bearer("admin"),
    )
    assert status == 404

    events = await asyncio.to_thread(services.audit.events, "tenant-a")
    changes = [e for e in events if e["event_type"] == "account.status.changed"]
    assert [e["attributes"]["status"] for e in changes] == ["suspended", "active", "revoked"]
    assert token not in json.dumps(events)


async def test_tenant_claim_alone_never_authorises(tmp_path: Path) -> None:
    services, app = await _factory(tmp_path, None)
    await _provision(services)
    # dev of tenant-a presents tenant-b's group: tenant-b's directory has no such account
    hop = bearer("dev", **{"cognito:groups": ["panasa-developer", "tenant:tenant-b:env:nonprod"]})
    status, _ = await call(app, "GET", "/api/v1/agents", token=hop)
    assert status == 401
    # role escalation through the token is refused: the directory role decides
    escalated = bearer("dev", **{"cognito:groups": ["panasa-admin", "tenant:tenant-a:env:nonprod"]})
    status, _ = await call(app, "GET", "/api/v1/admin/accounts", token=escalated)
    assert status == 401
    # a tenant with no Factory credential at all is refused, not an error
    unknown = bearer(
        "dev", **{"cognito:groups": ["panasa-developer", "tenant:tenant-zz:env:nonprod"]}
    )
    status, _ = await call(app, "GET", "/api/v1/agents", token=unknown)
    assert status == 401  # unknown tenant: refused, not reported as an outage


async def test_identity_provider_sign_out_failure_is_reported_and_still_refused(
    tmp_path: Path,
) -> None:
    services, app = await _factory(tmp_path, SignOut(fail=True))
    await _provision(services)
    auditor = SUBJECTS["auditor"][0]
    token = bearer("auditor")
    status, body = await call(
        app,
        "PUT",
        f"/api/v1/admin/accounts/{auditor}/status",
        body={"status": "revoked", "reason": "compromised"},
        token=bearer("admin"),
    )
    assert status == 200 and body["idp_sign_out"] == "failed"
    status, _ = await call(app, "GET", "/api/v1/agents", token=token)
    assert status == 401


async def test_revocations_persist_across_factory_instances(tmp_path: Path) -> None:
    first, app1 = await _factory(tmp_path, None, data="one")
    await _provision(first)
    token = bearer("auditor")
    status, _ = await call(app1, "GET", "/api/v1/agents", token=token)
    assert status == 200
    await asyncio.to_thread(
        first.administration.set_status,
        "tenant-a",
        SUBJECTS["admin"][0],
        SUBJECTS["auditor"][0],
        "suspended",
        "persistence check",
    )
    _, app2 = await _factory(tmp_path, None, data="two")  # a second, fresh process view
    status, _ = await call(app2, "GET", "/api/v1/agents", token=token)
    assert status == 401


async def test_an_unreachable_directory_refuses(tmp_path: Path) -> None:
    services, app = await _factory(tmp_path, None)
    await _provision(services)
    database = DATABASES_BY_ROOT[tmp_path]
    bootstrap = await connect(admin("postgres", database.name), application_name="test")
    try:  # the directory disappears (simulated outage of the store)
        await bootstrap.execute("ALTER TABLE panasa.factory_accounts RENAME TO gone")
        status, body = await call(app, "GET", "/api/v1/agents", token=bearer("dev"))
        assert (status, body) == (503, {"detail": "identity_directory_unavailable"})
    finally:
        await bootstrap.execute("ALTER TABLE panasa.gone RENAME TO factory_accounts")
        await bootstrap.close()
    status, _ = await call(app, "GET", "/api/v1/agents", token=bearer("dev"))
    assert status == 200


def test_role_values_match_the_database_constraint() -> None:
    sql = Path(__file__).resolve().parents[2] / (
        "packages/providers-postgres/src/panasa_providers_postgres/migrations/"
        "0026_factory_account_directory.sql"
    )
    text = sql.read_text(encoding="utf-8")
    for role in Role:
        assert f"'{role.value}'" in text
