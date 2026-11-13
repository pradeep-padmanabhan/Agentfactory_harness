"""K2-E1 (D16-C, 2026-11-13): the trust-update principal's execution path, LOCAL ONLY.

``TrustFloorUpdater`` (``trust_floor``) verifies the signed trust document BEFORE it asks the
database to raise the floor; the database (gated migration 0025) then accepts the raise only
from the separately registered trust-update login, only for its exact tenant and environment,
never below the floor, never for a revoked root. This module composes that path for local
development and test:

* the document comes from ``LocalParameterFile``, a file standing in for the SSM parameter
  (read-only here: the updater never writes trust). There is NO AWS client in this module and
  no way to configure one: it never connects to customer SSM or AWS;
* the floor is raised through the updater's OWN login (``PgTrustUpdater``), never a runtime,
  decider, Factory or operations login (none of them can execute ``raise_trust_floor``);
* it refuses to run outside ``development``/``test``;
* every failure is fail-closed: an unavailable parameter or database, a refused document or an
  out-of-scope login raises nothing and returns a reason code.

It is not wired into any service (``test_trust_floor``): the Decision Authority and the
runtime only ever READ the floor."""

from collections.abc import Mapping
from pathlib import Path
from typing import Any, Final

from panasa_decision_authority.trust_floor import FloorUpdater, TrustFloorUpdater
from panasa_decision_authority.trust_signed import RootTrust

ALLOWED_ENVIRONMENTS: Final = frozenset({"development", "test"})
ENV_PARAMETER_FILE: Final = "PANASA_TRUST_PARAMETER_FILE"


class LocalUpdaterRefusedError(Exception):
    """The local updater may not run here (reason code only)."""


class LocalParameterFile:
    """A file standing in for the SSM trust parameter. ``get`` raises when the file is
    missing or unreadable (an unavailable store); ``put`` is refused: the updater only reads."""

    def __init__(self, path: Path) -> None:
        self._path = path

    def get(self, name: str) -> str:
        return self._path.read_text(encoding="utf-8")

    def put(self, name: str, value: str) -> int:
        raise PermissionError("the trust-update principal never writes the trust parameter")


def local_trust_updater(
    env: Mapping[str, str],
    root: RootTrust,
    updater: FloorUpdater,
    *,
    issuer: str,
    tenant_id: str,
    environment: str,
    parameter_name: str = "trust",
    store: Any = None,
) -> TrustFloorUpdater:
    """The verify-then-raise worker for one tenant and environment, locally. ``store``
    overrides the parameter file (tests); it must be a local double, never an AWS client."""
    if env.get("RUNTIME_ENVIRONMENT") not in ALLOWED_ENVIRONMENTS:
        raise LocalUpdaterRefusedError("local_trust_updater_not_approved")
    if store is None:
        path = env.get(ENV_PARAMETER_FILE, "")
        if not path:
            raise LocalUpdaterRefusedError("local_trust_parameter_file_missing")
        store = LocalParameterFile(Path(path))
    if type(store).__module__.startswith(("boto3", "botocore", "aiobotocore")):
        raise LocalUpdaterRefusedError("aws_client_refused")
    return TrustFloorUpdater(
        store,
        parameter_name,
        issuer,
        root,
        tenant_id=tenant_id,
        environment=environment,
        updater=updater,
    )


__all__ = [
    "ENV_PARAMETER_FILE",
    "LocalParameterFile",
    "LocalUpdaterRefusedError",
    "local_trust_updater",
]
