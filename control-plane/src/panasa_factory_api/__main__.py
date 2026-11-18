"""``python -m panasa_factory_api serve|create-user`` (LOCAL development/test only).

- ``serve``: binds loopback (``PANASA_FACTORY_PORT``, default 8000 for the UI). F-E4 (D16-E,
  approved 2026-11-17): ``PANASA_FACTORY_HOST`` may widen the listener to exactly
  ``0.0.0.0`` (the task's network namespace) only with ``PANASA_LISTEN_SCOPE=task-network``
  AND identity-provider (``cognito``) authentication; never with LOCAL_MOCK accounts. Any
  other value is refused (status 3). Exposure stays controlled by the network (private
  subnets, security groups, internal ALB).
- ``create-user --tenant T --email E --role R``: the password is read from
  ``PANASA_NEW_USER_PASSWORD`` or stdin, never from the command line (shell history).
  ``--runtime-scope S`` (repeatable) grants an explicit runtime scope (D13-11); this is the
  host operator's bootstrap path, the API path is a tenant admin for another account.
"""

import argparse
import asyncio
import os
import sys
from collections.abc import Mapping
from typing import Final

import uvicorn

from panasa_factory_api.accounts import LocalAccountStore
from panasa_factory_api.app import build_services, create_app
from panasa_factory_api.aws_identity import identity_provider_sign_out
from panasa_factory_api.delegation_policy import RUNTIME_SCOPES
from panasa_factory_api.local_auth import LocalAuthRefusedError, Role

ENV_HOST: Final = "PANASA_FACTORY_HOST"
ENV_LISTEN_SCOPE: Final = "PANASA_LISTEN_SCOPE"
LOOPBACK_HOST: Final = "127.0.0.1"
ALL_INTERFACES: Final = "0.0.0.0"  # noqa: S104 - F-E4: only under the conditions below
TASK_NETWORK: Final = "task-network"


def listen_host(env: Mapping[str, str], auth_mode: str) -> str | None:
    """The address ``serve`` binds, or None when the configured address is refused.

    Loopback is the default. Exactly ``0.0.0.0`` is accepted only with the explicit
    ``PANASA_LISTEN_SCOPE=task-network`` opt-in and identity-provider authentication; every
    other value (another address, a host name, ``::``) is refused."""
    host = env.get(ENV_HOST, LOOPBACK_HOST)
    if host == LOOPBACK_HOST:
        return host
    if host == ALL_INTERFACES and env.get(ENV_LISTEN_SCOPE) == TASK_NETWORK:
        return host if auth_mode == "cognito" else None
    return None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="panasa_factory_api")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("serve")
    user = sub.add_parser("create-user")
    user.add_argument("--tenant", required=True)
    user.add_argument("--email", required=True)
    user.add_argument("--role", required=True, choices=[r.value for r in Role])
    user.add_argument(
        "--runtime-scope", action="append", default=[], choices=sorted(RUNTIME_SCOPES)
    )
    args = parser.parse_args(argv)
    env = dict(os.environ)
    try:
        sign_out = identity_provider_sign_out(env)  # D16F-C4; None unless configured
        services = (
            build_services(env) if sign_out is None else build_services(env, sign_out=sign_out)
        )
    except (LocalAuthRefusedError, ValueError) as error:
        print(f"refused: {error}", file=sys.stderr)
        return 3
    if args.command == "create-user":
        if not isinstance(services.accounts, LocalAccountStore):
            # identity-provider mode: accounts are provisioned from the IdP, never here
            print("refused: create_user_is_local_mock_only", file=sys.stderr)
            return 3
        password = env.get("PANASA_NEW_USER_PASSWORD") or sys.stdin.readline().rstrip("\n")
        account = services.accounts.create(
            args.tenant, args.email, Role(args.role), password, tuple(args.runtime_scope)
        )
        services.audit.write(
            "account.created",
            tenant_id=args.tenant,
            actor="host-operator",
            result="success",
            target_user=account.user_id,
            runtime_scopes=",".join(account.runtime_scopes) or "none",
        )
        print(account.user_id)
        return 0
    host = listen_host(env, services.settings.auth_mode)
    if host is None:
        print("refused: factory_host_not_permitted", file=sys.stderr)
        return 3
    port = int(env.get("PANASA_FACTORY_PORT", "8000"))
    config = uvicorn.Config(
        create_app(services), host=host, port=port, log_level="warning", access_log=False
    )
    asyncio.run(uvicorn.Server(config).serve())
    return 0


if __name__ == "__main__":
    sys.exit(main())
