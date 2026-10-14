"""``panasa-local``: the LOCAL_MOCK / LOCAL_BEDROCK developer CLI. Output is JSON.

    panasa-local init                     write a synthetic definition, mock catalog, pin
    panasa-local run "<message>" [--run-id ID]
    panasa-local reviews                  pending/decided reviews (ids, tool names, codes)
    panasa-local approve <review_id>      record the local reviewer's decision
    panasa-local reject <review_id>
    panasa-local resume <run_id> <review_id>
    panasa-local spend                    Harness quota + local spend ledger
    panasa-local audit [--tail N]         local audit events (codes and ids only)

``RUNTIME_ENVIRONMENT`` must be set explicitly to ``development`` or ``test`` (nothing
defaults to development, I-9). Errors print reason codes only, never values.
"""

import argparse
import asyncio
import json
import os
import sys
from collections.abc import Mapping, Sequence
from dataclasses import asdict
from pathlib import Path
from typing import Any

from agent_harness.composition import ProviderConfigurationError
from agent_harness.errors import HarnessStartupError
from panasa_runtime_core.errors import PanasaRuntimeError

from panasa_providers_local.runner import LocalRunner, write_example
from panasa_providers_local.settings import ENV_CATALOG, ENV_DATA_DIR


def _print(document: Any) -> None:
    print(json.dumps(document, indent=2, sort_keys=True, default=str))


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="panasa-local", description=__doc__.split("\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("init")
    run = sub.add_parser("run")
    run.add_argument("message")
    run.add_argument("--run-id")
    sub.add_parser("reviews")
    for name in ("approve", "reject"):
        sub.add_parser(name).add_argument("review_id")
    resume = sub.add_parser("resume")
    resume.add_argument("run_id")
    resume.add_argument("review_id")
    sub.add_parser("spend")
    audit = sub.add_parser("audit")
    audit.add_argument("--tail", type=int, default=20)
    return parser


async def _execute(args: argparse.Namespace, env: Mapping[str, str]) -> Any:
    if args.command == "init":
        data, catalog = env.get(ENV_DATA_DIR), env.get(ENV_CATALOG)
        if not data or not catalog:
            return {"error": "configuration", "reasons": [f"missing:{ENV_DATA_DIR}|{ENV_CATALOG}"]}
        return {"initialised": write_example(Path(data), Path(catalog))}
    runner = await LocalRunner.start(env)
    if args.command == "run":
        result = await runner.run(args.message, run_id=args.run_id)
        return result.model_dump(mode="json")
    if args.command == "resume":
        result = await runner.resume(args.run_id, args.review_id)
        return result.model_dump(mode="json")
    if args.command == "reviews":
        return [asdict(r) for r in await runner.reviews()]
    if args.command in ("approve", "reject"):
        changed = await runner.decide(args.review_id, args.command == "approve")
        return {"review_id": args.review_id, "decision": args.command, "recorded": changed}
    if args.command == "spend":
        return await runner.spend()
    return runner.providers.audit.events()[-args.tail :]


def main(argv: Sequence[str] | None = None, env: Mapping[str, str] | None = None) -> int:
    args = _parser().parse_args(argv)
    environment = dict(os.environ if env is None else env)
    if environment.get("RUNTIME_ENVIRONMENT") not in ("development", "test"):
        _print(
            {
                "error": "configuration",
                "reasons": ["RUNTIME_ENVIRONMENT must be development or test"],
            }
        )
        return 2
    try:
        _print(asyncio.run(_execute(args, environment)))
    except (HarnessStartupError, ProviderConfigurationError) as exc:
        _print({"error": "startup_refused", "reasons": list(exc.reasons)})
        return 2
    except PanasaRuntimeError as exc:
        _print({"error": exc.code.value.lower()})
        return 1
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
