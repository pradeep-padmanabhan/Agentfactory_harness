"""D16F F7 W5: cleanup of what a real-AWS acceptance run created, read from its run manifest
(``f6_live_manifest-<run_id>.json`` in ``PANASA_F6_EVIDENCE_DIR``).

    python -m tests.f6_live_cleanup --manifest <path> [--execute] [--break-glass-profile P]

* Refused unless the SAME gate as the suite passes (``f6_live_config.load_live_config``: the
  explicit opt-in, the approval file, the region allow-list and the resource scope), and the
  manifest matches the configuration (account, region, bucket) and stays in scope (every key
  under ``tenants/<acceptance-tenant>/artifacts/f6-acceptance-<run_id>-``).
* DRY RUN by default: prints the plan, calls nothing. ``--execute`` acts.
* Objects are deleted with the PUBLISHER profile only after their Object Lock retention has
  expired. With ``--break-glass-profile`` an object still under retention is deleted early
  with ``BypassGovernanceRetention``; that is recorded in the cleanup record.
* Activation records are NEVER deleted (they end REVOKED, by the customer's approval system);
  secret versions are left to the customer. Both are listed as retained.

The approval file is tracking only and is NOT proof of authorisation (``f6_live_config``).
The planning logic (``plan_cleanup``) is pure and tested locally without AWS."""

import argparse
import json
import os
import sys
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final

from tests.f6_live_config import (
    APPROVAL_NOTICE,
    PRINCIPALS,
    RUN_ID,
    AcceptanceRefusedError,
    LiveConfig,
    check_object_scope,
    load_live_config,
    parse_utc,
)

DELETE: Final = "delete"
BREAK_GLASS_DELETE: Final = "break_glass_delete"
WAIT: Final = "wait_for_retention"
RETAIN: Final = "retain"
ALREADY_DELETED: Final = "already_deleted"


def load_manifest(path: str) -> dict[str, Any]:
    if not path:
        raise AcceptanceRefusedError("manifest_missing")
    try:
        manifest = json.loads(Path(path).read_text(encoding="utf-8"))
    except OSError:
        raise AcceptanceRefusedError("manifest_unreadable") from None
    except ValueError:
        raise AcceptanceRefusedError("manifest_malformed") from None
    if (
        not isinstance(manifest, dict)
        or not isinstance(manifest.get("created"), list)
        or not isinstance(manifest.get("run_id"), str)
        or not RUN_ID.fullmatch(manifest["run_id"])
    ):
        raise AcceptanceRefusedError("manifest_malformed")
    return manifest


def _tenant_of(key: str) -> str:
    parts = key.split("/")
    return parts[1] if len(parts) > 2 and parts[0] == "tenants" else ""


def plan_cleanup(
    manifest: Mapping[str, Any],
    data: Mapping[str, Any],
    now: datetime,
    *,
    break_glass: bool = False,
) -> list[dict[str, Any]]:
    """The cleanup plan for a manifest. Pure: raises ``AcceptanceRefusedError`` if the manifest
    does not match the configuration or leaves acceptance scope."""
    if any(str(manifest.get(k)) != str(data[k]) for k in ("account_id", "region", "bucket")):
        raise AcceptanceRefusedError("manifest_mismatch")
    run_id = str(manifest["run_id"])
    plan: list[dict[str, Any]] = []
    for entry in manifest["created"]:
        if not isinstance(entry, dict):
            raise AcceptanceRefusedError("manifest_malformed")
        kind = entry.get("kind")
        if kind in {"activation_record", "secret_version"}:
            plan.append({"action": RETAIN, **entry})
            continue
        if kind != "object":
            raise AcceptanceRefusedError("manifest_malformed")
        key, version = entry.get("key"), entry.get("version_id")
        if not isinstance(key, str) or not isinstance(version, str) or not version:
            raise AcceptanceRefusedError("manifest_malformed")
        try:
            check_object_scope(data, str(entry.get("bucket")), _tenant_of(key), key, run_id)
        except AcceptanceRefusedError:
            raise AcceptanceRefusedError("manifest_out_of_scope") from None
        if entry.get("deleted_by_break_glass"):
            plan.append({"action": ALREADY_DELETED, **entry})
            continue
        retain_until = parse_utc(entry.get("retain_until"))
        if retain_until is None:
            raise AcceptanceRefusedError("manifest_malformed")
        if now >= retain_until:
            action = DELETE
        elif break_glass:
            action = BREAK_GLASS_DELETE
        else:
            action = WAIT
        plan.append({"action": action, **entry})
    return plan


def check_break_glass_profile(config: LiveConfig, profile: str | None) -> None:
    """A break-glass profile must be a separate identity, never one of the principals."""
    if profile is not None and (not profile or profile in {config.profile(p) for p in PRINCIPALS}):
        raise AcceptanceRefusedError("break_glass_profile_invalid")


def execute(
    plan: Sequence[Mapping[str, Any]],
    config: LiveConfig,
    run_id: str,
    break_glass_profile: str | None,
) -> list[dict[str, Any]]:  # pragma: no cover - real AWS only, never run locally
    from panasa_providers_aws import _sdk

    publisher = _sdk.f6_acceptance_client_for_profile(
        "s3", config.profile("publisher"), config.region
    )
    admin = (
        _sdk.f6_acceptance_client_for_profile("s3", break_glass_profile, config.region)
        if break_glass_profile
        else None
    )
    done: list[dict[str, Any]] = []
    for step in plan:
        if step["action"] not in {DELETE, BREAK_GLASS_DELETE}:
            continue
        key = str(step["key"])
        check_object_scope(config.data, str(step["bucket"]), _tenant_of(key), key, run_id)
        extra: dict[str, Any] = {}
        client = publisher
        if step["action"] == BREAK_GLASS_DELETE:
            assert admin is not None
            client, extra = admin, {"BypassGovernanceRetention": True}
        try:
            client.delete_object(
                Bucket=config.data["bucket"], ExpectedBucketOwner=config.account_id, Key=key,
                VersionId=step["version_id"], **extra,
            )  # fmt: skip
            outcome = "deleted"
        except Exception as exc:
            outcome = f"failed:{_sdk.error_code(exc) or type(exc).__name__}"
        done.append({"action": step["action"], "key": key, "version_id": step["version_id"],
                     "outcome": outcome, "at": datetime.now(UTC).isoformat()})  # fmt: skip
    return done


def main(argv: Sequence[str] | None = None, env: Mapping[str, str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0] if __doc__ else None)
    parser.add_argument("--manifest", default="")
    parser.add_argument("--execute", action="store_true")
    parser.add_argument("--break-glass-profile", default=None)
    args = parser.parse_args(argv)
    environment = os.environ if env is None else env
    try:
        config = load_live_config(environment)
        check_break_glass_profile(config, args.break_glass_profile)
        manifest = load_manifest(args.manifest)
        plan = plan_cleanup(
            manifest, config.data, datetime.now(UTC),
            break_glass=args.break_glass_profile is not None,
        )  # fmt: skip
    except AcceptanceRefusedError as refused:
        print(f"F6 cleanup refused: {refused.reason}", file=sys.stderr)
        return 2
    print(APPROVAL_NOTICE)
    print(json.dumps({"dry_run": not args.execute, "plan": plan}, indent=2, default=str))
    if not args.execute:
        return 0
    assert config.evidence_dir is not None
    results = execute(plan, config, str(manifest["run_id"]), args.break_glass_profile)
    record = config.evidence_dir / f"f6_live_cleanup-{manifest['run_id']}.json"
    record.write_text(
        json.dumps(
            {
                "approval_ref": config.data["approval_ref"],
                "approval_notice": APPROVAL_NOTICE,
                "break_glass_profile_used": args.break_glass_profile is not None,
                "results": results,
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
