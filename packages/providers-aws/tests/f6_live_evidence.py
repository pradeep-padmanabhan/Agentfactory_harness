"""D16F F7 W5: evidence and cleanup-manifest helpers for the real-AWS acceptance suite
(``test_f6_security_live.py``) and pure checks for criteria 9-11. Nothing here calls AWS: the
functions take botocore ``ClientError``-shaped exceptions, plan JSON or log messages and are
tested locally (``test_f6_live_refusals.py``).

Evidence (``f6_live_evidence.json``): one entry per expected denial with the service, API,
principal ARN, error code, HTTP status, request id (and ``x-amz-id-2`` for S3 when present)
and a timestamp, so the customer can correlate each denial in CloudTrail. The suite itself never
reads CloudTrail. No request or response bodies, no credentials.

Manifest (``f6_live_manifest-<run_id>.json``): every object, activation record and secret
version the run created (or that the customer created for it), for ``f6_live_cleanup.py``."""

import json
import re
from collections.abc import Iterable, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final

EVIDENCE_FILE: Final = "f6_live_evidence.json"
MANIFEST_KINDS: Final = frozenset({"object", "activation_record", "secret_version"})
SIGNED_REQUIRED_REASON: Final = "tenant_host_signed_activation_required"
_REASON_TOKEN: Final = re.compile(r"[A-Za-z0-9_:]+")


def manifest_name(run_id: str) -> str:
    return f"f6_live_manifest-{run_id}.json"


def denial_evidence(
    exc: BaseException | None,
    *,
    service: str,
    api: str,
    principal_arn: str,
    denied: bool,
    now: datetime | None = None,
) -> dict[str, Any]:
    """One evidence entry from a botocore ``ClientError.response`` (or ``None`` when the call
    unexpectedly SUCCEEDED, which is recorded as not denied)."""
    response = getattr(exc, "response", None) if exc is not None else None
    response = response if isinstance(response, dict) else {}
    metadata = response.get("ResponseMetadata") or {}
    headers = metadata.get("HTTPHeaders") or {}
    entry: dict[str, Any] = {
        "service": service,
        "api": api,
        "principal_arn": principal_arn,
        "denied": denied,
        "outcome": "succeeded" if exc is None else ("denied" if denied else "other_error"),
        "error_code": (response.get("Error") or {}).get("Code"),
        "http_status": metadata.get("HTTPStatusCode"),
        "request_id": metadata.get("RequestId") or headers.get("x-amzn-requestid"),
        "timestamp": (now or datetime.now(UTC)).isoformat(),
    }
    if service == "s3":
        entry["x_amz_id_2"] = metadata.get("HostId") or headers.get("x-amz-id-2")
    if exc is not None and not response:
        entry["error_type"] = type(exc).__name__  # transport error: type only, no message
    return entry


class RunLedger:
    """Appends evidence and manifest entries, rewriting both files after every entry so that a
    crash mid-run still leaves a complete cleanup manifest."""

    def __init__(self, evidence_dir: Path, run_id: str, header: Mapping[str, Any]) -> None:
        self.run_id = run_id
        self.evidence_path = evidence_dir / EVIDENCE_FILE
        self.manifest_path = evidence_dir / manifest_name(run_id)
        self.header = dict(header)
        self.evidence: list[dict[str, Any]] = []
        self.created: list[dict[str, Any]] = []

    def record_evidence(self, entry: Mapping[str, Any]) -> None:
        self.evidence.append(dict(entry))
        self._write(self.evidence_path, {**self.header, "run_id": self.run_id,
                                         "denials": self.evidence})  # fmt: skip

    def record_created(self, kind: str, **fields: Any) -> None:
        if kind not in MANIFEST_KINDS:
            raise ValueError(f"unknown manifest kind: {kind}")
        self.created.append({"kind": kind, **fields,
                             "recorded_at": datetime.now(UTC).isoformat()})  # fmt: skip
        self._write(self.manifest_path, {**self.header, "run_id": self.run_id,
                                         "created": self.created})  # fmt: skip

    def mark_object(self, key: str, version_id: str, **fields: Any) -> None:
        """Annotate a recorded object (e.g. ``deleted_by_break_glass``)."""
        for entry in self.created:
            if entry["kind"] == "object" and (entry.get("key"), entry.get("version_id")) == (
                key,
                version_id,
            ):
                entry.update(fields)
        self._write(self.manifest_path, {**self.header, "run_id": self.run_id,
                                         "created": self.created})  # fmt: skip

    @staticmethod
    def _write(path: Path, payload: Mapping[str, Any]) -> None:
        tmp = path.with_suffix(path.suffix + ".tmp")
        tmp.write_text(json.dumps(payload, indent=2, default=str), encoding="utf-8")
        tmp.replace(path)


def startup_refused_signed(messages: Iterable[str]) -> bool:
    """Criterion 10: True only if some log message carries a refusal reason STARTING with
    ``tenant_host_signed_activation_required`` (e.g. ``...:image_profile``)."""
    return any(
        token.startswith(SIGNED_REQUIRED_REASON)
        for message in messages
        for token in _REASON_TOKEN.findall(message)
    )


def _protected(change: Mapping[str, Any]) -> bool:
    kind = str(change.get("type", ""))
    address = str(change.get("address", "")).lower()
    if kind == "aws_secretsmanager_secret":
        return "anchor" in address or "revocation" in address
    if kind == "aws_dynamodb_table":
        return "activation" in address
    return False


def protected_destructive_changes(plan: Mapping[str, Any]) -> list[str]:
    """Criterion 11: addresses of activation-anchor/revocation secrets or the activation table
    that a ``terraform show -json`` plan would delete or replace. Empty means PASS."""
    found: list[str] = []
    for change in plan.get("resource_changes") or []:
        if not isinstance(change, dict) or not _protected(change):
            continue
        actions = (change.get("change") or {}).get("actions") or []
        if "delete" in actions or "replace" in actions:
            found.append(str(change.get("address")))
    return found


def plan_is_parseable(plan: Any) -> bool:
    return isinstance(plan, dict) and isinstance(plan.get("resource_changes", []), list)
