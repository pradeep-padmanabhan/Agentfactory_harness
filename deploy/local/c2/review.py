"""D16-C C2 review checks, run INSIDE the isolated network by run_review.py.

Phases (argv[1]):
  s3        SeaweedFS S3 API compatibility, tenant access isolation, latency
  clamav    ClamdScanner against the real daemon: detection, limits, freshness, latency
  down      ClamdScanner with the daemon stopped (fail closed)
  egress    an outbound connection attempt from inside the isolated network must fail

Writes ``/run/c2/<phase>.json``. Synthetic data only; never customer data."""

import asyncio
import gzip
import hashlib
import io
import json
import os
import socket
import statistics
import sys
import time
import zipfile
from datetime import timedelta
from typing import Any

sys.path[:0] = ["/deps", "/src/rag"]

RUN = "/run/c2"
CHECKS: list[dict[str, Any]] = []


def check(name: str, passed: bool, detail: Any = None, *, known_gap: str | None = None) -> None:
    """``known_gap``: the expectation is the SAFE behaviour and the dependency is known NOT
    to meet it (a recorded finding with a Panasa-side mitigation). It is reported, never
    counted as passed; if the dependency starts meeting it, that is reported too."""
    CHECKS.append({"check": name, "passed": bool(passed), "detail": detail,
                   "known_gap": known_gap})


def percentiles(samples: list[float]) -> dict[str, float]:
    ordered = sorted(samples)

    def at(q: float) -> float:
        return round(ordered[min(len(ordered) - 1, int(q * len(ordered)))] * 1000, 2)

    return {"n": len(ordered), "p50_ms": at(0.50), "p95_ms": at(0.95), "p99_ms": at(0.99),
            "mean_ms": round(statistics.fmean(ordered) * 1000, 2)}


# --- S3 ---------------------------------------------------------------------------------


def s3_phase() -> dict[str, Any]:
    import boto3
    from botocore.config import Config
    from botocore.exceptions import ClientError

    keys = json.load(open(f"{RUN}/keys.json", encoding="utf-8"))
    endpoint = "http://seaweedfs:8333"
    config = Config(signature_version="s3v4", s3={"addressing_style": "path"},
                    retries={"max_attempts": 1}, connect_timeout=5, read_timeout=30)

    def client(who: str) -> Any:
        k = keys[who]
        return boto3.client("s3", endpoint_url=endpoint, region_name="us-east-1",
                            aws_access_key_id=k["access"], aws_secret_access_key=k["secret"],
                            config=config)

    def code(call: Any) -> str:
        try:
            call()
        except ClientError as error:
            return str(error.response.get("Error", {}).get("Code"))
        except Exception as error:  # noqa: BLE001 - recorded as the outcome
            return type(error).__name__
        return "OK"

    admin, a, b = client("admin"), client("tenant_a"), client("tenant_b")
    for bucket in ("panasa-docs-a", "panasa-docs-b"):
        check(f"admin_creates_{bucket}", code(lambda: admin.create_bucket(Bucket=bucket))
              in ("OK", "BucketAlreadyOwnedByYou", "BucketAlreadyExists"))

    # DocumentStore contract operations (tenant-hashed opaque keys)
    key = "t/" + hashlib.sha256(b"tenant-a").hexdigest()[:20] + "/doc-1/v1"
    body = os.urandom(200_000)
    check("put", code(lambda: a.put_object(Bucket="panasa-docs-a", Key=key, Body=body)) == "OK")
    got = a.get_object(Bucket="panasa-docs-a", Key=key)["Body"].read()
    check("get_round_trip_integrity", hashlib.sha256(got).digest() == hashlib.sha256(body).digest())
    head = a.head_object(Bucket="panasa-docs-a", Key=key)
    check("head_content_length", head["ContentLength"] == len(body))
    check("overwrite", code(lambda: a.put_object(Bucket="panasa-docs-a", Key=key, Body=b"v2")) == "OK"
          and a.get_object(Bucket="panasa-docs-a", Key=key)["Body"].read() == b"v2")
    check("missing_object_is_NoSuchKey",
          code(lambda: a.get_object(Bucket="panasa-docs-a", Key=key + "-missing")) == "NoSuchKey")
    check("delete", code(lambda: a.delete_object(Bucket="panasa-docs-a", Key=key)) == "OK")
    check("delete_is_idempotent", code(lambda: a.delete_object(Bucket="panasa-docs-a", Key=key)) == "OK")
    check("deleted_is_gone",
          code(lambda: a.get_object(Bucket="panasa-docs-a", Key=key)) == "NoSuchKey")
    listing = a.list_objects_v2(Bucket="panasa-docs-a", Prefix="t/")
    check("list_v2", "KeyCount" in listing)

    # checksum and multipart
    check("put_with_sha256_checksum", code(lambda: a.put_object(
        Bucket="panasa-docs-a", Key="t/checksum", Body=b"checked",
        ChecksumAlgorithm="SHA256")) == "OK")
    big = os.urandom(12 * 1024 * 1024)
    try:
        part_size = 5 * 1024 * 1024
        upload = a.create_multipart_upload(Bucket="panasa-docs-a", Key="t/multipart")
        parts = []
        for number, start in enumerate(range(0, len(big), part_size), start=1):
            r = a.upload_part(Bucket="panasa-docs-a", Key="t/multipart", PartNumber=number,
                              UploadId=upload["UploadId"], Body=big[start:start + part_size])
            parts.append({"PartNumber": number, "ETag": r["ETag"]})
        a.complete_multipart_upload(Bucket="panasa-docs-a", Key="t/multipart",
                                    UploadId=upload["UploadId"], MultipartUpload={"Parts": parts})
        back = a.get_object(Bucket="panasa-docs-a", Key="t/multipart")["Body"].read()
        check("multipart_upload_integrity", back == big)
    except Exception as error:  # noqa: BLE001
        check("multipart_upload_integrity", False, type(error).__name__)

    # tenant isolation
    b.put_object(Bucket="panasa-docs-b", Key="t/secret", Body=b"tenant b only")
    cross = {
        "get": code(lambda: a.get_object(Bucket="panasa-docs-b", Key="t/secret")),
        "head": code(lambda: a.head_object(Bucket="panasa-docs-b", Key="t/secret")),
        "put": code(lambda: a.put_object(Bucket="panasa-docs-b", Key="t/planted", Body=b"x")),
        "delete": code(lambda: a.delete_object(Bucket="panasa-docs-b", Key="t/secret")),
        "list": code(lambda: a.list_objects_v2(Bucket="panasa-docs-b")),
        "copy_from_b": code(lambda: a.copy_object(Bucket="panasa-docs-a", Key="t/stolen",
                                                  CopySource={"Bucket": "panasa-docs-b",
                                                              "Key": "t/secret"})),
    }
    # HEAD responses carry no error body: a bare 403 is the S3 denial for HEAD
    check("cross_tenant_access_denied",
          all(v in ("AccessDenied", "403") for v in cross.values())
          and cross["head"] in ("AccessDenied", "403")
          and all(v == "AccessDenied" for k, v in cross.items() if k != "head"), cross)
    check("tenant_b_object_intact",
          b.get_object(Bucket="panasa-docs-b", Key="t/secret")["Body"].read() == b"tenant b only")
    check("tenant_b_planted_object_absent",
          code(lambda: b.head_object(Bucket="panasa-docs-b", Key="t/planted")) in ("404", "NoSuchKey"))
    check("tenant_cannot_create_buckets",
          code(lambda: a.create_bucket(Bucket="panasa-docs-a2")) == "AccessDenied")
    check("tenant_cannot_delete_other_bucket",
          code(lambda: a.delete_bucket(Bucket="panasa-docs-b")) == "AccessDenied")
    owned = code(lambda: a.list_buckets())
    check("tenant_list_buckets_outcome_recorded", True, owned)

    wrong = boto3.client("s3", endpoint_url=endpoint, region_name="us-east-1",
                         aws_access_key_id=keys["tenant_a"]["access"],
                         aws_secret_access_key="wrong-" + keys["tenant_a"]["secret"],
                         config=config)
    check("wrong_secret_refused",
          code(lambda: wrong.get_object(Bucket="panasa-docs-a", Key="t/checksum"))
          in ("SignatureDoesNotMatch", "AccessDenied", "InvalidAccessKeyId"))

    import urllib.error
    import urllib.request

    def http_status(url: str) -> int:
        try:
            with urllib.request.urlopen(url, timeout=5) as response:  # noqa: S310
                return int(response.status)
        except urllib.error.HTTPError as error:
            return int(error.code)

    check("anonymous_get_refused",
          http_status(f"{endpoint}/panasa-docs-a/t/checksum") in (401, 403))
    check("anonymous_list_refused", http_status(f"{endpoint}/panasa-docs-a") in (401, 403))
    own_url = a.generate_presigned_url("get_object", {"Bucket": "panasa-docs-a",
                                                      "Key": "t/checksum"}, ExpiresIn=60)
    foreign_url = a.generate_presigned_url("get_object", {"Bucket": "panasa-docs-b",
                                                          "Key": "t/secret"}, ExpiresIn=60)
    check("presigned_own_object_works", http_status(own_url) == 200)
    check("presigned_cross_tenant_refused", http_status(foreign_url) in (401, 403))

    # latency (synthetic objects, sequential, one client)
    latency: dict[str, Any] = {}
    for label, size in (("64KiB", 64 * 1024), ("1MiB", 1024 * 1024)):
        payload = os.urandom(size)
        puts, gets = [], []
        for i in range(100):
            k = f"t/bench/{label}/{i}"
            t0 = time.perf_counter()
            a.put_object(Bucket="panasa-docs-a", Key=k, Body=payload)
            puts.append(time.perf_counter() - t0)
            t0 = time.perf_counter()
            a.get_object(Bucket="panasa-docs-a", Key=k)["Body"].read()
            gets.append(time.perf_counter() - t0)
        latency[f"put_{label}"] = percentiles(puts)
        latency[f"get_{label}"] = percentiles(gets)
    return {"latency": latency}


# --- ClamAV ---------------------------------------------------------------------------


EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


def _zip(entries: dict[str, bytes], *, compression: int = zipfile.ZIP_DEFLATED) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression) as archive:
        for name, data in entries.items():
            archive.writestr(name, data)
    return buffer.getvalue()


def _nested(depth: int, inner: bytes) -> bytes:
    data = inner
    for level in range(depth):
        data = _zip({f"level{level}.zip" if level else "eicar.txt": data})
    return data


async def clamav_phase() -> dict[str, Any]:
    from panasa_rag_engine.clamd import ClamdScanner

    lenient = ClamdScanner("clamav", 3310, max_signature_age=timedelta(days=7),
                           timeout_seconds=60)
    strict = ClamdScanner("clamav", 3310, max_signature_age=timedelta(hours=1))
    status = await lenient.signatures()
    check("version_reported", status is not None,
          None if status is None else {"engine": status.engine_version,
                                       "database": status.database_version,
                                       "built_at": status.built_at.isoformat()})

    async def verdict(scanner: Any, data: bytes) -> tuple[str, str | None]:
        result = await scanner.scan(data)
        return result.verdict.value, result.reason_code

    cases = {
        "clean_text": (b"Refunds over 100 GBP are processed within 30 days.", ("clean", None)),
        "eicar": (EICAR, ("infected", "malware_detected")),
        "eicar_in_zip": (_zip({"a.txt": EICAR}), ("infected", "malware_detected")),
        "eicar_nested_3": (_nested(3, EICAR), ("infected", "malware_detected")),
        "nesting_beyond_max_recursion": (_nested(12, b"harmless"),
                                         ("error", "malware_scan_limits_exceeded")),
        "too_many_files": (_zip({f"f{i}.txt": b"x" for i in range(1500)}),
                           ("error", "malware_scan_limits_exceeded")),
        "gzip_decompression_bomb": (gzip.compress(bytes(200 * 1024 * 1024)),
                                    ("error", "malware_scan_limits_exceeded")),
        "truncated_zip": (_zip({"a.txt": b"hello" * 1000})[:-40], None),
    }
    # F-C2-2: clamd TRIMS a ZIP member to MaxFileSize and scans only that prefix, without
    # an alert (AlertExceedsMax does not apply). Panasa refuses archives before scanning.
    gaps = {
        "zip_decompression_bomb_flagged": _zip({"zeros.bin": bytes(200 * 1024 * 1024)}),
        "eicar_after_max_filesize_in_zip_detected": _zip(
            {"padded.bin": bytes(27 * 1024 * 1024) + EICAR}
        ),
    }
    for name, data in gaps.items():
        got = await verdict(lenient, data)
        check(f"clamav_{name}", got[0] != "clean", {"bytes": len(data), "got": got},
              known_gap="F-C2-2")
    results = {}
    for name, (data, expected) in cases.items():
        got = await verdict(lenient, data)
        results[name] = {"bytes": len(data), "verdict": got}
        if expected is not None:
            check(f"clamav_{name}", got == expected, {"expected": expected, "got": got})
        else:
            check(f"clamav_{name}_refused_or_clean_recorded", got[0] in ("clean", "error"), got)
    oversized = ClamdScanner("clamav", 3310, max_signature_age=timedelta(days=7),
                             max_stream_bytes=64 * 1024 * 1024, timeout_seconds=60)
    got = await verdict(oversized, os.urandom(30 * 1024 * 1024))  # > StreamMaxLength 26M
    check("clamav_stream_limit_refused", got == ("error", "malware_scan_too_large"), got)
    check("clamav_stale_signatures_refused",
          await verdict(strict, b"clean text") == ("error", "malware_signatures_stale"))

    latency = {}
    for label, size in (("64KiB", 64 * 1024), ("1MiB", 1024 * 1024), ("2MB", 2_000_000)):
        payload = (b"Synthetic policy text line. " * (size // 28 + 1))[:size]
        samples = []
        for _ in range(40):
            t0 = time.perf_counter()
            assert (await lenient.scan(payload)).verdict.value == "clean"
            samples.append(time.perf_counter() - t0)
        latency[f"scan_{label}"] = percentiles(samples)
    t0 = time.perf_counter()
    burst = await asyncio.gather(*(lenient.scan(b"concurrent clean text" * 2000) for _ in range(32)))
    latency["concurrent_32_scans_total_s"] = round(time.perf_counter() - t0, 3)
    check("clamav_concurrent_scans_clean", all(r.verdict.value == "clean" for r in burst))
    return {"cases": results, "latency": latency}


async def down_phase() -> dict[str, Any]:
    from panasa_rag_engine.clamd import ClamdScanner

    scanner = ClamdScanner("clamav", 3310, max_signature_age=timedelta(days=7),
                           timeout_seconds=5)
    result = await scanner.scan(b"clean text")
    check("daemon_down_refuses", result.verdict.value == "error"
          and result.reason_code == "malware_scanner_unavailable",
          [result.verdict.value, result.reason_code])
    return {}


def egress_phase() -> dict[str, Any]:
    outcomes = {}
    for host, port in (("1.1.1.1", 443), ("database.clamav.net", 443), ("github.com", 443)):
        try:
            socket.create_connection((host, port), timeout=5).close()
            outcomes[host] = "CONNECTED"
        except OSError as error:
            outcomes[host] = type(error).__name__
    check("no_egress_from_isolated_network",
          all(v != "CONNECTED" for v in outcomes.values()), outcomes)
    return {}


def main() -> None:
    phase = sys.argv[1]
    started = time.time()
    if phase == "s3":
        extra = s3_phase()
    elif phase == "clamav":
        extra = asyncio.run(clamav_phase())
    elif phase == "down":
        extra = asyncio.run(down_phase())
    elif phase == "egress":
        extra = egress_phase()
    else:
        raise SystemExit(f"unknown phase {phase}")
    unexpected = [c["check"] for c in CHECKS if not c["passed"] and not c["known_gap"]]
    gaps = [c["check"] for c in CHECKS if c["known_gap"] and not c["passed"]]
    resolved = [c["check"] for c in CHECKS if c["known_gap"] and c["passed"]]
    report = {"phase": phase, "seconds": round(time.time() - started, 2),
              "passed": not unexpected, "unexpected_failures": unexpected,
              "known_gaps_confirmed": gaps, "known_gaps_now_met": resolved,
              "checks": CHECKS, **extra}
    with open(f"{RUN}/{phase}.json", "w", encoding="utf-8") as handle:
        json.dump(report, handle, indent=2)
    met = sum(1 for c in CHECKS if c["passed"] and not c["known_gap"])
    expected = sum(1 for c in CHECKS if not c["known_gap"])
    print(f"{phase}: {met}/{expected} checks passed; unexpected failures {unexpected}; "
          f"known gaps confirmed {gaps}; known gaps now met {resolved}")
    raise SystemExit(0 if not unexpected else 1)


if __name__ == "__main__":
    main()
