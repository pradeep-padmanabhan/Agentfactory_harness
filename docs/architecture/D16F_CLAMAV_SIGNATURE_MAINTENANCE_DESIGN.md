# D16F: production ClamAV signature maintenance (design recommendation)

> **Design only.** Nothing here is built, applied or deployed. It needs architecture approval,
> and the AWS parts need the normal stack approvals (D16F readiness plan §4, §13).
>
> Prompted by the B6 closure: the local gate failed twice (d16c attempt 3, B6 gate 2026-11-30)
> because the bundled signatures went past the 14-day ceiling. The scanner did the right thing:
> it refused every upload. What is missing is the maintenance around it.

## 1. What already exists (reuse, do not rebuild)

| Piece | State | Where |
|---|---|---|
| Freshness policy: newest `daily` build at most 14 days old; lower allowed, higher refused | enforced in code | `panasa_factory_api.knowledge`, `clamav_signatures.MAX_SIGNATURE_AGE` |
| Fail closed on stale signatures, scanner outage, misconfiguration | enforced, tested | `control-plane/tests/test_kb_clamav.py` |
| Private mirror, two separate roles: **acquisition** (the only part with egress) and **install** (read-only, no egress) | prepared, not wired | `packages/providers-aws/src/panasa_providers_aws/clamav_signatures.py` |
| Verification: CVD header, body MD5, `sigtool --info`, `sigtool --verify` of the detached `.cvd.sign`; refuse stale sets and version rollbacks | prepared, tested (moto, local rehearsal) | same module; `deploy/local/clamav_mirror/rehearsal.py` |
| Signed manifest (KMS ECDSA P-256) per sequence number, write-once objects, pinned public key at install | prepared | same module |
| Mirror bucket: versioned, Object Lock, KMS, access only through the S3 gateway endpoint | prepared, not applied | `deploy/aws/modules/clamav_mirror/` |
| Sanitised `RunReport` and `SnsAlertSink` on failure | prepared | same module |

Still missing (already listed as AWS prerequisites in the module header): the acquisition task
and its pinned image, its schedule, the egress-only acquisition subnet behind an allowlisting
proxy, and the alarms in §4.

## 2. Automated refresh (recommended)

- **Acquisition job:** a scheduled ECS task (EventBridge), **every 4 hours**. ClamAV publishes
  `daily` several times a day, and its CDN asks clients to check no more than about once an hour.
  - It fetches full CVDs plus detached `.cvd.sign` files from `database.clamav.net`, through an
    allowlisting egress proxy that allows that host only.
  - It verifies them offline and publishes a new signed manifest only when something changed.
  - It uses the same pinned ClamAV image digest as the scanner, for `sigtool`.
- **Install step:** in the scanner task, as an init step before `clamd` starts, and again every
  hour (sidecar or `clamd` `SelfCheck` plus an install timer).
  - It re-verifies the manifest signature, the object hashes, the CVD signatures and freshness.
  - It swaps atomically and then asks `clamd` to `RELOAD`.
  - Any failure keeps the previous set.
- **Engine and image stay pinned.** A signature refresh never changes the engine or the image.
  Engine upgrades go through the normal image pipeline: scan, SBOM, customer signing, digest pin.
  This keeps "new signatures" and "new code" as separate changes.

## 3. Private distribution for restricted AWS environments

- **Default:** the customer runs the acquisition job in its own account, through its own egress
  proxy. Nothing from Panasa is in the path (F0, R57).
- **Fully air-gapped customer** (no egress anywhere): the customer's own transfer process copies
  a ClamAV-signed CVD set (with `.cvd.sign` files) into the acquisition job's input. A
  `CommandFetcher` reads it from an import bucket instead of HTTPS. The **same** verification
  runs. ClamAV's signature is the authenticity root; the customer's manifest signature binds what
  was approved for install.
- **Never** a Panasa-hosted signature service in the runtime path, and never an unsigned copy.

## 4. Monitoring and alerts before expiry

Metrics (CloudWatch, operational metadata only, R30): the age of the newest installed `daily`
build per scanner task, the age of the newest published manifest, and acquisition/install
results by reason code.

| Alarm | Threshold | Why |
|---|---|---|
| Acquisition failing | 3 consecutive failed runs (about 12 h) | upstream, proxy or verification problem; plenty of time before expiry |
| Signatures ageing | installed `daily` older than **3 days** | warning; normal age is under 1 day |
| Expiry imminent | older than **10 days** | page the owner; 4 days before uploads start being refused |
| Expired / refusing | older than 14 days, or `malware_signatures_stale` refusals > 0 | incident: KB ingestion is stopped (by design) |
| Install drift | scanner tasks disagree on installed version for more than 2 h | a task is not refreshing |
| Rollback published | any `rollback: true` manifest | audit visibility |

## 5. Failed updates and recovery

- **A failed acquisition or install changes nothing.** The previous verified set stays in use.
  The 14-day ceiling gives a large buffer, because the normal set is less than a day old.
- **Version regression or a bad upstream file** is refused by the rollback protection. A
  deliberate rollback is an operator command with an approval reference and an audited manifest
  (existing `rollback`).
- **Lost or corrupted mirror objects:** the install verifies hashes and refuses. Acquisition
  republishes; the old objects stay retained by Object Lock.
- **Recovery after expiry:** fix acquisition, publish, wait for the hourly install or force a
  task restart. Uploads resume automatically once the installed set is fresh. Documents refused
  in the meantime must be uploaded again; nothing is queued unscanned.

## 6. Continued fail-closed behaviour

Unchanged and non-negotiable: stale signatures, an unreachable scanner, an unverifiable set or a
misconfigured scanner all **refuse** ingestion. The 14-day ceiling stays the maximum. No "scan
later", no "skip when stale", no per-tenant override above the ceiling.

## 7. Ownership

| Responsibility | Owner |
|---|---|
| Acquisition job, egress proxy allowlist, manifest signing key | customer security / platform operations (customer account) |
| Alarms and on-call response | customer operations |
| Engine/image version, verification code, runbook | Panasa (product release), adopted through the customer image pipeline |
| Approving a rollback or an air-gapped import | customer security owner |

## 8. Local development

- **Local refresh, 2026-11-30.** The local compose scanner deliberately has no egress and no
  update daemon. The refresh was a one-off, approved for the B6 closure: `freshclam` ran in a
  separate container from the same image digest, the files were verified offline with
  `sigtool`, and then copied in.
  - Evidence: `evidence/d16f/b6_closure/clamav_refresh/`.
  - It lives in the container's writable layer, so recreating the container brings back the
    stale bundled set.
- **Recommendation.** Expect this to recur about every 14 days. Each time it needs its own
  approval for the download, or the local rehearsal of the mirror (`rehearsal.py`) can be
  extended into a documented local refresh procedure. The gate should keep **failing**, not
  skipping, when local signatures are stale.
