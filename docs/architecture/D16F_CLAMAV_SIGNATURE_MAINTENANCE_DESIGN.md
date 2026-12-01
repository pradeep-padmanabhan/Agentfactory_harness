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

## 2a. Install mechanics (added after architecture review, 2026-11-30)

**Persistent storage across scanner recreation.**
- The scanner's database directory is a dedicated volume, not the container's writable layer:
  an EFS access point mounted read-write only by the install step and read-only by `clamd`, or
  a task-scoped volume re-filled by the init step.
- A recreated or replaced task therefore starts from the last verified set, or installs it
  from the mirror before `clamd` starts. It never starts from the image's bundled set, which
  is usually stale.
- The local refresh of 2026-11-30 showed the failure mode this avoids: the refresh lived in
  the container layer and would be lost on recreation.

**Atomic installation of a verified set.**
- The install step downloads into a staging directory on the same volume
  (`.panasa-staging-<id>`) and verifies everything there: manifest signature, object
  SHA-256 and size, CVD header, `sigtool --verify` against the detached signature, freshness,
  no version regression.
- Only then does it hard-link the current set to `.panasa-previous-<id>` and move each file in
  with `os.replace`, then write the state file last.
- A crash at any point leaves either the old complete set or the new complete set. This is
  the existing `SignatureInstaller` behaviour; it only needs the persistent volume above.

**Safe retention of the previous valid set.**
- The last known-good set stays on the volume (`.panasa-previous-*`) until the next install is
  verified **and** `clamd` has reloaded it successfully. Then the older backup is pruned.
- If the reload fails, the install step restores the previous set and reloads again.
- The mirror bucket keeps every published set under Object Lock, so an older set can always be
  re-installed through the audited `rollback` command.

**Scanner reload and readiness verification.**
- After a swap, the install step sends `RELOAD`, then polls `VERSION` until `clamd` reports the
  new `daily` version, within a bounded time (for example 120 s).
- It then scans a built-in EICAR test string through the same `INSTREAM` path the Factory
  uses, and requires a detection.
- Only then does the task report ready: the load balancer or service health check uses this
  signal. While a reload is in progress, the Factory refuses uploads, as for any scanner
  outage.
- A reload that does not converge is a failed install (alarm, previous set restored).

**Compliance with the official distribution's rate limits.**
- The acquisition job is the only client of `database.clamav.net` for the whole customer
  environment. Scanner tasks never contact it, so scaling scanners adds no upstream load.
- It runs every 4 hours, at most once per hour even on retries, which is within ClamAV's
  published guidance of no more than about one check per hour.
- It honours HTTP 429 and `Retry-After`, using exponential back-off up to the next scheduled
  run.
- It downloads `daily` only when the DNS TXT version record shows a newer version. It sends
  `If-Modified-Since`, as `freshclam` does, and an identifying User-Agent without
  customer-identifying data.
- It never runs several acquisition jobs in parallel; the schedule has a concurrency limit
  of 1.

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
| Acquisition or install attempt failed | **any single failure**, immediately (reason code in the sanitised `RunReport`, delivered by `SnsAlertSink`) | visibility at once; one failure is not yet an incident |
| Acquisition failing repeatedly | 3 consecutive failed runs (about 12 h) | upstream, proxy or verification problem; page the owner, still days before expiry |
| Reload not converged | `clamd` does not report the installed version within the bounded time, or the EICAR readiness scan fails | previous set restored; task not ready |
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

Unchanged and non-negotiable: stale signatures, an unreachable scanner, an unverifiable set, a
scanner that is reloading or failed its readiness scan, or a misconfigured scanner all
**refuse** ingestion. The 14-day ceiling stays the maximum. No "scan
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
