# AWS Emulator local testing

**Date:** 2026-11-15. **Base:** `f2729f9`. **Status:** optional local integration testing. Nothing was deployed to AWS and no AWS API endpoint was contacted.

**What this is not.** Emulator results are **not** evidence of real AWS IAM behaviour, KMS security boundaries, S3 Object Lock compliance, cross-account custody or customer VPC isolation. The AWS Emulator documentation itself says not to use it for security testing. Those properties remain open in the customer acceptance plan (`D16C_CUSTOMER_ACCEPTANCE_PLAN.md`).

---

## 1. Purpose and architecture

The promotion path for AWS-dependent code is:

1. **Local:** Docker plus the AWS Emulator (this document), alongside the existing in-process moto tests.
2. **Panasa AWS non-production.**
3. **The customer-owned AWS account and VPC** (the acceptance plan).

The emulator gives the AWS provider layer a closer local target than moto:
- real HTTPS with SigV4 authentication;
- AWS error codes;
- asynchronous resource behaviour.

```
packages/providers-aws tests ──(AWS_TEST_BACKEND=emulator)──► tests/aws_emulator.py
        │  same provider code (_sdk clients, adapters)            │ starts a fresh container per test
        ▼                                                         ▼
  https://127.0.0.1:<port> ◄── TLS (per-run CA) + SigV4 (per-run keys) ── panasa-aws-emulator:1.0.382
```

## 2. Why the emulator is outside Factory Core and the Agent Harness

- **No production code changed.** `packages/providers-aws/src` is untouched; the provider settings already accepted a non-production endpoint override (`PANASA_AWS_ENDPOINT_URL`) and refuse one in production.
- **Test infrastructure only:** the backend switch, guards and probes live under `packages/providers-aws/tests/`; the container files live under `deploy/local/aws-emulator/`.
- **Optional:**
  - the default `AWS_TEST_BACKEND` is `moto`, so the gate, development and production never need Docker, the image or the emulator;
  - emulator-only tests skip without it;
  - the emulator suite runs separately (§10).
- **No emulator logic in Factory Core or the Harness.** The Harness only sees provider-neutral protocols, exactly as with moto or real AWS.

## 3. Windows / Docker installation

**Prerequisites:** Docker Desktop. The emulator runs natively only on Linux; Windows uses the official Docker path.

**Build** (pinned and verified; `deploy/local/aws-emulator/Dockerfile`):

```powershell
docker build -t panasa-aws-emulator:1.0.382 deploy/local/aws-emulator
```

| Pin | Value |
|---|---|
| Base image | `public.ecr.aws/amazonlinux/amazonlinux@sha256:158a9044f9dc0777f098b76c8b54346f6ed4560b9a6a416dec7a5ba3bc483af4` (2023-minimal) |
| Emulator | `1.0.382` release 1 (`aws-emulator-1.0.382-1-x86_64.rpm`), release date 2026.11.14, commit `a978cc2cde36a474352a49bb53f79b30030a6585` |
| Package SHA-256 | `2654b2fa743ebfc97745ed9d62ca6b705e2915862f50477549321b3125099eb6` (182,470,037 bytes) |
| AWS signature | `.sig` verified with the AWS publishing key; fingerprint must be `98BC F336 A3BE 53B7 34E9 67C5 2E5B F49B D940 F624` (from the official Linux install page) |
| Image id | `sha256:4844c760a934f7677201506443308d31887c442789b52515210b09cd9c283e9a` |

**Build evidence** (`evidence/d16c_aws_emulator/build_log.txt`): `Good signature from "SSM Publishing <ssm-publishing@amazon.com>"` and `aws-emulator.rpm: OK`.

**Preserved build failures** (`build_attempt1..3_*.txt`):
1. `gpg --import` exits 2: no `gpg-agent` in the minimal image.
2. `gpgv` is not packaged.
3. `--trust-model` is not supported by the minimal `gpg`.

The final build reads the fingerprint with `--show-keys` and verifies against the dearmored key as a standalone keyring.

**Documented-URL note:** `versions.json` lists `1.0.382.1`, but the file is `aws-emulator-1.0.382-1-x86_64.rpm`. The `.1` is the RPM release. The URL pattern in the versioning page returned AccessDenied for the four-part form.

## 4. Startup and shutdown

```powershell
powershell -File deploy/local/aws-emulator/start.ps1     # default port 9297
powershell -File deploy/local/aws-emulator/stop.ps1
```

| Property | As configured | Evidence |
|---|---|---|
| Host binding | `127.0.0.1:<port>` only (inside the container the emulator binds 0.0.0.0, as in the official instructions, and warns) | `start_stop_evidence.txt`: `ports={"9297/tcp":[{"HostIp":"127.0.0.1",...}]}` |
| Telemetry | Off (`EMULATOR_TELEMETRY=off` and `-t off`) | "telemetry: disabled (via EMULATOR_TELEMETRY=off)" |
| Authentication | On (SigV4 with per-run keys) | "request authentication enabled" |
| Memory | 2 GiB cap, no swap | `memory=2147483648` |
| Idle timeout | 3600 s (manual), 900 s (tests) | — |
| Readiness | Per-run files plus the TLS-verified `/__admin/health` = `ok` (`check_ready.py`) | "aws-emulator ready" |
| Shutdown | A clean stop deletes the per-run files; all state is lost | "files after stop: False" |

Measured: start about 1.7 s, stop about 0.7 s.

Per-run credentials, config and CA are written to `%USERPROFILE%\.aws\emulator\<port>\`, outside the repository; nothing generated is committed.

## 5. Boto3 integration

- All Panasa AWS SDK use goes through `panasa_providers_aws._sdk.client(service, settings)`. In emulator mode the **same** settings get `PANASA_AWS_ENDPOINT_URL=https://127.0.0.1:<port>`; nothing else in provider code differs.
- **`AWS_TEST_BACKEND`** (test infrastructure, `tests/aws_emulator.py`):

| Value | Meaning |
|---|---|
| unset / `moto` | Existing in-process moto emulation (default; the gate) |
| `emulator` | A fresh, guarded AWS Emulator container per test |
| `real` | Refused as a fixture backend: real-AWS acceptance runs only in the opt-in `test_*_live.py` modules with customer configuration, with standard credential resolution and no endpoint override |

**Emulator-mode guards** (each a refusal, never a fallback):
- the endpoint must be `https://<loopback IP>:<port>`;
- `RUNTIME_ENVIRONMENT=production` is refused;
- real-credential variables are removed;
- the user's AWS config is replaced with an empty file;
- the instance metadata service is disabled;
- `AWS_ENDPOINT_URL` is set, so even clients created without settings go to the emulator;
- only the run's credentials and CA certificate are used; TLS verification is never disabled;
- a socket guard refuses every non-loopback connection during the test;
- STS must report account `000000000000`, otherwise the session aborts;
- an unavailable emulator is a test **failure** with a reason.

**Isolation:** the emulator has no reset route, so each test gets its own container (about 2.4 s), matching moto's per-test isolation that the existing tests assume. Since 2026-12-03 (B1–B4 remediation) each container has a unique name, a free loopback port, ownership labels and its own run-files directory; teardown waits for removal and fails otherwise, and `tests/aws_emulator.py cleanup` removes only containers of ended sessions.

## 6. Service compatibility matrix

Source: `evidence/d16c_aws_emulator/final_emulator_suite/compatibility_matrix.json`, written by `tests/test_aws_emulator_compat.py`. Every probe checks **behaviour**: signatures are verified locally, refusals must refuse, deliveries must arrive. "Real AWS" means validation in a real account is still required.

| Service | API / behaviour | Supported | Behaviour as expected | Result | Known limitation | Real AWS |
|---|---|---|---|---|---|---|
| KMS | CreateKey/Sign/GetPublicKey/Verify, ECC_NIST_P256, `MessageType=DIGEST` | Yes | Yes | Signature verifies locally as **single-hash**; Verify rejects tampering | Emulated keys: no HSM, CloudTrail or real key-policy semantics | Yes (PV-K1) |
| KMS | Sign ED25519_SHA_512, `RAW` (pa1) | Yes | Yes | Raw 64-byte Ed25519 verifies locally | As above | Yes (PV-K1) |
| KMS | DisableKey then Sign | Yes | Yes | `DisabledException` | — | Yes |
| KMS | Deny-all key policy then Sign | Yes | Yes | `AccessDeniedException` | Simple deny observed; AWS states policies are not evaluated as on AWS: **not** a security test | Yes |
| SSM | PutParameter/GetParameter/GetParameterHistory | Yes | Yes | Overwrite required; versions and full history; `ParameterNotFound` | Workload IAM deny of PutParameter not evaluated | Yes (D-1) |
| S3 | PutObject `If-None-Match: *` | Yes | Yes | Second write `PreconditionFailed` | Bucket-policy enforcement of `s3:if-none-match` not tested here | Yes (F3a-A1) |
| S3 | PutObject ChecksumSHA256 | Yes | Yes | Wrong checksum `BadDigest` | — | No |
| S3 | GetObject ChecksumMode, SSE-KMS metadata | Yes | Yes | Checksum and `aws:kms` + key id returned | Encryption is metadata; no KMS policy enforcement | Yes |
| S3 | Object Lock COMPLIANCE: retention, version delete, retention shortening | Yes | Yes | Versioning on; mode COMPLIANCE; delete and shortening `AccessDenied` | **Not** proof of compliance-mode guarantees | Yes (F3a live tests) |
| S3 | Delete marker / ListObjectVersions | Yes | Yes | Marker created; one locked version kept | — | No |
| S3 | ExpectedBucketOwner (wrong owner) | Yes | Yes | 403 | One account only: cross-account custody untestable | Yes (F3a `test_03`) |
| S3 | Bucket-policy deny | Yes | Yes | `AccessDenied` | As for KMS policies: observed, not a security test | Yes |
| DynamoDB | CreateTable lifecycle | Yes | Partly | Reports ACTIVE immediately; a **new connection** sees the table only after about 2.9 s (`dynamodb_new_client_visibility.txt`) | Fidelity difference; test helpers wait | No |
| DynamoDB | Conditional PutItem, TransactWriteItems atomicity, consistent GetItem | Yes | Yes | `ConditionalCheckFailedException`; `TransactionCanceledException` with rollback | — | No |
| DynamoDB | UpdateTimeToLive | Yes | n/a | Accepted | Expiry timing not reproducible; Panasa relies on expiry at read | No |
| Lambda | CreateFunction / Invoke | Yes | Yes | Pending→Active (waiter), invoke 200, payload echoed | Not used by the new runtime (legacy FastAPI only) | — |
| Step Functions | CreateStateMachine / StartExecution / DescribeExecution | Yes | Yes | Pass state SUCCEEDED with output | Not used by the new runtime | — |
| Secrets Manager | CreateSecret / GetSecretValue | Yes | Yes | Round trip | Not used by the new runtime; resource policies not evaluated | — |
| SNS/SQS | Publish → SQS subscription (verifier alerts) | Yes | Yes | Delivered (asynchronous; needs the queue policy, as on AWS) | — | Yes (F3a `test_07`) |
| STS | GetCallerIdentity | Yes | Yes | Account `000000000000` | — | No |

**Not reachable or not applicable:**
- **S3 Control:** the SDK prefixes the account id to the host, so it can't reach the emulator; a test confirms it fails.
- **Bedrock inference:** not probed; the model is mocked in Harness tests.
- **C-1 checkpoint delivery and session/context storage:** these are **PostgreSQL**, not AWS, so the emulator does not apply (they stay in the PostgreSQL and runtime suites of the gate).

## 7. Single-agent testing

`tests/test_activation_runtime.py`, run unchanged against the emulator. The composed Harness (production composition) uses the **real DynamoDB activation adapter** with customer **KMS**-signed activation records, verified locally.

Scenarios:
- a completed run with an approved tool call;
- revocation during execution blocks the next tool call;
- a new approval supersedes the running activation;
- start-up refused without an activation, with the status store unavailable, for a revoked activation, with signing trust unavailable, and for a compromised signing key;
- strongly consistent base-table reads.

Default-deny tools, tenant isolation (cross-tenant and cross-agent reads see nothing; a copied item is rejected), tampered fields, throttling and outages that fail closed, key rotation, and audit content come from `tests/test_activation_store.py` and the Core revocation kit on the real adapter, all passing on the emulator.

## 8. Orchestrator testing

- **H-6 stays enabled:** orchestrators run only through the explicit local test-activation path, whose suites (`providers-local`, `langgraph-adapter`) deliberately block the AWS SDK.
- So orchestrator *execution* against AWS providers is not possible without lifting H-6, which is not approved.
- What runs on the emulator: `test_an_orchestrator_is_refused_by_the_aws_composed_harness`. An orchestrator definition, customer-signed and active in the emulated DynamoDB store, is **refused** at start-up with `orchestration_not_available`, with no single-agent fallback, and the model is never called.
- The orchestrator behaviours run in the gate on the local providers (both engines), unchanged:
  - delegation;
  - delegated-permission validation;
  - approved tools;
  - result collection;
  - audit;
  - idempotency;
  - specialist crash recovery.

## 9. Security and negative testing

`tests/test_aws_emulator_backend.py`.

**Every mode (no Docker or network):**
- backend selection never falls back (`real`, unknown and production are refused);
- only loopback TLS endpoints are accepted;
- a non-emulator STS account aborts;
- the socket guard refuses an AWS public address;
- production still refuses any endpoint override;
- a missing image is a clear error.

**Emulator mode:**

| Check | Result |
|---|---|
| Emulator unavailable | Connection error to a closed loopback port |
| Untrusted certificate | TLS failure with a foreign CA |
| Wrong credentials | `AccessDenied` / `InvalidClientTokenId` |
| Missing resources | `TrustStoreError(ParameterNotFound)`; S3 404 |
| Unsupported / unreachable operation | S3 Control fails to connect |
| No real AWS contact | A client explicitly pointed at `sts.eu-west-2.amazonaws.com` is refused by the guard |
| Production configuration unchanged | Endpoint override refused in production; no `src/` change |

Authorisation and IAM that the emulator cannot enforce stay in independent tests:
- the policy-document tests in `test_trust_audit_s3.py` and the identity contract tests;
- the opt-in live acceptance modules.

## 10. Full gate instructions

- The gate is unchanged: `deploy/local/run_gate.py` runs every package with the default moto backend, so it needs neither Docker images nor the emulator.
- The emulator suite is a separate, optional run:

```powershell
python deploy/local/aws-emulator/run_emulator_suite.py docs/architecture/evidence/<dir>
```

It refuses to start if real credential variables are set, and writes `pytest.txt`, `junit.xml` and `compatibility_matrix.json`.

## 11. Known emulator limitations

- **Policies:** IAM and resource policies are not evaluated as on AWS. Observed simple denies (KMS key policy, bucket policy) are not security evidence.
- **One account (`000000000000`) and one region:** no cross-account custody or region separation.
- **Fidelity varies by service;** control plane is closer than data plane. Unimplemented operations return 501 `NotImplemented` (none hit by our probes).
- **DynamoDB:** new tables are visible to other connections only after about 3 s.
- **TTL:** expiry timing is not reproducible.
- **S3 Control** is unreachable (host prefix); S3 requires path-style (`127.0.0.1`, not `localhost`).
- **State:** in memory only, with no reset route; restart for clean state; a 2 GiB cap.
- **Versions:** frequent releases, and security fixes only in the latest. The pin must be refreshed deliberately (README).
- **Verification region:** AWS verifies the emulator against us-west-2 only.

## 12. Promotion criteria for Panasa AWS non-production

1. The emulator suite passes at the pinned version, with every matrix row's behaviour as expected or a documented limitation.
2. The default gate passes.
3. No test depends on an emulator-only behaviour. Tests assert what AWS does: the fixes in this milestone made tests match real AWS (table waits, the SNS→SQS queue policy, asynchronous delivery, the single-hash KMS digest), not the emulator.
4. Every "Real AWS: Yes" row is scheduled in the Panasa non-production run: KMS signing (PV-K1 procedure), SSM, S3 Object Lock and the F3a live tests, alerting.
5. A separate approval for the Panasa AWS account; no customer data.

## 13. Customer VPC acceptance requirements

Unchanged and not reduced by any emulator result: the nine items of `D16C_CUSTOMER_ACCEPTANCE_PLAN.md`, in particular:
- PV-K1 real KMS;
- the F3a live S3 tests (compliance mode, cross-account owner, KMS permissions, write-once bucket policy, retention, scheduled verification, alerts);
- the IdP checklist;
- DB-A;
- real-VPC isolation (default-deny egress, VPC endpoints, mTLS).

## 14. Troubleshooting

See `deploy/local/aws-emulator/README.md` (image missing, Docker not running, signature or checksum failure, port in use, stale CA bundle, credentials overridden, host-prefix injection, S3 Control, exit 137, table visibility delay, telemetry notice).

## 14a. Local environment notes (2026-11-15/16)

**PostgreSQL host port override (approved).** After a host restart, Windows reserved TCP ports 55364–55463 (`netsh interface ipv4 show excludedportrange protocol=tcp`), which includes the default local PostgreSQL port 55432, so Docker could not publish it.
- The compose file already reads `PANASA_PG_PORT` (default 55432).
- Every test helper now reads it too: `runtime/tests/pg_support.py`, `runtime/tests/test_processes_postgres_rag.py` and `control-plane/tests/pg.py` previously hard-coded 55432; `providers-postgres` and `decision-authority` already read it.
- Windows networking (WinNAT) was left unchanged.

While the range stays reserved, start the stack and run the gate with the override:

```powershell
$env:PANASA_PG_PORT = "55532"
docker compose -p panasa-local -f deploy/local/compose.yaml up -d --no-deps postgres   # recreates the container; the panasa-local_pgdata volume is kept
python deploy/local/run_gate.py <evidence dir>
```

The default stays 55432. The persistent development database was verified unchanged across the gate runs (read-only fingerprint of `panasa_devact_0019`: schema 23, 55 tables, 89 rows, digest `2fd3f1e7…`; `evidence/d16c_aws_emulator/persistent_db_fingerprint_*.txt`). Gate cleanup only drops its own disposable databases.

**ClamAV signatures.** The local ClamAV's bundled signatures expired under the unchanged 14-day policy on 2026-11-15. They were refreshed by a separate, approved dependency re-pin (commit `ca8c190`, `D16C2_DEPENDENCY_REVIEW.md` §10, evidence `evidence/d16c_clamav_refresh/`). The next expiry is 2026-11-29, and needs the same step again until a private signature mirror exists (F-C2-1).

## 15. Test evidence and results

Everything below is under `evidence/d16c_aws_emulator/`.

| Item | Result |
|---|---|
| Build | `build_log.txt` (signature and checksum OK); failures `build_attempt1..3_*.txt` |
| Start/stop | `start_stop_evidence.txt` |
| Emulator run 1 | `emulator_run1_providers_aws.{txt,xml}`: 258 passed, 43 failed, 19 errors. Causes: table visibility (41), moto's account hard-coded in the S3 tests (19), and a test asserting moto's KMS double-hash defect (1). All were test-infrastructure assumptions; no emulator workaround |
| Emulator run 2 | `emulator_run2_*`: 348 passed, 2 failed (a probe without a table wait; an alert helper without the SQS queue policy and without waiting for asynchronous delivery) |
| Emulator run 3 | `emulator_run3_*`: 350 passed, 12 skipped. Probe runs before the Lambda and Step Functions wait fixes: `emulator_run3_compat_probes_before_wait_fix.txt`, `compatibility_matrix_before_wait_fix.json` |
| **Final emulator suite** | `final_emulator_suite/`: **351 passed, 12 skipped** (12 = opt-in live tests), 20 matrix rows |
| DynamoDB visibility measurement | `dynamodb_new_client_visibility.txt` |
| Default (moto) suite | 331 passed, 31 skipped (19 emulator-only skipped) |
| Full project gate | §15.1 |

### 15.1 Full gate

`deploy/local/run_gate.py` with `PANASA_PG_PORT=55532`, attempt 4: **ALL GATES PASSED (including tracing-on)**. Started 2026-11-16T12:09:14Z; cleanup before and after dropped nothing. Evidence: `evidence/d16c_aws_emulator/gate/` and `gate_console.txt`.

| Package | Result |
|---|---|
| runtime-core | 1608 passed |
| rag-engine | 65 passed |
| agent-harness | 638 passed, 3 skipped |
| model-gateway | 109 passed |
| providers-local | 107 passed |
| providers-aws | 332 passed, 31 skipped (19 emulator-only and 12 opt-in live tests skip in the default backend) |
| langgraph-adapter | 42 passed |
| runtime | 144 passed |
| decision-authority | 311 passed |
| control-plane | 200 passed, 1 skipped |
| providers-postgres | 637 passed |
| harness-on-LangGraph, tracing off | 641 passed; 585 graph invocations, 0 outbound attempts |
| harness-on-LangGraph, tracing on | 332 failed, all explained by refusal (0 unexplained); 309 passed |

Static checks (ruff check, ruff format --check, mypy) passed for every package.

**Same tree for the gate and the final emulator run** (`evidence/d16c_aws_emulator/final_run_on_gate_tree/run_identity.txt`):
- HEAD `ca8c190` (the ClamAV re-pin), plus this milestone's changes;
- code-tree digest (every file outside `docs/`) `346d00a4fb6508e7ba1d9c0e7e04b75abc6872a1f78c24280f4a59344276ebde`, identical before and after the emulator run;
- ClamAV `clamav/clamav:1.5.4@sha256:7054e3f3…214e` (pinned and running);
- emulator image `sha256:4844c760…`, version 1.0.382 (2026.11.14, commit `a978cc2c`).

Final emulator suite on that tree: **351 passed, 12 skipped**; 20 matrix rows, none with unexpected behaviour (`final_run_on_gate_tree/`).

**Integrity checks after the gate:**
- the persistent development database is unchanged (`persistent_db_fingerprint_after_final_gate.txt` equals `_before_gate.txt` for `panasa_devact_0019`);
- no emulator credentials, certificates or keys are in the repository. The only scan hit is `AKIAIOSFODNN7EXAMPLE`, AWS's published documentation example key, used deliberately by the wrong-credentials test.

**Preserved failed attempts** (`failed_attempts/`):

| Attempt | Outcome | Cause |
|---|---|---|
| 1 | Cluster lock lost (exit 4) during runtime | Docker Desktop stopped overnight (host restart or sleep) |
| 2 | No test ran | Database port not accepting; Windows had reserved 55364–55463 |
| 3 | control-plane 2 failed (`malware_signatures_stale`) | Bundled ClamAV signatures passed the unchanged 14-day limit; fixed by the separate re-pin `ca8c190` |
