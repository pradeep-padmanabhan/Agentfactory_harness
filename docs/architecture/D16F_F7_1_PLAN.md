# D16F F7.1 — Security closure and release readiness: plan

> **Status:** APPROVED for local implementation (AR-1124-9, 2026-11-24) with the decisions and
> conditions in §8, which take precedence over §2 where they differ.
>
> **Basis:** AR-1124-7. F7 commit `84eabcc` is conditionally accepted as a local
> implementation milestone. This is not final security acceptance, AWS deployment approval
> or production readiness.
>
> **Scope:** local only. Nothing here authorizes push or merge, network downloads, a
> base-image refresh, CI/CD activation, AWS credentials or live calls, Terraform apply,
> migrations 0024–0027, customer signing or activation, vulnerability exceptions,
> DAST/penetration testing, H-6 production activation, or Panasa AWS or customer VPC
> deployment.
>
> **Open gates (unchanged):** K-1, K-2, C-1, PV-K1, O1, DB-A, H-6, TS-1.
>
> **Method.** Every finding below was checked against the repository at `84eabcc` by
> reading the code. "Confirmed" means the code shows the gap. "Partly addressed" means an
> existing control covers part of it, with a reference. Nothing here was confirmed against
> real AWS. Statements about AWS behaviour are labelled "AWS behaviour, to verify live".

## 1. Confirmed findings

### F7.1-A — Durable revocation protection

| # | Finding | Status | Code reference |
|---|---|---|---|
| A1 | Runtime revocation state lives only in memory. Every restart or new ECS task starts empty and relies on the secret plus the deployer floor | **Confirmed** | `agent_harness/trust_revocation.py:208` (`_revoked` in memory); `tenant_host.py:390` (a new `RevocationState` per process) |
| A2 | Rollback window: between an emergency revocation and the deployer raising `min_sequence`, a restarted task accepts any older document that is still validly signed. Restoring an older secret version is possible for the trust publisher (`UpdateSecretVersionStage`) and break-glass | **Confirmed** | `trust_revocation.py:196` (the floor is a constructor argument from the environment); `modules/activation_trust/main.tf` secret policy (the publisher keeps `UpdateSecretVersionStage`) |
| A3 | Replicas: each task keeps its own state. Two tasks can briefly disagree after a publish (up to one poll interval). One that restarted inside the A2 window can disagree indefinitely | **Confirmed** | as A1 |
| A4 | Concurrent publishers: two documents with different sequences can each pass the cumulative check against a different predecessor. The runtime accepts the higher one, and checks cumulativeness only against its own in-memory set | **Confirmed** (after a restart nothing is compared) | `trust_revocation.py` `_apply` (`not_cumulative` checks `self._revoked`) |
| A5 | Freshness is extended by re-reading the same document. The `unchanged` path resets the freshness clock, and `expires_at` is optional, so a frozen secret keeps the host "fresh" forever | **Confirmed** | `trust_revocation.py:281-283` (`_last_success` refreshed on `unchanged`); `expires_at` optional |
| A6 | Missing durable state fails closed at start-up. No valid document means stale, so every run is refused | **Already addressed** | `trust_revocation.py:233-238`; `tenant_host` admission (F7) |
| A7 | No separate revocation authority. Any trusted activation key can sign revocation documents, and if the only activation key is compromised, revocation and recovery depend on that key | **Confirmed** | `signing.py` `trusts_for_revocation_documents` (anchors have no usage attribute) |
| A8 | Partial existing protection: within one process the DynamoDB status adapter never reports a record ACTIVE again once it has seen it REVOKED, and refuses generation regressions | **Partly addressed** (process-local only) | `activation_store.py:259-281` (`_observed`, `_revoked_seen`) |

### F7.1-B — Record-level revocation and disaster recovery

| # | Finding | Status | Code reference |
|---|---|---|---|
| B1 | Record-level revocation is stored only in the activation table. A point-in-time restore to a time before the revocation brings the record back ACTIVE, and the record's key is still valid | **Confirmed** | `activation_store.py:459-483` (`_revoke_update`, `revoke`) |
| B2 | Restore reconciliation needs the source table. If the original table is permanently gone, there is no independent evidence of which records were revoked | **Confirmed** | `deploy/local/trust/revoke_by_key.py:124` (`restored_reactivations(source, restored)`) |
| B3 | Writer evidence goes to the configured audit sink and the tool's local evidence file. Neither is designated as authoritative, immutable record-level revocation evidence | **Confirmed** | `activation_store.py` `_audit_event`; `revoke_by_key.py` `write_evidence` |
| B4 | An immutable, customer-controlled store design exists: an S3 Object Lock COMPLIANCE store in a separate logging account, with a chain verifier. It is prepared, not wired, and bound to K-2 and gated migration 0025 | **Reusable pattern** | `panasa_providers_aws/trust_audit_s3.py`; `modules/audit_bucket` |

### F7.1-C — Deployment bypass protection

| # | Finding | Status | Code reference |
|---|---|---|---|
| C1 | **The pipeline cannot apply the F6/F7 resources it is meant to own.** The apply role has no DynamoDB actions at all (it cannot create the activation table), and no `events:*`, `logs:PutMetricFilter`, `ecr:SetRepositoryPolicy`, `dynamodb:PutResourcePolicy` or `secretsmanager:PutResourcePolicy`. Mocked Terraform tests cannot detect this. Part of it predates F7 (the F6 table and secret policies) | **Confirmed (static)** | `modules/cicd_roles/policies/apply_workload.json.tpl` (action list) |
| C2 | **The deployment-guard identity policy cannot be created by the pipeline.** The apply role explicitly denies `iam:CreatePolicy` and `iam:AttachRolePolicy` (`NeverRemoveBoundaries`), and may only manage `panasa-<env>-*` roles, so it cannot attach anything to customer operator roles | **Confirmed (static)** | `apply_workload.json.tpl:112`; `modules/deployment_guard/main.tf:117,123` |
| C3 | The identity policy covers only the roles listed. Roles created later are not covered. The SCP is output text, not an attached organisation policy (the apply role denies `organizations:*`) | **Confirmed** | `deployment_guard/main.tf` (`scp_json` output only) |
| C4 | The detective rule watches `PassRole`, but `iam:PassRole` is a permission check, not a CloudTrail API event, so this part never fires | **Confirmed by analysis** (AWS behaviour, to verify live) | `deployment_guard/main.tf:139` |
| C5 | The detective rule's `sessionIssuer.arn anything-but` does not match events without a session issuer (IAM users, root), so those are unmonitored | **Confirmed by analysis** (to verify live) | `deployment_guard/main.tf:143` |
| C6 | IAM API events are delivered in `us-east-1`. A rule in `eu-west-2` matching `source aws.iam` sees none | **Confirmed by analysis** (to verify live) | `deployment_guard/main.tf:133` |
| C7 | **The break-glass MFA conditions depend on the identity mechanism.** For SAML/IAM Identity Center sessions, `aws:MultiFactorAuthPresent` and `aws:MultiFactorAuthAge` are absent. `BoolIfExists … false` then evaluates true and the Deny applies, which locks break-glass out entirely. For an IAM-user `AssumeRole` with an MFA serial they are present. The repository does not define the mechanism (only a role ARN variable) | **Confirmed by analysis** (fails closed; mechanism undefined) | `modules/activation_trust/main.tf:150`; `platform/variables.tf` (`break_glass_role_arn` only) |
| C8 | Existing preventive controls: read-only root filesystem, all Linux capabilities dropped, ECS Exec disabled on services, deployment by digest, immutable tags. But `ecs:ExecuteCommand` is not denied by the guard. Command and entrypoint overrides in `RunTask` are covered only because `RunTask` is guard-denied for non-pipeline principals | **Partly addressed** | `modules/ecs_service/main.tf:184,190,216` |
| C9 | No runtime admission control verifies image signatures (ECS has none). Verification exists only in the inactive CI (`verify-images`) | **Confirmed** (AWS limitation; PC-1 residual) | `.github/workflows/d16e-deploy-nonprod.yml` |
| C10 | Pipeline role assumption is limited to the GitHub OIDC subject `repo:…:environment:<env>-<kind>-apply` (protected environment with reviewers). PassRole is limited to `panasa-<env>-*` roles passed to approved services | **Already addressed** (as configured) | `modules/cicd_roles/main.tf` trust; `apply_workload.json.tpl` `PassServiceRolesToApprovedServicesOnly` |

### F7.1-D — Runtime resilience (F7 performance findings)

| # | Finding | Status | Code reference |
|---|---|---|---|
| D1 | Cluster-wide connection exhaustion returns 500. Only the acquire timeout maps to `PoolExhaustedError`; asyncpg's "too many connections" (SQLSTATE 53300) and "cannot connect now" (57P03) while the pool opens a connection are not classified | **Confirmed** | `providers_postgres/pools.py:78`; `runtime_api/app.py` `_refused` / `_connection_budget_exhausted` |
| D2 | A checkpoint persistence failure after execution has started is unhandled. `PoolExhaustedError` (a `ConnectionError`) raised from the engine's checkpoint save escapes `except (PanasaRuntimeError, LookupError)` | **Confirmed** | `runtime-core/testing/reference_engine.py:87` (`_save`); `app.py:375` |
| D3 | If a run fails after a tool executed, the response does not say whether a retry is safe, and nothing tells the caller that side effects may already exist | **Confirmed** | `app.py` `_refused` (generic 500) |
| D4 | During start-up reconciliation, desired-but-not-yet-active agents return 404, which is indistinguishable from an unknown agent | **Confirmed** | `tenant_host.py:911,915,966` |
| D5 | Revocation is not re-checked after the final model step, before the response is delivered (it is checked at admission, resume, every tool call and delegation) | **Confirmed** | `runtime.py:383,436`; `execution.py:1670`; `delegation_issuer.py:179,258` |
| D6 | Responses do not stream (no `StreamingResponse` anywhere in the runtime). A tool call already running when a revocation lands completes; its result is journalled and the run stops at the next check | **Fact** (defines the treatment) | `tool_execution.py` (write-ahead journal) |

### F7.1-E — Performance and tenant isolation

| # | Finding | Status | Code reference |
|---|---|---|---|
| E1 | The load driver checks status codes only. It does not verify that a response belongs to the requesting tenant and agent, or that synthetic data stays isolated | **Confirmed** | `deploy/local/load/run_load.py` (target and status handling) |
| E2 | Scenarios not yet covered: checkpoint failure and recovery, revocation during execution, multiple replicas of one tenant | **Confirmed** | `D16F_PERFORMANCE_TEST_PLAN.md` §3 |

### F7.1-F — AI security coverage

No consolidated matrix exists. Controls are spread across packages (guardrails, tool policy,
quotas, RAG evidence, memory, signing, artifact store).

## 2. Proposed design changes (for approval)

### A. Durable revocation (decisions F71-D1, F71-D2, F71-D3)

1. **Durable revocation ledger (recommended: F71-D1 option L).** The customer trust publisher
   writes each signed revocation document as a **write-once, Object-Lock-protected object**,
   `revocations/<tenant>/<sequence:010d>.json`.
   - **Where:** in a customer-owned bucket created from the existing `audit_bucket` /
     `trust_audit_s3` pattern (COMPLIANCE or GOVERNANCE per decision; separate account per
     decision).
   - **Runtime access:** read-only — `s3:ListBucket` with a `revocations/<tenant>/` prefix
     condition, plus `GetObject` on that prefix. The secret channel stays as the fast path, or
     is retired (decision).
   - **No older document can win.** Older objects cannot replace newer ones (write-once,
     retention, no delete without break-glass). Restoring an older secret version becomes
     irrelevant.
   - **Union semantics.** The runtime's revoked set is the union of every authenticated
     document in the ledger, and the high-water sequence is the maximum. Concurrent publishers
     can never remove a key: A4 closed.
   - **Restarts and replicas.** Every start rebuilds the set from the ledger (A1, A2). All
     replicas read the same strongly consistent listing (A3).
   - **Fail closed.** If the listing or reading fails, or any listed object fails
     authentication or tenant checks, the host goes stale and stays so.
   - **Rejected alternative (option D):** a tenant trust item in the existing activation table,
     with conditional writes. It needs no new resource, but it shares the table's backup and
     restore lifecycle, so it cannot meet B.
2. **Freshness from the document, not from the read (A5).** `expires_at` becomes mandatory,
   with validity at most `PANASA_TRUST_REVOCATION_MAX_VALIDITY_SECONDS` (proposed default 24 h,
   bounds 1 h to 7 d).
   - The customer republishes a heartbeat document (a new sequence, same set) before expiry.
   - The host is stale if the newest valid document has expired, or if no successful read has
     happened for `max_stale`. Re-reading an old document never extends trust.
3. **Revocation authority (F71-D2, needs approval).** Optional `usage` per anchor in the anchor
   document (`["activation"]`, `["revocation"]`, or both for backward compatibility).
   - When any anchor carries `revocation`, only those anchors may sign revocation documents,
     and only `activation` anchors may sign activation records.
   - **Only activation key compromised:** the revocation authority revokes it. Agents stop
     (503). Recovery is the normal two-party anchor update plus re-signed records.
   - **Revocation authority compromised:** it can only add revocations (denial of service,
     alarmed), never trust. Recovery is a two-party anchor update.
   - **Without a separate authority** (status quo): the only key may revoke itself, which is
     allowed today. Recovery is again a two-party anchor update.
4. **Floor.** `PANASA_TRUST_REVOCATION_MIN_SEQUENCE` stays as defence in depth. The ledger
   removes the dependency on the deployer raising it in time.

### B. Record-level revocation independent of the table (F71-D1, F71-D4)

1. **Record revocations in the signed revocation document.** The document gains
   `revoked_activation_ids` (content-addressed activation digests). The writer tool, after a
   successful table revocation, asks the trust publisher to publish a ledger entry, or does so
   itself if the roles are merged (decision). The runtime refuses any activation whose digest
   is listed, whatever the table says. Evidence then lives in the ledger, independent of the
   table's backup and restore lifecycle.
2. **Restore reconciliation without the original table.** `reconcile-restore --from-ledger`
   revokes in the restored table every activation listed in the ledger. Missing or incomplete
   ledger evidence (gaps in the chain, objects that fail verification) refuses the redirect:
   the tool exits non-zero and writes evidence.
3. **Concurrent revocation during recovery.** Ledger writes are write-once with union
   semantics. The tool re-reads the ledger after reconciling and repeats until the high-water
   sequence is stable before it reports "ready to redirect".
4. **Tenant isolation.** Per-tenant prefixes; the runtime reads its own prefix only, and the
   tool takes exactly one tenant per run.
5. **Auditability.** Ledger objects are the evidence (immutable, signed). Tool evidence files
   reference ledger sequences.

No persistent migration is involved; the PostgreSQL schema is untouched.

### C. Deployment bypass (F71-D5, F71-D6)

1. **Truthful enforcement map.** Add a document listing preventive vs detective controls per
   path (task definition, service, image, PassRole, ECS Exec, overrides, mounts, break-glass),
   each labelled with its kind:
   - identity policy (applied by whom),
   - resource policy (real today: ECR only),
   - SCP output (not attached; the customer attaches it),
   - SCP attached (customer evidence required),
   - detective.
2. **Align the pipeline apply role (C1)** to exactly the F6/F7 resources it owns:
   - DynamoDB table create and update for `panasa-<env>-activations` only;
   - resource policies (DynamoDB, Secrets Manager) on the named resources only;
   - `ecr:SetRepositoryPolicy` on `panasa/<env>/*`;
   - EventBridge rules and targets named `panasa-<env>-*`;
   - log metric filters on `panasa` log groups.

   Least privilege, with tests on the rendered policy (S-15).
3. **Guard identity policy (C2, C3).** Replace the managed policy and attachments, which the
   pipeline is forbidden to create, with:
   - (i) the SCP document plus an operator procedure for the customer's organisation
     administrator (the real preventive control for all roles, including future ones);
   - (ii) an inline `PutRolePolicy` copy on the `panasa-<env>-*` roles the pipeline manages;
   - (iii) a customer-owned permission-set snippet for human SSO roles.

   The module stops claiming to attach to arbitrary roles.
4. **Fix the detective rules:**
   - C4: detect role passing through `RegisterTaskDefinition` with
     `requestParameters.taskRoleArn` / `executionRoleArn` outside the pipeline;
   - C5: match on `userIdentity.arn` (including IAM users and root);
   - C6: a separate `us-east-1` rule for IAM and organisation events, forwarded to the alarm
     topic.

   Add `ecs:ExecuteCommand` and `ecs:UpdateService` with `enableExecuteCommand` to the guard
   (C8).
5. **Break-glass MFA (C7, F71-D6).** Make the mechanism explicit — `iam_user_mfa` or
   `identity_center` — and choose the conditions accordingly:
   - **IAM user with MFA:** keep the MFA-age conditions.
   - **Identity Center:** drop the MFA keys (absent there, which would lock break-glass out).
     Enforce MFA in the identity provider and a session duration of 1 hour or less in the
     permission set, plus `aws:SourceIdentity` / tag conditions, and the alarm.

   Tests for both modes.
6. **Image signature (C9):** no runtime admission exists on ECS. Document a pipeline-enforced
   verification before `RegisterTaskDefinition`, plus the scheduled digest verifier (PC-1
   detective). No new control is claimed.

### D. Runtime resilience

1. **D1:** classify asyncpg too-many-connections and cannot-connect-now at **acquire** as
   `PoolExhaustedError("cluster_connections_exhausted")`. Before execution, this gives 503
   `runtime_busy` with `Retry-After`. A new counter `cluster_exhausted` goes into
   `/control/resources`.
2. **D2 + D3: execution-phase classification.** The Harness records whether a run has crossed
   its first side-effect boundary: a tool call started (journal entry written), or a
   delegation or HITL review created.
   - **Failure before the boundary:** 503 `runtime_busy` with `Retry-After`, `retry_safe=true`.
   - **Failure after the boundary:** 503 `run_interrupted` with `run_id`, `retry_safe=false`
     and **no** `Retry-After`. Recovery goes through the existing tool-journal reconciliation
     and recovery sweep, never through automatic replay.

   `ConnectionError` and `OSError` from stores are wrapped so they never escape as unhandled
   500s. Audit records the interruption, falling back to the guaranteed outbox if the primary
   audit sink is down. *(Superseded: F71-D8 approved no guaranteed fallback; F7.2 (F72-D2)
   removed the guaranteed-outbox claim. See D16F_F7_2_PLAN.md.)* Checkpoint consistency: the write-ahead journal is the authority; no
   checkpoint is reported saved unless it was.
3. **D4:** the host tracks agents it expects: in reconcile mode, the desired set from the last
   successful read; in control mode, agent directories present under the tenant root during
   the start-up window. Those return 503 `agent_initializing` with `Retry-After`; unknown
   agents keep 404.
4. **D5: response-release check.** After the final model step and before the response leaves
   the Harness, `verify_activation_now` runs again. If the key has been revoked or trust is
   stale, the response is withheld (503 `Agent not active`), the run is marked failed and the
   withholding is audited.
5. **D6 (defined behaviour):**
   - an external tool operation already in flight is not aborted (it cannot be safely); its
     result is journalled and the run stops before any further step;
   - streaming, if introduced later, must re-check before each chunk and terminate the stream
     on revocation.

### E. Performance and isolation

- **Load driver.** Per-tenant canary content (each tenant's synthetic KB and memory holds a
  unique marker). Every response is checked to contain only its own tenant's marker, and to
  carry the expected `session_id` and a `run_id` that resolves through **that tenant's**
  control and audit view.
- **New scenarios:**
  - checkpoint failure and safe recovery (a store fault injected mid-run);
  - revocation during execution;
  - two replicas of one tenant (consistent revocation, no duplicate tool execution);
  - saturation and recovery repeated after the D1 fix.
- **Proposed acceptance criteria (draft for later approval, not targets yet):**
  - error rate below 0.1% excluding intended 429/503;
  - every refusal carries `Retry-After` when retry-safe;
  - no 5xx under saturation;
  - zero cross-tenant markers;
  - outage after a restart under 30 s;
  - p95 latency budget per scenario, set from approved-environment baselines, never from local
    numbers.

### F. AI security coverage matrix

Create `docs/security/AI_SECURITY_COVERAGE_MATRIX.md` as an assessment (no new features).

- **Six categories:** Data, Model, LLM Application, Agent, Supply Chain, Runtime.
- **Columns for each control:** requirement and threat, implementation with code references,
  automated tests, local evidence, real-environment status, gaps, remediation,
  component/owner, approvals.
- **Explicit rows:** prompt and indirect injection, RAG poisoning, memory poisoning, PII
  leakage, tool misuse, model abuse, token and cost limits, malicious artifacts, supply chain.

## 3. Proposed test cases

| Area | Tests |
|---|---|
| A ledger | Restart rebuilds the set from the ledger. An older document in the ledger never removes a key (union). Two concurrent publishers with divergent sets yield the union. A missing, unreadable or tampered ledger object leaves the host stale. Another tenant's prefix is refused. Re-reading an expired document leaves the host stale. A heartbeat restores freshness. Validity above the maximum is refused |
| A authority | With usage anchors: an activation key cannot sign revocations; a revocation key cannot sign activations. The legacy anchor document (no usage) behaves exactly as today |
| B | An individually revoked activation stays refused after the table is restored. `reconcile-restore --from-ledger` works without the source table. A ledger gap or a failing object refuses the redirect. A revocation during reconciliation is re-read |
| C | Rendered apply-policy tests: every F6/F7 resource action is allowed only on named resources; `CreatePolicy` and `AttachRolePolicy` are still denied. Detective event patterns: unit tests on sample CloudTrail events (pipeline, other role, IAM user, root, `RegisterTaskDefinition` with a foreign task role). Break-glass policies per mechanism. The guard contains `ExecuteCommand` |
| D | Cluster-full at acquire gives 503 `runtime_busy`. Pool exhaustion during a checkpoint before any tool gives 503 retry-safe. After a tool executed it gives 503 `run_interrupted`, `retry_safe=false`, no automatic retry, exactly one journal entry, and recovery sweep consistency. Start-up window: a desired agent gives 503 `agent_initializing`, an unknown agent 404. A revocation landing during the final model step withholds the response and audits it |
| E | Driver self-tests for canary verification. Local runs of the new scenarios (PostgreSQL scenarios only when no other test runner holds the cluster) |

## 4. Files expected to change (after approval)

- **Harness:** `trust_revocation.py` (ledger application, union, mandatory expiry,
  `revoked_activation_ids`), `signing.py` (anchor `usage`), `runtime.py` (release check),
  `execution.py` / `loop.py` (side-effect boundary, interruption classification), new tests.
- **providers-aws:** `factory.py` (`LedgerRevocationSource`: S3 list and get), new tests.
  `_sdk` allow-lists if needed.
- **providers-postgres:** `pools.py` (cluster-exhaustion classification), tests.
- **runtime:** `app.py` (`run_interrupted`, retry semantics), `tenant_host.py` (expected
  agents, ledger wiring), `aws_delivery.py` (ledger settings), tests.
- **Terraform:**
  - `modules/activation_trust` (ledger bucket or reuse, publisher/runtime access, break-glass
    mode);
  - `modules/deployment_guard` (inline policies, fixed patterns, `us-east-1` rule,
    `ExecuteCommand`);
  - `modules/cicd_roles/policies/apply_workload.json.tpl` (aligned least privilege);
  - `modules/tenant_runtime` (ledger read policy and environment);
  - all with tests. Lock files are pre-established; `-plugin-dir` only (no provider download).
- **Tools:** `deploy/local/trust/revoke_by_key.py` (`--from-ledger`, ledger publication
  hand-off), `deploy/local/load/run_load.py`, `local_tenant.py` (canaries, scenarios).
- **Docs:**
  - runbook update;
  - `docs/security/DEPLOYMENT_ENFORCEMENT_MAP.md`;
  - `docs/security/AI_SECURITY_COVERAGE_MATRIX.md`;
  - performance plan update;
  - implementation report.

## 5. Release-readiness approval request

The approval request is a separate document,
`docs/security/RELEASE_READINESS_APPROVAL_REQUEST.md`, covering N-1, N-2 and N-3/N-4. It
lists exact destinations, artefacts, integrity checks and expected repository changes.
Nothing in it has been performed.

## 6. Decisions requiring architecture approval

| ID | Decision | Recommendation |
|---|---|---|
| F71-D1 | Durable revocation store | **L:** write-once Object Lock ledger in a customer-owned bucket (existing `audit_bucket` / `trust_audit_s3` pattern). Key- and record-level revocation, independent of the table. The alternative D (activation-table item) does not meet B |
| F71-D1a | Ledger bucket placement and lock mode | Customer logging account, COMPLIANCE (as `audit_bucket`). Alternative: workload account, GOVERNANCE |
| F71-D1b | Keep the secret channel? | Retire it once the ledger is wired (one authority, fewer rollback paths) |
| F71-D2 | Dedicated revocation signing authority (anchor `usage`) | Approve as optional, backward compatible; enterprise may require it |
| F71-D3 | Mandatory document expiry and heartbeat | 24 h default validity, bounds 1 h–7 d |
| F71-D4 | Who writes record-level ledger entries | The trust publisher, on the writer tool's hand-off (keeps roles separate) |
| F71-D5 | Guard enforcement model | SCP (customer-attached) as the preventive control, inline policies on pipeline-managed roles, detective rules fixed. Stop the managed-policy attachment |
| F71-D6 | Break-glass identity mechanism | Customer to choose `iam_user_mfa` or `identity_center`; module conditions per mode |
| F71-D7 | Apply-role alignment for F6/F7 resources | Approve the least-privilege additions in §2.C.2 |
| F71-D8 | Post-side-effect failure semantics | 503 `run_interrupted`, `retry_safe=false`, recovery through the journal only |
| F71-D9 | Response-release revocation check | Withhold and audit |
| F71-D10 | Draft performance acceptance criteria | Accept as proposals for the approved-environment phase |

## 7. Order of work after approval

C (enforcement map, apply-role alignment) → D (resilience fixes, tests) → A/B (ledger, record
evidence) → E (driver, scenarios) → F (matrix) → full verification (gate, tracing-on,
emulator, Terraform with pre-established locks, driver self-tests, scenario reruns, locks,
database fingerprints, final committed tree against the tested tree) → report → stop.

## 8. Approved decisions (AR-1124-9) — binding for implementation

| ID | Approved | Changes to §2 |
|---|---|---|
| F71-D1 | Customer-owned S3 Object Lock ledger, key- and record-level | Conditional write-once (`If-None-Match`, bucket policy denies unconditional writes); logical replacement (a new version under an existing key) and delete markers are DETECTED by listing object versions and fail closed (Object Lock alone is not relied on); contiguity from the latest checkpoint (missing entries), one version per key (conflicts), complete pagination (incomplete listings); each entry chains to its predecessor (`previous_sha256`) and is cumulative; historical signatures verify with retired revocation keys for documents issued before their retirement; bounded growth: a cumulative checkpoint at least every `PANASA_TRUST_LEDGER_CHECKPOINT_INTERVAL` entries, so startup verifies from the latest checkpoint; maximum propagation delay = poll interval plus read timeouts, documented and tested |
| F71-D1a | Logging account, COMPLIANCE, retention configurable | Terraform module prepared and mocked only; cost/recovery/operations documented; no bucket created |
| F71-D1b | Retire the secret channel after ledger verification | AWS signed mode reads ONLY the ledger; transition: the final secret set is published as a ledger checkpoint with a higher sequence before cut-over; rollback cannot restore revoked trust (the old images also honour the raised floor; the retired secret stays frozen) |
| F71-D2 | Separate activation and revocation authorities REQUIRED in AWS signed mode | Anchor `usage` (`activation` / `revocation`), never both in AWS; combined/legacy only with an explicit local-development setting |
| F71-D3 | Mandatory expiry + heartbeat; 24 h / 60 s / 15 min | Document validity and connectivity freshness tracked separately |
| F71-D4 | Ledger-FIRST, then table reconciliation | Revocation is reported complete only after the ledger entry is re-read and verified; the runtime refuses an activation revoked in the ledger OR the table |
| F71-D5 | Customer-attached SCP, restricted inline policies, corrected detectives | Enforcement map per account type and role type; every role-passing API reviewed |
| F71-D6 | `iam_user_mfa` and `identity_center` | Per-mechanism conditions; both tested locally |
| F71-D7 | Least-privilege apply-role additions | Customer security-bootstrap permissions separated from workload deployment |
| F71-D8 | Execution-phase errors as in §2.D | `retry_safe=true` only when established; no claim of guaranteed audit fallback unless shown durable |
| F71-D9 | Response-release verification | As §2.D.4 |
| F71-D10 | Draft criteria only | Saturation: zero UNEXPECTED 5xx; controlled 503s measured separately |
