# D16F-F2-R3 — AWS agent artifact publishing and delivery (DESIGN, for approval)

> Status (2026-11-20): **accepted in principle** (AR-1120-1). Decisions D-R3-1..6 are recorded in
> `DECISIONS_AND_CONFLICTS.md`. Note that D-R3-5 chose **PostgreSQL** (not DynamoDB) for desired
> versions. Implemented **locally only** (AR-1120-2, `D16F_R3_IMPLEMENTATION_REPORT.md`); nothing
> is deployed. The text below is the original proposal, kept for the record.
> Scope: replace F2's local loopback control call and shared agent directory with a mechanism
> that works when the Factory and each tenant runtime are separate ECS tasks.
> Unchanged and out of scope: the customer-hosted topology, the client-owned Git/CI-CD
> infrastructure model (R57/R58), the activation trust model (customer-signed activation,
> P4A5-1), the Decision Authority contract, H-6 and every open gate (K-1, K-2, C-1, PV-K1, H-6,
> O1, DB-A, container vulnerability approvals, real-VPC validation).

## 1. Problem

In F2 (local), publishing an agent version means:

1. the Factory writes files into `<runtimes>/<tenant>/<agent>/v<n>/` on a filesystem the tenant
   runtime also reads, and
2. the Factory calls `PUT /control/agents/<agent>/versions/<n>` on the runtime over loopback,
   authenticated by the tenant's control token.

On ECS neither holds: tasks share no filesystem, and a Factory-to-runtime network call needs
service discovery, TLS and an inbound path into every tenant runtime. The files themselves are
also of different kinds and must not travel together:

| File | Kind | AWS home (proposed) |
|---|---|---|
| `definitions/<tenant>/<agent>/<n>.json` (pinned artifact) | public to the tenant, immutable, integrity-critical (definition hash) | **artifact store** (S3, below) |
| `catalog.json` (model catalog) | configuration, integrity-relevant | artifact store, referenced by hash from the manifest |
| `developer_token`, `operator_token` | **secrets** (local authentication only) | not delivered: AWS authentication is the Cognito/JWT path (F3, S-12). Never in the artifact store |
| `delegation_key.pem` (orchestrator) | **private key** | not delivered: tenant delegation signing becomes a KMS key bound to tenant, environment and purpose (K-1, `kms_bound_signing`) |
| `trust.json` (tenant delegation public key) | public, integrity-critical | the tenant's signed trust document (K-2, SSM), not a per-agent file |
| `specialist_endpoints.json` | routing | not needed inside one tenant runtime: specialists of the same tenant are reached in process by exact pin (see §5.4) |

So only the **artifact and the catalog** need a publishing path. Everything else already has an
approved (but gated) home.

## 2. Requirements

1. Publishing an agent definition is separate from provisioning tenant compute (unchanged from
   F2): publishing never creates, scales or restarts a service.
2. The tenant runtime retrieves artifacts with **its own task identity**; the Factory never
   pushes into a runtime and holds no runtime credential.
3. Integrity: the runtime activates only bytes whose recomputed definition hash equals the
   pinned hash, for its own tenant, agent and version (unchanged Harness check).
4. Authority: the artifact store is **transport, not authorisation**. A stored artifact
   authorises nothing; activation still requires the customer-signed activation record
   verified by the Harness (and, for decisions, by the Decision Authority). D16F-F2-R1.
5. Tenant isolation at every layer: one tenant runtime can read only its own tenant's prefix
   and decrypt only with its tenant's key grant; it can never list or read another tenant's.
6. Immutability and retention: a published version can never be altered or silently replaced;
   rollback re-activates an earlier, still-present version (R23); evidence is retained.
7. Revocation and recovery: a revoked activation stops new runs without deleting anything; a
   runtime restart restores exactly the published active set without the Factory.
8. Private networking only (VPC endpoints); no runtime internet access; failure is fail
   closed and never affects agents already serving.
9. Audit: every publish, activation, refusal, deactivation and rollback is evidenced with IDs
   and codes only (no content, no secrets).

## 3. Proposed architecture (recommended: pull, content-addressed)

```
Factory task (Factory role)                      Tenant runtime task (tenant-<t> role)
───────────────────────────                      ─────────────────────────────────────
validate + version (unchanged)
  │
  ├─ PutObject  s3://<artifacts>/tenants/<t>/artifacts/sha256-<hash>.json   (write-once)
  ├─ PutObject  s3://<artifacts>/tenants/<t>/catalogs/sha256-<hash>.json    (write-once)
  └─ conditional write: desired-state record                                 │
       DynamoDB  pk=tenant#<t>  sk=agent#<a>#v<n>                            │
       {definition_hash, catalog_hash, role, approved_orchestrators,         │
        desired: active|inactive, generation}                                │
                                                                             ▼
                                  reconciler (in the tenant runtime, every N s and on start)
                                    1. Query desired-state for pk=tenant#<t> ONLY
                                    2. for each desired-active version not serving:
                                         GetObject artifact + catalog (by hash key)
                                         recompute hashes; mismatch → refuse (audited)
                                         compose_runtime → Harness verifies pin AND the
                                           customer-signed activation (activation store)
                                    3. desired-inactive or removed → drain, then close
                                    4. write observed status (stage result) for the Factory
```

### 3.1 Why pull instead of a control call

| | **A. Pull/reconcile (recommended)** | B. Push over a private control channel |
|---|---|---|
| Inbound path into runtimes | none | one per tenant runtime (service discovery + TLS + control credential) |
| Factory holds per-tenant runtime credentials | no | yes (control tokens) |
| Runtime restart / recovery | reconciler rebuilds the active set from desired state | needs the Factory to republish |
| Factory outage | serving agents unaffected; publishing waits | same |
| Latency of a publish | one reconcile interval (seconds) | immediate |
| New infrastructure | S3 bucket, one DynamoDB table (or a key range in an existing table), endpoints | Cloud Map namespace, ACM private CA or mTLS, SG rules Factory→runtimes |
| Matches the existing status model | yes: the runtime writes stage results the Factory already polls (§6.1 CI/CD feedback) | partly |

Pull keeps the property that the Factory never reaches into customer/tenant compute (F0, R57)
and removes the F2 control token entirely in AWS. The local F2 control channel stays as the
local/test transport behind the same `TenantRuntimeHost.activate/deactivate` API, so the
reconciler is a new caller, not a new activation path.

### 3.2 Artifact store (S3)

- One bucket per environment (customer account in enterprise mode), **versioning on**,
  **Object Lock** (governance mode for non-production; compliance mode only by customer
  decision), **SSE-KMS with a customer-managed key**, Block Public Access, TLS-only and
  `aws:SourceVpce` bucket policy conditions.
- Key layout is **content-addressed and tenant-prefixed**:
  `tenants/<tenant_id>/artifacts/sha256-<definition_hash>.json`. A key can only ever hold
  the bytes that hash to its name, so "replacing" a version is impossible by construction; a
  new version is a new key.
- Writes use `If-None-Match: *` (write-once); a retry of the same publish is idempotent (same
  key, same bytes).
- Encryption context / per-tenant key: either one CMK per tenant, or one CMK with
  `kms:EncryptionContext:tenant_id` conditions. **Decision D-R3-3.**

### 3.3 Desired-state record

A small DynamoDB record per (tenant, agent, version), written only by the Factory role with a
condition on `generation` (no lost updates), carrying hashes and the approved orchestrator pins
the deployer already computes (unchanged deploy claim and pin logic). Reading it requires the
tenant's own partition (`dynamodb:LeadingKeys = tenant#<t>`). It states **intent**, never
authorisation: an attacker who could write it still cannot make the Harness run an unsigned
or revoked activation.

### 3.4 Tenant runtime retrieval

- Task role `rt-tenant-<t>`: `s3:GetObject` on `arn:…:<bucket>/tenants/<t>/*` only (no
  `ListBucket` outside the prefix, no `PutObject`), `kms:Decrypt` with the tenant's encryption
  context, `dynamodb:Query` with `LeadingKeys` = its tenant, plus the existing activation
  store read and status write.
- Bytes are verified **before** composition (hash recomputed client-side) and again by the
  Harness (`verify_artifact`). A mismatch, missing object, decryption failure or throttling
  refuses that version only (audited code), never others.
- Cached artifacts live only in the task's memory/tmpfs and are re-verified on use.

## 4. Security boundaries and risks

| Threat | Control |
|---|---|
| Factory publishes a malicious definition | Not authorised until the customer signs an activation for that exact hash (customer approval system, KMS key the Factory cannot use; `iam.py` already separates signer and writer) |
| Artifact tampered at rest / replaced | content-addressed keys + write-once + Object Lock + versioning; hash recomputed by runtime and Harness |
| Cross-tenant read | prefix-scoped IAM, KMS encryption context per tenant, DynamoDB LeadingKeys; tested with the moto-based emulator AND real IAM (real-AWS validation, gated) |
| Cross-account access | bucket policy restricted to the account's roles and `aws:SourceVpce`; no bucket ACLs |
| Desired-state forged | intent only; activation still needs a valid customer signature; conditional writes + audit |
| Revoked activation keeps running | per-run Harness check against the activation store (`verify_activation_now`); the reconciler also deactivates when the activation store reports REVOKED |
| Replay of an old artifact | an old artifact can only be activated with a currently valid signed activation for it (that is rollback, R23); revocation withdraws it |
| Runtime has internet access | none: S3 gateway endpoint, DynamoDB gateway endpoint, KMS/Secrets Manager/STS/Logs interface endpoints; default-deny egress (R17) |
| Stale reconcile (DynamoDB/S3 outage) | serving set unchanged; publishes report `PENDING`; status freshness surfaced to the Factory |

Residual risks for review: a principal with the Factory role can publish and write desired
state (bounded by customer activation); a principal with the tenant runtime role can read that
tenant's definitions (same as today's runtime access to its own definitions); Object Lock
governance mode can be bypassed by a principal with `s3:BypassGovernanceRetention`.

## 5. Lifecycle

1. **Tenant onboarding (compute, separate):** `environments/nonprod/tenant-runtime` creates the
   tenant runtime service and role (unchanged F2), plus its prefix grants.
2. **Publish:** Factory validates, versions, uploads artifact + catalog (write-once), writes
   desired state `active` → deployment status `PUBLISHED`.
3. **Customer activation:** the customer approval system signs the activation for the hash
   (activation store). Until then the reconciler reports `AWAITING_ACTIVATION` and nothing
   serves.
4. **Activate:** reconciler composes; Harness verifies pin + signed activation; `/ready`
   status written; Factory marks ACTIVE (previous version keeps serving until then, R22).
5. **Deactivate / replace / rollback:** desired state changes; old composition drains and
   closes (F2 behaviour, R4 connection release); rollback = desired state pointing at the
   earlier hash, which still needs a valid activation (R23).
6. **Revoke:** customer revocation in the activation store; next run refuses; reconciler
   deactivates.
7. **Restart/recovery:** a new task rebuilds the active set from desired state + activation
   store; no Factory involvement.
8. **Tenant deactivation:** desired state cleared for the tenant, service scaled to zero by
   the separate compute step; artifacts retained per retention policy.

### 5.4 Specialists in the same tenant runtime

Delegation between agents of one tenant currently goes over HTTP to the runtime origin and is
then routed by exact pin (F2). In AWS the orchestrator can use the same pin routing in
process (the receiver still verifies the signed assertion), so `specialist_endpoints.json`
and any network path between agents of one tenant disappear. Cross-runtime delegation (a
customer-hosted specialist) is out of scope here.

## 6. Integration with the client-owned Git and CI/CD model

The customer-hosted model (Section 45, R57/R58) stays: Panasa generates IaC, the customer's
pipeline applies it. Two options for definitions in that model:

- **G1 (recommended for enterprise):** the generated change set in the customer's Git PR also
  carries the agent artifact; the customer's pipeline, after its gates, uploads it to the
  customer's artifact bucket and writes desired state. The Factory never writes to customer
  AWS (strictest R57 reading).
- **G2:** the Factory (running in the customer account, A8) publishes directly as in §3; the
  Git flow covers infrastructure only.

Panasa non-production uses §3 directly (Factory publishes). The runtime pull path is identical
in all cases. **Decision D-R3-1.**

## 7. Alternatives considered

- **Push over Cloud Map + mTLS:** works, but adds an inbound channel and per-tenant control
  credentials to the Factory; recovery depends on the Factory.
- **Artifact inside the activation request body (push):** removes S3 but keeps the push
  channel; large bodies; no immutable evidence of what was published.
- **EFS shared filesystem:** closest to F2 locally; weak tenant isolation (POSIX/access-point
  based), no content addressing or Object Lock; rejected.
- **Bake artifacts into the image:** couples definitions to image builds; breaks "one image,
  many agents" (Section 51); rejected.
- **Definitions read from PostgreSQL (Factory's tables) by the runtime:** gives the runtime a
  read path into Factory state across the Factory/runtime boundary (F8); rejected.

## 8. Decisions requested

| ID | Decision |
|---|---|
| D-R3-1 | Enterprise publishing via customer pipeline (G1) or Factory-direct (G2) |
| D-R3-2 | Pull reconciliation (recommended) vs push control channel; reconcile interval |
| D-R3-3 | KMS: one CMK per tenant vs one CMK with tenant encryption context |
| D-R3-4 | Object Lock mode and retention for artifacts (governance/compliance; days) |
| D-R3-5 | Desired-state store: new DynamoDB table vs a key range in the activation table (separate principals either way) |
| D-R3-6 | Confirm developer/operator tokens are never delivered in AWS (Cognito/JWT only), and delegation signing moves to K-1 KMS keys |

## 9. Acceptance criteria (for the later implementation)

1. Publishing never creates or restarts compute; deploying into an unprovisioned tenant fails.
2. A runtime activates only artifacts whose recomputed hash matches, for its own tenant,
   with a valid customer-signed activation; every other case is refused with a code and audited.
3. Real-AWS tests (separately approved): tenant A's role cannot `GetObject`, `List` or
   `Decrypt` tenant B's artifacts; cannot read B's desired state; cannot write either.
4. Write-once: a second write to an existing key fails; Object Lock and versioning verified.
5. Revocation stops the next run within one activation-status check and deactivates within one
   reconcile interval; rollback re-activates an earlier version only with a valid activation.
6. Restart of a tenant runtime restores the exact active set without the Factory.
7. S3/DynamoDB/KMS outage: serving agents unaffected, publishes pending, no fail-open path.
8. No runtime internet egress; all access through VPC endpoints (verified in the target VPC).
9. Emulator tests may cover logic only; they are never evidence for IAM, KMS, Object Lock or
   VPC isolation.
