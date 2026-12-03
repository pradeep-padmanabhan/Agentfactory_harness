# B2 — Checkov findings register (per finding)

Date: 2026-12-03. Read-only analysis. No Terraform, source, test, workflow, lock or scanner
configuration was changed; no `terraform init/plan/apply` was run; no network access; no
suppression, skip or baseline was added.

**Input:** `docs/architecture/evidence/d16f/b1b4/phase4/checkov.json` and `checkov.txt`
(checkov 3.2.469, `-d deploy/aws --framework terraform --compact --skip-download`, no API key).
Summary from the report: 438 passed, **39 failed**, 0 skipped, **1 parsing error**, 209 resources.
Paths below are relative to `deploy/aws/` unless they start with `docs/`. Every claim was
checked against the Terraform in this repository; line numbers refer to the current files.

**Checkov severity:** the report carries a severity only for `CKV2_AWS_34` (`MEDIUM`). For every
other check `severity` is `null`: "not provided by checkov without API key". Nothing below
invents a checkov severity; the "assessed severity" column is this review's own judgement for
this design (non-production, customer-VPC isolation, per-tenant KMS, WORM audit).

**Classification key**
- **genuine** — a real gap in this design, independent of environment.
- **environment-specific** — acceptable for non-production; required (or needs an explicit
  decision) before production.
- **false positive** — the intent of the check is already met by another mechanism, the control
  does not apply to what the resource holds, or checkov cannot see the satisfying code. The
  satisfying code is cited.

---

## 1. Summary

### 1.1 Counts by classification

| Classification | Count | Register IDs |
|---|---|---|
| genuine | 4 | C-19, C-22, C-23, C-29 |
| environment-specific | 18 | C-02, C-03, C-05, C-06, C-07, C-08, C-09, C-10, C-18, C-24, C-30, C-32, C-33, C-34, C-35, C-36, C-37, C-39 |
| false positive | 17 | C-01, C-04, C-11, C-12, C-13, C-14, C-15, C-16, C-17, C-20, C-21, C-25, C-26, C-27, C-28, C-31, C-38 |
| **Total** | **39** | |

### 1.2 Counts by assessed severity

| Assessed severity | Count | Register IDs |
|---|---|---|
| Critical | 0 | — |
| High | 0 | — |
| Medium | 8 | C-09, C-18, C-19, C-22, C-23, C-32, C-33, C-35 |
| Low | 31 | all others |

No finding is an exploitable path in the current non-production design. The Medium items are
detection/forensics gaps (no ingress or bucket access logs) and credentials without a rotation
mechanism.

### 1.3 Genuine corrections proposed for approval

1. **C-19 / C-23** — rotation design for the tenant runtime control credential
   (`aws_secretsmanager_secret.tenant_runtime_control`): rotation Lambda (or documented
   operator rotation with a dual-credential acceptance window in the runtime) plus
   `aws_secretsmanager_secret_rotation`. Needs an architecture decision.
2. **C-22** — rotation design for the database login secrets (`module.database.aws_secretsmanager_secret.login`,
   7 + N secrets): multi-user (alternating) rotation Lambda per login, or a recorded DBA rotation
   procedure with a maximum age and an alarm. Needs an architecture decision.
3. **C-29** — lifecycle rule on the Terraform state bucket: expire non-current versions after a
   bounded period (e.g. 90–365 days, decision) and abort incomplete multipart uploads after 1 day.

Production prerequisites (environment-specific, decisions needed, not proposed for immediate
change): ALB access logs (C-09), WAF logging with redaction (C-18), S3 access logging or
CloudTrail S3 data events (C-32–C-35), log retention policy (C-05–C-08, C-10), RDS Multi-AZ and
enhanced monitoring (C-02, C-03), artifact lifecycle (C-30), cross-region replication / DR
(C-36, C-37, C-39), state-bucket change notifications (C-24).

### 1.4 Where the earlier grouped triage (`phase4/TRIAGE.md`) is wrong or imprecise

| TRIAGE claim | Finding of this review |
|---|---|
| CKV2_AWS_76: "Log4j rule not relevant to a Python stack but cheap to add" | **Wrong.** The WebACL already includes `AWSManagedRulesKnownBadInputsRuleSet` (`modules/ingress/main.tf:211-228`, override `none`), which contains the AWS `Log4JRCE_*` rules, and the ACL is associated to the ALB (`:257-260`). There is nothing to add; the failure is a checkov evaluation artefact (C-28). |
| CKV2_AWS_57 (5): "open: rotation not configured in IaC" | **Partly wrong.** 2 of 5 (C-20, C-21) are documents of public keys / a customer-signed, now-retired revocation document; secret rotation does not apply. 3 of 5 are genuine (C-19, C-22, C-23). The RDS master password is RDS-managed (`manage_master_user_password = true`, `modules/database/main.tf:147`) and is not among the findings. |
| CKV2_AWS_61 (3): "review per bucket (WORM buckets use retention instead)" | **Imprecise.** Only the revocation ledger is WORM (COMPLIANCE, C-31). The artifact store is GOVERNANCE and its policy deliberately denies lifecycle changes (C-30). The Terraform state bucket is **not** WORM and genuinely lacks a lifecycle rule (C-29). The actual WORM audit bucket (`modules/audit_bucket`) is not in the findings at all because checkov could not parse it (§3). |
| CKV2_AWS_5: "likely module-isolation false positive" | **Confirmed, but the mechanism is cross-STACK, not cross-module**: the SGs are published to SSM by the network stack and consumed by other stacks (C-11, C-12). |
| RDS IAM auth: "open" | Not a defect: the design deliberately uses SCRAM password auth from Secrets Manager over verified TLS. Classified false positive / design alternative; a recorded decision is still recommended (C-01). |
| CKV_AWS_144: "availability choice, not security" | Mostly agreed, with one correction: for the ClamAV mirror replication has no value at all (re-acquirable signatures) — false positive (C-38); for the ledger/artifacts it is a DR **and data-residency** decision. |

---

## 2. Register (39 findings)

Field order for every entry: checkov check · checkov severity · assessed severity · location ·
impact · classification · compensating controls · proposed correction · validation · architecture
decision.

### C-01 — CKV_AWS_161 RDS IAM authentication
- **Checkov severity:** not provided by checkov without API key. **Assessed:** Low — an alternative strong auth mechanism is in place.
- **Location:** `modules/database/main.tf:132-160` (`iam_database_authentication_enabled = false` at :149); called from `environments/nonprod/platform/main.tf:25-39`. Resource `module.database.aws_db_instance.this`.
- **Impact:** database principals authenticate with long-lived passwords instead of short-lived IAM tokens; a leaked password stays valid until rotated (see C-22).
- **Classification:** **false positive (design alternative).** The design is password auth: `password_encryption = scram-sha-256` (:112-115), `rds.force_ssl = 1` and TLS ≥ 1.2 (:104-111), clients use `PANASA_DB_SSLMODE = verify-full` (`environments/nonprod/platform/main.tf:145,204`), passwords are delivered from Secrets Manager to tmpfs, never env-injected (`platform/main.tf:146,158-162`; `packages/providers-aws/.../secret_files.py`), instance is private (`publicly_accessible = false`, :144) behind a 5432-from-workloads-only SG (`modules/network/main.tf:156-163`).
- **Compensating controls:** as above; master password RDS-managed and never in state (:147-148).
- **Proposed correction:** none required. If IAM auth is chosen instead: set `iam_database_authentication_enabled = true`, grant `rds-db:connect` per login role, and change the DB client to request IAM tokens (application change).
- **Validation:** if changed, new mocked `terraform test` asserting the attribute; checkov re-run.
- **Architecture decision:** **yes** — record "password (SCRAM) vs IAM database authentication" explicitly (per-tenant runtime logins and RLS are role-based, which affects the IAM-auth mapping).

### C-02 — CKV_AWS_118 RDS enhanced monitoring
- **Checkov severity:** not provided. **Assessed:** Low — observability, not a confidentiality/integrity control.
- **Location:** `modules/database/main.tf:132-160` (no `monitoring_interval` / `monitoring_role_arn`). Resource `module.database.aws_db_instance.this`.
- **Impact:** no OS-level metrics (process list, memory, I/O) for incident diagnosis.
- **Classification:** **environment-specific.**
- **Compensating controls:** Performance Insights with CMK (:156-157), `postgresql` log export (:158), connection/DDL logging (:116-128), CloudWatch alarms on CPU, free storage, connections (`modules/observability/main.tf:100-129`).
- **Proposed correction:** add `monitoring_interval` (e.g. 60) and a `monitoring_role_arn` for a dedicated role with `AmazonRDSEnhancedMonitoringRole` (under the permissions boundary), parameterised per environment.
- **Validation:** mocked `terraform test` for the database module (none exists today — new `modules/database/tests/`); `terraform validate`; checkov re-run.
- **Architecture decision:** no (operational choice); confirm interval and cost.

### C-03 — CKV_AWS_157 RDS Multi-AZ
- **Checkov severity:** not provided. **Assessed:** Low — availability only.
- **Location:** `modules/database/main.tf:145` (`multi_az = var.multi_az`, default `false` at :53-56; the platform stack does not set it, `environments/nonprod/platform/main.tf:25-39`). Resource `module.database.aws_db_instance.this`.
- **Impact:** single-AZ outage makes the shared database (all tenants) unavailable; no data-confidentiality impact.
- **Classification:** **environment-specific.**
- **Compensating controls:** backups 7 days (:58-61,150), deletion protection and final snapshot (:152-154).
- **Proposed correction:** set `multi_az = true` from the production environment stack (variable already exists).
- **Validation:** mocked test asserting `multi_az` for production values; checkov re-run.
- **Architecture decision:** no for the control itself; the production availability target (RPO/RTO) should be recorded.

### C-04 — CKV_AWS_226 RDS automatic minor upgrades
- **Checkov severity:** not provided. **Assessed:** Low.
- **Location:** `modules/database/main.tf:155` (`auto_minor_version_upgrade = false # minor upgrades go through the reviewed pipeline`). Resource `module.database.aws_db_instance.this`.
- **Impact:** security patches in PostgreSQL minor releases are applied only when the pipeline changes `engine_version`; a stalled pipeline leaves the engine unpatched.
- **Classification:** **false positive (deliberate control).** Engine version is pinned and validated (`engine_version` default `17.7`, validation `startswith("17.")`, :33-41) so upgrades are reviewed and reproducible; automatic upgrades would make the engine version drift away from Terraform.
- **Compensating controls:** pinned version + reviewed pipeline; local stack parity (PG 17 + pgvector).
- **Proposed correction:** none in Terraform. Add an operational control: a periodic check that `engine_version` is not behind the latest RDS PG 17 minor by more than N days.
- **Validation:** process evidence only.
- **Architecture decision:** no (already decided in code); a patch-SLA should be recorded.

### C-05 — CKV_AWS_338 log retention ≥ 1 year (control plane)
- **Checkov severity:** not provided. **Assessed:** Low (non-prod); production needs a policy.
- **Location:** `modules/ecs_service/main.tf:48-53` (`retention_in_days = var.log_retention_days`, default 30 at `modules/ecs_service/variables.tf:193-196`); caller `environments/nonprod/platform/main.tf:115-181` does not set it. Resource `module.control_plane.aws_cloudwatch_log_group.this`.
- **Impact:** application logs older than 30 days are lost for incident investigation.
- **Classification:** **environment-specific.**
- **Compensating controls:** logs encrypted with the platform `logs` CMK (`ecs_service/main.tf:51`, caller :129); security-relevant audit events go to the separate WORM audit store, not only to CloudWatch.
- **Proposed correction:** set `log_retention_days` per environment from a retention policy (e.g. 365 for production) in the stack; keep the module default.
- **Validation:** extend `modules/ecs_service/tests` with a retention assertion for a passed value; checkov re-run.
- **Architecture decision:** **yes** — log retention policy (per log class: application, network, audit) and data-protection constraints (logs must stay free of customer content, R30).

### C-06 — CKV_AWS_338 log retention (Decision Authority)
- **Checkov severity:** not provided. **Assessed:** Low.
- **Location:** `modules/ecs_service/main.tf:48-53`; caller `environments/nonprod/platform/main.tf:183-219`. Resource `module.decision_authority.aws_cloudwatch_log_group.this`.
- **Impact / classification / controls / correction / validation / decision:** as C-05 (same module, default 30 days). **environment-specific.** Decision: same retention-policy decision as C-05.

### C-07 — CKV_AWS_338 log retention (per-agent runtime, superseded topology)
- **Checkov severity:** not provided. **Assessed:** Low.
- **Location:** `modules/ecs_service/main.tf:48-53`; caller `modules/agent_runtime/main.tf:110-141` (module `service`, no `log_retention_days`). Resource `module.agent.module.service.aws_cloudwatch_log_group.this` (from `environments/nonprod/agent-runtime-example`).
- **Impact:** as C-05. Note the per-agent topology is documented as SUPERSEDED for non-production (`environments/nonprod/platform/main.tf:4-8`).
- **Classification:** **environment-specific.** Correction: pass `log_retention_days` through `agent_runtime` if the alternative topology is kept. Validation: `modules/agent_runtime/tests` assertion. Decision: C-05.

### C-08 — CKV_AWS_338 log retention (tenant runtime)
- **Checkov severity:** not provided. **Assessed:** Low.
- **Location:** `modules/ecs_service/main.tf:48-53`; caller `modules/tenant_runtime/main.tf:353-393` (module `service`). Resource `module.tenant.module.service.aws_cloudwatch_log_group.this`.
- **Classification:** **environment-specific.** As C-05; correction: add a `log_retention_days` input to `tenant_runtime` and pass it to `service`. Validation: `modules/tenant_runtime/tests`. Decision: C-05.

### C-09 — CKV_AWS_91 ALB access logging
- **Checkov severity:** not provided. **Assessed:** Medium — the only internet/VPN-reachable entry point has no request-level forensic record.
- **Location:** `modules/ingress/main.tf:124-134` (no `access_logs` block); caller `environments/nonprod/platform/main.tf:84-93`. Resource `module.ingress.aws_lb.this`.
- **Impact:** cannot reconstruct who reached the console/API (source IP, path, status, TLS details) after an incident.
- **Classification:** **environment-specific** (non-prod ALB is internal by default: `internal = !var.internet_facing_console`, default `false` → internal, `platform/variables.tf:36-39`; ingress restricted to named CIDRs, 0.0.0.0/0 refused, `ingress/main.tf:37-44`).
- **Compensating controls:** WAF with managed rules and per-IP rate limit (:184-260), WAF/ALB CloudWatch metrics, 5XX alarm (`observability/main.tf:85`), application logs, VPC flow logs (`network/main.tf:287-294`).
- **Proposed correction:** add `access_logs { bucket, prefix, enabled = true }` pointing to a dedicated log bucket (logging account or a platform log bucket) with a bucket policy for the regional ELB log-delivery principal, lifecycle, TLS-only, public access blocked. Note (verify before implementing): ALB access log delivery historically supports only SSE-S3 on the target bucket, not SSE-KMS — this interacts with the "CMK everywhere" posture.
- **Validation:** new `modules/ingress/tests` (none exists) asserting `access_logs.enabled`; checkov re-run; `terraform validate`.
- **Architecture decision:** **yes** — log bucket location (workload vs logging account), encryption mode, retention; URLs/query strings may carry identifiers, so confirm with R30.

### C-10 — CKV_AWS_338 log retention (VPC flow logs)
- **Checkov severity:** not provided. **Assessed:** Low.
- **Location:** `modules/network/main.tf:254-259` (`retention_in_days = var.flow_log_retention_days`, default 90 at `modules/network/variables.tf:78-82`); caller `environments/nonprod/network/main.tf:3-10`. Resource `module.network.aws_cloudwatch_log_group.flow_logs`.
- **Impact:** flow records older than 90 days unavailable for investigation.
- **Classification:** **environment-specific.**
- **Compensating controls:** flow logs capture ALL traffic (:287-294).
- **Proposed correction:** set retention from the policy (C-05 decision) in the environment stack. Separate observation: the flow-log group's CMK is optional at first apply (`environments/nonprod/network/main.tf:27-31`, default `null`), so the group is created with AWS-owned encryption until re-applied — include the CMK in the production apply order.
- **Validation:** `modules/network/tests` assertion; checkov re-run.
- **Architecture decision:** yes — same as C-05.

### C-11 — CKV2_AWS_5 security group not attached (workloads)
- **Checkov severity:** not provided. **Assessed:** Low.
- **Location:** `modules/network/main.tf:126-131`. Resource `module.network.aws_security_group.workloads`.
- **Impact:** none (an unattached SG has no effect).
- **Classification:** **false positive (cross-stack attachment).** The network stack publishes the SG ID to SSM (`modules/network/main.tf:305,316-324`); other stacks read it through `modules/network_lookup` (`:23,29-35,59`) and attach it to ECS services: control plane and Decision Authority (`environments/nonprod/platform/main.tf:125,192` → `modules/ecs_service/main.tf:210-223`, `security_groups = var.security_group_ids`), tenant runtimes (`modules/tenant_runtime/main.tf:363`), per-agent runtimes (`modules/agent_runtime/main.tf:120`). Checkov scans each directory separately and cannot follow SSM.
- **Compensating controls:** n/a.
- **Proposed correction:** none.
- **Validation:** none needed; optionally a mocked test in a consuming stack asserting the SG is passed.
- **Architecture decision:** no.

### C-12 — CKV2_AWS_5 security group not attached (database)
- **Checkov severity:** not provided. **Assessed:** Low.
- **Location:** `modules/network/main.tf:140-145`. Resource `module.network.aws_security_group.database`.
- **Classification:** **false positive (cross-stack attachment).** Published to SSM (`network/main.tf:307`), read via `network_lookup` (`:23,67`) and attached to the RDS instance (`environments/nonprod/platform/main.tf:29` → `modules/database/main.tf:142`, `vpc_security_group_ids`).
- **Proposed correction / validation / decision:** none / none / no.

### C-13 — CKV2_AWS_34 SSM parameter not encrypted (tenant identifiers)
- **Checkov severity:** MEDIUM. **Assessed:** Low — values are non-confidential identifiers.
- **Location:** `environments/nonprod/platform/main.tf:53-69` (`type = "String"`). Resource `aws_ssm_parameter.tenant` (for_each: 4 parameters per tenant).
- **Impact:** values readable by anyone with `ssm:GetParameter` on the path. Values are ARNs only: the tenant runtime DB-login secret ARN, the runtime-control secret ARN, the tenant artifact KMS key ARN, the activation-anchors secret ARN (:56-60). ARNs are identifiers, not credentials; possession grants nothing without IAM permission on the target.
- **Classification:** **false positive (no confidential content).** The design keeps secrets in Secrets Manager and publishes only references (CLAUDE.md §11 rule 1). Integrity, the property that matters here, is IAM-controlled (only the platform apply role writes); SecureString would add KMS read control but no integrity.
- **Compensating controls:** secrets in Secrets Manager with the `secrets` CMK (`platform/main.tf:43-50`, `modules/database/main.tf:164-171`); parameter description marks ownership (:66).
- **Proposed correction:** none required. Optional defence in depth: `type = "SecureString"` with a CMK, at the cost of adding `kms:Decrypt` to every reader.
- **Validation:** if changed, mocked test on `type`; checkov re-run.
- **Architecture decision:** no (optional hardening decision only).

### C-14 — CKV2_AWS_34 SSM parameter not encrypted (platform identifiers)
- **Checkov severity:** MEDIUM. **Assessed:** Low.
- **Location:** `environments/nonprod/platform/main.tf:288-294`; values from `locals.platform_parameters` (:266-286). Resource `aws_ssm_parameter.platform`.
- **Impact / classification:** **false positive** — cluster/repository ARNs and URL, KMS key ARNs, permissions-boundary ARN, the shared runtime DB-secret ARN, DB endpoint, SNS topic ARN, bucket names, table ARN. All identifiers; no secret values. Same reasoning and optional hardening as C-13.

### C-15 — CKV2_AWS_34 SSM parameter not encrypted (signing key ARNs)
- **Checkov severity:** MEDIUM. **Assessed:** Low.
- **Location:** `environments/nonprod/security-keys/main.tf:46-51` (`value = jsonencode(module.k1.key_arns)`, description "public identifiers only"). Resource `aws_ssm_parameter.key_arns`.
- **Classification:** **false positive** — KMS key ARNs only; signing requires `kms:Sign` granted by key policy to named roles (`security-keys/main.tf:10-22`). Integrity of the parameter is the relevant property and is IAM-controlled.

### C-16 — CKV2_AWS_34 SSM parameter not encrypted (operator-assertion trust document)
- **Checkov severity:** MEDIUM. **Assessed:** Low.
- **Location:** `k2_trust/main.tf:30-42` (`type = "String" # public content; integrity comes from the IAM below and the document's version rules`); called as `module.k2` from `environments/nonprod/security-trust/main.tf:6`. Resource `module.k2.aws_ssm_parameter.trust`.
- **Classification:** **false positive** — the document contains public keys only; integrity is enforced by a single publisher role and explicit write denial for workloads (`k2_trust/main.tf:4-9,46-60`) and by the signed document's own version monotonicity in the reader (`trust_v2.TrustCache`, per the header). Encryption would not strengthen integrity.

### C-17 — CKV2_AWS_34 SSM parameter not encrypted (network identifiers)
- **Checkov severity:** MEDIUM. **Assessed:** Low.
- **Location:** `modules/network/main.tf:316-324`, values `local.published` (:298-314). Resource `module.network.aws_ssm_parameter.published`.
- **Classification:** **false positive** — VPC/subnet/SG/endpoint/prefix-list/namespace identifiers and the VPC CIDR. Non-secret.

### C-18 — CKV2_AWS_31 WAFv2 logging configuration
- **Checkov severity:** not provided. **Assessed:** Medium — blocked/allowed request decisions are not recorded, only aggregate metrics.
- **Location:** `modules/ingress/main.tf:184-255` (no `aws_wafv2_web_acl_logging_configuration` anywhere in `deploy/aws`). Resource `module.ingress.aws_wafv2_web_acl.this`.
- **Impact:** cannot attribute rate-limit blocks or managed-rule matches to sources during an incident.
- **Classification:** **environment-specific.** Sampled requests are deliberately off (`sampled_requests_enabled = false # no request samples (R30)`, :207,226,245,252) because samples contain request content; logging has the same data-protection concern.
- **Compensating controls:** CloudWatch metrics per rule (:204-253); internal ALB with CIDR allowlist in non-prod (C-09).
- **Proposed correction:** add `aws_wafv2_web_acl_logging_configuration` to a customer-owned destination named `aws-waf-logs-*` (CloudWatch log group with the logs CMK or Firehose/S3 in the logging account), with `redacted_fields` for `authorization` and `cookie` headers (and query string if it can carry identifiers) and optional `logging_filter` to keep only BLOCK/COUNT.
- **Validation:** new `modules/ingress/tests` asserting the logging configuration and redacted fields; checkov re-run.
- **Architecture decision:** **yes** — WAF log destination, retention, redaction set, consistency with R30 (no customer content leaving the customer account; destination must stay customer-owned).

### C-19 — CKV2_AWS_57 Secrets Manager rotation (tenant runtime control, synthetic-b)
- **Checkov severity:** not provided. **Assessed:** Medium — a long-lived credential on the Factory→runtime publication channel with no rotation mechanism.
- **Location:** `environments/nonprod/platform/main.tf:43-50`. Resource `aws_secretsmanager_secret.tenant_runtime_control["synthetic-b"]`.
- **Impact:** if the value leaks (e.g. from the control plane, which holds every tenant's control credential, `:158-162`), it stays valid indefinitely; there is no automated or recorded rotation path in IaC.
- **Classification:** **genuine.** The value is operator-written (:41-42, :46); nothing rotates it.
- **Compensating controls:** CMK encryption (`:47`), 30-day recovery window, delivered to tmpfs not env (`:158-162`), workload SG/no-internet egress (`modules/network/main.tf:126-131`), per-tenant separation (a runtime never holds another tenant's credential, `:32-34`).
- **Proposed correction:** either (a) a rotation Lambda + `aws_secretsmanager_secret_rotation` (e.g. 30–90 days) with the runtime accepting current and previous values during a grace window (same pattern as S-02 dual-key), or (b) a documented operator rotation procedure with a maximum age and a CloudWatch/Config alarm on `LastChangedDate`.
- **Validation:** mocked `terraform test` asserting a rotation resource exists per tenant secret (platform stack has no tests today); runtime unit tests for dual-credential acceptance; checkov re-run.
- **Architecture decision:** **yes** — rotation design for the control channel (automatic vs operator, grace window, who triggers the runtime reload).

### C-20 — CKV2_AWS_57 rotation (tenant activation trust anchors)
- **Checkov severity:** not provided. **Assessed:** Low.
- **Location:** `modules/activation_trust/main.tf:390-401`; caller `environments/nonprod/platform/activation.tf:107`. Resource `module.activation_trust.aws_secretsmanager_secret.tenant_activation_anchors`.
- **Impact:** none from lack of rotation: the value is a set of **public** keys written by the customer trust publisher (description :393).
- **Classification:** **false positive.** Secrets Manager is used here as an access-controlled, CMK-encrypted, policy-protected store for a trust document (secret policy `:403-407`, `prevent_destroy` `:397-399`), not for a credential; "rotating" it would mean replacing trust anchors, which is a key-rotation process owned by the trust publisher.
- **Compensating controls:** secret policy, break-glass auditing (`:428` onwards, EventBridge rule on break-glass assumption).
- **Proposed correction:** none. Document the anchor-rollover procedure.
- **Validation:** none.
- **Architecture decision:** no.

### C-21 — CKV2_AWS_57 rotation (tenant trust revocations)
- **Checkov severity:** not provided. **Assessed:** Low.
- **Location:** `modules/activation_trust/main.tf:409-420`. Resource `module.activation_trust.aws_secretsmanager_secret.tenant_trust_revocations`.
- **Classification:** **false positive.** Holds a customer-signed revocation document (description :412), not a credential; per `environments/nonprod/platform/main.tf:61-62` this secret is RETIRED (frozen, read by nothing) and replaced by the revocation ledger. Rotation is meaningless. A separate, non-security cleanup question is whether the retired secret should eventually be removed (it has `prevent_destroy`, :417-419).
- **Proposed correction / validation / decision:** none / none / no (retirement clean-up is a separate decision).

### C-22 — CKV2_AWS_57 rotation (database login secrets)
- **Checkov severity:** not provided. **Assessed:** Medium.
- **Location:** `modules/database/main.tf:164-171` (for_each over `database_logins`; the platform stack passes 7 shared logins + one `runtime-<tenant>` per tenant, `environments/nonprod/platform/main.tf:35-38`). Checkov reports the for_each once. Resource `module.database.aws_secretsmanager_secret.login`.
- **Impact:** database passwords (migration, factory, runtime per tenant, decision_authority, record_relay, operations, backup) are long-lived with no rotation in IaC; the local repository has rotation tooling for the local cluster only (`D16F_AWS_NONPROD_READINESS_PLAN.md` B7 notes).
- **Classification:** **genuine.**
- **Compensating controls:** CMK (`:168`), values never in state (`:162-163`), TLS verify-full, private instance, SG, SCRAM, tmpfs delivery (see C-01). The **master** user is RDS-managed (`:147-148`), which includes RDS-managed rotation — not in scope of this finding.
- **Proposed correction:** per-login rotation using the Secrets Manager PostgreSQL alternating-users rotation function (VPC-attached Lambda with access to the endpoints SG) and `aws_secretsmanager_secret_rotation`; or a documented DBA rotation procedure with maximum age and alarm. The migration login (DBA-held, K2E2-N2) may need a different, manual procedure.
- **Validation:** new `modules/database/tests` asserting rotation per login; rotation dry run in a non-prod account; checkov re-run.
- **Architecture decision:** **yes** — DB credential rotation design (alternating users vs single-user, interaction with role-based RLS and per-tenant runtime roles, who owns the rotation Lambda).

### C-23 — CKV2_AWS_57 rotation (tenant runtime control, synthetic-a)
- **Checkov severity:** not provided. **Assessed:** Medium.
- **Location:** `environments/nonprod/platform/main.tf:43-50`. Resource `aws_secretsmanager_secret.tenant_runtime_control["synthetic-a"]`.
- **Everything else:** identical to C-19 (**genuine**, same correction, validation and decision).

### C-24 — CKV2_AWS_62 S3 event notifications (Terraform state)
- **Checkov severity:** not provided. **Assessed:** Low.
- **Location:** `environments/nonprod/state/main.tf:43-45`. Resource `aws_s3_bucket.state`.
- **Impact:** an out-of-band write to the state object is not signalled in near-real time.
- **Classification:** **environment-specific.**
- **Compensating controls:** versioning (:47-52), CMK encryption scoped to S3 in this account (:12-36, :54-63), TLS-only policy (:80-93), public access blocked (:65-71), per-account state (header :1-4).
- **Proposed correction:** for production, an `aws_s3_bucket_notification` to EventBridge (`eventbridge = true`) with a rule alarming on `PutObject`/`DeleteObject` by principals other than the apply roles; or rely on CloudTrail data events (see C-32).
- **Validation:** mocked test (no tests in the state stack today); checkov re-run.
- **Architecture decision:** no (detection design shared with C-32).

### C-25 — CKV2_AWS_62 S3 event notifications (artifact store)
- **Checkov severity:** not provided. **Assessed:** Low.
- **Location:** `modules/artifact_store/main.tf:156-161`. Resource `module.artifact_store.aws_s3_bucket.artifacts`.
- **Classification:** **false positive (no consumer; integrity enforced preventively).** Writes are write-once (`WriteOnce` deny without `If-None-Match`, :228-234), only under tenant prefixes (:220-226), only with the tenant's own CMK (:260-273), only through the S3 gateway endpoint (:235-245), with GOVERNANCE Object Lock (:185-194) and deletes/retention bypass denied except break-glass (:246-258). Consumers pull on demand; no workflow needs events.
- **Proposed correction / validation / decision:** none / none / no.

### C-26 — CKV2_AWS_62 S3 event notifications (ClamAV mirror)
- **Checkov severity:** not provided. **Assessed:** Low.
- **Location:** `modules/clamav_mirror/main.tf:122-126`. Resource `module.clamav_mirror.aws_s3_bucket.mirror`.
- **Classification:** **false positive.** Only the acquisition role writes (:200-207), write-once (:208-215), scanner reads only via the endpoint (:216-226), and the scanner verifies a signed manifest with a pinned public key and enforces a 14-day freshness ceiling (header :3-7). Events add nothing to integrity.
- **Proposed correction / validation / decision:** none / none / no. (Events could later drive scanner refresh — a functional, not security, choice.)

### C-27 — CKV2_AWS_62 S3 event notifications (revocation ledger)
- **Checkov severity:** not provided. **Assessed:** Low.
- **Location:** `modules/revocation_ledger/main.tf:219-228`. Resource `module.revocation_ledger.aws_s3_bucket.ledger`.
- **Classification:** **false positive.** Replacement/deletion is prevented (write-once :289-296, single writer :297-304, COMPLIANCE lock :252-261) and additionally **detected** by the runtime, which lists object versions and fails closed on a new version or delete marker (header :14-19); the publisher re-reads every entry (:328). Changing notification configuration is not needed for this model.
- **Proposed correction / validation / decision:** none / none / no.

### C-28 — CKV2_AWS_76 ALB WAF AMR for Log4j
- **Checkov severity:** not provided. **Assessed:** Low.
- **Location:** `modules/ingress/main.tf:124-134` (resource evaluated); WebACL `:184-255`; association `:257-260`. Resource `module.ingress.aws_lb.this`.
- **Impact:** none identified.
- **Classification:** **false positive (uncertain root cause in checkov).** The intent — the ALB is protected by a WebACL that includes the AWS managed rule group carrying the Log4j rules — is met: `AWSManagedRulesKnownBadInputsRuleSet` with `override_action { none {} }` (:211-228; this group contains `Log4JRCE_*`), and the ACL is associated with the ALB (:257-260). Checkov's evaluated keys were `resource_type`, `rule/*/statement/managed_rule_group_statement/name` and `internal`; `internal = var.internal` (from `!var.internet_facing_console` in the caller) is unresolved at scan time, and the graph match through the association resource apparently failed. **What would settle it:** run checkov `--check CKV2_AWS_76` on a minimal fixture with literal `internal` and the same ACL, or read the check's YAML in the checkov 3.2.469 package (not available offline here).
- **Compensating controls:** the rule group itself; `AWSManagedRulesCommonRuleSet` (:192-209); Python stack (no Log4j).
- **Proposed correction:** none in Terraform. The earlier TRIAGE suggestion to "add" the rule is wrong — it is already present.
- **Validation:** the fixture re-run above.
- **Architecture decision:** no.

### C-29 — CKV2_AWS_61 S3 lifecycle (Terraform state)
- **Checkov severity:** not provided. **Assessed:** Low.
- **Location:** `environments/nonprod/state/main.tf:43-45` (no `aws_s3_bucket_lifecycle_configuration`; the only lifecycle in `deploy/aws` is the ClamAV mirror's, `modules/clamav_mirror/main.tf:172-185`). Resource `aws_s3_bucket.state`.
- **Impact:** with versioning on (:47-52), every state write keeps a non-current version forever; incomplete multipart uploads are never aborted. Old state versions also retain historical resource attributes indefinitely (state holds no secret values by design, but it holds topology and identifiers).
- **Classification:** **genuine** (low risk; hygiene and data-minimisation).
- **Compensating controls:** encryption, TLS-only, public access block (C-24).
- **Proposed correction:** `aws_s3_bucket_lifecycle_configuration "state"` with `noncurrent_version_expiration { noncurrent_days = <decision>, newer_noncurrent_versions = <keep last N> }` and `abort_incomplete_multipart_upload { days_after_initiation = 1 }`.
- **Validation:** mocked `terraform test` for the state stack asserting the rule; `terraform validate`; checkov re-run.
- **Architecture decision:** small one — how long to keep previous state versions (recovery window vs minimisation).

### C-30 — CKV2_AWS_61 S3 lifecycle (artifact store)
- **Checkov severity:** not provided. **Assessed:** Low.
- **Location:** `modules/artifact_store/main.tf:156-161`. Resource `module.artifact_store.aws_s3_bucket.artifacts`.
- **Impact:** published artifacts and incomplete uploads accumulate after the 30-day GOVERNANCE retention (`retention_days` default 30, :76-80); cost and data-minimisation, not integrity.
- **Classification:** **environment-specific.**
- **Compensating controls:** GOVERNANCE lock (:185-194); `s3:PutLifecycleConfiguration` is deliberately denied to everyone but break-glass (:247-258).
- **Proposed correction:** define artifact retention, then add a lifecycle (abort incomplete multipart uploads; optionally expire non-current versions after retention). **Implementation note:** because the bucket policy denies `PutLifecycleConfiguration` to the apply role, the lifecycle must be created before/with the policy in the same apply (explicit `depends_on` ordering) or by break-glass; a later standalone change by the apply role would be denied.
- **Validation:** `modules/artifact_store/tests` assertion + ordering; checkov re-run.
- **Architecture decision:** **yes** — artifact retention (how long old agent versions must remain retrievable for rollback, R23).

### C-31 — CKV2_AWS_61 S3 lifecycle (revocation ledger)
- **Checkov severity:** not provided. **Assessed:** Low.
- **Location:** `modules/revocation_ledger/main.tf:219-228`. Resource `module.revocation_ledger.aws_s3_bucket.ledger`.
- **Classification:** **false positive (lifecycle deliberately forbidden).** The ledger is append-only by design: COMPLIANCE retention (:252-261), and `s3:PutLifecycleConfiguration` is explicitly denied to everyone except break-glass (`ProtectTheLedger`, :345-357; header :16-19). An expiration lifecycle would contradict the ledger's purpose.
- **Proposed correction / validation / decision:** none / none / no (the retention length itself is the F71-D1a decision recorded in the header :26-30).

### C-32 — CKV_AWS_18 S3 access logging (Terraform state)
- **Checkov severity:** not provided. **Assessed:** Medium — no object-level access record for the bucket that describes the whole account's infrastructure.
- **Location:** `environments/nonprod/state/main.tf:43-45` (no `aws_s3_bucket_logging` anywhere in `deploy/aws`). Resource `aws_s3_bucket.state`.
- **Impact:** reads/writes of state cannot be attributed. CloudTrail is referenced as a customer prerequisite for detective rules (`modules/deployment_guard/main.tf:22-26`), but no trail with S3 **data** events is defined in IaC.
- **Classification:** **environment-specific.**
- **Compensating controls:** C-24 controls; KMS key usage is logged by CloudTrail management events (Decrypt calls via S3) if the customer's trail is enabled.
- **Proposed correction:** either S3 server access logging to a log bucket in the logging account, or (preferred for attribution) CloudTrail S3 data events for this bucket.
- **Validation:** mocked test; checkov re-run (note checkov only recognises `aws_s3_bucket_logging`; the CloudTrail option would leave this check failing and need a recorded justification).
- **Architecture decision:** **yes** — S3 access-logging strategy (server access logs vs CloudTrail data events, log bucket ownership, retention); applies to C-32–C-35.

### C-33 — CKV_AWS_18 S3 access logging (artifact store)
- **Checkov severity:** not provided. **Assessed:** Medium — per-tenant artifact reads/writes cannot be attributed.
- **Location:** `modules/artifact_store/main.tf:156-161`. Resource `module.artifact_store.aws_s3_bucket.artifacts`.
- **Classification:** **environment-specific.** Controls: per-tenant CMK with encryption-context condition so every read is a KMS `Decrypt` attributable in CloudTrail management events (`:140-142`), endpoint-only access (:235-245). Correction/validation/decision: as C-32.

### C-34 — CKV_AWS_18 S3 access logging (ClamAV mirror)
- **Checkov severity:** not provided. **Assessed:** Low — public signature data, single writer, single reader.
- **Location:** `modules/clamav_mirror/main.tf:122-126`. Resource `module.clamav_mirror.aws_s3_bucket.mirror`.
- **Classification:** **environment-specific.** Controls: C-26. Correction/validation/decision: as C-32 (low priority).

### C-35 — CKV_AWS_18 S3 access logging (revocation ledger)
- **Checkov severity:** not provided. **Assessed:** Medium — cross-account tenant reads of a security-critical ledger are not attributable at object level.
- **Location:** `modules/revocation_ledger/main.tf:219-228`. Resource `module.revocation_ledger.aws_s3_bucket.ledger`.
- **Classification:** **environment-specific.** Controls: tenant-scoped read and KMS context per tenant prefix (`:205-212`, header :20-24; bucket keys OFF so every object read is a KMS call, :270-271), write-once, COMPLIANCE. Correction/validation/decision: as C-32; note the log bucket must not be this bucket and the ledger's policy forbids most bucket-configuration changes except by break-glass (:345-357) — `PutBucketLogging` is **not** in the deny list, so the apply role could add it.

### C-36 — CKV_AWS_144 cross-region replication (Terraform state)
- **Checkov severity:** not provided. **Assessed:** Low — availability/DR.
- **Location:** `environments/nonprod/state/main.tf:43-45`. Resource `aws_s3_bucket.state`.
- **Impact:** a regional loss leaves the state unavailable (infrastructure itself is in the same region anyway).
- **Classification:** **environment-specific.**
- **Compensating controls:** versioning; state can be rebuilt by import as last resort.
- **Proposed correction:** for production, replication to a DR-region bucket with its own CMK, or periodic encrypted backup.
- **Validation:** mocked test; checkov re-run.
- **Architecture decision:** **yes** — DR region and data residency (customer data-residency constraints may forbid a second region).

### C-37 — CKV_AWS_144 cross-region replication (artifact store)
- **Checkov severity:** not provided. **Assessed:** Low.
- **Location:** `modules/artifact_store/main.tf:156-161`. Resource `module.artifact_store.aws_s3_bucket.artifacts`.
- **Classification:** **environment-specific.** Artifacts are reproducible from the Agent Registry (desired state) but republishing takes time. Correction: replication with per-tenant replica keys and Object Lock replication, if DR required. Decision: as C-36 (residency, per-tenant key replication).

### C-38 — CKV_AWS_144 cross-region replication (ClamAV mirror)
- **Checkov severity:** not provided. **Assessed:** Low.
- **Location:** `modules/clamav_mirror/main.tf:122-126`. Resource `module.clamav_mirror.aws_s3_bucket.mirror`.
- **Classification:** **false positive.** The bucket is a mirror of publicly available signature files re-acquired by the acquisition job (header :1-11); a DR copy has no value and the 14-day freshness ceiling means a stale replica would be refused anyway.
- **Proposed correction / validation / decision:** none / none / no.

### C-39 — CKV_AWS_144 cross-region replication (revocation ledger)
- **Checkov severity:** not provided. **Assessed:** Low.
- **Location:** `modules/revocation_ledger/main.tf:219-228`. Resource `module.revocation_ledger.aws_s3_bucket.ledger`.
- **Impact:** a regional outage makes revocation status unreadable; runtimes fail closed (header :14-19), so the effect is availability, not a security bypass.
- **Classification:** **environment-specific.**
- **Compensating controls:** COMPLIANCE lock, fail-closed readers.
- **Proposed correction:** if DR is required, replication with COMPLIANCE-locked replica and replica KMS key in the logging account. **Implementation note:** `s3:PutReplicationConfiguration` is denied to everyone but break-glass (:352), so replication must be configured with/before the policy or by break-glass.
- **Validation:** `modules/revocation_ledger/tests` assertion; checkov re-run.
- **Architecture decision:** **yes** — as C-36, plus whether revocation documents may leave the primary region.

---

## 3. Parsing error (not a failed check, separate coverage gap)

- **File:** `deploy/aws/modules/audit_bucket/main.tf`.
- **Error:** `lark.exceptions.UnexpectedToken: Unexpected token Token('__ANON_0', 's3') at line 129, column 21`
  (`phase4/checkov_parse_error_excerpt.txt`).
- **Cause (verified):** lines 124-132 build `tenant_exporter_statements` with a `for` expression whose
  element is a `"${jsonencode({ ... Action = ["s3:PutObject", ...] ... })},\n    "` template —
  quoted strings inside an object inside an interpolation inside a string template. Valid HCL
  (Terraform accepts it); checkov's python-hcl2/lark grammar does not. TRIAGE's description is correct.
- **Consequence:** none of the module's resources were evaluated by checkov: `aws_kms_key.audit`
  (:145), `aws_s3_bucket.audit` (:218), ownership (:225), public access block (:232), versioning
  (:240), Object Lock (:247), SSE (:258), bucket policy (:269), verifier IAM role/policy
  (:307,:320), SNS topic (:373). The WORM audit bucket is the most security-critical bucket and
  has **no checkov coverage**. By analogy with the other buckets it would very likely raise
  CKV_AWS_18, CKV2_AWS_62, CKV2_AWS_61 and CKV_AWS_144 at least (no `aws_s3_bucket_logging`,
  notification, lifecycle or replication exists anywhere in `deploy/aws`).
- **Not fixed** (would be a Terraform change). Options for a decision: (a) refactor the
  expression to build the statement list as HCL objects and `jsonencode` the whole policy once
  (also simpler to read), then re-run checkov; (b) keep the code and cover the module with
  another scanner (trivy config lists it as a target, but whether it evaluated its resources is
  not confirmed — see TRIAGE) plus the existing mocked tests in `modules/audit_bucket/tests`.

## 4. Other observations made while verifying (not checkov findings)

1. `environments/nonprod/network/main.tf:27-31`: flow-log CMK is optional at first apply
   (`default = null`), so the flow-log group starts with AWS-owned encryption until a re-apply
   (see C-10).
2. `modules/database` and `modules/ingress` have **no** `tests/` directory; several proposed
   validations require creating them. The environment stacks (`state`, `platform`) also have none.
3. No CloudTrail trail and no S3 data events are defined in `deploy/aws`; the detective controls
   (`deployment_guard`) assume a customer-provided trail. This matters for the access-logging
   decision (C-32–C-35).
4. Checkov collapses some `for_each` resources into one result (C-22 represents 7 + N secrets;
   C-13 represents 4 parameters per tenant) but reports others per key (C-19/C-23). Counts in the
   report are therefore not resource counts.
5. Bucket policies of the artifact store and the revocation ledger deny lifecycle/replication
   changes to all but break-glass; any correction touching C-30, C-37, C-39 must handle apply
   ordering explicitly.

## 5. Addendum (main session, 2026-12-03): spot-check and the audit-bucket coverage gap

- **Spot-check of this register:** all 39 failed checks in `phase4/checkov.json` appear here, by
  check id and resource name (programmatic cross-check). These citations were re-read against the
  Terraform and match: C-11 (`tenant_runtime/main.tf:363`, `agent_runtime/main.tf:120` attach the
  workloads SG) and C-25 (`artifact_store/main.tf` `WriteOnce` statement).
- **§3 parsing error, now measured:** with the behaviour-preserving refactor proposed in
  `worm/VALIDATION.md` §3 (applied only to a copy), checkov parses `modules/audit_bucket` (0 parsing
  errors, 11 resources, 23 passed) and reports exactly the four predicted checks on
  `aws_s3_bucket.audit`: **CKV_AWS_18, CKV2_AWS_62, CKV2_AWS_61, CKV_AWS_144**. They are assessed in
  `worm/VALIDATION.md` §3: CKV_AWS_18 genuine, CKV2_AWS_61 intentional, CKV2_AWS_62 optional,
  CKV_AWS_144 needs decision C-36. Once the refactor is approved, the register total becomes
  **43 failed checks**.
- **Trivy AWS-0132 on the artifact store** (not a checkov finding) is assessed separately in
  `aws0132/ASSESSMENT.md`.
