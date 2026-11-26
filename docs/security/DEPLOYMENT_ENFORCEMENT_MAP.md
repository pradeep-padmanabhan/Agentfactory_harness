# Deployment enforcement map (D16F F7.1, F71-D5/D6/D7)

> **Status: prepared, NOT verified in AWS.** Nothing in this document has been applied to or
> evaluated in a real AWS account. The Terraform is checked only by `terraform validate`,
> mocked `terraform test` and static Python tests. **Mocked tests prove that the documents
> render as described; they prove nothing about how AWS evaluates them.** Every statement of
> AWS behaviour below is "to verify live".

## Control labels

| Label | Meaning |
|---|---|
| **identity policy (by X)** | An IAM identity policy; X is whoever applies it |
| **resource policy** | A policy on the resource itself (applies to every caller, including new roles) |
| **SCP output (not attached)** | `modules/deployment_guard` output `scp_json`. Text only. The pipeline is denied `organizations:*` and never attaches it |
| **SCP attached (customer evidence required — not claimed)** | Preventive for every role in the account only once the customer's organisation administrator attaches the output and provides evidence. Not claimed anywhere |
| **detective** | CloudTrail → EventBridge rule → alarm. Fires after the fact; prevents nothing |

The guard's denial (`policy_json`) is one document used three ways: inline on pipeline-managed
roles (identity policy, by the workload pipeline), as the SCP output, and as the operator
snippet (`operator_permission_set_policy_json`, identity policy, by the customer). Exceptions are
the pipeline role(s) and break-glass only (`aws:PrincipalArn`).

## Per path

| Path | Preventive | Detective |
|---|---|---|
| Task definition registration (`ecs:RegisterTaskDefinition`, deregister/delete) | identity policy (by pipeline) inline on `panasa-<env>-*` roles; identity policy (by customer) operator snippet; SCP output (not attached) | `deployment-outside-pipeline` (any caller but pipeline/break-glass); `role-passing-outside-pipeline` when `taskRoleArn`/`executionRoleArn`/`volumes` are present |
| Service create/update/delete (incl. enabling ECS Exec) | as above (`ecs:CreateService`/`UpdateService`/`DeleteService`); services themselves are created with ECS Exec off, read-only root filesystem and all capabilities dropped (`modules/ecs_service`, pipeline-applied) | `deployment-outside-pipeline`; `role-passing-outside-pipeline` on `enableExecuteCommand: true` |
| Task sets (`CreateTaskSet`, `UpdateTaskSet`, `DeleteTaskSet`, `UpdateServicePrimaryTaskSet`) | as above | `deployment-outside-pipeline` |
| `RunTask` / `StartTask` overrides (command, entrypoint, environment, task/execution role) | as above (the whole call is denied to non-pipeline principals; no per-override condition key is relied on) | `role-passing-outside-pipeline` on `overrides.containerOverrides`, `overrides.taskRoleArn`, `overrides.executionRoleArn` |
| ECS Exec (`ecs:ExecuteCommand`) | as above | both home-region rules |
| Image push / replacement (ECR writes, repository policy, tag mutability, lifecycle, delete) | **resource policy** (ECR repository push policy, `modules/ecr`, pipeline + break-glass only); immutable tags; deployment by digest only; identity policy (by pipeline) inline; SCP output (not attached) | `deployment-outside-pipeline` |
| Image signature | **none at runtime** (ECS has no admission control). Pipeline-side verification before `RegisterTaskDefinition` only (inactive CI). PC-1 residual | scheduled digest verifier (PC-1, documented, not built here) |
| Role passing (`iam:PassRole` on runtime roles) — checked on RegisterTaskDefinition, RunTask/StartTask, Create/UpdateService, CreateTaskSet, Scheduler schedules and EventBridge targets | identity policy (by pipeline) inline (`OnlyThePipelinePassesRuntimeRoles`); the pipeline itself may pass `panasa-<env>-*` roles to approved services only (`apply_workload` `PassServiceRolesToApprovedServicesOnly`); SCP output (not attached) | PassRole is **not** a CloudTrail event: detected through the role ARNs in RegisterTaskDefinition and RunTask/StartTask overrides (`role-passing-outside-pipeline`) |
| Schedules / rule targets that run tasks (`scheduler:CreateSchedule`/`UpdateSchedule`, `events:PutTargets` to ECS clusters) | identity policy (by pipeline) inline; SCP output (not attached). Scheduler has no target condition key: all schedule changes are reserved (account dedicated to the workload assumed) | `deployment-outside-pipeline` (`PutTargets` alarms for any target — noisy by design) |
| Filesystem mounts / volumes | read-only root filesystem and `/dev/shm` tmpfs only in pipeline-applied task definitions; new volumes need RegisterTaskDefinition (preventive as above) | `role-passing-outside-pipeline` on `volumes` |
| Environment overrides | via RunTask/StartTask overrides (preventive as above); the tenant runtime refuses forbidden configuration names at plan time (`modules/tenant_runtime`) | `role-passing-outside-pipeline` on container overrides |
| IAM changes to `panasa-<env>-*` roles; SCP detach/delete/update | apply role: `NeverTouchPipelineIdentities`, `NeverRemoveBoundaries`, boundary on every created role (identity policy, by the account administrator who applies `cicd-*`) | `iam-outside-pipeline` in **us-east-1** (IAM/Organizations events are delivered there only), forwarded to the alarm target |
| Trust resource policies (activation table, tenant trust secrets, activation-table and ledger KMS key policies, ledger bucket) | workload apply role explicitly denied (identity policy, by account administrator); applied only by the customer **security-bootstrap** role (`apply_security_bootstrap.json.tpl`); secret policy itself reserves policy changes to break-glass (resource policy); ledger bucket policy reserves configuration to break-glass (resource policy) | break-glass assumption alarm (activation trust) |
| Break-glass | NOT constrained by any guard (exception everywhere). Activation trust writes need: `iam_user_mfa` → MFA present and MFA age ≤ limit (resource policy); `identity_center` → `aws:SourceIdentity` or the identity principal tag (resource policy); MFA and session length enforced in the customer's IdP / permission set (customer evidence required) | `break-glass-assumed` alarm (both modes) |

## Boundary per account type

| Account type | What applies |
|---|---|
| **Organisation member** | Everything above. The SCP output can become preventive for all roles (incl. future ones and operators) **only once the customer attaches it** — evidence required, not claimed |
| **Standalone account** | **No SCP is possible.** Preventive coverage is limited to the inline copies (pipeline-managed roles), the operator snippet (only where the customer applies it), and resource policies (ECR, trust resources, ledger). New roles and roles without the snippet are covered by detective rules only |

## Boundary per role type

| Role type | Preventive | Detective |
|---|---|---|
| Pipeline-managed (`panasa-<env>-*`, not `-cicd-*`) | inline copy (by pipeline) + permissions boundary | yes |
| Pipeline roles (`panasa-<env>-cicd-*`) | are the exception; constrained by their own policies (`apply_workload`: no CreatePolicy/AttachRolePolicy, no trust resource policies, PassRole to approved services only) and the GitHub OIDC protected-environment trust | IAM changes to them alarm (`iam-outside-pipeline`) |
| Customer operator roles / SSO permission sets | operator snippet only if the customer applies it; SCP if attached | yes |
| Newly created roles | **none** unless the customer-attached SCP exists | yes (calls), and IAM creation of `panasa-<env>-*` roles alarms |
| Account root | **none** (SCPs do not restrict the management account's root; identity policies never apply) | yes (`userIdentity.arn` = `:root` is matched) |
| Break-glass | none by design; mechanism-specific conditions on trust resources only | assumption alarm; calls are excluded from the guard's rules |

## Known gaps (reported, not hidden)

- Events invoked by AWS services carry no `userIdentity.arn` and are not matched.
- A principal holding the pipeline role's rights bypasses all preventive layers until a detective
  rule fires.
- EventBridge `anything-but` with a wildcard list and nested `$or` are assumed supported; verify
  live. The Python matcher in `packages/providers-aws/tests/test_iac_nonprod.py` checks only the
  intended semantics against sample events.
- The trust resource policies and the revocation ledger require the customer security-bootstrap
  role. *(Resolved in F7.2, F72-D1: the ledger moved to its own `security-evidence` stack,
  applied only by the security-bootstrap role; see "Security-evidence boundary" below.)*
- The activation-table CMK (when created by the platform stack) cannot be used by the workload
  pipeline for table creation (key policy never allowed it; pre-existing); the enterprise path
  should create the key with the security-bootstrap role and pass its ARN.

## Revocation ledger: COMPLIANCE retention (F71-D1a)

See the header of `deploy/aws/modules/revocation_ledger/main.tf`. In short: retention is
irreversible per object (break-glass and root included); cost is small (KB objects, bounded by
checkpoints) but KMS requests are per object because bucket keys are off (per-tenant encryption
context); a wrong entry is superseded, never deleted; loss of the key fails every runtime closed.
Non-production default: 1 day. No bucket has been created.

## Security-evidence boundary (F7.2, F72-D1)

| Resource | Owner (applies) | Who is denied | Enforced by |
|---|---|---|---|
| Revocation ledger (bucket, key policy, Object Lock) | customer security-bootstrap role, `environments/nonprod/security-evidence` | logging pipeline (`RevocationLedgerOnlyBySecurityBootstrap`); workload pipeline (cannot assume roles into the logging account) | IAM policy templates (`cicd_roles/policies`); COMPLIANCE retention; bucket policy |
| Evidence alarms (`panasa-<env>-evidence-*`) | customer security-bootstrap role | logging pipeline (`EvidenceAlarmsOnlyBySecurityBootstrap`); bootstrap itself cannot delete or disable them (`NeverDeleteEvidenceOrWeakenRetention`) | IAM policy templates |
| Audit evidence bucket | logging pipeline creates it (unchanged) | everyone except the named retention admin: deletion and any lock/versioning/encryption/lifecycle/policy change (`ProtectRetentionControls`) | bucket policy (prepared, not applied) |
| Exporter identity (per tenant) | customer IAM administrator attaches the `tenant_exporter_policy_json` output (the bootstrap role holds no IAM permission) | another tenant's prefix (`NeverAnotherTenant`); every deletion or retention change (`NeverAlterEvidence`) | identity policy + bucket write-once (If-None-Match) + Object Lock |

Nothing here is applied; enforcement in a real account is unverified until customer evidence.
