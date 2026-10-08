# Agent Factory — Customer-Hosted Security, Deployment and Lifecycle

**Status:** PROPOSED — validate customer delivery and operational constraints.
**Imported:** 2026-10-09 from the Ver3 documentation pack; references updated to repository records.
**Precedence:** Approved records in `DECISIONS_AND_CONFLICTS.md` and `CLAUDE_COMMON.md` take precedence.

## 1. Trust boundary

- **Panasa** builds, tests, signs and distributes versioned release artifacts.
- **The customer** controls installation, credentials, network, models, data, audit logs, deployment approvals and production access.
- **Default delivery** is a customer-owned Git/CI/CD pull.
- **Panasa cross-account push or support access** is opt-in, time-limited, least-privilege, audited and separately approved.

## 2. Software supply chain

**Panasa pipeline:**
1. Unit, integration, contract and security tests.
2. SAST, secrets, dependency, container and IaC scans.
3. SBOM.
4. Versioned, signed images, packages and IaC.
5. Publish to a private registry or as a signed offline bundle.

**Customer pipeline:**
1. Verify artifact identity, signature, digest and provenance.
2. Policy and vulnerability checks.
3. Configuration and reference checks.
4. Evaluation.
5. IaC plan (if applicable).
6. Compliance and human approval.
7. Apply/activate.
8. Post-deploy smoke tests and audit.

There is no automatic Terraform apply without customer authorization. Signature verification must happen before execution, not merely be documented (DT-24; signing decision pending).

## 3. Two deployment paths

**A. Config-only:**
1. Draft a new immutable definition version.
2. Validate mappings, references and tool policies.
3. Run the required evaluations.
4. **Mandatory customer approval**, recorded with an approval reference (verification: P3-F6).
5. Activate the exact pinned version and hash.
6. Monitor and support rollback.

No infrastructure rebuild unless the capabilities require it.

**B. New agent or infrastructure:**
1. Create the definition and required resources.
2. Generate reviewed IaC.
3. Run the customer CI/CD gates (six stages, CLAUDE_COMMON §5).
4. **Mandatory human approval.**
5. Provision resources.
6. Register and activate the pinned definition.
7. Verify health, access, policies and the rollback plan.

## 4. Tool governance

- Tool catalog entries are not executable permissions.
- Policies are explicit and default-deny.
- A policy covers identity, tenant, allowed operation, data scope, risk, HITL and audit.
- High-risk operations require HITL and durable State.
- Denials and approvals are auditable.
- Wizard-created tools without policies stay blocked until an approved authoring process exists (V3-D1, DT-23).

## 5. Runtime and continuous assurance

**Production observability:**
- latency and errors;
- model and tool usage;
- cost;
- policy denials;
- HITL queue;
- traces and health.

**Continuous evaluation:**
- sampling or approved datasets;
- quality and safety metrics;
- drift signals;
- incident triage and alerting;
- governed rollback.

Log storage and retention are customer-owned. Sensitive customer data is not sent to Panasa for telemetry by default.

## 6. Agent lifecycle

Create → Configure → Test/Evaluate → Approve → Deploy/Activate → Monitor → Rollback (when required) → Retire.

Retirement must:
- revoke tool credentials and access;
- disable activations (runtime side: `OperationalState` revocation, DT-21);
- preserve mandated audit records;
- apply retention policies.

## 7. Minimum deployment acceptance criteria

- Approved pinned definition and hash validated.
- Required KB/tool/guardrail/executor references resolve.
- High-risk HITL and State available; no bypass.
- Artifact signatures and digests verified.
- Security scans and policy gates passed.
- Customer approval recorded in a customer-signed activation record, verified by the runtime before loading (mandatory; P3-F6, DT-24).
- Smoke tests and rollback tested.
- No unapproved model or tool fallback.
- Audit and telemetry working without leaking secrets.

## 8. Known pending work

- Control-plane infrastructure (DT-19).
- Real deployed-hash checks (DT-15).
- Legacy adapter (DT-20).
- Operational State (DT-21).
- Delegation policy (LD-3).
- Wizard tool-policy authoring (V3-D1, DT-23).
- Signature verification (DT-24).

None of these is complete just because this document mentions it.
