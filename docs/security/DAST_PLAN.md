# DAST plan - OWASP ZAP baseline and API scan

> **PLAN ONLY - NOT EXECUTED. REQUIRES SEPARATE APPROVAL.**
> No scan has been run. Running any part of this plan needs (1) an approved QA environment
> (F7 plan §9, N-7), (2) written approval of the scan window by the environment owner, and
> (3) approval to fetch the ZAP container image (`TOOLCHAIN_NETWORK_APPROVALS.md`).
> Never run against production, a customer account, or the shared local development cluster.

## 1. Objective

Find runtime-observable weaknesses that static analysis cannot see: authentication and
authorisation gaps, tenant-isolation leaks through the HTTP surface, missing security
headers, error-message leakage, injection that reaches a handler, unsafe CORS, TLS
configuration, and rate-limit/size-limit handling.

## 2. Targets (approved QA environment only)

| Target | Description | API description source |
|---|---|---|
| Runtime API (`runtime`, `panasa_runtime_api`) | Generic Agent Runtime HTTP API (tenant host) | OpenAPI exported offline (see §3) |
| Factory control plane (`control-plane`, `panasa_factory_api`) | `/api/v1/...` agent, version, deployment, HITL, admin routes | OpenAPI exported offline |
| Decision Authority (optional, separate approval) | mutual-TLS service | OpenAPI exported offline; client certificate required |

## 3. OpenAPI documents

All three apps are built with `docs_url=None`, `redoc_url=None`, `openapi_url=None`: the
document is **not served** and must **not** be re-enabled in QA for the scan. Instead:

1. In the QA build pipeline (no network beyond the approved build), import the app factory and
   write `app.openapi()` to `openapi-<service>-<git-sha>.json`.
2. Record the document's SHA-256 with the scan evidence.
3. Supply it to ZAP's API scan as a file (`-t /zap/wrk/openapi-<service>.json -f openapi`),
   with the QA base URL as the server override.

## 4. Scans

### 4.1 Baseline (passive)
`zap-baseline.py` against each service root: spider limited to the QA host, passive rules
only, no attacks. Time-boxed (default 10 minutes per service).

### 4.2 API scan (active)
`zap-api-scan.py -f openapi` with the exported documents. Active scan policy: OWASP Top 10
API categories; injection rules (SQL, NoSQL, command, path traversal, SSRF where a URL
parameter exists), broken object-level authorisation probes using two tenants, mass
assignment, verbose errors.

### 4.3 Authenticated and cross-tenant passes
Each service is scanned three times: unauthenticated, as tenant A, and as tenant A carrying a
request for tenant B's resources (identifiers seeded in QA). Any cross-tenant read or write is
a CRITICAL finding.

## 5. Authentication handling

- Dedicated QA-only identities per tenant (`dast-tenant-a`, `dast-tenant-b`), least role
  needed per pass, created for the scan window and disabled afterwards.
- Tokens obtained through the normal login/token flow and injected by a ZAP replacer rule or
  `ZAP_AUTH_HEADER`; never stored in the repository, never printed into evidence (evidence
  stores only token hash prefixes and expiry).
- Runtime API keys / operator tokens: QA-issued, scoped to one test agent, revoked after the
  scan.
- Decision Authority: QA client certificate issued for the scan only.

## 6. Exclusions

- Destructive administrative routes are excluded from the active scan unless the QA owner
  approves them explicitly: account status changes, credential rotate/revoke, runtime reclaim,
  deploy / approve / rollback, IaC generation, connector-operation status changes.
- Routes that call a real model, a real external tool or AWS (playground, run execution with
  live model) run against the deterministic mock model in QA only.
- No denial-of-service, load or brute-force rules (performance is W7).
- Webhook receivers: only with test HMAC secrets.
- Anything outside the QA hostnames.

## 7. Pass/fail criteria

| Result | Rule |
|---|---|
| FAIL | any HIGH or CRITICAL alert not proven false positive; any cross-tenant access; any authentication bypass; secrets, stack traces or internal paths in responses |
| Review | MEDIUM alerts: each triaged with an owner and due date before production |
| Pass | no HIGH/CRITICAL, all MEDIUM triaged, LOW/informational recorded |

False positives are documented with the request/response evidence (redacted) and confirmed
by a second reviewer. Accepting a real finding is a risk decision by the approver, never by
the scan operator.

## 8. Evidence

Under `docs/architecture/evidence/<milestone>/dast/`: ZAP version and image digest, scan
policy, OpenAPI SHA-256s, HTML/JSON reports, triage table, environment identifier, scan
window, operator and approver. Request/response samples are redacted of tokens and any
customer-like data.

## 9. Dependencies and approvals

- Approved QA environment and scan window (N-7).
- ZAP image (`ghcr.io/zaproxy/zaproxy:stable` pinned by digest) - network approval.
- QA identities and certificates issued by the QA owner.
