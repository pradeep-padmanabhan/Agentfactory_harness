# G3 — Factory authentication via AWS Cognito User Pools (design note)

Status: **prepared, tested locally (no live Cognito)**. Workstream W7 / gap G3 of
`D16E_PANASA_AWS_NONPROD_READINESS.md`. Code: `control-plane/src/panasa_factory_api/oidc_auth.py`,
`auth_context.py`, wiring in `settings.py`, `app.py`, `accounts.py`, `audit.py`, `offload.py`,
`__main__.py`. Tests: `control-plane/tests/test_oidc_auth.py`.

## 1. Mode selection

`PANASA_FACTORY_AUTH=local|cognito` (default `local`).

* `local`: the LOCAL_MOCK accounts/tokens, unchanged (`ensure_local`). Local mode now also
  refuses if any identity-provider setting is present (`auth_mode_ambiguous`).
* `cognito`: bearer access tokens from a Cognito User Pool. Refused at startup if LOCAL_MOCK
  auth configuration is also active: `accounts.sqlite` or `token_key` in the data directory, or
  `PANASA_NEW_USER_PASSWORD`. No local account store or signing key is created (the pagination
  cursor key lives in its own `cursor_key` file). `/api/v1/auth/login` and `/auth/refresh`
  answer **410 `{"detail": "login_via_identity_provider"}`**; `create-user` is refused.
* **Not changed by this work:** the Factory composition as a whole (`load_settings`) is still
  LOCAL development/test only (`ensure_local`) in both modes — production and any non-`local`
  deployment target are refused. Opening `panasa_aws` for the Factory (with an ECS deployer and
  non-loopback CORS origins) is a separate coordinator decision; this adapter does not depend on
  `ensure_local` itself.

Settings (cognito mode):

| Variable | Meaning |
|---|---|
| `PANASA_COGNITO_REGION`, `PANASA_COGNITO_USER_POOL_ID` | issuer = `https://cognito-idp.<region>.amazonaws.com/<pool>` (pool id must carry the region prefix) |
| `PANASA_COGNITO_APP_CLIENT_IDS` | comma list; the token's `client_id` must be exactly one of them |
| `PANASA_FACTORY_ENVIRONMENT_SCOPE` | this deployment's environment (e.g. `nonprod`) |
| `PANASA_COGNITO_REQUIRE_POOL_MFA` | must be `true` (deployment assertion, see §4) |
| `PANASA_COGNITO_JWKS_URL` / `PANASA_COGNITO_JWKS_FILE` | HTTPS URL (default `<issuer>/.well-known/jwks.json`) or a local file; not both |
| `PANASA_COGNITO_JWKS_TTL_SECONDS` | 60..86400, default 3600 |
| `PANASA_COGNITO_MAX_TOKEN_LIFETIME_SECONDS` | 300..3600, default 3600 (set 900 to match a 15-min pool) |
| `PANASA_COGNITO_CLOCK_SKEW_SECONDS` | 0..120, default 30 |
| `PANASA_COGNITO_ROLE_GROUPS` | optional `admin=<g>,developer=<g>,analyst=<g>,auditor=<g>` |

## 2. Token validation

JWS compact, **RS256 only**. Refused: `none`, HMAC (incl. HMAC keyed with the public key), every
other alg, a kid naming a non-RSA key, RSA < 2048, unknown `kid`, `jku`/`jwk`/`x5u`/`x5c`/`crit`
headers, `typ` other than `JWT`, duplicate JSON members, non-canonical base64url, > 8192 bytes.
Claims: `iss` exact; `token_use == "access"` (ID tokens refused); `client_id` in the configured
set; integer `exp`/`iat` (optional `nbf`), skew-bounded; `0 < exp - iat <= max lifetime`; `sub`,
`jti` required; `origin_jti` optional; `cognito:groups` a non-empty list. Refusals carry a
server-side reason code; the HTTP answer is a bare 401.

## 3. JWKS

Fetched by an injectable fetcher (HTTPS only, no redirects, 64 KiB cap, 5 s timeout) or a local
file. Parsed with the existing `keys_from_jwks` (providers-postgres F4a contract; no PyJWT).
TTL cache; an unknown kid triggers at most one refresh per 30 s (no fetch amplification); a new
kid is picked up on refresh; a removed kid is refused after refresh. If the cache has expired
and the set cannot be fetched (or parses badly), every token is refused (fail closed); fetch
attempts back off for 30 s during an outage. **AWS:** the JWKS host
`cognito-idp.<region>.amazonaws.com:443` must be on the Factory task's VPC egress allowlist
(not verified here whether a `cognito-idp` interface endpoint serves the
`/.well-known/jwks.json` path — confirm in W7; otherwise use the egress proxy/NAT allowlist, or
ship the JWKS as a file refreshed by an operator job).

## 4. Identity → authorization

* user id = `sub`.
* **Role:** exactly one recognised role group in `cognito:groups` (default
  `panasa-admin`, `panasa-developer`, `panasa-analyst`, `panasa-auditor`); none or several refused.
* **Tenant/environment:** exactly one group `tenant:<tenant>:env:<environment>`
  (`tenant` `[A-Za-z0-9][A-Za-z0-9_-]{0,62}`, `environment` `[a-z0-9][a-z0-9-]{0,31}`); a malformed,
  missing or second scope group is refused; the environment must equal
  `PANASA_FACTORY_ENVIRONMENT_SCOPE`. Groups are used because Cognito access tokens do not carry
  custom attributes by default. **Alternative:** a pre-token-generation Lambda (V2 trigger, access
  token customisation) can add a `panasa_scope` claim from a custom attribute; the profile's
  `groups_claim` / mapping would then point at it.
* **Account binding (no escalation):** the current account (keyed by `sub`) must exist, be
  active, and have the same tenant and role as the token. A group change in the IdP alone never
  grants more than the Factory account record.
* Account directory: `AccountDirectory` protocol (`get`, `in_tenant`, `set_runtime_scopes`) —
  the local SQLite store satisfies it; IdP mode uses `InMemoryAccountDirectory` (tests/interim).
  **Deferred:** a persistent (PostgreSQL) IdP-provisioned directory fed from the IdP user
  lifecycle. Until then `build_services` refuses cognito mode without injected
  `IdentityComponents` (`identity_provider_account_directory_not_configured`).

## 5. MFA (honest limit)

Cognito access tokens carry **no `amr`**; per-token MFA verification is impossible here. MFA is a
pool-level precondition (`mfa_configuration = "ON"`, Terraform by another workstream). The
adapter refuses to start unless `PANASA_COGNITO_REQUIRE_POOL_MFA=true` and the profile refuses
`require_pool_mfa=False`. This is a **deployment assertion, not a cryptographic proof**: the
evidence is the pool configuration (Terraform/state, `DescribeUserPool`) and the Cognito sign-in
log.

## 6. Revocation (honest limit)

Short access-token lifetime (≤ 60 min enforced, 15 min recommended) plus a server-side check:
`RevocationList` protocol with `InMemoryRevocationList` (revoke by `jti`, by `origin_jti` —
covers all access tokens of a refresh-token lineage after Cognito `RevokeToken` — or
subject sign-out before a time; entries purged after the token would have expired) and the
account-disabled check. **Limits:** the in-memory list is per process and not durable; a shared
persistent list (and wiring from Cognito `AdminUserGlobalSignOut`/`RevokeToken` events) is
deferred. Cognito's own revocation is not visible to offline JWT validation.

## 7. Audit correlation

`Principal.auth` = `AuthCorrelation(auth_method="cognito", subject, token_id=jti,
origin_token_id, client_id)`, bound per request; the worker pool now runs work in a copy of
the request context, and `FactoryAudit.write` adds `auth_method`, `auth_subject`,
`auth_token_id`, `auth_origin_token_id`, `auth_client_id` to tenant audit events. The token is
never logged or recorded. Local mode binds nothing (local audit events unchanged).

## 8. Federation

`OidcProfile` holds issuer, client claim (`client_id`, or `aud`/`azp` for other IdPs),
`token_use` requirement (`None` for IdPs without it), groups claim, role groups, lifetime and
skew. A customer OIDC IdP replaces Cognito with a different profile; an env-level `oidc` mode is
not exposed yet.

## 9. Out of scope

* React UI hosted-UI/PKCE login flow — protected UI change, pending O1 approval. Until then the
  UI's login page gets 410 in cognito mode.
* Recording the 410 login/refresh behaviour in `DECISIONS_AND_CONFLICTS.md` (coordinator).

## 10. Pool settings the adapter assumes (coordinator / Terraform)

User pool id + region; app client id(s) (public client, auth-code + PKCE, no client secret
needed by the Factory); `mfa_configuration = "ON"`; access token validity 15 min (≤ 60 hard
cap); groups `panasa-admin`, `panasa-developer`, `panasa-analyst`, `panasa-auditor` and
`tenant:<tenant>:env:nonprod`; refresh-token revocation enabled; egress to
`cognito-idp.<region>.amazonaws.com:443`.
