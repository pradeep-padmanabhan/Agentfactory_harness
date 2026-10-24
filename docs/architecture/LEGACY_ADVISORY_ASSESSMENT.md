# Legacy dependency advisories: inventory and risk assessment

**Date:** 2026-10-24. **Scope:** "D16-D Next Decisions", Priority 5.

**Subject:** `legacy-reference/agent-factory-api/uv.lock` (git blob `d416c207aa1073cdfdc192f415b48ca9c3b99388`).

**Status:** inventory and assessment only. **No protected legacy file was changed**, and nothing below is hidden or downgraded.

**Evidence:**
- `evidence/legacy_advisories/inventory.json`, produced by the read-only `docs/architecture/tools/osv_inventory.py` (OSV, 2026-10-24);
- the reachability checks quoted below (read-only searches of the snapshot).

## 1. What the snapshot is

| Fact | Source |
|---|---|
| A working-tree copy (2026-10-08) of the separate live project `panasa-agent-builder-runtime` @ `dc1c9b4`; that project is the source of truth | `legacy-reference/README.md` |
| The current Panasa Agent Factory never builds, installs, imports or deploys it. Three parity tests read its source files as text only | Repository search: no `pyproject.toml`, `uv.lock`, compose file or import references it |

**Consequence:** in this repository the advisories are **not exploitable**, because the code never runs. Wherever the **live original project runs these versions, they apply there**. Remediation belongs to that project's owners and cannot be done here (protected files).

## 2. Counts (reconciling "75")

| Measure | Value |
|---|---|
| Packages pinned | 114 |
| OSV advisory records (GHSA and PYSEC ids counted separately) | **78** today (75 on 2026-10-23; 3 published since) |
| **Distinct advisories** (GHSA/PYSEC duplicates merged) | **47** |
| By severity | 2 critical, 16 high, 21 moderate, 6 low, 2 unrated |
| By relation | 18 in direct dependencies (pyjwt 17, pydantic-settings 1); 25 transitive; 4 dev-only (black 3, pytest 1) |

The earlier "75" was the record count. The figure that matters for risk is the 47 distinct advisories.

## 3. Risk assessment by cluster

Ratings answer two questions:
1. **In this repository** (the snapshot is never executed): every cluster is *not exploitable*.
2. **In the live legacy service**, if it still runs these versions, based on how the snapshot's code uses each package.

| Cluster | Advisories | Use in the legacy code (evidence) | Live-service risk | Fix |
|---|---|---|---|---|
| **pyjwt 2.10.1** (direct) | 17: 1 critical, 5 high, 9 moderate, 1 low, 1 unrated (disputed) | `jwt.decode` with a **single** algorithm family at every call site: `RS256` (license validator, customer IdP tokens), configured `HS256` (console users, `JWT_ALGORITHM`). **No `PyJWKClient`/`PyJWK`**; JWKS keys are built with `RSAAlgorithm.from_jwk` | **Medium.** The critical HS/asymmetric confusion and the JWK-as-HMAC-secret highs need mixed families or JWK objects, which the code does not use. But `JWT_ALGORITHM` is configurable, so a misconfiguration would expose them. The `crit`-header (high), non-canonical signature (moderate) and DoS-class advisories apply as written | 2.15.0 (covers all with a fix; PYSEC-2025-183 is disputed and has none) |
| **starlette 0.41.3** (through FastAPI 0.115.6, the web server) | 7: 3 high, 3 moderate, 1 low | Serves every request; the knowledge-base upload route takes `UploadFile` (multipart). No `FileResponse` or `StaticFiles` usage found | **High.** The multipart and urlencoded form DoS and Host-header/path-poisoning advisories apply to the running server. The Range-header and StaticFiles/UNC advisories do not (features unused) | 1.3.1 (needs a FastAPI upgrade) |
| **aiohttp 3.14.3** (through litellm, **client only**) | 8: 3 high, 3 moderate, 2 low | Not used as a server (the server is uvicorn/starlette) | **Low.** The server-side highs (no header timeout, multipart descriptor exhaustion, request smuggling) do not apply. Client-side connector-pool and cookie issues apply only against hostile upstream endpoints | 3.14.4 |
| **urllib3 2.7.0** (through botocore and requests) | 3: 2 high, 1 moderate | AWS and HTTP client calls | **Medium.** The HTTPS-proxy TLS configuration issue matters where a proxy is configured; the unbounded-chunk and deflate-loop issues need a hostile or compromised upstream | 2.8.0 |
| **certifi 2026.7.22** | 1 critical | CA bundle for httpx and requests | **High** for any TLS client (the same issue fixed in the product on 2026-10-23) | 2026.10.19 |
| **pydantic-settings 2.14.1** (direct) | 1 moderate | Settings loading | **Low.** Needs local write access to the secrets directory (symlink) | 2.14.2 |
| **filelock 3.32.3** (through huggingface-hub) | 3: 1 high, 2 low | Model cache locking | **Low.** Needs a local attacker on the same host | 4.2.1 |
| **mako 1.4.1** (through alembic) | 1 moderate | Migration templates (operator tooling) | **Low.** Windows path traversal in template lookup, operator-side only | 1.4.2 |
| **multidict 6.7.1** (through aiohttp, yarl) | 1 moderate | Header containers | **Low.** A reference leak, not data exposure | 6.9.1 |
| **werkzeug 3.1.8** (through moto, tests) | 1 moderate | Test-only | **None at run time** | 3.1.9 |
| **black 24.10.0, pytest 8.3.4** (dev) | 4: 2 high, 1 moderate, 1 unrated | Developer and CI tooling | **CI-only:** black's GitHub Action and cache-file issues, pytest's tmpdir handling. Matter if this CI runs on shared runners | black 26.10.1, pytest 9.0.3 |

## 4. Recommendations (for the live project's owners; nothing changed here)

1. **Immediately** (for internet-facing deployments):
   - certifi 2026.10.19;
   - pyjwt 2.15.0, and pin `JWT_ALGORITHM` to one family, rejecting any mixed list at start-up;
   - FastAPI/Starlette to a release with starlette ≥ 1.3.1;
   - urllib3 2.8.0.
2. **Next:** aiohttp 3.14.4 (through a litellm release that allows it), pydantic-settings 2.14.2, filelock 4.2.1, mako 1.4.2, multidict 6.9.1, werkzeug 3.1.9.
3. **CI:** black 26.10.1, pytest 9.0.3.
4. **This repository:** when the snapshot is next refreshed from the live project (README "Refreshing"), re-run `osv_inventory.py` and replace `inventory.json`. Until then, the snapshot must stay non-executable reference material: never built, installed or deployed from here.

## 5. Complete inventory (47 distinct advisories)
| # | Severity | Package (pinned) | Relation | Advisory | CVE | Fixed in | Summary |
|---|---|---|---|---|---|---|---|
| 1 | CRITICAL | certifi 2026.7.22 | transitive | GHSA-6q48-6c7w-9gw2 | – | 2026.10.19 | certifi bundles emSign root CAs with compromised intermediate CA keys |
| 2 | CRITICAL | pyjwt 2.10.1 | direct | GHSA-ffc3-869f-jxw9 | CVE-2026-102268 | 2.14.0 | PyJWT: Asymmetric-PEM detection bypass: whitespace/line-ending-mutated public keys skip the HS/asymmetric confusion guar |
| 3 | HIGH | aiohttp 3.14.3 | transitive | GHSA-2g87-pp6c-29x5 | – | 3.14.4 | aiohttp: Multiple instances of excessive or unbounded memory/CPU use |
| 4 | HIGH | aiohttp 3.14.3 | transitive | GHSA-5wr8-gcqf-gqf3 | CVE-2026-111064 | 3.14.4 | aiohttp server lacks an initial request/header timeout |
| 5 | HIGH | aiohttp 3.14.3 | transitive | GHSA-9xw5-w5jj-pvcg | CVE-2026-111066 | 3.14.4 | AIOHTTP: File descriptor exhaustion in multipart requests |
| 6 | HIGH | black 24.10.0 | dev | GHSA-3936-cmfr-pm3m | CVE-2026-32274 | 26.3.1 | Black: Arbitrary file writes from unsanitized user input in cache file name |
| 7 | HIGH | black 24.10.0 | dev | GHSA-cg8m-r9f2-5wm2 | CVE-2026-114134 | 26.10.1 | Black: GitHub Action installs unvalidated required-version from pyproject.toml |
| 8 | HIGH | filelock 3.32.3 | transitive | GHSA-v4x8-3wr5-3wq8 | CVE-2026-112940 | 4.2.1 | filelock ReadWriteLock: SQLite reopens the lock database by name, so a planted symlink or journal file makes the lock us |
| 9 | HIGH | pyjwt 2.10.1 | direct | GHSA-752w-5fwx-jx9f | CVE-2026-32597 | 2.12.0 | PyJWT accepts unknown `crit` header extensions |
| 10 | HIGH | pyjwt 2.10.1 | direct | GHSA-9v7f-9g4p-ffgj | CVE-2026-102267 | 2.14.0 | PyJWT: PyJWKClient follows redirects when fetching JWKS |
| 11 | HIGH | pyjwt 2.10.1 | direct | GHSA-p4g4-x82p-q773 | CVE-2026-102271 | 2.14.0 | PyJWT: Public keys in DER form are accepted as HMAC secrets, bypassing the CVE-2022-29217 guard |
| 12 | HIGH | pyjwt 2.10.1 | direct | GHSA-pxh4-856f-4h89 | – | 2.14.0 | PyJWT: HS256/384/512 verify accepts empty HMAC key via oct JWK (PyJWK/PyJWKClient) enabling token forgery |
| 13 | HIGH | pyjwt 2.10.1 | direct | GHSA-xgmm-8j9v-c9wx | CVE-2026-48526 | 2.13.0 | PyJWT: Public-key JWK accepted as HMAC secret enables forged HS256 tokens when mixed families are allowed |
| 14 | HIGH | starlette 0.41.3 | transitive | GHSA-7f5h-v6xp-fcq8 | CVE-2025-62727 | 0.49.1 | Starlette vulnerable to O(n^2) DoS via Range header merging in ``starlette.responses.FileResponse`` |
| 15 | HIGH | starlette 0.41.3 | transitive | GHSA-82w8-qh3p-5jfq | CVE-2026-54283 | 1.3.1 | Starlette: request.form() limits silently ignored for application/x-www-form-urlencoded enable DoS |
| 16 | HIGH | starlette 0.41.3 | transitive | GHSA-wqp7-x3pw-xc5r | CVE-2026-48818 | 1.1.0 | Starlette: SSRF and NTLM credential theft via UNC paths in StaticFiles on Windows |
| 17 | HIGH | urllib3 2.7.0 | transitive | GHSA-8988-9cw3-xx77 | CVE-2026-97687 | 2.8.0 | urllib3: HTTPS proxy TLS configuration may be ignored or overridden |
| 18 | HIGH | urllib3 2.7.0 | transitive | GHSA-vxq7-64xx-v4gw | CVE-2026-97689 | 2.8.0 | urllib3: HTTPResponse.stream()/read_chunked() buffers an unbounded chunk-size line into memory |
| 19 | MODERATE | aiohttp 3.14.3 | transitive | GHSA-6cjc-53gc-5rqm | CVE-2026-111065 | 3.14.4 | AIOHTTP: Connector pool exhaustion via Max-Age overflow |
| 20 | MODERATE | aiohttp 3.14.3 | transitive | GHSA-f9xw-jh8m-3mwq | CVE-2026-111748 | 3.14.4 | AIOHTTP: Absolute-form request targets can spoof Request.scheme |
| 21 | MODERATE | aiohttp 3.14.3 | transitive | GHSA-pqxq-w44r-73xw | CVE-2026-111750 | 3.14.4 | AIOHTTP: Pure-Python parser request smuggling |
| 22 | MODERATE | mako 1.4.1 | transitive | GHSA-5639-2j2p-m4mx | CVE-2026-102991 | 1.4.2 | Mako: Path traversal via drive-letter URI on Windows in TemplateLookup |
| 23 | MODERATE | multidict 6.7.1 | transitive | GHSA-54p9-h82j-f925 | CVE-2026-104874 | 6.9.1 | Multidict: Reference leak in CIMultiDict/MultiDict items-view union and subtraction |
| 24 | MODERATE | pydantic-settings 2.14.1 | direct | GHSA-4xgf-cpjx-pc3j | CVE-2026-58203 | 2.14.2 | pydantic-settings: NestedSecretsSettingsSource follows symlinks outside secrets_dir, enabling local file read and bypass |
| 25 | MODERATE | pyjwt 2.10.1 | direct | GHSA-2gx3-rcp4-g85q | CVE-2026-101917 | 2.14.0 | PyJWT: PyJWKClient still amplifies unauthenticated JWKS fetches on unknown kid values (incomplete fix of CVE-2026-48524) |
| 26 | MODERATE | pyjwt 2.10.1 | direct | GHSA-42vr-xj54-vc7v | CVE-2026-101918 | 2.15.0 | PyJWT: Unauthenticated RecursionError DoS in pre-verification payload parse (PyJWKClient.get_signing_key_from_jwt / veri |
| 27 | MODERATE | pyjwt 2.10.1 | direct | GHSA-993g-76c3-p5m4 | CVE-2026-48522 | 2.13.0 | PyJWKClient: missing scheme allowlist enables CVE-2024-21643-class SSRF + token forgery via file://, ftp://, data: schem |
| 28 | MODERATE | pyjwt 2.10.1 | direct | GHSA-hxm8-2xgr-2p9m | CVE-2026-102269 | 2.14.0 | PyJWT: Non-canonical signature segments enable raw-token revocation bypass |
| 29 | MODERATE | pyjwt 2.10.1 | direct | GHSA-jq35-7prp-9v3f | CVE-2026-48523 | 2.13.0 | PyJWT: Algorithm allow-list bypass when decoding with `PyJWK` / `PyJWKClient` keys |
| 30 | MODERATE | pyjwt 2.10.1 | direct | GHSA-jwrc-g2q2-pq5p | CVE-2026-102270 | 2.14.0 | PyJWT: ReDoS vulnerability when calling the `is_pem_format` function. |
| 31 | MODERATE | pyjwt 2.10.1 | direct | GHSA-w6j9-cwv2-h6wq | CVE-2026-102274 | 2.14.0 | PyJWT: Malformed RSA JWK aborts parsing of an entire JWK Set |
| 32 | MODERATE | pyjwt 2.10.1 | direct | GHSA-w7vc-732c-9m39 | CVE-2026-48525 | 2.13.0 | PyJWT: Unauthenticated DoS via unbounded Base64URL decoding of unused payload segment in b64=false detached JWS |
| 33 | MODERATE | pyjwt 2.10.1 | direct | GHSA-x33g-cr3x-6449 | CVE-2026-102275 | 2.15.0 | PyJWT accepts inconsistent OKP x/d JWKs, causing public/private key identity confusion |
| 34 | MODERATE | pytest 8.3.4 | dev | GHSA-6w46-j5rx-g56g | CVE-2025-71176 | 9.0.3 | pytest has vulnerable tmpdir handling |
| 35 | MODERATE | starlette 0.41.3 | transitive | GHSA-2c2j-9gv5-cj73 | CVE-2025-54121 | 0.47.2 | Starlette has possible denial-of-service vector when parsing large files in multipart forms |
| 36 | MODERATE | starlette 0.41.3 | transitive | GHSA-86qp-5c8j-p5mr | CVE-2026-48710 | 1.0.1 | Starlette has missing Host header validation that poisons request.url.path, bypassing path-based security checks |
| 37 | MODERATE | starlette 0.41.3 | transitive | GHSA-x746-7m8f-x49c | CVE-2026-48817 | 1.1.0 | Starlette: Arbitrary HTTP method dispatched to `HTTPEndpoint` attributes via `getattr` |
| 38 | MODERATE | urllib3 2.7.0 | transitive | GHSA-gh4c-6fx4-qh6g | CVE-2026-97688 | 2.8.0 | urllib3: Chunked Deflate streaming can enter an infinite loop |
| 39 | MODERATE | werkzeug 3.1.8 | transitive | GHSA-g6x2-hccm-hh4m | CVE-2026-102598 | 3.1.9 | Werkzeug safe_join() allows Windows special device names |
| 40 | LOW | aiohttp 3.14.3 | transitive | GHSA-494j-54xm-rwp3 | CVE-2026-111063 | 3.14.4 | AIOHTTP: Secure attribute not enforced for shared cookie |
| 41 | LOW | aiohttp 3.14.3 | transitive | GHSA-gx76-c99x-2c96 | CVE-2026-111749 | 3.14.4 | AIOHTTP: Cookie from subdomain can remove Host-Only Scope from existing cookies |
| 42 | LOW | filelock 3.32.3 | transitive | GHSA-567q-5qvw-pf92 | CVE-2026-112907 | 4.2.1 | filelock: On Windows an oplock on a soft lock's marker holds SoftFileLock.acquire() past its timeout and blocks the stal |
| 43 | LOW | filelock 3.32.3 | transitive | GHSA-9vhv-jxww-xfm5 | CVE-2026-112913 | 4.2.1 | filelock: ReadWriteLock on Windows acts on SQLite side files another local user places beside its database |
| 44 | LOW | pyjwt 2.10.1 | direct | GHSA-fhv5-28vv-h8m8 | CVE-2026-48524 | 2.13.0 | PyJWKClient unbounded JWKS endpoint requests via attacker-controlled kid values (DoS) |
| 45 | LOW | starlette 0.41.3 | transitive | GHSA-jp82-jpqv-5vv3 | CVE-2026-54282 | 1.3.0 | Starlette: Unvalidated request path concatenated into authority poisons request.url.hostname |
| 46 | unrated | black 24.10.0 | dev | PYSEC-2026-2120 | CVE-2026-31900 | 26.3.0 | Black is the uncompromising Python code formatter. Black provides a GitHub action for formatting code. This action suppo |
| 47 | unrated | pyjwt 2.10.1 | direct | PYSEC-2025-183 | CVE-2025-45768 | none | pyjwt v2.10.1 was discovered to contain weak encryption. NOTE: this is disputed by the Supplier because the key length i |
