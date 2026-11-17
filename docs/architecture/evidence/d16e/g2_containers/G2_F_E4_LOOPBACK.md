# G2 / F-E4 — Loopback-only listeners: where the restriction lives and the minimal fix

**Status: IMPLEMENTED** 2026-11-17 (approved item 4) exactly as §2.1/§2.2: `listen_host()` in
`runtime/src/panasa_runtime_api/__main__.py` and `control-plane/src/panasa_factory_api/__main__.py`
(`PANASA_FACTORY_HOST`); Decision Authority and every client-side loopback check unchanged;
`ensure_local` and production restrictions unchanged. One deliberate tightening vs. §2.1: the
runtime requires `PANASA_DEPLOYMENT_TARGET` to be SET and not `local` (an unset target is refused).
Tests: `runtime/tests/test_listen_host.py` (25), `control-plane/tests/test_listen_host.py` (19);
container evidence `remediated_2026-11-17/smoke_f_e4_listener.txt`. The original analysis follows.
**Date:** 2026-11-17. Line numbers are for the working tree at `80dc887` (+ uncommitted
changes by other agents). Where the working copy differs from HEAD, both are given.

## 1. Finding: the restriction is in the application listeners (and in clients), not only in health checks

| Service | Listener (bind address) | Enforcement | Health check |
|---|---|---|---|
| **Runtime** | `runtime/src/panasa_runtime_api/__main__.py:48` `host = env.get(ENV_HOST, "127.0.0.1")` → `:64-66` `uvicorn.Config(app, host=host, ...)` | `:23` `LOOPBACK = {"127.0.0.1", "::1", "localhost"}`; `:49-51` any other `PANASA_RUNTIME_HOST` → `refused: runtime_host_not_loopback`, exit 3 (smoke-verified with `0.0.0.0`) | Baked `HEALTHCHECK` probes `127.0.0.1` from inside the container (`deploy/containers/healthcheck.py`). Works unchanged with any bind address |
| **Factory control plane** | `control-plane/src/panasa_factory_api/__main__.py:61-62` (HEAD `:56-57`) `uvicorn.Config(create_app(services), host="127.0.0.1", port=port, ...)` | Hard-coded literal; no setting exists. Independently, `local_auth.py:68-72` `ensure_local()` (called from `settings.py` `load_settings`) refuses to start outside `RUNTIME_ENVIRONMENT=development\|test` + `PANASA_DEPLOYMENT_TARGET=local`, **in both** `PANASA_FACTORY_AUTH=local` and `cognito` modes (settings.py module docstring, lines 4-11) | Same in-container probe; unaffected |
| **Decision Authority** | `decision-authority/src/panasa_decision_authority/__main__.py:178-181` `uvicorn.Config(..., host=env.get("PANASA_DA_HOST", "127.0.0.1"), ...)` with mTLS | `:109-110` preflight → `panasa_da_host_not_loopback`; `:127-132` `loopback()` accepts IP literals that are loopback only (not even the name `localhost`) | TCP probe in-container; unaffected |
| **DA identity proxy** (same image, sidecar) | `decision-authority/src/panasa_decision_authority/identity_proxy.py:183-187` `asyncio.start_server(..., host=env.get("PANASA_IDP_HOST", "0.0.0.0"), ...)` | **Not** loopback: this is the designed in-task ingress (SP-1), mutual TLS + SPIFFE SVID check before forwarding to `UPSTREAM_HOST = "127.0.0.1"` (`:46`) | TCP probe on `PANASA_IDP_PORT` |

The loopback rule is **also enforced by the callers**, which matters for any fix:

- `control-plane/src/panasa_factory_api/runtime_client.py:27-28` — the Factory refuses to call a runtime URL that is not `http://127.0.0.1` (`non_loopback_runtime_url`).
- `control-plane/src/panasa_factory_api/supervisor.py:128, 460, 550, 560, 580-582` — runtimes are addressed as `http://127.0.0.1:<port>`; `_get_json` refuses anything else.
- `packages/providers-local/src/panasa_providers_local/http_delegation.py:38, 47-51, 65` — LOCAL runtime-to-runtime delegation accepts only `http://<loopback>:<port>` endpoints.

So: in ECS (awsvpc), the Decision Authority is already deployable as designed (identity proxy
is the only ingress). The runtime and the Factory listen on loopback only, which in a task
means **nothing outside the task can reach them** (no ALB, no peer task), and the
Factory→runtime and runtime→runtime clients are themselves loopback-only by design.

## 2. Minimal fix (proposal)

Keep loopback as the default everywhere. Add **one explicit opt-in** that widens the bind
address to the task's network namespace only when the process is demonstrably not in the
local-mock composition.

### 2.1 Runtime

```text
PANASA_RUNTIME_HOST=0.0.0.0           # the only non-loopback value accepted
PANASA_LISTEN_SCOPE=task-network      # explicit container/deployment opt-in
```

Accept `0.0.0.0` **only if all** hold, else keep today's `runtime_host_not_loopback` refusal:

1. `PANASA_LISTEN_SCOPE == "task-network"` (explicit, set only by the ECS task definition);
2. `PANASA_DEPLOYMENT_TARGET != "local"` (the local providers require `local`, see
   `panasa_providers_local/settings.py` `load_local_settings`, so a local-mock runtime can
   never widen its listener);
3. no egress guard configured (`PANASA_EGRESS_GUARD_FILE` unset — that is test evidence).

Any other non-loopback value (a specific IP, a hostname, `::`) stays refused, so there is
exactly one reviewed widening. Change size: ~10 lines in `__main__.py serve()` plus tests.

### 2.2 Factory control plane

Replace the literal at `__main__.py:61-62` with a host resolved from
`PANASA_FACTORY_HOST` (default `127.0.0.1`), accepting `0.0.0.0` only if
`PANASA_LISTEN_SCOPE == "task-network"` **and** `settings.auth_mode == "cognito"` (never with
LOCAL_MOCK accounts/tokens). Note: this alone does not make the Factory deployable to AWS —
`ensure_local()` still refuses non-local targets in both auth modes. Lifting that gate is the
separate G3 decision already flagged in `settings.py`; the bind change should land with (or
after) it, not instead of it.

### 2.3 Decision Authority

**No change.** The DA must stay loopback-only; the identity-proxy sidecar is its ingress.

### 2.4 What the fix must NOT touch

- The client-side loopback checks (`runtime_client.py:27`, `supervisor.py:581`,
  `http_delegation.py:50`) stay. Reaching runtimes in other tasks is a deployer concern
  (an ECS deployer with a registry of pinned, authenticated endpoints, HTTPS) — part of the
  separate S-2 deployer work, not a loosening of these checks.
- The egress guard and every local-mode refusal stay as they are.

### 2.5 Alternative: in-task ingress sidecar (no application change)

As the DA already does: the app stays on loopback and a reverse proxy in the same task
(e.g. Envoy, or a small stdlib proxy like `identity_proxy.py`) listens on the task ENI and
forwards to `127.0.0.1`. Pros: zero app change; can terminate TLS at the task. Cons: one more
image to review, patch and scan (W8 scope grows), more memory per task, and a second hop
that must not add/strip identity headers. Recommended only if target-side TLS becomes a
requirement (see §3); otherwise the flag in §2.1/§2.2 is smaller.

## 3. Security reasoning

- **Exposure is decided by the network, not by the bind address.** In awsvpc mode a task's
  ENI is in a private subnet (no public IP, W3 "no NAT path for workloads"). Its security
  group admits the service port **only from the internal ALB's security group** (Factory,
  runtime) — never `0.0.0.0/0`, never from the internet. The ALB is `internal` (scheme), in
  private subnets, HTTPS listener with an ACM certificate; never internet-facing.
- **Authentication is unchanged.** Runtime: bearer token checked by the Harness
  Authenticator; operator calls need the operator token plus the signed `pa1` assertion;
  `/delegations` accepts only signed, audience-pinned, single-use assertions. Factory:
  Cognito bearer tokens (G3). Binding to the ENI does not add any unauthenticated path; the
  unauthenticated routes are `/health` and `/ready` (runtime), which return identifiers and
  hashes only (no content, no secrets).
- **Explicit, narrow opt-in.** Default remains loopback; the only accepted wide value is
  `0.0.0.0`, only with `PANASA_LISTEN_SCOPE=task-network`, only outside local-mock. A
  misconfigured local run fails closed exactly as today.
- **Residual risk to decide:** ALB→task traffic would be plaintext HTTP inside the VPC
  (bearer tokens on the wire between ALB and task). Options: accept for non-production with
  SG restriction + VPC flow logs; or require HTTPS to the target (uvicorn `ssl_certfile` /
  `ssl_keyfile` from a mounted secret, ALB target group protocol HTTPS) — a follow-up decision,
  not part of the minimal bind fix.
- **ALB health checks:** runtime `/health` returns 200 unauthenticated; the Factory's
  `/api/v1/platform/health` returns 401 without a token, so the ALB matcher would need
  `200,401` or a dedicated unauthenticated liveness route (an API addition requiring
  approval). The baked container `HEALTHCHECK` is unaffected either way.

## 4. Tests to add with the fix

- Runtime: `0.0.0.0` refused without `PANASA_LISTEN_SCOPE`; refused with
  `PANASA_DEPLOYMENT_TARGET=local`; refused with the egress guard set; any other non-loopback
  value refused; accepted only in the full combination (bind verified with a socket probe).
- Factory: `0.0.0.0` refused in `PANASA_FACTORY_AUTH=local`; accepted only with
  `cognito` + `task-network`; default still `127.0.0.1`.
- DA: unchanged preflight test still refuses `PANASA_DA_HOST=0.0.0.0`.
- Container smoke: run each image with the opt-in on a user-defined Docker network and show a
  second container can reach the port only when the opt-in is present.
