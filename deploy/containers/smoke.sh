#!/usr/bin/env bash
# G2 (D16-E W8): local smoke runs of the three service images.
#
#   deploy/containers/smoke.sh <evidence dir> [tag]
#
# Every container runs with: --network none (no database, no egress; never the persistent
# dev database), --read-only, a small tmpfs at /tmp, --cap-drop ALL, no-new-privileges, as
# the image's non-root user. Positive runs use LOCAL development settings / synthetic
# material only; negative runs show each service's own typed refusal. SIGTERM is checked
# with `docker stop -t 30`.
set -uo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/../.."
OUT="${1:?evidence dir}"
TAG="${2:-d16e-local}"
mkdir -p "$OUT"
HARDEN=(--network none --read-only --cap-drop ALL --security-opt no-new-privileges)
TMPFS=(--tmpfs /tmp:rw,nosuid,nodev,size=64m)
hostpath() { if command -v cygpath >/dev/null 2>&1; then cygpath -w "$1"; else echo "$1"; fi; }
now_ms() { date +%s%3N; }

wait_healthy() { # <container> ; up to 60 s
    for _ in $(seq 1 60); do
        s=$(docker inspect -f '{{.State.Status}}/{{if .State.Health}}{{.State.Health.Status}}{{end}}' "$1" 2>/dev/null)
        case "$s" in running/healthy) return 0 ;; exited/*|dead/*) return 1 ;; esac
        sleep 1
    done
    return 1
}

describe() { # <container>
    docker inspect "$1" --format 'status={{.State.Status}} health={{.State.Health.Status}} user={{.Config.User}} readonly={{.HostConfig.ReadonlyRootfs}} capdrop={{json .HostConfig.CapDrop}} secopt={{json .HostConfig.SecurityOpt}} network={{.HostConfig.NetworkMode}} image={{.Image}}'
    docker exec "$1" sh -c 'id; printf "pid1: "; tr "\0" " " < /proc/1/cmdline; echo'
    docker stats --no-stream --format 'idle resources: cpu={{.CPUPerc}} mem={{.MemUsage}} pids={{.PIDs}}' "$1"
}

sigterm() { # <container>
    local s e
    s=$(now_ms); docker stop -t 30 "$1" >/dev/null; e=$(now_ms)
    echo "docker stop (SIGTERM, grace 30s) returned after $((e - s)) ms, exit_code=$(docker inspect "$1" --format '{{.State.ExitCode}}')"
    echo "container log tail:"; docker logs "$1" 2>&1 | tail -3
    docker rm "$1" >/dev/null
}

refuse() { # <label> <docker run args...>
    local label="$1"; shift
    echo "--- $label"
    docker run --rm "${HARDEN[@]}" "${TMPFS[@]}" "$@" >"$OUT/.out" 2>&1; local rc=$?
    tail -1 "$OUT/.out"; echo "exit=$rc"
}

# ---------------------------------------------------------------- runtime
runtime_smoke() {
    local img=panasa/agent-runtime:$TAG engine
    for engine in local langgraph; do
        echo "### runtime positive smoke: PANASA_ENGINE=$engine, development, mock model, local providers"
        docker rm -f g2-rt >/dev/null 2>&1
        docker run -d --name g2-rt "${HARDEN[@]}" "${TMPFS[@]}" --health-interval 5s --health-start-period 5s \
            -e PANASA_ENGINE=$engine -e RUNTIME_ENVIRONMENT=development -e PANASA_DEPLOYMENT_TARGET=local \
            -e PANASA_MODEL_MODE=mock -e PANASA_LOCAL_DATA_DIR=/tmp/data \
            -e PANASA_MODEL_CATALOG_FILE=/tmp/catalog.json -e PANASA_RUNTIME_PORT=8080 \
            --entrypoint sh "$img" -c 'python -c "from pathlib import Path; from panasa_providers_local.runner import write_example; write_example(Path(\"/tmp/data\"), Path(\"/tmp/catalog.json\"))" && exec python -m panasa_runtime_api' >/dev/null
        wait_healthy g2-rt || echo "NOT HEALTHY"
        describe g2-rt
        docker exec g2-rt python -I -c "import urllib.request as u;o=u.build_opener(u.ProxyHandler({}));[print(p, o.open('http://127.0.0.1:8080'+p,timeout=3).read().decode()) for p in ('/health','/ready')]"
        sigterm g2-rt
        echo
    done
    echo "### runtime negative smokes (typed refusals; last output line)"
    refuse "no environment" "$img"
    refuse "PANASA_RUNTIME_HOST=0.0.0.0" -e PANASA_RUNTIME_HOST=0.0.0.0 -e PANASA_RUNTIME_PORT=8080 "$img"
    refuse "RUNTIME_ENVIRONMENT=production (local providers refused)" -e PANASA_RUNTIME_PORT=8080 -e RUNTIME_ENVIRONMENT=production "$img"
}

# ---------------------------------------------------------------- control plane
control_plane_smoke() {
    local img=panasa/factory-control-plane:$TAG
    echo "### control-plane positive smoke: development/local, LOCAL_MOCK auth; PANASA_DB_HOST=db.invalid inside --network none (no database reachable)"
    docker rm -f g2-cp >/dev/null 2>&1
    docker run -d --name g2-cp "${HARDEN[@]}" "${TMPFS[@]}" --health-interval 5s --health-start-period 5s \
        -e RUNTIME_ENVIRONMENT=development -e PANASA_DEPLOYMENT_TARGET=local \
        -e PANASA_FACTORY_DATA_DIR=/tmp/factory -e PANASA_MODEL_CATALOG_FILE=/tmp/catalog.json \
        -e PANASA_TENANT_CREDENTIALS_DIR=/tmp/creds -e PANASA_DB_HOST=db.invalid -e PANASA_DB_NAME=none \
        --entrypoint sh "$img" -c 'mkdir -p /tmp/factory /tmp/creds && echo "{\"catalog_version\":\"x\",\"routes\":[]}" > /tmp/catalog.json && exec python -m panasa_factory_api serve' >/dev/null
    wait_healthy g2-cp || echo "NOT HEALTHY"
    describe g2-cp
    docker exec g2-cp python -I -c "
import urllib.request as u, urllib.error as e
o=u.build_opener(u.ProxyHandler({}))
try: print(o.open('http://127.0.0.1:8000/api/v1/platform/health',timeout=3).status)
except e.HTTPError as x: print('unauthenticated /api/v1/platform/health ->', x.code, x.read().decode()[:120])"
    sigterm g2-cp
    echo
    echo "### control-plane negative smokes"
    refuse "no environment" "$img"
    refuse "RUNTIME_ENVIRONMENT=production PANASA_DEPLOYMENT_TARGET=aws" -e RUNTIME_ENVIRONMENT=production -e PANASA_DEPLOYMENT_TARGET=aws "$img"
    refuse "development/local, required settings missing" -e RUNTIME_ENVIRONMENT=development -e PANASA_DEPLOYMENT_TARGET=local "$img"
}

# ---------------------------------------------------------------- decision authority
decision_authority_smoke() {
    local img=panasa/decision-authority:$TAG mat
    mat=$(mktemp -d)
    docker run --rm "${HARDEN[@]}" -v "$(hostpath "$PWD/deploy/containers"):/gen:ro" -v "$(hostpath "$mat"):/out" \
        --entrypoint python "$img" -I /gen/smoke_material.py /out
    echo "### decision-authority positive smoke: synthetic throwaway PKI/trust (mounted read-only at /run/panasa);"
    echo "### PANASA_DB_HOST=127.0.0.1 inside --network none: nothing listens, no database is reachable"
    docker rm -f g2-da >/dev/null 2>&1
    docker run -d --name g2-da "${HARDEN[@]}" --tmpfs /tmp:rw,nosuid,nodev,size=16m --health-interval 5s --health-start-period 5s \
        -v "$(hostpath "$mat"):/run/panasa:ro" \
        -e PANASA_DA_TENANT=tenant-g2-smoke -e PANASA_DA_PORT=8443 \
        -e PANASA_DA_TRUST_FILE=/run/panasa/trust.json -e PANASA_DA_TLS_CERT=/run/panasa/server.pem \
        -e PANASA_DA_TLS_KEY=/run/panasa/server.key -e PANASA_DA_CLIENT_CA=/run/panasa/ca.pem \
        -e PANASA_DA_ACTIVATION_TRUST=/run/panasa/activation_trust.json -e PANASA_DA_ENVIRONMENT=development \
        -e PANASA_DB_HOST=127.0.0.1 -e PANASA_DB_PORT=5432 -e PANASA_DB_NAME=no_such_db \
        -e PANASA_DB_USER=pt_g2smoke_decider -e PANASA_DB_PASSWORD_FILE=/run/panasa/db_password \
        -e PANASA_DB_SSLMODE=disable "$img" >/dev/null
    wait_healthy g2-da || echo "NOT HEALTHY"
    describe g2-da
    docker exec g2-da python -I -c "
import ssl, http.client
def get(client):
    ctx = ssl.create_default_context(cafile='/run/panasa/ca.pem')
    if client: ctx.load_cert_chain('/run/panasa/client.pem','/run/panasa/client.key')
    c = http.client.HTTPSConnection('127.0.0.1', 8443, context=ctx, timeout=5)
    c.request('GET','/v1/health'); r = c.getresponse(); return r.status, r.read().decode()[:120]
print('mTLS client cert from the pinned client CA -> /v1/health:', get(True))
try: print('no client certificate:', get(False))
except Exception as e: print('no client certificate -> refused:', type(e).__name__)"
    sigterm g2-da
    rm -rf "$mat"
    echo
    echo "### decision-authority negative smokes"
    refuse "no environment" "$img"
    refuse "identity_proxy sidecar, no environment" "$img" panasa_decision_authority.identity_proxy
    refuse "relay (one-shot), no environment" "$img" panasa_decision_authority.relay
    echo "--- forbidden modules (R5) importable in the image"
    docker run --rm "${HARDEN[@]}" --entrypoint python "$img" -c "
import importlib.util as u
from panasa_decision_authority.__main__ import FORBIDDEN_MODULES
print(sorted(m for m in FORBIDDEN_MODULES if u.find_spec(m)))"
}

runtime_smoke 2>&1 | tee "$OUT/smoke_runtime.txt"
control_plane_smoke 2>&1 | tee "$OUT/smoke_control_plane.txt"
decision_authority_smoke 2>&1 | tee "$OUT/smoke_decision_authority.txt"
rm -f "$OUT/.out"
