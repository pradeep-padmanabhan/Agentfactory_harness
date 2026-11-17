#!/usr/bin/env bash
# Throwaway: which shared objects (and Debian packages) are actually mapped into each
# service process after start-up and one health request. --network none, hardened run.
export MSYS_NO_PATHCONV=1
maps() { # <container>
  docker exec "$1" sh -c 'awk "{print \$6}" /proc/1/maps | grep "\.so" | sort -u > /tmp/so; for f in $(cat /tmp/so); do r=$(readlink -f "$f"); p=$(dpkg -S "$r" 2>/dev/null || dpkg -S "$f" 2>/dev/null); case "$f" in /opt/venv/*) echo "venv(wheel) $f";; /usr/local/*) echo "cpython(/usr/local) $f";; *) echo "${p%%:*} $f";; esac; done' | awk '{print $1}' | sort | uniq -c
}
H=(--network none --read-only --tmpfs /tmp:rw,nosuid,nodev,size=64m --cap-drop ALL --security-opt no-new-privileges)
docker rm -f g2l >/dev/null 2>&1
docker run -d --name g2l "${H[@]}" -e PANASA_ENGINE=langgraph -e RUNTIME_ENVIRONMENT=development -e PANASA_DEPLOYMENT_TARGET=local \
  -e PANASA_MODEL_MODE=mock -e PANASA_LOCAL_DATA_DIR=/tmp/data -e PANASA_MODEL_CATALOG_FILE=/tmp/catalog.json -e PANASA_RUNTIME_PORT=8080 \
  --entrypoint sh panasa/agent-runtime:d16e-local -c 'python -c "from pathlib import Path; from panasa_providers_local.runner import write_example; write_example(Path(\"/tmp/data\"), Path(\"/tmp/catalog.json\"))" && exec python -m panasa_runtime_api' >/dev/null
for i in $(seq 1 60); do docker exec g2l python -I /opt/panasa/healthcheck.py runtime 2>/dev/null && break; sleep 1; done; echo healthy-runtime
echo "== runtime (langgraph engine) pid 1 mapped shared objects by package"; maps g2l; docker rm -f g2l >/dev/null
docker run -d --name g2l "${H[@]}" -e RUNTIME_ENVIRONMENT=development -e PANASA_DEPLOYMENT_TARGET=local \
  -e PANASA_FACTORY_DATA_DIR=/tmp/factory -e PANASA_MODEL_CATALOG_FILE=/tmp/catalog.json -e PANASA_TENANT_CREDENTIALS_DIR=/tmp/creds \
  -e PANASA_DB_HOST=db.invalid -e PANASA_DB_NAME=none --entrypoint sh panasa/factory-control-plane:d16e-local \
  -c 'mkdir -p /tmp/factory /tmp/creds && echo "{\"catalog_version\":\"x\",\"routes\":[]}" > /tmp/catalog.json && exec python -m panasa_factory_api serve' >/dev/null
for i in $(seq 1 60); do docker exec g2l python -I /opt/panasa/healthcheck.py control-plane 2>/dev/null && break; sleep 1; done; echo healthy-control-plane
echo "== control plane pid 1 mapped shared objects by package"; maps g2l; docker rm -f g2l >/dev/null
